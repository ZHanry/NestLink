#include "tunnel.hpp"
#include "tls.hpp"

namespace nl::win {
namespace {
// Dial only the exact address selected locally. Neither the service nor the
// visitor supplies the host, and there is no second DNS lookup.
SOCKET dial_local(const Target& target, int family, bool udp, int& error) {
    sockaddr_storage storage{};
    auto endpoint = reinterpret_cast<sockaddr*>(&storage);
    int length;
    if (family == AF_INET6) {
        auto& addr = reinterpret_cast<sockaddr_in6&>(storage);
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(static_cast<u_short>(target.port));
        addr.sin6_addr = in6addr_loopback;
        length = sizeof(addr);
    } else {
        auto& addr = reinterpret_cast<sockaddr_in&>(storage);
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<u_short>(target.port));
        if (InetPtonA(AF_INET, target.host == "localhost" ? "127.0.0.1" : target.host.c_str(),
                      &addr.sin_addr) != 1)
            return INVALID_SOCKET;
        length = sizeof(addr);
    }
    SOCKET s = WSASocketW(family, udp ? SOCK_DGRAM : SOCK_STREAM, udp ? IPPROTO_UDP : IPPROTO_TCP, nullptr,
                          0, WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) {
        error = WSAGetLastError();
        return s;
    }
    u_long mode = 1;
    error = ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : WSAGetLastError();
    if (!error && connect(s, endpoint, length) != 0) {
        error = WSAGetLastError();
        if (error == WSAEWOULDBLOCK) {
            fd_set writable{}, failed{};
            FD_SET(s, &writable);
            FD_SET(s, &failed);
            timeval timeout{3, 0};
            int n = sizeof(error);
            const auto count = select(0, nullptr, &writable, &failed, &timeout);
            if (count == 0)
                error = WSAETIMEDOUT;
            else if (count < 0 || getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &n))
                error = WSAGetLastError();
            else if (!error && !FD_ISSET(s, &writable))
                error = WSAECONNREFUSED;
        }
    }
    mode = 0;
    if (error || ioctlsocket(s, FIONBIO, &mode) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int on = 1, timeout = 15000;
    if (!udp)
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char*>(&on), sizeof(on));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout));
    return s;
}

SOCKET open_local(const Target& target, bool udp = false, string* status = nullptr) {
    // The string "localhost" never goes through DNS. Never substitute a
    // different endpoint for an explicitly selected address.
    auto parsed = Target::from(target.display());
    if (!parsed || parsed->host != target.host || parsed->port != target.port)
        return INVALID_SOCKET;
    int error{};
    auto socket = dial_local(target, target.host == "::1" ? AF_INET6 : AF_INET, udp, error);
    if (socket == INVALID_SOCKET && target.host == "localhost" && !udp) {
        int other{};
        socket = dial_local(target, AF_INET6, false, other);
        if (!error || other == WSAECONNREFUSED)
            error = other;
    }
    if (socket == INVALID_SOCKET && status)
        *status = error == WSAECONNREFUSED ? "refused"
                  : error == WSAETIMEDOUT  ? "local_timeout"
                                           : "unreachable";
    return socket;
}
} // namespace

bool reachable(const Target& destination) {
    auto local = open_local(destination);
    if (local == INVALID_SOCKET)
        return false;
    closesocket(local);
    return true;
}

string local_status(const Target& target, const string& protocol) {
    if (target.tls && !website(protocol))
        return "unreachable";
    if (protocol == "udp")
        return "udp";
    string status = "unreachable";
    auto s = open_local(target, false, &status);
    if (s == INVALID_SOCKET)
        return status;
    string result = "connected";
    if (target.tls) {
        try {
            LocalTls tls(s, target.host);
        } catch (const std::exception&) {
            result = "certificate";
        }
    }
    closesocket(s);
    return result;
}

struct WebStandby::Slot {
    std::mutex mutex;
    std::condition_variable changed;
    PendingWebStream pending;
    string url;
    bool done{};
};

void WebStandby::cancel() {
    if (auto old = std::exchange(slot, {})) {
        std::lock_guard lock(old->mutex);
        old->done = true;
        old->changed.notify_one();
    }
}

PendingWebStream WebStandby::take(Tasks& tasks, const Endpoint& ep, const string& protocol) {
    PendingWebStream result;
    if (!website(protocol))
        return result;
    if (slot) {
        std::lock_guard lock(slot->mutex);
        if (slot->url == ep.url && !slot->done) {
            // Concurrent requests never queue behind a speculative connection.
            if (!slot->pending.wire)
                return result;
            if (Clock::now() < slot->pending.expires)
                result = std::move(slot->pending);
        }
        slot->done = true;
        slot->changed.notify_one();
    }
    slot = std::make_shared<Slot>();
    slot->url = ep.url;
    tasks.start([next = slot, ep] {
        // Start the deadline before DNS/TLS. The server expects a ticket
        // within ten seconds of upgrade. Never refresh an idle connection.
        PendingWebStream next_stream{nullptr, Clock::now() + 4s};
        try {
            next_stream.wire = std::make_unique<Wire>(ep, true);
        } catch (const std::exception&) {
            // A failed preconnect has no effect on the actual request.
        }
        std::unique_lock lock(next->mutex);
        if (next_stream.wire && !next->done && Clock::now() < next_stream.expires) {
            next->pending = std::move(next_stream);
            next->changed.wait_until(lock, next->pending.expires, [&] { return next->done; });
            next_stream = std::move(next->pending);
        }
        next->done = true;
        // Close an unused connection here, off the UI thread and outside the lock.
    });
    return result;
}

Tunnel::~Tunnel() {
    if (local != INVALID_SOCKET)
        closesocket(local);
}

void Tunnel::stop() {
    std::lock_guard lock(mutex);
    if (stopped)
        return;
    stopped = true;
    if (local != INVALID_SOCKET) {
        shutdown(local, SD_BOTH);
        CancelIoEx(reinterpret_cast<HANDLE>(local), nullptr);
    }
}

bool Tunnel::run(const Endpoint& endpoint, const string& ticket, const Target& destination,
                 const string& protocol, PendingWebStream pending) {
    if (!hex_id(ticket, 64) || !Target::from(destination.display(), protocol))
        return false;
    const bool udp = protocol == "udp";
    auto target = open_local(destination, udp);
    {
        std::lock_guard lock(mutex);
        local = target;
        if (stopped)
            return true;
    }
    try {
        std::unique_ptr<LocalTls> tls;
        if (target != INVALID_SOCKET && destination.tls) {
            try {
                tls = std::make_unique<LocalTls>(target, destination.host);
            } catch (const std::exception&) {
            }
        }
        const bool failed = target == INVALID_SOCKET || (destination.tls && !tls);
        if (stopped)
            return true;
        auto auth = Json{{"op", "stream"}, {"ticket", ticket}, {"failed", failed}}.dump();
        std::unique_ptr<Wire> connection;
        if (website(protocol) && pending.wire && Clock::now() < pending.expires) {
            try {
                pending.wire->send(auth);
                connection = std::move(pending.wire);
            } catch (const std::exception&) {
                // Only retry the one-use ticket, never an HTTP request or body.
            }
        }
        if (!connection) {
            connection = std::make_unique<Wire>(endpoint, true);
            connection->send(auth);
        }
        Wire& wire = *connection;
        if (failed)
            return false;
        std::jthread response([&] {
            try {
                std::array<char, max_datagram> buffer;
                while (!stopped) {
                    if (tls) {
                        auto data = tls->receive();
                        if (data.empty())
                            break;
                        wire.send(data, true);
                        continue;
                    }
                    fd_set readable{};
                    FD_SET(target, &readable);
                    timeval wait{1, 0};
                    int ready = select(0, &readable, nullptr, nullptr, &wait);
                    if (ready == 0)
                        continue;
                    if (ready < 0 || stopped)
                        break;
                    auto n = recv(target, buffer.data(), static_cast<int>(udp ? max_datagram : chunk), 0);
                    if (n < 0 || (!udp && n == 0) || stopped)
                        break;
                    wire.send(string_view(buffer.data(), n), true);
                }
            } catch (const std::exception&) {
            }
            wire.close();
        });
        try {
            for (;;) {
                auto msg = wire.receive(udp ? max_datagram : chunk);
                check(msg.binary && !stopped, "stream");
                if (udp) {
                    auto n = static_cast<int>(msg.data.size());
                    check(send(target, msg.data.data(), n, 0) == n, "stream");
                    continue;
                }
                if (msg.data.empty()) {
                    check(protocol == "tcp" && shutdown(target, SD_SEND) == 0, "stream");
                    continue;
                }
                if (tls) {
                    tls->send(msg.data);
                    continue;
                }
                for (size_t offset = 0; offset < msg.data.size();) {
                    int sent = send(target, msg.data.data() + offset,
                                    static_cast<int>(msg.data.size() - offset), 0);
                    check(sent > 0, "stream");
                    offset += sent;
                }
            }
        } catch (const std::exception&) {
            stop();
        }
        return true;
    } catch (const std::exception&) {
        stop();
        return false;
    }
}
} // namespace nl::win

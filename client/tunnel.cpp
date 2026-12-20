#include "tunnel.hpp"
#include "tls.hpp"

namespace nl::win {
namespace {
// Dial only the exact address selected locally. Neither the service nor the
// visitor supplies the host, and there is no second DNS lookup.
SOCKET open_local(const Target& local, bool udp = false) {
    if (!Target::from(local.display()))
        return INVALID_SOCKET;
    // The response reader and request writer must be able to make progress
    // concurrently. A synchronous Winsock handle serializes both directions.
    SOCKET s = WSASocketW(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, udp ? IPPROTO_UDP : IPPROTO_TCP, nullptr,
                          0, WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET)
        return s;
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(static_cast<u_short>(local.port));
    InetPtonA(AF_INET, local.host.c_str(), &endpoint.sin_addr);
    u_long mode = 1;
    bool ok = ioctlsocket(s, FIONBIO, &mode) == 0;
    if (ok && connect(s, reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) != 0) {
        ok = false;
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set writable, failed;
            FD_ZERO(&writable);
            FD_ZERO(&failed);
            FD_SET(s, &writable);
            FD_SET(s, &failed);
            timeval timeout{3, 0};
            int code = 0, n = sizeof(code);
            ok = select(0, nullptr, &writable, &failed, &timeout) > 0 && FD_ISSET(s, &writable) &&
                 getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&code), &n) == 0 && code == 0;
        }
    }
    mode = 0;
    if (!ok || ioctlsocket(s, FIONBIO, &mode) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int on = 1, timeout = 15000;
    if (!udp)
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char*>(&on), sizeof(on));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&timeout), sizeof(timeout));
    return s;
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
    if (protocol == "udp")
        return "udp";
    auto s = open_local(target);
    if (s == INVALID_SOCKET)
        return "unreachable";
    string result = "connected";
    if (protocol == "https") {
        try {
            LocalTls tls(s, target.host);
        } catch (const std::exception&) {
            result = "certificate";
        }
    }
    closesocket(s);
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
                 const string& protocol) {
    if (!hex_id(ticket, 64) || !Target::from(destination.display()))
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
        Wire wire(endpoint, true);
        std::unique_ptr<LocalTls> tls;
        if (target != INVALID_SOCKET && protocol == "https") {
            try {
                tls = std::make_unique<LocalTls>(target, destination.host);
            } catch (const std::exception&) {
            }
        }
        const bool failed = target == INVALID_SOCKET || (protocol == "https" && !tls);
        wire.send(Json{{"op", "stream"}, {"ticket", ticket}, {"failed", failed}}.dump());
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

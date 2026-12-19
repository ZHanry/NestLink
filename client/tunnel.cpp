#include "tunnel.hpp"

namespace nl::win {
namespace {
// Dial only the exact address selected locally. Neither the service nor the
// visitor supplies the host, and there is no second DNS lookup.
SOCKET open_local(const Target& local) {
    if (!Target::from(local.display()))
        return INVALID_SOCKET;
    // The response reader and request writer must be able to make progress
    // concurrently. A synchronous Winsock handle serializes both directions.
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                          WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_OVERLAPPED);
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

Tunnel::~Tunnel() {
    if (local != INVALID_SOCKET)
        closesocket(local);
}

void Tunnel::stop() {
    std::lock_guard lock(mutex);
    if (stopped)
        return;
    stopped = true;
    if (local != INVALID_SOCKET)
        shutdown(local, SD_BOTH);
}

bool Tunnel::run(const Endpoint& endpoint, const string& ticket, const Target& destination) {
    if (!hex_id(ticket, 64) || !Target::from(destination.display()))
        return false;
    auto target = open_local(destination);
    {
        std::lock_guard lock(mutex);
        local = target;
        if (stopped)
            return true;
    }
    try {
        Wire wire(endpoint, true);
        const bool failed = target == INVALID_SOCKET;
        wire.send(Json{{"op", "stream"}, {"ticket", ticket}, {"failed", failed}}.dump());
        if (failed)
            return false;
        std::jthread response([&] {
            try {
                std::array<char, chunk> buffer;
                for (;;) {
                    auto n = recv(target, buffer.data(), static_cast<int>(buffer.size()), 0);
                    if (n <= 0)
                        break;
                    wire.send(string_view(buffer.data(), n), true);
                }
            } catch (const std::exception&) {
            }
            wire.close();
        });
        try {
            for (;;) {
                auto msg = wire.receive(chunk);
                check(msg.binary && !msg.data.empty(), "stream");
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

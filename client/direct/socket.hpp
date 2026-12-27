#pragma once
#include "stun.hpp"

namespace nl::win::paired_udp {
struct Socket {
    SOCKET fd{INVALID_SOCKET};
    uint16_t port{};
    Socket() = default;
    Socket(const Socket&) = delete;

    ~Socket() { reset(); }

    void reset();
    bool open_local(const Interface& card, uint16_t requested);
    static bool matches(SOCKET handle, uint16_t local_port, const Interface& card);

    bool matches(const Interface& card) const { return matches(fd, port, card); }
};

inline void Socket::reset() {
    if (fd != INVALID_SOCKET)
        closesocket(std::exchange(fd, INVALID_SOCKET));
    port = 0;
}

inline bool Socket::matches(SOCKET fd, uint16_t port, const Interface& card) {
    sockaddr_in local{};
    int n = sizeof(local);
    DWORD index{}, exclusive{};
    int m = sizeof(index), k = sizeof(exclusive);
    IN_ADDR address{};
    return fd != INVALID_SOCKET && port >= 1024 && card.index &&
           InetPtonA(AF_INET, card.address.c_str(), &address) == 1 &&
           !getsockname(fd, reinterpret_cast<sockaddr*>(&local), &n) && n == sizeof(local) &&
           local.sin_family == AF_INET && ntohs(local.sin_port) == port &&
           address.s_addr == local.sin_addr.s_addr &&
           !getsockopt(fd, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<char*>(&index), &m) &&
           index == card.index &&
           !getsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<char*>(&exclusive), &k) &&
           exclusive;
}

inline bool Socket::open_local(const Interface& card, uint16_t requested) {
    reset();
    sockaddr_in local{};
    local.sin_family = AF_INET;
    if (!card.index || (requested && requested < 1024) ||
        InetPtonA(AF_INET, card.address.c_str(), &local.sin_addr) != 1)
        return false;
    local.sin_port = htons(requested);
    // Same options on both arms. Never share a local binding with a listener.
    fd = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    auto set = [&](int level, int key, DWORD x) {
        return !setsockopt(fd, level, key, reinterpret_cast<const char*>(&x), sizeof(x));
    };
    u_long nonblocking = 1;
    if (fd == INVALID_SOCKET || !set(SOL_SOCKET, SO_EXCLUSIVEADDRUSE, TRUE) ||
        !set(IPPROTO_IP, IP_UNICAST_IF, htonl(card.index)) || ioctlsocket(fd, FIONBIO, &nonblocking))
        return false;
    set(SOL_SOCKET, SO_RCVBUF, 1024 * 1024);
    set(SOL_SOCKET, SO_SNDBUF, 1024 * 1024);
    set(IPPROTO_IP, IP_DONTFRAGMENT, TRUE);
    if (bind(fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)))
        return false;
    sockaddr_in current{};
    int n = sizeof(current);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&current), &n) || n != sizeof(current))
        return false;
    port = ntohs(current.sin_port);
    return (!requested || requested == port) && matches(card);
}

inline bool allowed(const Endpoint& e) {
#ifdef NL_DIRECT_LOOPBACK
    return e.port >= 1024 && format_ip(e.ip) == "127.0.0.1";
#else
    return e.port >= 1024 && public_stun_ip(format_ip(e.ip));
#endif
}

inline Endpoint from_addr(const sockaddr_in& addr) {
    Endpoint result{};
    std::memcpy(result.ip.data(), &addr.sin_addr, sizeof(addr.sin_addr));
    result.port = ntohs(addr.sin_port);
    return result;
}

inline sockaddr_in to_addr(const Endpoint& e) {
    check(allowed(e), "stun");
    sockaddr_in out{};
    out.sin_family = AF_INET;
    std::memcpy(&out.sin_addr, e.ip.data(), sizeof(out.sin_addr));
    out.sin_port = htons(e.port);
    return out;
}

inline Endpoint service(const string& text) {
    const auto at = text.find(':');
    check(at != string::npos, "stun");
    int p = decimal(text.substr(at + 1));
    sockaddr_in ip{};
    check(p >= 1024 && p <= 65535 && InetPtonA(AF_INET, text.substr(0, at).c_str(), &ip.sin_addr) == 1,
          "stun");
    ip.sin_port = htons(uint16_t(p));
    const auto e = from_addr(ip);
    check(allowed(e), "stun");
    return e;
}

inline bool transient_datagram(int error) {
    return error == WSAEMSGSIZE || error == WSAECONNRESET || error == WSAENETRESET;
}

} // namespace nl::win::paired_udp

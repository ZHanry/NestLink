
#include "server.hpp"
#include <iostream>
#include <span>

namespace nl {
namespace {
// 1: ICE-CONTROLLING (offerer), 2: ICE-CONTROLLED (answerer), 0: plain Binding.
int ice_role(std::span<const unsigned char> p) {
    for (size_t at = 20; at + 4 <= p.size();) {
        const unsigned type = p[at] << 8 | p[at + 1];
        const size_t size = size_t(p[at + 2]) << 8 | p[at + 3];
        if (size > p.size() - at - 4)
            return 0;
        if (size == 8 && (type == 0x802a || type == 0x8029))
            return type == 0x802a ? 1 : 2;
        at += 4 + (size + 3) / 4 * 4;
    }
    return 0;
}

bool public_stun_ip6(const asio::ip::address_v6& ip) {
    const auto b = ip.to_bytes();
    return (b[0] & 0xe0) == 0x20 && !(b[0] == 0x20 && b[1] == 0x02) &&
           !(b[0] == 0x3f && b[1] == 0xff && b[2] < 16) &&
           !(b[0] == 0x20 && b[1] == 0x01 && ((!b[2] && !b[3]) || (b[2] == 0x0d && b[3] == 0xb8)));
}

} // namespace

// Resolve only the administrator's configured name in the server's DNS context.
// This optional hint never holds up login. Peers decide locally whether to use it.
awaitable<void> Server::resolve_stun(bool v6) {
    using Udp = asio::ip::udp;
    if (v6 && hub.stun_server.empty() && !stun6_ready)
        co_return;
    auto endpoint = hub.stun_endpoint_name();
    auto name = endpoint.substr(0, endpoint.find(':'));
    if (name.empty() || source_address(name))
        co_return;
    asio::ip::udp::resolver resolver(io);
    asio::steady_timer timer(io);
    for (;;) {
        beast::error_code ec;
        auto results = co_await resolver.async_resolve(v6 ? Udp::v6() : Udp::v4(), name, "0",
                                                       asio::redirect_error(use_awaitable, ec));
        string address;
        if (!ec && !hub.stun_endpoint_name().empty()) {
            for (const auto& result : results) {
                const auto ip = result.endpoint().address();
                if (v6 ? ip.is_v6() && public_stun_ip6(ip.to_v6()) : public_stun_ip(ip.to_string())) {
                    address = ip.to_string();
                    break;
                }
            }
        }
        hub.update_stun(std::move(address), v6);
        timer.expires_after(ec ? 30s : 10min);
        co_await timer.async_wait(use_awaitable);
    }
}

// RFC 8489 Binding only. No allocations for relays, credentials, redirects or
// third-party address changes. If UDP isn't available, the WSS link still works.
awaitable<void> Server::binding(bool v6) {
    using Udp = asio::ip::udp;
    if (v6 && !hub.stun_port)
        co_return;
    const auto family = v6 ? Udp::v6() : Udp::v4();
    Udp::socket socket(io);
    beast::error_code ec;
    socket.open(family, ec);
    if (!ec && v6)
        socket.set_option(asio::ip::v6_only(true), ec);
    if (!ec)
        socket.bind({family, static_cast<unsigned short>(hub.stun_port)}, ec);
    if (ec) {
        std::cerr
            << (v6 ? "NestLink: optional IPv6 STUN socket unavailable\n"
                   : "NestLink: optional STUN socket unavailable; only local ICE candidates available\n");
        if (!v6)
            hub.stun_port = 0;
        co_return;
    }
    if (v6)
        stun6_ready = true;
    const size_t width = v6 ? 16 : 4, size = 28 + width;
    std::array<unsigned char, 1024> request{};
    std::array<unsigned char, 44> response{1, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42};
    response[3] = static_cast<unsigned char>(size - 20);
    response[21] = 0x20;
    response[23] = static_cast<unsigned char>(4 + width);
    response[25] = v6 ? 2 : 1;
    Udp::endpoint sender;
    std::map<uint64_t, unsigned> sources, checks;
    std::array<unsigned, 3> seen{};
    auto window = Clock::now(), logged = window;
    for (;;) {
        auto n = co_await socket.async_receive_from(asio::buffer(request), sender,
                                                    asio::redirect_error(use_awaitable, ec));
        if (ec || n < 20 || n % 4 || request[0] || request[1] != 1 ||
            (size_t(request[2]) << 8 | request[3]) != n - 20 ||
            !std::equal(request.begin() + 4, request.begin() + 8, response.begin() + 4) || !sender.port())
            continue;
        const auto now = Clock::now();
        if (now - window >= 1s) {
            sources.clear();
            checks.clear();
            window = now;
        }
        const int role = ice_role({request.data(), n});
        ++seen[role];
        if ((seen[1] || seen[2]) && now - logged >= 10s) {
            std::cerr << "NestLink: peer checks misdelivered to STUN: offerer " << seen[1] << ", answerer "
                      << seen[2] << '\n'; // no addresses
            seen = {};
            logged = now;
        }
        std::array<unsigned char, 16> octets{};
        if (v6) {
            octets = sender.address().to_v6().to_bytes();
        } else {
            const auto raw = sender.address().to_v4().to_bytes();
            std::copy(raw.begin(), raw.end(), octets.begin());
        }
        uint64_t source = 0; // IPv4 address or IPv6 /64
        for (size_t i = 0; i < std::min<size_t>(width, 8); ++i)
            source = source << 8 | octets[i];
        auto& used = role ? checks : sources;
        // A misdelivered peer check must not use up the quota for
        // genuine mapping requests from this same NAT or IPv6 prefix.
        if ((!used.contains(source) && used.size() >= 512) || ++used[source] > (role ? 2u : 12u))
            continue;
        std::copy_n(request.begin() + 8, 12, response.begin() + 8);
        response[26] = static_cast<unsigned char>((sender.port() >> 8) ^ 0x21);
        response[27] = static_cast<unsigned char>(sender.port() ^ 0x12);
        for (size_t i = 0; i < width; ++i)
            response[28 + i] = octets[i] ^ response[4 + i];
        co_await socket.async_send_to(asio::buffer(response, size), sender,
                                      asio::redirect_error(use_awaitable, ec));
    }
}
} // namespace nl

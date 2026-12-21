
#include "server.hpp"
#include <iostream>

namespace nl {
// Resolve only the administrator's configured name in the server's DNS context.
// This optional hint never holds up login. Peers decide locally whether to use it.
awaitable<void> Server::resolve_stun() {
    auto endpoint = hub.stun_endpoint_name();
    auto name = endpoint.substr(0, endpoint.find(':'));
    if (name.empty() || source_address(name))
        co_return;
    asio::ip::udp::resolver resolver(io);
    asio::steady_timer timer(io);
    for (;;) {
        beast::error_code ec;
        auto results = co_await resolver.async_resolve(asio::ip::udp::v4(), name, "0",
                                                       asio::redirect_error(use_awaitable, ec));
        string address;
        if (!ec && !hub.stun_endpoint_name().empty()) {
            for (const auto& result : results) {
                auto ip = result.endpoint().address().to_string();
                if (public_stun_ip(ip)) {
                    address = std::move(ip);
                    break;
                }
            }
        }
        hub.update_stun(std::move(address));
        timer.expires_after(ec ? 30s : 10min);
        co_await timer.async_wait(use_awaitable);
    }
}

// RFC 8489 Binding only. No allocations for relays, credentials, redirects or
// third-party address changes. If UDP isn't available, the WSS link still works.
awaitable<void> Server::binding() {
    using Udp = asio::ip::udp;
    Udp::socket socket(io);
    beast::error_code ec;
    socket.open(Udp::v4(), ec);
    if (!ec)
        socket.bind({Udp::v4(), static_cast<unsigned short>(hub.stun_port)}, ec);
    if (ec) {
        std::cerr << "NestLink: optional STUN socket unavailable; only local ICE candidates available\n";
        hub.stun_port = 0;
        co_return;
    }
    std::array<unsigned char, 1024> request{};
    std::array<unsigned char, 32> response{1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42};
    // XOR-MAPPED-ADDRESS, IPv4
    response[21] = 0x20;
    response[23] = 8;
    response[25] = 1;
    Udp::endpoint sender;
    std::map<uint32_t, unsigned> sources;
    auto window = Clock::now();
    for (;;) {
        auto n = co_await socket.async_receive_from(asio::buffer(request), sender,
                                                    asio::redirect_error(use_awaitable, ec));
        if (ec || n < 20 || n % 4 || request[0] || request[1] != 1 ||
            (size_t(request[2]) << 8 | request[3]) != n - 20 ||
            !std::equal(request.begin() + 4, request.begin() + 8, response.begin() + 4) || !sender.port())
            continue;
        if (Clock::now() - window >= 1s) {
            sources.clear();
            window = Clock::now();
        }
        auto ip = sender.address().to_v4();
        if (sources.size() >= 512 || ++sources[ip.to_uint()] > 12)
            continue;
        std::copy_n(request.begin() + 8, 12, response.begin() + 8);
        response[26] = static_cast<unsigned char>((sender.port() >> 8) ^ 0x21);
        response[27] = static_cast<unsigned char>(sender.port() ^ 0x12);
        auto octets = ip.to_bytes();
        for (int i = 0; i < 4; ++i)
            response[28 + i] = octets[i] ^ response[4 + i];
        co_await socket.async_send_to(asio::buffer(response), sender,
                                      asio::redirect_error(use_awaitable, ec));
    }
}
} // namespace nl

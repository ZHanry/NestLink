#include "server.hpp"
#include <array>
#include <vector>

namespace nl {
namespace {
// Longer than any pair can wait for its second socket, including the maintenance interval.
constexpr auto idle = 30s;
// The gateway is on loopback, so small kernel buffers cost no throughput.
constexpr int kernel_buffer = 128 * 1024;
} // namespace

// The two sockets of one matched attempt. Each connection's coroutine copies what it reads to the other
// socket, and reads again only after that write. A slow receiver therefore slows its sender.
struct Pipe {
    Server& server;
    const string id;
    std::array<std::optional<Socket>, 2> links;
    asio::steady_timer ready;
    std::array<asio::steady_timer, 2> pacing;
    Clock::time_point credit = Clock::now();
    bool closed{};

    Pipe(Server& server, string id)
        : server(server)
        , id(std::move(id))
        , ready(server.io, idle)
        , pacing{asio::steady_timer(server.io), asio::steady_timer(server.io)} {}

    void attach(Socket&& socket, const Relays::Seat& seat) {
        beast::error_code ignored;
        auto& tcp = beast::get_lowest_layer(socket).socket();
        tcp.set_option(asio::socket_base::send_buffer_size(kernel_buffer), ignored);
        tcp.set_option(asio::socket_base::receive_buffer_size(kernel_buffer), ignored);
        auto& link = links[seat.side].emplace(std::move(socket));
        link.set_option(ws::stream_base::timeout{10s, idle, true});
        link.read_message_max(relay_limit(seat.mesh));
        link.auto_fragment(false);
        link.binary(true);
    }

    awaitable<void> run(size_t side) {
        if (links[1 - side])
            ready.cancel();
        else {
            beast::error_code ignored;
            co_await ready.async_wait(asio::redirect_error(use_awaitable, ignored));
        }
        if (closed || !links[1 - side])
            co_return;
        auto& from = *links[side];
        auto& to = *links[1 - side];
        std::vector<char> data(chunk);
        for (;;) {
            const auto size = co_await from.async_read_some(asio::buffer(data), use_awaitable);
            if (!from.got_binary())
                co_return;
            const bool last = from.is_message_done();
            // One token budget per pair, shared by uploads and downloads.
            // Retain the 100 ms burst credit, but never lower the codec tier.
            const auto t = Clock::now();
            credit = std::max(credit, t - 100ms) +
                     std::chrono::microseconds(std::max<size_t>(size, 256) * 8 / server.relay_mbps);
            if (credit > t) {
                pacing[side].expires_at(credit);
                co_await pacing[side].async_wait(use_awaitable);
            }
            if (closed)
                co_return;
            co_await to.async_write_some(last, asio::buffer(data.data(), size), use_awaitable);
        }
    }

    // Callers hold a shared pointer. The sockets stay allocated until both coroutines have left them.
    void stop() {
        if (closed)
            return;
        closed = true;
        ready.cancel();
        for (auto& timer : pacing)
            timer.cancel();
        for (auto& link : links)
            if (link)
                nl::close(beast::get_lowest_layer(*link));
        server.pipes.erase(id);
        server.hub.relays.drop(id);
    }
};

void Server::stop_pipe(const string& id) {
    if (auto it = pipes.find(id); it != pipes.end()) {
        auto pipe = it->second;
        pipe->stop();
    }
}

awaitable<void> Server::relay(Socket link, string ticket) {
    const auto seat = hub.relays.redeem(ticket);
    if (!seat)
        co_return;
    auto& slot = pipes[seat->id];
    if (!slot)
        slot = std::make_shared<Pipe>(*this, seat->id);
    const auto pipe = slot;
    try {
        pipe->attach(std::move(link), *seat);
        co_await pipe->run(seat->side);
    } catch (const std::exception&) {
        // A closed, broken or oversized stream ends both directions.
    }
    // Not a destructor: coroutine frames can outlive the server's maps during shutdown.
    pipe->stop();
}
} // namespace nl

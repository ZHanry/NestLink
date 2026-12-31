#include "server.hpp"

namespace nl {
// 两个 /relay 连接各自只有一个读协程。等对侧写完才读下一帧，慢接收方不积压队列。
struct CallRelay : std::enable_shared_from_this<CallRelay> {
    Server& server;
    std::weak_ptr<Call> owner;
    std::array<std::optional<Socket>, 2> sockets;
    std::array<string, 2> tickets{random_hex(32), random_hex(32)};
    asio::steady_timer deadline;
    std::array<asio::steady_timer, 2> pacing;
    Clock::time_point credit = Clock::now();
    bool closed{};

    CallRelay(Server& server, const std::shared_ptr<Call>& call)
        : server(server), owner(call), deadline(server.io), pacing{asio::steady_timer(server.io),
                                                                 asio::steady_timer(server.io)} {}

    bool valid() const {
        auto c = owner.lock();
        if (closed || !c || !c->live || c->suspended || !c->close_relay)
            return false;
        auto host = server.hub.online(c->host), viewer = server.hub.online(c->viewer);
        return host && viewer && host->call == c && viewer->call == c && host->allow &&
               host->device.expires > now() && viewer->device.expires > now() &&
               (!c->files_only || (!host->locked && !viewer->locked));
    }

    void stop() {
        if (std::exchange(closed, true))
            return;
        deadline.cancel();
        for (int i = 0; i < 2; ++i) {
            server.call_relays.erase(tickets[i]);
            pacing[i].cancel();
            if (sockets[i])
                close(beast::get_lowest_layer(*sockets[i]));
        }
        if (auto c = owner.lock())
            c->close_relay = {};
    }

    awaitable<void> copy(int i) {
        beast::flat_buffer buffer(relay_limit);
        auto& from = *sockets[i];
        auto& to = *sockets[1 - i];
        while (valid()) {
            co_await from.async_read(buffer, use_awaitable);
            const auto n = buffer.size();
            const string_view data(static_cast<const char*>(buffer.data().data()), n);
            if (!valid() || !from.got_binary() || !relay_packet(data))
                break;
            // 一对会话共用约 8 Mbps，最多预支 100 ms。小包也计入调度开销。
            const auto t = Clock::now();
            credit = std::max(credit, t - 100ms) + std::chrono::microseconds(std::max<size_t>(n, 256));
            if (credit > t) {
                pacing[i].expires_at(credit);
                co_await pacing[i].async_wait(use_awaitable);
            }
            if (!valid())
                break;
            co_await to.async_write(buffer.data(), use_awaitable);
            buffer.consume(n);
        }
    }

    void attach(Socket socket, const string& ticket) {
        const int i = ticket == tickets[0] ? 0 : 1;
        if (!valid() || sockets[i] || !equal(tickets[i], ticket))
            return;
        socket.binary(true);
        socket.read_message_max(relay_limit);
        socket.set_option(ws::stream_base::timeout{10s, 24s, true});
        sockets[i].emplace(std::move(socket));
        if (!sockets[1 - i])
            return;
        deadline.cancel();
        for (int side = 0; side < 2; ++side)
            asio::co_spawn(server.io, copy(side), [self = shared_from_this()](std::exception_ptr) {
                self->stop();
            });
    }
};

bool Server::start_relay(const std::shared_ptr<Call>& c, int round) {
    if (call_relays.size() >= 4 || c->close_relay)
        return false;
    auto host = hub.online(c->host), viewer = hub.online(c->viewer);
    if (!host || !viewer || !host->allow || host->call != c || viewer->call != c)
        return false;
    auto relay = std::make_shared<CallRelay>(*this, c);
    c->close_relay = [weak = std::weak_ptr<CallRelay>(relay)] {
        if (auto active = weak.lock())
            active->stop();
    };
    relay->deadline.expires_after(15s);
    relay->deadline.async_wait([relay](beast::error_code ec) {
        if (!ec)
            relay->stop();
    });
    for (int i = 0; i < 2; ++i) {
        call_relays.emplace(relay->tickets[i], relay);
        (i ? viewer : host)->tell({{"op", "relay_ticket"}, {"sid", c->sid}, {"epoch", c->relay_epoch},
                                   {"round", round}, {"ticket", relay->tickets[i]}});
    }
    return true;
}

awaitable<void> Server::join_relay(Socket socket) {
    beast::flat_buffer buffer;
    co_await socket.async_read(buffer, use_awaitable);
    if (!socket.got_text())
        co_return;
    const auto auth = parse(beast::buffers_to_string(buffer.data()), 512);
    const auto ticket = str(auth, "ticket");
    if (str(auth, "op") != "relay" || !hex_id(ticket, 64))
        co_return;
    auto it = call_relays.find(ticket);
    if (it == call_relays.end())
        co_return;
    if (auto relay = it->second.lock())
        relay->attach(std::move(socket), ticket);
}
} // namespace nl

#include "server.hpp"

namespace nl {
namespace {
class Session final : public Peer, public std::enable_shared_from_this<Session> {
    Server& server;
    Socket socket;
    std::deque<std::pair<string, bool>> pending;
    size_t bytes{};
    bool closing{};
    Clock::time_point window = Clock::now();
    unsigned commands{}, events{};
    size_t received{}, packet_bytes{};

public:
    Session(Server& server, Socket&& socket)
        : server(server)
        , socket(std::move(socket)) {}

    void send(string data, bool binary) override {
        if (closing)
            return;
        if (binary && data.starts_with('P') &&
            (bytes + data.size() > packet_queue_bytes || pending.size() >= packet_queue_count))
            return;
        if (bytes + data.size() > link_queue_bytes || pending.size() >= link_queue_count) {
            close();
            return;
        }
        bytes += data.size();
        pending.emplace_back(std::move(data), binary);
        if (pending.size() == 1) {
            asio::co_spawn(server.io, write(), [self = shared_from_this()](std::exception_ptr e) {
                if (e)
                    self->close();
            });
        }
    }

    void close() override {
        if (std::exchange(closing, true))
            return;
        nl::close(beast::get_lowest_layer(socket));
    }

    awaitable<void> write() {
        while (!pending.empty() && !closing) {
            auto& [payload, binary] = pending.front();
            socket.binary(binary);
            co_await socket.async_write(asio::buffer(payload), use_awaitable);
            bytes -= payload.size();
            pending.pop_front();
        }
    }

    awaitable<void> run() {
        beast::flat_buffer buffer;
        co_await socket.async_read(buffer, use_awaitable);
        auto auth = parse(beast::buffers_to_string(buffer.data()));
        buffer.consume(buffer.size());
        string error;
        try {
            require(socket.got_text() && str(auth, "op") == "auth", "unauthorized");
            require(str(auth, "version") == version, "version");
            auto d = server.db.authenticate(str(auth, "token"));
            auto key = str(auth, "publicKey");
            require(hex_id(key, 130) && key.starts_with("04") && (d.web || d.public_key == key),
                    "identity");
            d.public_key = std::move(key);
            server.hub.attach(shared_from_this(), std::move(d));
        } catch (const Rejected& e) {
            error = e.what();
        }
        if (!error.empty()) {
            auto payload = Json{{"op", "error"}, {"code", error}, {"action", "auth"}}.dump();
            socket.text(true);
            co_await socket.async_write(asio::buffer(payload), use_awaitable);
            co_await socket.async_close(ws::close_code::policy_error, use_awaitable);
            co_return;
        }
        socket.set_option(ws::stream_base::timeout{10s, 60s, true});
        socket.read_message_max(max_frame);
        while (!closing) {
            co_await socket.async_read(buffer, use_awaitable);
            if (closing || !server.hub.current(*this))
                break;
            if (Clock::now() - window >= 1s) {
                window = Clock::now();
                packet_bytes = received = commands = events = 0;
            }
            auto binary = socket.got_binary();
            auto data = beast::buffers_to_string(buffer.data());
            buffer.consume(buffer.size());
            if (binary && data.starts_with('P') && data.size() <= network_limit) {
                packet_bytes += data.size();
                if (packet_bytes > 32 * 1024 * 1024)
                    continue;
            } else {
                received += data.size();
                if (received > 32 * 1024 * 1024)
                    break;
            }
            if (!binary) {
                if (data.size() > 2048 || ++events > 1200)
                    break;
                auto op = str(parse(data), "op");
                if (op != "pair_ready" && ++commands > 40)
                    break;
            }
            server.hub.message(*this, std::move(data), binary);
        }
    }
};
} // namespace

void Server::control(Socket&& socket) {
    if (connections >= 2048) {
        nl::close(beast::get_lowest_layer(socket));
        return;
    }
    auto peer = std::make_shared<Session>(*this, std::move(socket));
    ++connections;
    asio::co_spawn(io, peer->run(), [this, peer](std::exception_ptr) {
        --connections;
        peer->close();
        hub.detach(*peer);
    });
}
} // namespace nl

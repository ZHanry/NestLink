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
    unsigned commands{}, events{}, relay_requests{};

    // Allow one burst of trickled candidates. A call cannot consume the
    // mesh budget or send a sustained stream through the control socket.
    struct Budget {
        int bytes, count, burst;
        Clock::time_point last = Clock::now();

        explicit Budget(int scale)
            : bytes(128 * 1024 * scale)
            , count(192 * scale)
            , burst(scale) {}

        bool accept(size_t size) {
            auto now = Clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - last).count();
            if (elapsed >= 100) {
                int ticks = int(std::min<int64_t>(elapsed / 100, 160));
                bytes = std::min(128 * 1024 * burst, bytes + 1024 * ticks * burst);
                count = std::min(192 * burst, count + 2 * ticks * burst);
                last = now;
            }
            if (count <= 0 || size > size_t(bytes))
                return false;
            --count;
            bytes -= int(size);
            return true;
        }
    } call_signals{1}, mesh_signals{4};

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
        if (guest && !station && !call && !closing) {
            // "ended" is the final message for a one-call visitor. Complete
            // the WebSocket handshake, even when the peer closes at once.
            closing = true;
            server.hub.detach(*this);
            beast::error_code ec;
            co_await socket.async_close(ws::close_code::normal, asio::redirect_error(use_awaitable, ec));
            nl::close(beast::get_lowest_layer(socket));
        }
    }

    awaitable<void> run(std::optional<string> visitor) {
        beast::flat_buffer buffer;
        co_await socket.async_read(buffer, use_awaitable);
        auto auth = parse(beast::buffers_to_string(buffer.data()));
        buffer.consume(buffer.size());
        string error;
        try {
            const auto role = str(auth, "op");
            require(socket.got_text() && (visitor ? (role == "guest" || role == "host") : role == "auth"),
                    "unauthorized");
            require(supported_protocol(str(auth, "version")), "version");
            if (visitor && role == "host")
                server.hub.serve(shared_from_this(), auth, *visitor);
            else if (visitor)
                server.hub.visit(shared_from_this(), auth, *visitor);
            else {
                auto d = server.db.authenticate(str(auth, "token"));
                auto key = str(auth, "publicKey");
                require(hex_id(key, 130) && key.starts_with("04") && d.public_key == key, "identity");
                server.hub.attach(shared_from_this(), std::move(d));
            }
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
        socket.read_message_max(signal_limit);
        while (!closing) {
            co_await socket.async_read(buffer, use_awaitable);
            if (closing || !server.hub.current(*this))
                break;
            if (Clock::now() - window >= 1s) {
                window = Clock::now();
                commands = events = relay_requests = 0;
            }
            auto binary = socket.got_binary();
            auto data = beast::buffers_to_string(buffer.data());
            buffer.consume(buffer.size());
            if (binary) {
                // Charge invalid and obsolete frames too. The hub validates
                // the signal marker and its destination before forwarding.
                auto& budget = data.starts_with('P') ? mesh_signals : call_signals;
                if (!budget.accept(data.size()))
                    break;
            } else {
                if (data.size() > 2048 || ++events > 1200)
                    break;
                auto op = str(parse(data), "op");
                // A device can request one path per mesh peer at once.
                if (op == "relay" ? ++relay_requests > 2 * max_devices
                                  : op != "pair_ready" && ++commands > 40)
                    break;
            }
            server.hub.message(*this, std::move(data), binary);
        }
    }
};
} // namespace

void Server::control(Socket&& socket, std::optional<string> visitor) {
    if (connections >= 2048) {
        nl::close(beast::get_lowest_layer(socket));
        return;
    }
    auto peer = std::make_shared<Session>(*this, std::move(socket));
    ++connections;
    asio::co_spawn(io, peer->run(std::move(visitor)), [this, peer](std::exception_ptr) {
        --connections;
        peer->close();
        hub.detach(*peer);
    });
}
} // namespace nl

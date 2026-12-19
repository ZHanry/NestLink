#include "server.hpp"
#include <sstream>

namespace nl {
// Each visitor gets an independent stream. A slow download cannot fill the
// desktop's control queue or consume the whole file's size in server memory.
struct Bridge : std::enable_shared_from_this<Bridge> {
    Server& server;
    Route route;
    string key;
    Stream client;
    std::optional<Socket> link;
    asio::steady_timer timer;
    Clock::time_point progress = Clock::now();
    bool closed = false;

    Bridge(Server& server, Route route, Stream client)
        : server(server)
        , route(std::move(route))
        , key(random_hex(32))
        , client(std::move(client))
        , timer(server.io) {}

    void stop(bool finished_writing = false) {
        if (std::exchange(closed, true))
            return;
        server.streams.erase(key);
        timer.cancel();
        close(client);
        if (!link)
            return;
        if (finished_writing && link->is_open()) {
            link->async_close(ws::close_code::normal, [self = shared_from_this()](beast::error_code) {
                close(beast::get_lowest_layer(*self->link));
            });
        } else
            close(beast::get_lowest_layer(*link));
    }

    awaitable<void> watch() {
        while (!closed) {
            timer.expires_at(progress + 120s);
            co_await timer.async_wait(use_awaitable);
            if (Clock::now() >= progress + 120s)
                break;
        }
    }

    awaitable<void> upstream(string initial) {
        link->binary(true);
        for (size_t offset = 0; offset < initial.size(); offset += chunk) {
            co_await link->async_write(
                asio::buffer(initial.data() + offset, std::min(initial.size() - offset, chunk)),
                use_awaitable);
        }
        std::array<char, chunk> bytes;
        while (!closed) {
            auto n = co_await client.async_read_some(asio::buffer(bytes), use_awaitable);
            co_await link->async_write(asio::buffer(bytes.data(), n), use_awaitable);
            progress = Clock::now();
        }
    }

    awaitable<void> downstream() {
        beast::flat_buffer buffer;
        while (!closed) {
            co_await link->async_read(buffer, use_awaitable);
            if (!link->got_binary() || !buffer.size())
                break;
            co_await asio::async_write(client, buffer.data(), use_awaitable);
            buffer.consume(buffer.size());
            progress = Clock::now();
        }
    }
};

void Server::cancel_routes(const string& id) {
    for (auto it = streams.begin(); it != streams.end();) {
        auto current = it++;
        auto b = current->second.lock();
        if (!b)
            streams.erase(current);
        else if (b->route.id == id)
            b->stop();
    }
}

awaitable<void> Server::public_http(Stream client, Request request, beast::flat_buffer buffer,
                                    Route route) {
    unsigned active = 0;
    for (auto& [ticket, weak] : streams)
        if (auto b = weak.lock(); b && b->route.device == route.device)
            ++active;
    auto peer = hub.online(route.device);
    if (!peer || active >= 32 || streams.size() >= 512) {
        co_await reply(client, http::status::service_unavailable, "Site busy.", "text/plain");
        co_return;
    }
    client.expires_never();
    auto b = std::make_shared<Bridge>(*this, route, std::move(client));
    streams[b->key] = b;
    b->timer.expires_after(12s);
    peer->tell({{"op", "stream"}, {"id", route.id}, {"ticket", b->key}});
    beast::error_code ec;
    co_await b->timer.async_wait(asio::redirect_error(use_awaitable, ec));
    if (b->closed)
        co_return;
    if (!b->link) {
        streams.erase(b->key);
        co_await reply(b->client, http::status::bad_gateway,
                       "The desktop could not reach its local service.", "text/plain");
        co_return;
    }
    // Forward the already parsed HTTP/1.1 header followed by the untouched
    // body, including chunk delimiters. Never forward our internal credential.
    const bool upgrade = ws::is_upgrade(request);
    if (!upgrade) {
        request.set(http::field::connection, "close");
        request.erase(http::field::upgrade);
    }
    request.erase(http::field::proxy_authorization);
    request.erase(http::field::proxy_connection);
    request.erase("Forwarded");
    request.set("X-Forwarded-Proto", "https");
    request.set("X-Forwarded-Host", route.label + ".tunnel." + domain);
    std::ostringstream header;
    header << request.method_string() << " " << request.target() << " HTTP/1.1\r\n";
    for (const auto& field : request)
        header << field.name_string() << ": " << field.value() << "\r\n";
    header << "\r\n";
    auto initial = header.str() + beast::buffers_to_string(buffer.data());
    b->link->read_message_max(chunk);
    b->link->set_option(ws::stream_base::timeout{10s, 150s, true});
    auto done = [b](std::exception_ptr) { b->stop(); };
    asio::co_spawn(io, b->watch(), done);
    asio::co_spawn(io, b->upstream(std::move(initial)), [b](std::exception_ptr) { b->stop(true); });
    asio::co_spawn(io, b->downstream(), done);
}

awaitable<void> Server::bridge(Socket link) {
    beast::flat_buffer buffer;
    co_await link.async_read(buffer, use_awaitable);
    auto auth = parse(beast::buffers_to_string(buffer.data()));
    if (!link.got_text() || str(auth, "op") != "stream")
        co_return;
    auto found = streams.find(str(auth, "ticket"));
    if (found == streams.end())
        co_return;
    auto b = found->second.lock();
    if (!b || b->link || b->closed)
        co_return;
    if (!flag(auth, "failed"))
        b->link.emplace(std::move(link));
    b->timer.cancel();
}
} // namespace nl

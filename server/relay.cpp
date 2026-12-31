#include "server.hpp"
#include <sstream>

namespace nl {
using Udp = asio::ip::udp;

struct Mapping : std::enable_shared_from_this<Mapping> {
    Server& server;
    Route route;
    Tcp::acceptor tcp;
    Udp::socket udp;
    std::map<Udp::endpoint, std::weak_ptr<Bridge>> clients;
    bool closed{};

    Mapping(Server& s, Route r)
        : server(s)
        , route(std::move(r))
        , tcp(s.io)
        , udp(s.io) {}

    bool allowed(const asio::ip::address& source) const {
        return route.source.empty() || route.source == source.to_string();
    }

    void stop() {
        closed = true;
        beast::error_code ignored;
        tcp.close(ignored);
        udp.close(ignored);
        clients.clear();
    }

    awaitable<void> listen_tcp();
    awaitable<void> listen_udp();
};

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
    bool closed = false, writing = false;
    std::shared_ptr<Mapping> mapping;
    Udp::endpoint source;
    std::deque<string> packets;
    size_t queued{};
    size_t allowance = 8192;

    Bridge(Server& server, Route route, Stream client)
        : server(server)
        , route(std::move(route))
        , key(random_hex(32))
        , client(std::move(client))
        , timer(server.io) {}

    bool request() {
        if (server.streams.size() >= 512)
            return false;
        unsigned active = 0;
        for (auto& [ticket, weak] : server.streams)
            if (auto b = weak.lock(); b && b->route.device == route.device)
                ++active;
        auto peer = server.hub.online(route.device);
        if (!peer || active >= 32)
            return false;
        client.expires_never();
        server.streams[key] = shared_from_this();
        timer.expires_after(12s);
        peer->tell({{"op", "stream"}, {"id", route.id}, {"ticket", key}, {"revision", route.revision}});
        return true;
    }

    awaitable<void> start(string initial = {}) {
        beast::error_code ec;
        co_await timer.async_wait(asio::redirect_error(use_awaitable, ec));
        if (closed)
            co_return;
        if (!link) {
            server.streams.erase(key);
            if (website(route.protocol))
                co_await reply(client, http::status::bad_gateway,
                               "The desktop could not reach its local service.", "text/plain");
            stop();
            co_return;
        }
        link->read_message_max(mapping ? max_datagram : chunk);
        link->set_option(ws::stream_base::timeout{10s, 150s, true});
        link->binary(true);
        auto done = [b = shared_from_this()](std::exception_ptr) { b->stop(); };
        asio::co_spawn(server.io, watch(), done);
        asio::co_spawn(server.io, downstream(), done);
        if (mapping)
            flush();
        else
            asio::co_spawn(server.io, upstream(std::move(initial)),
                           [b = shared_from_this()](std::exception_ptr error) {
                               if (error || b->route.protocol != "tcp")
                                   b->stop(true);
                           });
    }

    void launch() {
        asio::co_spawn(server.io, start(), [b = shared_from_this()](std::exception_ptr e) {
            if (e)
                b->stop();
        });
    }

    void enqueue(string bytes) {
        // Per visitor, including while the desktop is opening its reverse connection.
        if (closed || packets.size() >= 32 || queued + bytes.size() > 256 * 1024)
            return;
        allowance = std::min<size_t>(1024 * 1024, allowance + 8 * bytes.size());
        queued += bytes.size();
        packets.push_back(std::move(bytes));
        if (link && link->binary())
            flush();
    }

    void flush() {
        if (closed || writing || packets.empty())
            return;
        writing = true;
        link->async_write(asio::buffer(packets.front()),
                          [b = shared_from_this()](beast::error_code ec, size_t) {
                              if (ec) {
                                  b->stop();
                                  return;
                              }
                              b->queued -= b->packets.front().size();
                              b->packets.pop_front();
                              b->writing = false;
                              b->progress = Clock::now();
                              b->flush();
                          });
    }

    void stop(bool finished_writing = false) {
        if (std::exchange(closed, true))
            return;
        server.streams.erase(key);
        if (mapping)
            mapping->clients.erase(source);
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
        auto idle = mapping ? 30s : 120s;
        while (!closed) {
            timer.expires_at(progress + idle);
            co_await timer.async_wait(use_awaitable);
            if (Clock::now() >= progress + idle)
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
            beast::error_code ec;
            auto n = co_await client.async_read_some(asio::buffer(bytes),
                                                     asio::redirect_error(use_awaitable, ec));
            if (ec == asio::error::eof && route.protocol == "tcp") {
                // An empty binary record maps a TCP half-close without losing the response.
                co_await link->async_write(asio::buffer("", 0), use_awaitable);
                co_return;
            }
            if (ec)
                throw boost::system::system_error(ec);
            co_await link->async_write(asio::buffer(bytes.data(), n), use_awaitable);
            progress = Clock::now();
        }
    }

    awaitable<void> downstream() {
        beast::flat_buffer buffer;
        while (!closed) {
            co_await link->async_read(buffer, use_awaitable);
            if (!link->got_binary() || closed || (!mapping && !buffer.size()))
                break;
            if (mapping) {
                // Restrict reflection by completely public UDP services. A source-restricted
                // service may have an arbitrary request/response size ratio.
                if (route.source.empty()) {
                    if (buffer.size() > allowance) {
                        buffer.consume(buffer.size());
                        continue;
                    }
                    allowance -= buffer.size();
                }
                co_await mapping->udp.async_send_to(buffer.data(), source, use_awaitable);
            } else
                co_await asio::async_write(client, buffer.data(), use_awaitable);
            buffer.consume(buffer.size());
            progress = Clock::now();
        }
    }
};

awaitable<void> Mapping::listen_tcp() {
    while (!closed) {
        beast::error_code ec;
        auto incoming = co_await tcp.async_accept(asio::redirect_error(use_awaitable, ec));
        if (closed)
            break;
        if (ec) {
            asio::steady_timer delay(server.io, 250ms);
            co_await delay.async_wait(use_awaitable);
            continue;
        }
        auto remote = incoming.remote_endpoint(ec);
        if (ec)
            continue;
        const auto source = remote.address();
        const bool permitted = allowed(source);
        // Loopback and the server's own address bypass its public firewall, so they prove nothing.
        const auto own = incoming.local_endpoint(ec).address();
        if (!ec && !source.is_loopback() && source != own)
            server.hub.arrived(route, permitted);
        if (!permitted)
            continue;
        incoming.set_option(Tcp::no_delay(true), ec);
        auto b = std::make_shared<Bridge>(server, route, Stream(std::move(incoming)));
        if (b->request())
            b->launch();
    }
}

awaitable<void> Mapping::listen_udp() {
    std::array<char, max_datagram> bytes;
    while (!closed) {
        Udp::endpoint remote;
        beast::error_code ec;
        auto n = co_await udp.async_receive_from(asio::buffer(bytes), remote,
                                                 asio::redirect_error(use_awaitable, ec));
        if (closed)
            break;
        if (ec || !allowed(remote.address()))
            continue;
        auto it = clients.find(remote);
        auto b = it == clients.end() ? nullptr : it->second.lock();
        if (!b) {
            b = std::make_shared<Bridge>(server, route, Stream(server.io));
            if (!b->request())
                continue;
            b->mapping = shared_from_this();
            b->source = remote;
            clients[remote] = b;
            b->launch();
        }
        b->enqueue(string(bytes.data(), n));
    }
}

bool Server::start_mapping(const Route& route) {
    if (!mapping_port(route.external_port()) || mappings.contains(route.id))
        return false;
    auto m = std::make_shared<Mapping>(*this, route);
    auto port = static_cast<unsigned short>(route.external_port());
    beast::error_code ec;
    if (route.protocol == "tcp") {
        m->tcp.open(Tcp::v4(), ec);
        if (!ec)
            m->tcp.set_option(asio::socket_base::reuse_address(true), ec);
        if (!ec)
            m->tcp.bind({Tcp::v4(), port}, ec);
        if (!ec)
            m->tcp.listen(64, ec);
    } else if (route.protocol == "udp") {
        m->udp.open(Udp::v4(), ec);
        if (!ec)
            m->udp.bind({Udp::v4(), port}, ec);
    } else
        return false;
    if (ec)
        return false;
    mappings[route.id] = m;
    asio::co_spawn(io, route.protocol == "udp" ? m->listen_udp() : m->listen_tcp(),
                   [m](std::exception_ptr err) {
                       if (err && !m->closed) {
                           // Unexpected listener failure must invalidate the advertised route, too.
                           if (auto p = m->server.hub.online(m->route.device))
                               p->close();
                       }
                   });
    return true;
}

void Server::cancel_routes(const string& id) {
    if (auto it = mappings.find(id); it != mappings.end()) {
        it->second->stop();
        mappings.erase(it);
    }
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
    auto b = std::make_shared<Bridge>(*this, route, std::move(client));
    if (!b->request()) {
        co_await reply(b->client, http::status::service_unavailable, "Site busy.", "text/plain");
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
    co_await b->start(std::move(initial));
}

awaitable<void> Server::bridge(Socket link) {
    beast::flat_buffer buffer;
    co_await link.async_read(buffer, use_awaitable);
    auto auth = parse(beast::buffers_to_string(buffer.data()));
    if (!link.got_text())
        co_return;
    const auto op = str(auth, "op");
    if (op == "relay") {
        if (supported_protocol(str(auth, "version")))
            co_await relay(std::move(link), str(auth, "ticket"));
        co_return;
    }
    if (op != "stream")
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

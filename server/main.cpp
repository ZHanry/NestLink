#include "server.hpp"
#include <fstream>
#include <iostream>
#include <csignal>
#include <sys/stat.h>

namespace nl {
static string read(const string& file) {
    std::ifstream stream(file, std::ios::binary);
    if (!stream)
        throw std::runtime_error("Cannot read " + file);
    return {std::istreambuf_iterator<char>(stream), {}};
}

Server::Server(const Json& cfg)
    : db(str(cfg, "database"))
    , domain(str(cfg, "domain"))
    , gateway(str(cfg, "gateway"))
    , port_number(number(cfg, "port", 28747))
    , hub(db, domain, flag(cfg, "callRelay")) {
    if (!port(port_number) || !hex_id(gateway, 64) || domain.empty() || domain.size() > 210)
        throw std::runtime_error("Invalid port, domain or gateway key");
    db.rows("UPDATE access_log SET ended=?, reason='restart' WHERE ended IS NULL", {std::to_string(now())});
    hub.stun_port = number(cfg, "stunPort", 0);
    if (hub.stun_port && (!port(hub.stun_port) || hub.stun_port < 1024))
        throw std::runtime_error("Invalid STUN port");
    hub.stun_server = str(cfg, "stunServer");
    if ((cfg.contains("stunServer") && !cfg.at("stunServer").is_string()) ||
        (!hub.stun_endpoint_name().empty() && !stun_endpoint(hub.stun_endpoint_name())))
        throw std::runtime_error("Invalid STUN endpoint (expected host:port)");
    auto web = str(cfg, "web");
    files["/"] = {read(web + "/index.html"), "text/html; charset=utf-8"};
    for (auto name : {"app.js", "channel.js", "remote.js", "exchange.js", "controls.js", "assist.js", "signal.js"})
        files[string("/") + name] = {read(web + "/" + name), "text/javascript; charset=utf-8"};
    files["/style.css"] = {read(web + "/style.css"), "text/css; charset=utf-8"};
    files["/icon.svg"] = {read(web + "/icon.svg"), "image/svg+xml"};
    hub.start_mapping = [this](const Route& r) { return start_mapping(r); };
    relay_mbps = number(cfg, "relayMbps", 48);
    if (relay_mbps < 1 || relay_mbps > 1000)
        throw std::runtime_error("Invalid relayMbps");
    hub.stop_streams = [this](const string& route) { cancel_routes(route); };
    hub.relays.stopped = [this](const string& id) { stop_pipe(id); };
}

void close(Stream& stream) {
    beast::error_code ignored;
    stream.socket().shutdown(Tcp::socket::shutdown_both, ignored);
    stream.socket().close(ignored);
}

awaitable<void> Server::listen() {
    Tcp::acceptor acceptor(io,
                           {asio::ip::address_v4::loopback(), static_cast<unsigned short>(port_number)});
    for (;;) {
        beast::error_code ec;
        auto socket = co_await acceptor.async_accept(asio::redirect_error(use_awaitable, ec));
        if (ec) {
            asio::steady_timer delay(io, 250ms);
            co_await delay.async_wait(use_awaitable);
            continue;
        }
        if (connections >= 2048)
            continue;
        ++connections;
        socket.set_option(Tcp::no_delay(true), ec);
        asio::co_spawn(io, accept(Stream(std::move(socket))),
                       [this](std::exception_ptr) { --connections; });
    }
}

awaitable<void> Server::maintenance() {
    asio::steady_timer timer(io);
    unsigned ticks = 0;
    for (;;) {
        timer.expires_after(3s);
        co_await timer.async_wait(use_awaitable);
        hub.expire();
        if (++ticks % 20 == 0) {
            db.remove_expired();
            std::erase_if(limits, [](const auto& item) {
                return item.second.empty() || item.second.back() + 60s < Clock::now();
            });
        }
    }
}

static void bootstrap(const string& dbfile, bool reset) {
    Store db(dbfile, !reset);
    auto password = random_hex(12);
    Account a{"admin", random_hex(16), {}, true};
    a.hash = derive(password, a.salt);
    if (reset) {
        if (db.account("admin").user.empty())
            throw std::runtime_error("Administrator missing");
        db.change_password(a, "");
    } else
        db.add_user(a);
    std::cout << password << '\n';
}
} // namespace nl

int main(int argc, char** argv) {
    using namespace nl;
    umask(0077);
    std::signal(SIGPIPE, SIG_IGN);
    try {
        if (argc == 2 && string_view(argv[1]) == "--version") {
            std::cout << version << '\n';
            return 0;
        }
        if (argc == 3 && (string_view(argv[1]) == "--init" || string_view(argv[1]) == "--reset-admin")) {
            bootstrap(argv[2], string_view(argv[1]) == "--reset-admin");
            return 0;
        }
        if (argc != 3 || string_view(argv[1]) != "--config")
            throw std::runtime_error("Usage: nestlink-server --config FILE | --init DATABASE | "
                                     "--reset-admin DATABASE | --version");
        Server server(parse(read(argv[2])));
        asio::signal_set sig(server.io, SIGINT, SIGTERM);
        sig.async_wait([&](auto, int) { server.io.stop(); });
        auto fatal = [](std::exception_ptr error) {
            if (error)
                std::rethrow_exception(error);
        };
        if (server.hub.stun_port) {
            asio::co_spawn(server.io, server.binding(false), fatal);
            asio::co_spawn(server.io, server.binding(true), fatal);
        }
        // An unavailable AAAA resolver must never hold up the IPv4 hint.
        if (!server.hub.stun_endpoint_name().empty()) {
            asio::co_spawn(server.io, server.resolve_stun(false), fatal);
            asio::co_spawn(server.io, server.resolve_stun(true), fatal);
        }
        asio::co_spawn(server.io, server.listen(), fatal);
        asio::co_spawn(server.io, server.maintenance(), fatal);
        server.io.run();
        server.passwords.join();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "NestLink: " << e.what() << '\n';
        return 1;
    }
}

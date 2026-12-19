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
    , hub(db, domain) {
    if (!port(port_number) || !hex_id(gateway, 64) || domain.empty() || domain.size() > 210)
        throw std::runtime_error("Invalid port, domain or gateway key");
    auto web = str(cfg, "web");
    files["/"] = {read(web + "/index.html"), "text/html; charset=utf-8"};
    files["/app.js"] = {read(web + "/app.js"), "text/javascript; charset=utf-8"};
    files["/style.css"] = {read(web + "/style.css"), "text/css; charset=utf-8"};
    files["/icon.svg"] = {read(web + "/icon.svg"), "image/svg+xml"};
    hub.stop_streams = [this](const string& route) { cancel_routes(route); };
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
    Store db(dbfile);
    if (!db.account("admin").user.empty() && !reset)
        throw std::runtime_error("Administrator already exists");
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

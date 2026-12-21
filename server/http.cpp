#include "server.hpp"

namespace nl {
// Keep the immutable WASM module in Server::files and avoid copying it
// for each request. The caller owns the response data until completion.
static awaitable<void> respond(Stream& client, http::status status, const string& data, const string& type,
                               bool worker = false) {
    http::response<http::span_body<const char>> res(status, 11);
    res.set(http::field::content_type, type);
    res.set(http::field::cache_control, "no-store");
    res.set(
        "Content-Security-Policy",
        worker
            ? "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'"
            : "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; object-src "
              "'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    res.set("Referrer-Policy", "no-referrer");
    res.set("X-Content-Type-Options", "nosniff");
    res.set("X-Frame-Options", "DENY");
    res.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.keep_alive(false);
    res.body() = {data.data(), data.size()};
    res.prepare_payload();
    client.expires_after(10s);
    co_await http::async_write(client, res, use_awaitable);
    close(client);
}

awaitable<void> reply(Stream& client, http::status status, string data, string type) {
    co_await respond(client, status, data, type);
}

bool Server::allowed(const string& source) {
    if (limits.size() >= 8192 && !limits.contains(source))
        return false;
    auto& timestamps = limits[source];
    auto now = Clock::now();
    while (!timestamps.empty() && timestamps.front() + 60s < now)
        timestamps.pop_front();
    if (timestamps.size() >= 12 || in_auth >= 6)
        return false;
    timestamps.push_back(now);
    return true;
}

static awaitable<string> password_hash(string password, string salt) {
    co_return derive(password, salt);
}

awaitable<Json> Server::account_api(string path, Json j, string token) {
    auto user = str(j, "user"), password = str(j, "password");
    require(password.size() <= 256 && !password.empty());
    auto login = path == "/api/login";
    Device caller;
    if (login) {
        require(username(user) && display_name(str(j, "name")));
        require(str(j, "version") == version, "version");
    } else {
        caller = db.authenticate(token);
        user = caller.user;
    }
    auto a = db.account(user);
    auto salt = a.user.empty() ? random_hex(16) : a.salt;
    auto hash = co_await asio::co_spawn(passwords, password_hash(password, salt), use_awaitable);
    // A password change while the KDF was running invalidates this login too.
    require(!a.user.empty() && equal(a.hash, hash) && db.account(user).hash == a.hash, "unauthorized");
    if (login) {
        auto result = db.login(a, str(j, "name"), flag(j, "web"), str(j, "deviceKey"), str(j, "publicKey"));
        if (flag(result, "reused"))
            hub.revoke(str(result, "id"));
        hub.sync(user);
        co_return result;
    }
    auto new_password = str(j, "newPassword");
    require(new_password.size() >= 12 && new_password.size() <= 256 && new_password != password,
            "password");
    bool create = path == "/api/users";
    if (create)
        require(caller.admin && username(str(j, "user")), "forbidden");
    Account updated{create ? str(j, "user") : user, random_hex(16), {}, false};
    updated.hash =
        co_await asio::co_spawn(passwords, password_hash(new_password, updated.salt), use_awaitable);
    db.authenticate(token);
    if (create)
        db.add_user(updated);
    else {
        db.change_password(updated, caller.id);
        hub.sync(user);
    }
    co_return Json{{"ok", true}};
}

awaitable<void> Server::accept(Stream client) {
    beast::flat_buffer buffer(64 * 1024);
    http::request_parser<http::empty_body> parser;
    parser.body_limit(boost::none);
    parser.header_limit(32 * 1024);
    client.expires_after(10s);
    co_await http::async_read_header(client, buffer, parser, use_awaitable);
    const auto& req = parser.get();
    auto host = string(req[http::field::host]);
    auto path = string(req.target());
    auto origin = string(req[http::field::origin]);
    auto method = req.method();
    // Caddy's local certificate query never traverses the public reverse_proxy.
    if (host == "127.0.0.1:" + std::to_string(port_number) && method == http::verb::get &&
        path.starts_with("/allow?domain=") && req["X-NestLink-Gateway"].empty()) {
        bool permitted = hub.find_route(path.substr(14)).has_value();
        co_await reply(client, permitted ? http::status::ok : http::status::forbidden, "{}");
        co_return;
    }
    if (!equal(string(req["X-NestLink-Gateway"]), gateway)) {
        co_await reply(client, http::status::forbidden, "{}");
        co_return;
    }
    if (host.ends_with(":443"))
        host.resize(host.size() - 4);
    if (host != domain) {
        auto route = hub.find_route(host);
        if (!route || method == http::verb::connect || path.empty() || path.front() != '/') {
            co_await reply(client, http::status::not_found, "This site is offline.", "text/plain");
            co_return;
        }
        if (!co_await authorize(client, buffer, parser, *route))
            co_return;
        auto request = parser.release();
        request.erase("X-NestLink-Gateway");
        request.erase("X-NestLink-IP");
        co_await public_http(std::move(client), std::move(request), std::move(buffer), *route);
        co_return;
    }
    if (!origin.empty() && origin != "https://" + domain) {
        co_await reply(client, http::status::forbidden, "{}");
        co_return;
    }
    if (method == http::verb::get && files.contains(path)) {
        auto& file = files.at(path);
        co_await respond(client, http::status::ok, file.first, file.second, path == "/logon-worker.js");
        co_return;
    }
    if (method == http::verb::get && path == "/health") {
        auto info = Json{{"version", version}, {"ok", true}}.dump();
        co_await reply(client, http::status::ok, info);
        co_return;
    }
    if ((path == "/v1/link" || path == "/v1/stream") && ws::is_upgrade(req)) {
        if (buffer.size() || !parser.is_done())
            co_return;
        Socket link(std::move(client));
        beast::get_lowest_layer(link).expires_never();
        link.set_option(ws::stream_base::timeout{10s, 10s, false});
        link.read_message_max(4096);
        co_await link.async_accept(req, use_awaitable);
        if (path == "/v1/link")
            control(std::move(link));
        else
            co_await bridge(std::move(link));
        co_return;
    }
    if (method != http::verb::post ||
        (path != "/api/login" && path != "/api/password" && path != "/api/users")) {
        co_await reply(client, http::status::not_found, "{}");
        co_return;
    }
    const auto auth = string(req[http::field::authorization]);
    auto source = string(req["X-NestLink-IP"]);
    auto content = string(req[http::field::content_type]);
    if (source.size() > 64 ||
        (content != "application/json" && content != "application/json; charset=utf-8") ||
        !parser.content_length() || *parser.content_length() > 4096) {
        co_await reply(client, http::status::bad_request, R"({"error":"invalid"})");
        co_return;
    }
    http::request_parser<http::string_body> body(std::move(parser));
    body.body_limit(4096);
    co_await http::async_read(client, buffer, body, use_awaitable);
    if (!allowed(source)) {
        co_await reply(client, http::status::too_many_requests, R"({"error":"limit"})");
        co_return;
    }
    auto j = parse(body.get().body());
    http::status status = http::status::ok;
    Json result;
    ++in_auth;
    try {
        auto token = auth.starts_with("Bearer ") ? auth.substr(7) : "";
        result = co_await account_api(path, std::move(j), std::move(token));
    } catch (const Rejected& e) {
        status = string_view(e.what()) == "unauthorized" ? http::status::unauthorized
                                                         : http::status::bad_request;
        result = {{"error", e.what()}};
    } catch (...) {
        status = http::status::internal_server_error;
        result = {{"error", "internal"}};
    }
    --in_auth;
    co_await reply(client, status, result.dump());
}
} // namespace nl

#include "server.hpp"

namespace nl {
namespace {
constexpr string_view cookie = "__Host-NestLink=";
constexpr string_view login = "/.well-known/nestlink-access";

// All values are relative paths. Encode even '%' before embedding in a URL.
string encode(string_view path) {
    constexpr char hex[] = "0123456789abcdef";
    string out;
    for (unsigned char c : path) {
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 15]);
    }
    return out;
}

string destination(string_view hex) {
    string path;
    if (hex.size() % 2 || hex.size() > 8192)
        return "/";
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned n{};
        auto r = std::from_chars(hex.data() + i, hex.data() + i + 2, n, 16);
        if (r.ec != std::errc{} || r.ptr != hex.data() + i + 2 || n <= 32 || n >= 127 || n == '\\')
            return "/";
        path.push_back(static_cast<char>(n));
    }
    return path.starts_with('/') && !path.starts_with("//") ? path : "/";
}

// Keep site cookies and HTTP Authorization for applications that have their own login.
string take_cookie(Request& req) {
    string token, keep;
    for (const auto& field : req) {
        if (field.name() != http::field::cookie)
            continue;
        string_view rest(field.value().data(), field.value().size());
        while (!rest.empty()) {
            auto end = rest.find(';');
            auto item = rest.substr(0, end);
            while (!item.empty() && (item.front() == ' ' || item.front() == '\t'))
                item.remove_prefix(1);
            if (item.starts_with(cookie))
                token = item.substr(cookie.size());
            else if (!item.empty()) {
                if (!keep.empty())
                    keep += "; ";
                keep += item;
            }
            if (end == string_view::npos)
                break;
            rest.remove_prefix(end + 1);
        }
    }
    req.erase(http::field::cookie);
    if (!keep.empty())
        req.set(http::field::cookie, keep);
    return token;
}

string form(string_view back, bool wrong) {
    return R"html(<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>访问受保护的分享 · NestLink</title>
<style>
*{box-sizing:border-box}body{margin:0;display:grid;min-height:100vh;place-items:center;
background:#f5f6fb;color:#232638;font:15px/1.6 system-ui,"Microsoft YaHei",sans-serif}
main{margin:18px;max-width:410px;padding:32px;border:1px solid #e5e5ef;border-radius:20px;background:white}
strong{font-size:19px;color:#6448d8}h1{font-size:23px;margin:26px 0 6px}p{color:#636882;margin:0 0 23px}
input,button{display:block;font:inherit;padding:11px 14px;border-radius:9px;width:100%}
input{border:1px solid #bcbfd0;margin:5px 0 16px}button{background:#6145d5;color:#fff;border:none;cursor:pointer}
small{display:block;color:#686c82;margin-top:21px}
</style><main><strong>NestLink</strong><h1>访问受保护的分享</h1><p>)html" +
           (wrong ? string("访问码不正确，请核对后重试。") : string("请向分享者索取访问码。")) +
           R"html(</p><form method="post" action="/.well-known/nestlink-access?)html" + string(back) +
           R"html("><label>访问码<input required autofocus name="code" type="password" autocomplete="off"
maxlength="32" placeholder="粘贴 32 位访问码"></label><button>继续访问</button></form>
<small>此页面只需分享访问码。请勿输入账号密码或 Windows 密码。</small></main></html>)html";
}
} // namespace

void Server::clear_visits(const string& id) {
    std::erase_if(visits, [&](const auto& entry) {
        return entry.second.route == id || entry.second.until <= Clock::now();
    });
}

awaitable<bool> Server::authorize(Stream& client, beast::flat_buffer& buffer,
                                  http::request_parser<http::empty_body>& parser, const Route& route) {
    auto& req = parser.get();
    auto token = take_cookie(req);
    string key(req["X-NestLink-Access"]);
    req.erase("X-NestLink-Access");
    auto path = string(req.target());
    auto query = path.find('?');
    bool signing = string_view(path).substr(0, query) == login;
    // Never forward an access form to a site that changed visibility while it was open.
    if (!signing && route.guard.empty())
        co_return true;
    string origin(req[http::field::origin]);
    auto host = route.label + ".tunnel." + domain;
    if ((!origin.empty() && origin != "https://" + host) || route.guard.empty()) {
        co_await reply(client, http::status::forbidden, "Access denied.", "text/plain");
        co_return false;
    }
    if (!signing) {
        auto it = visits.find(digest(token));
        if ((it != visits.end() && it->second.route == route.id && it->second.until > Clock::now()) ||
            (hex_id(key, 32) && equal(route.guard, digest(key))))
            co_return true;
    }
    auto source = string(req["X-NestLink-IP"]);
    auto back = encode(path.size() > 4096 ? "/" : path);
    bool failed = false;
    string granted;
    if (signing && req.method() == http::verb::post) {
        if (source.size() > 64 || !allowed("visit/" + source) || visits.size() >= 8192) {
            co_await reply(client, http::status::too_many_requests, "请稍后重试。",
                           "text/plain; charset=utf-8");
            co_return false;
        }
        if (origin.empty() || req[http::field::content_type] != "application/x-www-form-urlencoded" ||
            !parser.content_length() || *parser.content_length() > 128) {
            co_await reply(client, http::status::bad_request, "Invalid request.", "text/plain");
            co_return false;
        }
        if (query != string::npos)
            back = encode(destination(string_view(path).substr(query + 1)));
        http::request_parser<http::string_body> body(std::move(parser));
        body.body_limit(128);
        co_await http::async_read(client, buffer, body, use_awaitable);
        auto& data = body.get().body();
        auto latest = hub.find_route(host);
        if (latest && latest->id == route.id && latest->revision == route.revision &&
            data.starts_with("code=") && hex_id(string_view(data).substr(5), 32) &&
            equal(route.guard, digest(string_view(data).substr(5)))) {
            granted = random_hex(32);
            visits.emplace(digest(granted), Visit{route.id, Clock::now() + 8h});
        } else
            failed = true;
    }
    http::response<http::string_body> res(
        granted.empty() ? http::status::forbidden : http::status::see_other, 11);
    res.set(http::field::cache_control, "private, no-store");
    res.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors "
                                       "'none'; base-uri 'none'; form-action 'self'");
    // Chromium sends Origin: null for a form served with no-referrer. Preserve
    // the same-origin POST identity without sending a referrer to other sites.
    res.set("Referrer-Policy", "same-origin");
    res.set("X-Content-Type-Options", "nosniff");
    if (granted.empty()) {
        res.set(http::field::content_type, "text/html; charset=utf-8");
        res.body() = form(back, failed);
    } else {
        res.set(http::field::set_cookie,
                string(cookie) + granted + "; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800");
        res.set(http::field::location, destination(back));
    }
    res.keep_alive(false);
    res.prepare_payload();
    co_await http::async_write(client, res, use_awaitable);
    close(client);
    co_return false;
}
} // namespace nl

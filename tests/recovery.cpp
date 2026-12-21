#include "test_profile.hpp"
#include "runtime.hpp"
#include <iostream>

using namespace nl;
using namespace nl::win;

namespace {
class LocalPort {
    SOCKET s = INVALID_SOCKET;

public:
    int port{};

    explicit LocalPort(bool start = true) {
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        check(s != INVALID_SOCKET &&
                  bind(s, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint)) == 0 &&
                  (!start || listen(s, 8) == 0),
              "test service");
        int n = sizeof(endpoint);
        check(getsockname(s, reinterpret_cast<sockaddr*>(&endpoint), &n) == 0, "test service port");
        port = ntohs(endpoint.sin_port);
    }

    void open() { check(listen(s, 8) == 0, "late service"); }

    ~LocalPort() { closesocket(s); }
};

struct App {
    Runtime runtime;
    HWND window = CreateWindowExW(0, L"STATIC", L"NestLink unit test", 0, 0, 0, 1, 1, HWND_MESSAGE, nullptr,
                                  GetModuleHandleW(nullptr), nullptr);
    string error;
    int logins{};

    App() {
        check(window != nullptr, "message window");
        runtime.notify = [this](const Json& event) {
            if (str(event, "op") == "error")
                error = str(event, "code");
            if (str(event, "op") == "welcome")
                ++logins;
        };
        runtime.frame = [](Picture) {};
        runtime.init(window);
    }

    ~App() {
        runtime.shutdown();
        DestroyWindow(window);
    }

    template <class Predicate> void wait(Predicate ready, std::chrono::seconds timeout = 20s) {
        auto deadline = Clock::now() + timeout;
        while (!ready()) {
            MSG msg{};
            while (PeekMessageW(&msg, window, 0, 0, PM_REMOVE))
                DispatchMessageW(&msg);
            runtime.dispatch();
            runtime.tick();
            if (!error.empty())
                throw Failure(error);
            if (Clock::now() >= deadline) {
                std::cerr << "status=" << static_cast<int>(runtime.status) << " logins=" << logins
                          << " fault=" << runtime.problem << std::endl;
                throw Failure("recovery timeout");
            }
            std::this_thread::sleep_for(10ms);
        }
    }

    bool published(const string& label) const {
        if (!runtime.state.contains("tunnels"))
            return false;
        for (auto& route : runtime.state["tunnels"])
            if (str(route, "label") == label && flag(route, "active"))
                return true;
        return false;
    }
};

void user_profile() {
    check(!starts_at_login() && set_start_at_login(true) && starts_at_login() &&
              set_start_at_login(false) && !starts_at_login(),
          "startup preference in test registry");
    auto p = Profile::device("https://test.example", "alice");
    p.token = utf8(random_name() + random_name());
    p.id = utf8(random_name()).substr(0, 16);
    p.remember = true;
    p.allow = false;
    p.ice_policy = "auto";
    p.stun_server = "stun.example.com:3478";
    p.tunnels.push_back({{"id", p.id},
                         {"port", 3000},
                         {"label", "demo"},
                         {"protocol", "https"},
                         {"originTls", false},
                         {"source", ""},
                         {"public", true},
                         {"revision", p.id},
                         {"host", "127.0.0.1"}});
    check(p.save(), "DPAPI write");
    auto loaded = Profile::load();
    check(loaded.token == p.token && !loaded.allow && !loaded.target(p.id).empty(), "DPAPI read");
    check(loaded.ice_policy == p.ice_policy && loaded.stun_server == p.stun_server, "DPAPI route policy");
    for (auto field : {"access", "protected", "guard"}) {
        loaded.tunnels.front()[field] = string(32, 'a');
        check(loaded.target(p.id).empty(), "legacy website must not be made public");
        loaded.tunnels.front().erase(field);
    }
    loaded.tunnels.front().erase("public");
    check(loaded.target(p.id).empty(), "website missing an explicit publication");
    loaded.forget();
    check(Profile::load().token.empty(), "DPAPI forget");
    auto restored = Profile::device(" HTTPS://TEST.EXAMPLE:443/ ", p.user);
    check(restored.address == p.address, "same origin with explicit default port");
    check(restored.identity.public_key == p.identity.public_key && restored.device_key == p.device_key &&
              restored.token.empty() && !restored.allow,
          "stable identity without remembered login");
    check(Profile::device("https://other.example", p.user).device_key != p.device_key, "origin isolation");
    restored.lock_access = true;
    restored.bind("0123456789abcdef");
    check(!restored.lock_access && restored.tunnels.empty(), "removed device inherited permissions");
    check(restored.ice_policy == "auto" && restored.stun_server.empty(), "new identity inherited routes");
}

void recovery(const string& url, const string& password) {
    auto endpoint = Endpoint::from(url);
    check(!endpoint.tls && endpoint.host == L"127.0.0.1", "Loopback test only");
    LocalPort local(false);
    auto label = "site-" + utf8(random_name()).substr(0, 8);
    string token, public_key;
    {
        App app;
        auto& rt = app.runtime;
        rt.sign_in(url, "admin", password, true);
        if (GetEnvironmentVariableW(L"NESTLINK_TEST_HANDSHAKE", nullptr, 0)) {
            app.wait([&] { return rt.status == Status::offline; }, 25s);
            check(app.logins == 0, "handshake should time out");
            std::cout << "PASS: silent handshake timed out" << std::endl;
        }
        app.wait([&] { return rt.online() && !rt.state.empty(); });
        // Let the isolated Caddy test start the HTTP service only after the
        // real publishing client has saved the port and observed a refusal.
        wchar_t value[8]{};
        if (auto n = GetEnvironmentVariableW(L"NESTLINK_TEST_WEBSITE_PORT", value, 8)) {
            check(n < 8, "test port");
            auto target = Target::from(utf8(value), "https");
            check(target && target->host == "localhost" && !target->tls, "plain local website");
            rt.publish(label, *target, "https", true, "");
            app.wait([&] { return !rt.publishing; });
            check(rt.profile.tunnels.size() == 1, "published site");
            auto id = str(rt.profile.tunnels.front(), "id");
            app.wait([&] { return rt.route_health(id) == "refused"; });
            check(!app.published(label), "premature activation");
            std::cout << label << std::endl;
            app.wait([&] { return app.published(label); }, 35s);
            app.wait([&] { return rt.profile.target(id).empty(); }, 45s);
            check(!app.published(label) && Profile::load().target(id).empty(), "stale site after removal");
            rt.sign_out();
            return;
        }
        token = rt.profile.token;
        public_key = rt.profile.identity.public_key;
        rt.publish(label, Target{"127.0.0.1", local.port}, "https", true, "");
        app.wait([&] { return !rt.publishing; });
        check(Profile::load().tunnels.size() == 1, "route not saved");
        auto saved = Profile::load().tunnels.front();
        auto id = str(saved, "id");
        check(!saved.contains("access") && flag(saved, "public") && str(saved, "source").empty() &&
                  !flag(saved, "originTls"),
              "public HTTPS with a plain HTTP origin");
        app.wait([&] { return rt.route_health(id) == "refused"; });
        check(!app.published(label), "premature activation");
        rt.pause_route(saved);
        app.wait([&] {
            for (const auto& route : rt.state.at("tunnels"))
                if (str(route, "id") == id)
                    return flag(route, "paused");
            return false;
        });
        check(rt.route_health(id).empty(), "paused retry still scheduled");
        check(!Profile::load().target(id).empty(), "paused configuration retained");
        rt.publish(label, Target{"127.0.0.1", local.port}, "https", true, "", id);
        app.wait([&] { return !rt.publishing; });
        auto updated = Profile::load().target(id);
        check(!updated.empty() && str(updated, "revision") != str(saved, "revision"), "edit revision");
        updated["paused"] = true;
        rt.pause_route(updated);
        app.wait([&] { return rt.route_health(id) == "refused"; });
        local.open();
        app.wait([&] { return app.published(label); });
        check(rt.route_health(id).empty(), "stale probe result");
        std::cout << "PASS: save before startup, pause, edit and automatic activation" << std::endl;
        {
            // Simulate a broken link by replacing the server-side connection.
            Wire duplicate(endpoint, false);
            duplicate.send(
                Json{{"op", "auth"}, {"version", version}, {"token", token}, {"publicKey", public_key}}
                    .dump());
            check(str(parse(duplicate.receive().data), "op") == "welcome", "could not replace link");
            app.wait([&] { return rt.status == Status::offline; });
            duplicate.close();
        }
        app.wait([&] { return app.logins == 2 && rt.online() && app.published(label); });
        if (GetEnvironmentVariableW(L"NESTLINK_TEST_STALL", nullptr, 0)) {
            std::cout << "HOLD" << std::endl;
            app.wait([&] { return rt.status == Status::offline; }, 32s);
            app.wait([&] { return app.logins == 3 && rt.online() && app.published(label); });
            std::cout << "PASS: heartbeat recovered after silent packet loss" << std::endl;
        }
    }
    {
        App app;
        auto& rt = app.runtime;
        app.wait([&] { return rt.online() && app.published(label); });
        rt.unpublish(str(rt.profile.tunnels.front(), "id"));
        app.wait([&] { return !app.published(label); });
        rt.sign_out();
        check(Profile::load().token.empty(), "session still local");
    }
    Wire expired(endpoint, false);
    expired.send(
        Json{{"op", "auth"}, {"version", version}, {"token", token}, {"publicKey", public_key}}.dump());
    check(str(parse(expired.receive().data), "code") == "unauthorized", "logout not enforced");
    std::cout << "PASS: forced disconnect, reconnect, restart, route recovery and logout\n";
}
} // namespace

int main() {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data))
        return 1;
    Com com;
    try {
        TemporaryUser user;
        user_profile();
        wchar_t url[512]{}, password[512]{};
        if (GetEnvironmentVariableW(L"NESTLINK_TEST_URL", url, 512) &&
            GetEnvironmentVariableW(L"NESTLINK_TEST_PASSWORD", password, 512))
            recovery(utf8(url), utf8(password));
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    WSACleanup();
    return 0;
}

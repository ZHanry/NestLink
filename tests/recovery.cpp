#include "runtime.hpp"
#include <iostream>

using namespace nl;
using namespace nl::win;

namespace {
class TemporaryUser {
    HKEY key{};
    wstring name = LR"(Software\NestLink-Test-)" + random_name();

public:
    TemporaryUser() {
        check(RegCreateKeyExW(HKEY_CURRENT_USER, name.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                              KEY_ALL_ACCESS, nullptr, &key, nullptr) == ERROR_SUCCESS,
              "test registry");
        check(RegOverridePredefKey(HKEY_CURRENT_USER, key) == ERROR_SUCCESS, "test profile");
    }

    ~TemporaryUser() {
        RegOverridePredefKey(HKEY_CURRENT_USER, nullptr);
        RegCloseKey(key);
        RegDeleteTreeW(HKEY_CURRENT_USER, name.c_str());
    }
};

class LocalPort {
    SOCKET s = INVALID_SOCKET;

public:
    int port{};

    LocalPort() {
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        check(s != INVALID_SOCKET &&
                  bind(s, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint)) == 0 &&
                  listen(s, 1) == 0,
              "test service");
        int n = sizeof(endpoint);
        check(getsockname(s, reinterpret_cast<sockaddr*>(&endpoint), &n) == 0, "test service port");
        port = ntohs(endpoint.sin_port);
    }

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
    Profile p;
    p.address = "https://test.example";
    p.user = "alice";
    p.token = utf8(random_name() + random_name());
    p.id = utf8(random_name()).substr(0, 16);
    p.remember = true;
    p.allow = false;
    p.tunnels.push_back({{"id", p.id}, {"port", 3000}, {"label", "demo"}, {"host", "127.0.0.1"}});
    check(p.save(), "DPAPI write");
    auto loaded = Profile::load();
    check(loaded.token == p.token && !loaded.allow && !loaded.target(p.id).empty(), "DPAPI read");
    loaded.forget();
    check(Profile::load().token.empty(), "DPAPI forget");
}

void recovery(const string& url, const string& password) {
    auto endpoint = Endpoint::from(url);
    check(!endpoint.tls && endpoint.host == L"127.0.0.1", "Loopback test only");
    LocalPort local;
    auto label = "site-" + utf8(random_name()).substr(0, 8);
    string token;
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
        token = rt.profile.token;
        rt.publish(label, Target{"127.0.0.1", local.port});
        app.wait([&] { return app.published(label); });
        check(Profile::load().tunnels.size() == 1, "route not saved");
        {
            // Simulate a broken link by replacing the server-side connection.
            Wire duplicate(endpoint, false);
            duplicate.send(Json{{"op", "auth"}, {"version", version}, {"token", token}}.dump());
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
    expired.send(Json{{"op", "auth"}, {"version", version}, {"token", token}}.dump());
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

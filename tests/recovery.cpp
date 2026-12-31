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

void station_profile() {
    const string address = "https://assist.example";
    Profile guest;
    guest.address = address;
    guest.anonymous = guest.listening = true;
    guest.ice_policy = "system";
    guest.paired_udp = false;
    guest.stun_server = "stun.example.com:3478";
    guest.route = "direct";
    check(guest.save(), "guest availability");
    auto resume = Profile::load();
    check(resume.anonymous && resume.listening && resume.allow && resume.token.empty() &&
              resume.user.empty() && resume.ice_policy == "system" && !resume.paired_udp &&
              resume.stun_server == guest.stun_server && resume.route == "direct",
          "guest preferences after restart");
    guest.allow = false;
    check(guest.save(), "pause guest access");
    auto paused = Profile::load();
    check(!paused.allow && !paused.anonymous && !paused.listening, "paused guest re-enabled on restart");
    guest.allow = true;
    guest.listening = false;
    check(guest.save() && !Profile::load().anonymous, "disabled station restarted");
    check(guest.forget() && !Profile::load().anonymous, "stop anonymous station");
    AssistanceStation host, another;
    check(!host.load(address, false) && host.load(address, true), "new station");
    host.code = "012345678";
    host.salt = utf8(random_name());
    const auto password = "Example7" + utf8(random_name()).substr(0, 10);
    host.password_key = password_key(password, host.code, host.salt);
    host.issued = 1760000000;
    host.expires = guest::expiry(host.issued, 7);
    host.days = 7;
    check(host.save() && another.load(address, false) && host.password_key == another.password_key &&
              host.secret == another.secret && host.code == another.code, "protected station restored");
    check(another.active(host.expires - 1) && !another.active(host.expires) &&
              !another.active(host.issued - 400), "password boundary");
    another.expires = 0;
    check(another.active(host.issued + 40LL * 365 * 86400), "permanent password");
    AssistanceStation separate;
    check(separate.load("https://second.example", true) && separate.secret != host.secret &&
              !separate.active(host.issued) && separate.code.empty(), "different servers");
    const auto a = Identity::create(), b = Identity::create();
    const AccessProof proof{string(16, '1'), host.code, host.salt, string(16, '2'), string(16, '3'),
                            utf8(random_name()), utf8(random_name()), a.public_key, b.public_key};
    auto request = seal_proof(a, proof, host.password_key, false);
    const auto answer = seal_proof(b, proof, host.password_key, true);
    check(request.size() == assist_proof_size && verify_proof(b, proof, host.password_key, true, request) &&
              verify_proof(a, proof, host.password_key, false, answer), "mutual confirmation");
    for (auto field : {&AccessProof::sid, &AccessProof::viewer_nonce, &AccessProof::host_nonce,
                       &AccessProof::code, &AccessProof::salt}) {
        auto changed = proof;
        (changed.*field)[0] = (changed.*field)[0] == '0' ? '1' : '0';
        check(!verify_proof(b, changed, host.password_key, true, request), "stale confirmation");
    }
    auto different = password_key("Different7", host.code, host.salt);
    check(!verify_proof(b, proof, different, true, request) &&
              !verify_proof(a, proof, host.password_key, false, request), "password and direction");
    std::cout << "PASS: station persistence, password expiry and both proof directions\n";
}

void user_profile() {
    check(!starts_at_login() && set_start_at_login(true) && starts_at_login() &&
              set_start_at_login(false) && !starts_at_login(),
          "startup preference in test registry");
    constexpr wchar_t old_key[] = LR"(Software\NestLink\Desktop\Direct\1.7)";
    constexpr wchar_t current_key[] = LR"(Software\NestLink\Desktop\Direct\1.8)";
    constexpr BYTE marker[]{3, 1, 4, 1, 5};
    check(RegSetKeyValueW(HKEY_CURRENT_USER, old_key, L"Profile", REG_BINARY, marker, sizeof(marker)) ==
              ERROR_SUCCESS,
          "seed a previous installation in the temporary test registry");
    auto p = Profile::device("https://test.example", "alice");
    check(p.paired_udp, "smart direct default");
    p.load_routes({{"icePolicy", "auto"}});
    check(p.paired_udp, "smart direct remains on when no preference was saved");
    p.load_routes({{"icePolicy", "system"}, {"smartDirect", false}});
    check(!p.paired_udp && p.ice_policy == "system", "system route without probes");
    p.load_routes({{"icePolicy", "wifi-1"}, {"smartDirect", true}});
    check(p.paired_udp && p.ice_policy == "wifi-1", "smart direct on pinned adapter");
    p.load_routes({{"smartDirect", false}});
    check(!p.paired_udp, "explicit refusal");
    p.token = utf8(random_name() + random_name());
    p.id = utf8(random_name()).substr(0, 16);
    p.allow = false;
    p.route = "relay";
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
    DWORD bytes{};
    check(RegGetValueW(HKEY_CURRENT_USER, current_key, L"Profile", RRF_RT_REG_BINARY, nullptr, nullptr,
                       &bytes) == ERROR_SUCCESS &&
              bytes,
          "current encrypted profile");
    std::vector<BYTE> encrypted(bytes);
    DWORD length = bytes;
    check(RegGetValueW(HKEY_CURRENT_USER, current_key, L"Profile", RRF_RT_REG_BINARY, nullptr,
                       encrypted.data(), &length) == ERROR_SUCCESS,
          "read encrypted test session");
    BYTE original[sizeof(marker)]{};
    bytes = sizeof(original);
    check(RegGetValueW(HKEY_CURRENT_USER, old_key, L"Profile", RRF_RT_REG_BINARY, nullptr, original,
                       &bytes) == ERROR_SUCCESS &&
              bytes == sizeof(marker) && !memcmp(original, marker, bytes),
          "new deployment must leave the prior profile untouched");
    // Even a decryptable previous session with a matching device identity
    // must not sign in automatically. All keys are under TemporaryUser.
    check(RegSetKeyValueW(HKEY_CURRENT_USER, old_key, L"Profile", REG_BINARY, encrypted.data(), length) ==
                  ERROR_SUCCESS &&
              RegDeleteKeyValueW(HKEY_CURRENT_USER, current_key, L"Profile") == ERROR_SUCCESS,
          "move valid session to old test profile");
    check(Profile::load().token.empty() && p.save(), "explicit sign-in after fresh deployment");
    const Json journal{{"audio", Json::array({"ep1"})}, {"virtual", "path"}};
    check(persist_settings(journal) && pending_settings() == journal && persist_settings(nullptr) &&
              pending_settings().is_null(), "session restore journal in isolated user registry");
    auto loaded = Profile::load();
    check(loaded.token == p.token && !loaded.allow && !loaded.target(p.id).empty(), "DPAPI read");
    check(loaded.route == "relay" && loaded.ice_policy == p.ice_policy && loaded.stun_server == p.stun_server && !loaded.paired_udp,
          "DPAPI route policy");
    IceOptions options;
    options.policy = "auto";
    options.server = p.stun_server;
    options.interfaces = {
        {"lan", "192.168.3.2", "ethernet", "192.168.3.1", L"LAN", 24, 5, "", 0, 1},
        {"wifi", "192.168.4.2", "wifi", "192.168.4.1", L"WLAN", 24, 20, "2001:db8:1234::1", 64, 2, 2}};
    const auto preferred = options.paths(0, 4).at(1);
    const string peer = "peer-1/key-a";
    p.recent->record(peer, options, preferred, true);
    check(p.recent->dirty && p.recent->entries.size() == 1, "recorded path");
    const auto saved = p.recent->entries.dump();
    for (const auto& sensitive : {"peer-1", "key-a", "192.168", "2001:db8", "wifi", "stun.example"})
        check(saved.find(sensitive) == string::npos, "raw routing data in history");
    p.save_routes();
    const auto history = Profile::load().recent;
    check(!history->dirty && history->entries == p.recent->entries, "DPAPI route history");
    auto next = options;
    next.interfaces.back().ipv6 = "2001:db8:1234::2";
    check(history->prefer(peer, next) && next.paths().front().index == 2, "recent Wi-Fi not preferred");
    for (auto changed : {"key", "server", "subnet", "gateway", "prefix", "adapter", "system", "pin"}) {
        next = options;
        auto& card = next.interfaces.back();
        const auto what = string_view(changed);
        if (what == "server")
            next.server = "other.example:3478";
        if (what == "subnet")
            card.address = "192.168.5.2";
        if (what == "gateway")
            card.gateway = "192.168.4.254";
        if (what == "prefix")
            card.ipv6 = "2001:db8:abcd::1";
        if (what == "adapter")
            card.id = "wifi2";
        if (what == "system")
            next.policy = "system";
        if (what == "pin")
            next.policy = "lan";
        check(!history->prefer(what == "key" ? "peer-1/key-b" : peer, next) &&
                  next.interfaces.front().id == "lan",
              "stale route overrode policy");
    }
    next = options;
    auto aged = history->entries;
    aged[0]["at"] = number(aged[0], "at") - 168;
    history->load(aged);
    check(history->entries.empty() && !history->prefer(peer, next), "expired history");
    for (int k = 0; k < 40; ++k)
        history->record(std::to_string(k), options, preferred, true);
    check(history->entries.size() == 32, "route history bound");
    history->record(peer, options, preferred, false);
    check(!history->prefer(peer, next) && next.interfaces.front().id == "wifi", "ordinary path priority");
    for (auto field : {"access", "protected", "guard"}) {
        loaded.tunnels.front()[field] = string(32, 'a');
        check(loaded.target(p.id).empty(), "invalid website settings must not be made public");
        loaded.tunnels.front().erase(field);
    }
    loaded.tunnels.front().erase("public");
    check(loaded.target(p.id).empty(), "website missing an explicit publication");
    check(loaded.forget() && Profile::load().token.empty(), "DPAPI forget");
    auto restored = Profile::device(" HTTPS://TEST.EXAMPLE:443/ ", p.user);
    check(restored.address == p.address, "same origin with explicit default port");
    check(restored.identity.public_key == p.identity.public_key && restored.device_key == p.device_key &&
              restored.token.empty() && !restored.allow,
          "stable identity without remembered login");
    check(Profile::device("https://other.example", p.user).device_key != p.device_key, "origin isolation");
    restored.network = 3;
    restored.bind("0123456789abcdef");
    check(!restored.allow && !restored.network && restored.tunnels.empty(),
          "device grants or pause changed");
    check(restored.recent->entries.empty(), "removed device inherited route history");
    check(restored.ice_policy == "auto" && restored.stun_server == p.stun_server && !restored.paired_udp,
          "device change lost local preferences");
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
        rt.sign_in(url, "admin", password);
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
        station_profile();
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

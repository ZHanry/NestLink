#pragma once
#include "secure.hpp"
#include "guest.hpp"
#include "direct/preference.hpp"

namespace nl::win {
struct Endpoint {
    string url;
    wstring host;
    INTERNET_PORT port{};
    bool tls{};
    static Endpoint from(string text);
};

struct Target {
    string host;
    int port{};
    bool tls{}; // local origin only, independent of the public HTTPS entrance

    string display() const {
        return string(tls ? "https://" : "") + (host == "::1" ? "[::1]" : host) + ":" +
               std::to_string(port);
    }

    static std::optional<Target> from(string_view input, string_view protocol = "https");
};

Json pending_settings();
bool persist_settings(const Json&);
string machine_name();
bool starts_at_login();
bool set_start_at_login(bool enabled);

// DPAPI, scoped to this Windows user and a normalized server address.
// Separate from account tokens, device registration and unattended grants.
struct AssistanceStation {
    string address, secret, code, salt, password_key;
    int64_t issued{}, expires{};
    int days{1};
    bool active(int64_t now) const {
        return assistance_code(code) && hex_id(password_key, 64) && hex_id(salt, 32) &&
               issued > 0 && now >= issued - 300 && (!expires || now < expires);
    }
    bool load(const string& url, bool create);
    bool save() const;
};

struct Profile {
    string address, user, token, id;
    Identity identity;
    string device_key;
    bool anonymous{}, listening{};
    bool allow{true};
    string ice_policy{"auto"}, stun_server, route{"auto"};
    bool paired_udp{true}, share_clipboard{true};
    std::shared_ptr<RouteHistory> recent = std::make_shared<RouteHistory>();
    void load_routes(const Json& record);
    void save_routes() const;
    static Profile device(const string& url, const string& user);
    void bind(const string& new_id);
    int network{};
    Json tunnels = Json::array();
    static Profile load();
    bool save() const;
    bool forget();
    Json target(const string& route) const;
};
} // namespace nl::win

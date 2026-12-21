#pragma once
#include "secure.hpp"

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

    string display() const { return host + ":" + std::to_string(port); }

    static std::optional<Target> from(string_view input);
};

string machine_name();
bool starts_at_login();
bool set_start_at_login(bool enabled);

struct Profile {
    string address, user, token, id;
    Identity identity;
    string device_key;
    Json trusted = Json::object();
    bool remember{}, allow{true}, lock_access{};
    string ice_policy{"system"}, stun_server;
    static Profile device(const string& url, const string& user);
    void bind(const string& new_id);
    std::optional<bool> saved_control(const string& peer, const string& peer_key, bool administrator) const;
    int network{};
    Json tunnels = Json::array();
    static Profile load();
    bool save() const;
    void forget();
    Json target(const string& route) const;
};
} // namespace nl::win

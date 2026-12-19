#pragma once
#include "platform.hpp"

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

struct Profile {
    string address, user, token, id;
    bool remember{}, allow{true};
    int network{};
    Json tunnels = Json::array();
    static Profile load();
    bool save() const;
    void forget();
    Json target(const string& route) const;
};
} // namespace nl::win

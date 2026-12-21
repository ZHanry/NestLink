#pragma once
#include "platform.hpp"

namespace nl::win {
// Adapter IDs and addresses stay on this machine. Only broad interface types and
// the ICE library's encrypted candidate exchange leave it.
struct Interface {
    string id, address, kind, gateway;
    wstring name;
    unsigned prefix{}, metric{};
    bool operator==(const Interface&) const = default;

    bool physical() const { return kind == "wifi" || kind == "ethernet"; }
};

struct IcePath {
    string bind, kind, stun;
};

struct IceOptions {
    string policy{"system"}, server, hint;
    string dns{"off"};
    std::vector<Interface> interfaces;
    std::vector<IcePath> paths(unsigned rotation = 0) const;
    bool on_lan(const string& local, const string& remote) const;
    string interface_kind(const string& address) const;
    unsigned route_index() const;
};

std::vector<Interface> network_interfaces();
string stun_resolution(const string& endpoint);
wstring interface_label(string_view kind);
} // namespace nl::win

#pragma once
#include "platform.hpp"
#include <set>

namespace nl::win {
// Adapter IDs and addresses stay on this machine. Only broad interface types and
// the ICE library's encrypted candidate exchange leave it.
struct Interface {
    string id, address, kind, gateway;
    wstring name;
    unsigned prefix{}, metric{};
    string ipv6;
    unsigned prefix6{};
    unsigned index{}, index6{};

    bool physical() const { return kind == "wifi" || kind == "ethernet"; }
};

struct IcePath {
    string bind, kind, stun;
    unsigned index{};
    int system_family{};

    int family() const { return bind.empty() ? 0 : bind.find(':') == string::npos ? 4 : 6; }

    int available() const { return family() ? family() : system_family; }

    bool accepts(int other) const { return !available() || !other || available() == other; }
};

struct AlternatePair {
    IcePath path;
    int slot{-1}, choices{};
};

enum class IceChange { discovery, network, restart };

struct IceOptions {
    string policy{"system"}, server, hint;
    string dns{"off"};
    std::vector<Interface> interfaces;
    std::vector<IcePath> paths(unsigned rotation = 0, int peer_family = 0) const;
    AlternatePair alternate_ipv4(bool offerer) const;
    bool on_lan(const string& local, const string& remote) const;
    string interface_kind(const string& address) const;
    unsigned route_index() const;
    bool refresh(std::vector<Interface> current, unsigned old_route, unsigned new_route);
    bool gained_source(std::span<const Interface> previous, int peer_family) const;
    int single_family() const;
};

std::vector<Interface> network_interfaces();
// Zero denotes the unbound system path. A pinned address accepts its own family only.
std::optional<IcePath> answer_path(const std::vector<IcePath>& paths, unsigned slot, unsigned round,
                                   int family);
int ip_family(const string& address);
bool global_ipv6(const string& address);
bool same_address(const string& left, const string& right);
string stun_resolution(const string& endpoint);
wstring interface_label(string_view kind);
} // namespace nl::win

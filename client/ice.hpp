#pragma once
#include "platform.hpp"
#include "direct/preference.hpp"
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

    // The answerer's slot one is a repeat for either compatible offer.
    int advertised() const { return slot == 1 ? choices : 0; }

    // With a dual-stack card followed by an IPv6-only card, rotation
    // leaves the last attempt with two IPv6 binds and no physical IPv4.
    bool missing_ipv4() const { return slot == 0 && choices == 1; }

    bool use_with(int peer) const {
        return choices && peer && (choices == 2 || peer == 2 || missing_ipv4());
    }
};

enum class IceChange { discovery, network, restart };

inline bool route_choice(string_view mode) {
    return mode == "auto" || mode == "direct" || mode == "relay";
}

struct IceOptions {
    string policy{"system"}, server, hint;
    string dns{"off"};
    std::vector<Interface> interfaces;
    unsigned system_route{}; // last route_index() result, zero if unknown
    std::shared_ptr<RouteHistory> recent;
    bool smart{};
    string route{"auto"};
    bool relay_allowed{};
    std::vector<IcePath> paths(unsigned rotation = 0, int peer_family = 0) const;
    AlternatePair alternate_ipv4() const;
    bool spare_system() const;
    bool on_lan(const string& local, const string& remote) const;
    string interface_kind(const string& address) const;
    unsigned route_index() const;
    bool refresh(std::vector<Interface> current, unsigned current_route);
    bool refresh_local();
    bool same_networks(const IceOptions& next) const;
    bool gained_source(std::span<const Interface> previous, int peer_family) const;
    bool gained_route(std::span<const Interface> previous, unsigned old_route, int peer_family) const;
    int single_family() const;
};

std::vector<Interface> network_interfaces();
// Zero denotes the unbound system path. A pinned address accepts its own family only.
std::optional<IcePath> answer_path(const std::vector<IcePath>& paths, unsigned slot, unsigned round,
                                   int family);
int ip_family(const string& address);
string display_ip(const string& address);
bool global_ipv6(const string& address);
bool same_address(const string& left, const string& right);
string stun_resolution(const string& endpoint);
wstring interface_label(string_view kind);
} // namespace nl::win

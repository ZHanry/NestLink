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
    bool operator==(const Interface&) const = default;

    bool physical() const { return kind == "wifi" || kind == "ethernet"; }
};

struct IcePath {
    string bind, kind, stun;

    int family() const { return bind.empty() ? 0 : bind.find(':') == string::npos ? 4 : 6; }

    bool accepts(int other) const { return !family() || !other || family() == other; }
};

// Counters are optional evidence about ICE checks, never a connection or
// authorization decision. A single process can negotiate several independent paths.
class IceChecks {
    std::set<size_t> endpoints;
    int checks{}, requests{}, responses{}, succeeded{};
    bool active{}, ambiguous{};

public:
    IceChecks() = default;
    IceChecks(const IceChecks&) = delete;
    IceChecks& operator=(const IceChecks&) = delete;

    ~IceChecks() { finish(); }

    void watch();
    void peer(const string& address, const string& port);
    void finish();
    void describe(Json& path) const;
    static void observe(string_view event);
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
// Zero denotes the unbound system path. A pinned address accepts its own family only.
std::optional<IcePath> answer_path(const std::vector<IcePath>& paths, unsigned slot, unsigned round,
                                   int family);
int ip_family(const string& address);
bool global_ipv6(const string& address);
bool same_address(const string& left, const string& right);
string stun_resolution(const string& endpoint);
wstring interface_label(string_view kind);
} // namespace nl::win

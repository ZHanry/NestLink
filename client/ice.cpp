#include "ice.hpp"
#include "secure.hpp"
#include <iphlpapi.h>
#include <netioapi.h>
#include <cwctype>

namespace nl::win {
namespace {
string address_text(const SOCKET_ADDRESS& address) {
    auto sa = address.lpSockaddr;
    if (!sa || (sa->sa_family != AF_INET && sa->sa_family != AF_INET6))
        return {};
    char ip[INET6_ADDRSTRLEN]{};
    const void* bytes =
        sa->sa_family == AF_INET
            ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(sa)->sin_addr)
            : static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr);
    return InetNtopA(sa->sa_family, bytes, ip, sizeof(ip)) ? ip : "";
}

string interface_type(const IP_ADAPTER_ADDRESSES& adapter) {
    MIB_IF_ROW2 row{};
    row.InterfaceLuid = adapter.Luid;
    if (GetIfEntry2(&row) == NO_ERROR && row.InterfaceAndOperStatusFlags.HardwareInterface) {
        if (adapter.IfType == IF_TYPE_IEEE80211)
            return "wifi";
        if (adapter.IfType == IF_TYPE_ETHERNET_CSMACD)
            return "ethernet";
    }
    wstring description = wstring(adapter.Description) + L" " + adapter.FriendlyName;
    std::transform(description.begin(), description.end(), description.begin(), std::towlower);
    if (adapter.IfType == IF_TYPE_TUNNEL || description.find(L"tun") != wstring::npos ||
        description.find(L"clash") != wstring::npos)
        return "tun";
    if (adapter.IfType == IF_TYPE_PPP || description.find(L"vpn") != wstring::npos ||
        description.find(L"wireguard") != wstring::npos || description.find(L"tap-") != wstring::npos)
        return "vpn";
    return "virtual";
}

// Friendly names, metric changes and unrelated virtual adapters must not
// cancel working ICE checks or refill the retry budget every five seconds.
// Without `exact6` only the presence of a global IPv6 address counts.
auto sources(const IceOptions& options, bool exact6) {
    const bool system = options.policy == "auto" || options.policy == "system";
    const unsigned route = system ? options.system_route : 0u;
    std::set<std::tuple<string, string, string, string, unsigned, unsigned>> cards;
    for (const auto& card : options.interfaces) {
        bool relevant = system ? (route && card.index == route) ||
                                     ((options.policy == "auto" || !route) && card.physical())
                               : card.id == options.policy;
        if (relevant)
            cards.emplace(card.id, card.address,
                          exact6 || card.ipv6.empty() ? card.ipv6 : string("present"), card.gateway,
                          card.index, card.index6);
    }
    return std::pair(route, std::move(cards));
}
} // namespace

namespace {
int current_hour() {
    using namespace std::chrono;
    return int(duration_cast<hours>(system_clock::now().time_since_epoch()).count());
}

bool recent_route(const Json& row) {
    const int at = number(row, "at");
    const int now = current_hour();
    return at <= now && at > now - 7 * 24 && hex_id(str(row, "key"), 64) && row.contains("enhanced") &&
           row["enhanced"].is_boolean();
}
} // namespace

// A locally scoped hint. No address, port, device ID, public key, candidate,
// grant, or ICE credentials are written to the route history.
string RouteHistory::fingerprint(const string& peer, const Interface& card, const IceOptions& settings) {
    IN_ADDR address{};
    if (InetPtonA(AF_INET, card.address.c_str(), &address) == 1 && card.prefix && card.prefix <= 32)
        address.s_addr &= htonl(0xffffffffu << (32 - card.prefix));
    IN6_ADDR v6{};
    InetPtonA(AF_INET6, card.ipv6.c_str(), &v6);
    auto label = peer + "/" + settings.server + "/" + card.id + "/" + card.gateway + "/" +
                 std::to_string(address.s_addr) + "/" + std::to_string(card.prefix);
    label.append(reinterpret_cast<const char*>(v6.s6_addr), 8);
    return sha256(label);
}

void RouteHistory::load(const Json& rows) {
    entries = Json::array();
    if (rows.is_array())
        for (const auto& row : rows)
            if (entries.size() < 32 && recent_route(row))
                entries.push_back({{"key", str(row, "key")},
                                   {"at", number(row, "at")},
                                   {"enhanced", flag(row, "enhanced")}});
    dirty = false;
}

bool RouteHistory::prefer(const string& peer, IceOptions& settings) const {
    if (peer.empty() || entries.empty() || settings.policy == "system")
        return false;
    auto& cards = settings.interfaces;
    auto preferred = cards.end();
    size_t best = entries.size();
    for (auto it = cards.begin(); it != cards.end(); ++it) {
        if (!it->physical() || (settings.policy != "auto" && settings.policy != it->id))
            continue;
        const auto key = fingerprint(peer, *it, settings);
        for (size_t j = 0; j < best; ++j)
            if (recent_route(entries[j]) && str(entries[j], "key") == key) {
                best = j;
                preferred = it;
                break;
            }
    }
    if (preferred == cards.end())
        return false;
    if (settings.policy == "auto")
        std::rotate(cards.begin(), preferred, preferred + 1);
    return flag(entries[best], "enhanced");
}

void RouteHistory::record(const string& peer, const IceOptions& settings, const IcePath& path,
                          bool enhanced) {
    if (peer.empty() || settings.policy == "system" || !path.index)
        return;
    for (const auto& card : settings.interfaces) {
        if (!card.physical() || (settings.policy != "auto" && settings.policy != card.id) ||
            !((card.index == path.index && card.address == path.bind) ||
              (card.index6 == path.index && card.ipv6 == path.bind)))
            continue;
        const auto key = fingerprint(peer, card, settings);
        Json row{{"key", key}, {"at", current_hour()}, {"enhanced", enhanced}};
        if (!entries.empty() && row == entries.front())
            return;
        Json updated = Json::array({std::move(row)});
        for (const auto& item : entries)
            if (updated.size() < 32 && str(item, "key") != key && recent_route(item))
                updated.push_back(item);
        entries = std::move(updated);
        dirty = true;
        return;
    }
}

int ip_family(const string& address) {
    IN_ADDR v4{};
    IN6_ADDR v6{};
    if (InetPtonA(AF_INET, address.c_str(), &v4) == 1)
        return 4;
    return InetPtonA(AF_INET6, address.c_str(), &v6) == 1 ? 6 : 0;
}

string display_ip(const string& address) {
    if (address.empty() || address.size() >= INET6_ADDRSTRLEN ||
        address.find_first_not_of("0123456789abcdefABCDEF.:") != string::npos || fake_ip(address))
        return {};
    char text[INET6_ADDRSTRLEN]{};
    IN_ADDR v4{};
    IN6_ADDR v6{};
    if (InetPtonA(AF_INET, address.c_str(), &v4) == 1 && v4.S_un.S_un_b.s_b1 > 0 &&
        v4.S_un.S_un_b.s_b1 < 224 && InetNtopA(AF_INET, &v4, text, sizeof(text)))
        return text;
    if (InetPtonA(AF_INET6, address.c_str(), &v6) == 1 && !IN6_IS_ADDR_UNSPECIFIED(&v6) &&
        !IN6_IS_ADDR_MULTICAST(&v6) && !IN6_IS_ADDR_V4MAPPED(&v6) &&
        InetNtopA(AF_INET6, &v6, text, sizeof(text)))
        return text;
    return {};
}

bool global_ipv6(const string& address) {
    IN6_ADDR ip{};
    return InetPtonA(AF_INET6, address.c_str(), &ip) == 1 && (ip.s6_addr[0] & 0xe0) == 0x20;
}

bool same_address(const string& left, const string& right) {
    if (left == right)
        return true;
    IN6_ADDR a{}, b{};
    return InetPtonA(AF_INET6, left.c_str(), &a) == 1 && InetPtonA(AF_INET6, right.c_str(), &b) == 1 &&
           IN6_ARE_ADDR_EQUAL(&a, &b);
}

std::optional<IcePath> answer_path(const std::vector<IcePath>& paths, unsigned slot, unsigned round,
                                   int family) {
    if (paths.empty() || (family != 0 && family != 4 && family != 6))
        return {};
    // Keep the first round aligned. Rotate through compatible combinations,
    // never spending a whole round pairing an IPv4-only socket with IPv6-only.
    std::vector<const IcePath*> compatible;
    for (size_t i = 0; i < paths.size(); ++i) {
        auto& path = paths[(slot + i) % paths.size()];
        if (path.accepts(family))
            compatible.push_back(&path);
    }
    if (compatible.empty())
        return {};
    return *compatible[round % compatible.size()];
}

wstring interface_label(string_view kind) {
    if (kind == "wifi")
        return L"WLAN";
    if (kind == "ethernet")
        return L"有线";
    if (kind == "tun")
        return L"TUN";
    if (kind == "vpn")
        return L"VPN";
    if (kind == "virtual")
        return L"虚拟网卡";
    return L"跟随系统";
}

static std::optional<std::vector<Interface>> read_interfaces() {
#ifdef NL_DIRECT_LOOPBACK
    if (GetEnvironmentVariableA("NESTLINK_FIXTURE_UNREADABLE", nullptr, 0))
        return std::nullopt;
    const bool change = GetEnvironmentVariableA("NESTLINK_FIXTURE_IPV6", nullptr, 0);
    char which[2]{};
    GetEnvironmentVariableA("NESTLINK_FIXTURE_ADAPTER", which, sizeof(which));
    std::vector<Interface> cards;
    if (*which != 'b')
        cards.push_back(
            {"a", "127.0.0.1", "wifi", "", L"WLAN", 8, 0, (change || *which) ? "::1" : "", 0, 1, 1});
    if (*which != 'a')
        cards.push_back({"b", "127.0.0.2", "ethernet", "", L"Ethernet", 8, 0, {}, 0, 1});
    return cards;
#else
    constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER |
                            GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG bytes = 16 * 1024;
    std::vector<BYTE> storage;
    IP_ADAPTER_ADDRESSES* adapters = nullptr;
    for (int i = 0; i < 3; ++i) {
        if (bytes > 1024 * 1024)
            return {};
        storage.resize(bytes);
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
        auto result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &bytes);
        if (result == NO_ERROR)
            break;
        if (result == ERROR_NO_DATA)
            return std::vector<Interface>{};
        if (result != ERROR_BUFFER_OVERFLOW || i == 2)
            return {};
    }
    std::vector<Interface> cards;
    for (auto a = adapters; a && cards.size() < 64; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            (!a->Ipv4Enabled && !a->Ipv6Enabled) || !a->AdapterName || !a->FriendlyName ||
            !a->Description || _wcsicmp(a->FriendlyName, L"NestLink") == 0)
            continue;
        Interface card;
        card.id = a->AdapterName;
        card.index = a->IfIndex;
        card.index6 = a->Ipv6IfIndex;
        card.name = a->FriendlyName;
        card.kind = interface_type(*a);
        // Enumerating an IPv6 gateway first must not hide an IPv4 route change.
        for (auto g = a->FirstGatewayAddress; g; g = g->Next) {
            auto address = address_text(g->Address);
            if (ip_family(address) == 4) {
                card.gateway = std::move(address);
                break;
            }
            if (card.gateway.empty())
                card.gateway = std::move(address);
        }
        bool temporary = false;
        for (auto p = a->FirstUnicastAddress; p; p = p->Next) {
            if (p->DadState != IpDadStatePreferred || !p->Address.lpSockaddr)
                continue;
            auto address = address_text(p->Address);
            if (p->Address.lpSockaddr->sa_family == AF_INET6) {
                // Prefer the temporary address over a stable interface identifier.
                bool transient = p->SuffixOrigin == IpSuffixOriginRandom ||
                                 (p->Flags & IP_ADAPTER_ADDRESS_TRANSIENT) != 0;
                if (global_ipv6(address) && (card.ipv6.empty() || (!temporary && transient))) {
                    card.ipv6 = address;
                    card.prefix6 = p->OnLinkPrefixLength;
                    temporary = transient;
                }
            } else if (card.address.empty() && source_address(address) &&
                       !address.starts_with("169.254.") && !address.starts_with("127.")) {
                card.address = address;
                card.prefix = p->OnLinkPrefixLength;
            }
        }
        if (card.address.empty() && card.ipv6.empty())
            continue;
        card.metric = card.address.empty() ? a->Ipv6Metric : a->Ipv4Metric;
        cards.push_back(std::move(card));
    }
    std::sort(cards.begin(), cards.end(), [](const auto& a, const auto& b) {
        if (a.gateway.empty() != b.gateway.empty())
            return !a.gateway.empty();
        return std::tie(a.metric, a.id) < std::tie(b.metric, b.id);
    });
    return cards;
#endif
}

std::vector<Interface> network_interfaces() {
    return read_interfaces().value_or(std::vector<Interface>{});
}

bool IceOptions::refresh_local() {
    // An enumeration error is not an empty adapter list. Live sockets stay
    // under their normal ICE and heartbeat checks until the next snapshot.
    auto cards = read_interfaces();
    if (!cards)
        return false;
    auto route = route_index();
    if (!route && system_route && std::any_of(cards->begin(), cards->end(), [&](const auto& card) {
            return card.index == system_route;
        }))
        route = system_route;
    return refresh(std::move(*cards), route);
}

string stun_resolution(const string& endpoint) {
    if (!stun_endpoint(endpoint))
        return "off";
    string name = endpoint.substr(0, endpoint.find(':'));
    if (source_address(name))
        return fake_ip(name) ? "fake" : "literal";
    ADDRINFOA hints{}, *result{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(name.c_str(), nullptr, &hints, &result))
        return "failed";
    std::unique_ptr<ADDRINFOA, decltype(&freeaddrinfo)> owner(result, freeaddrinfo);
    for (auto p = result; p; p = p->ai_next)
        if (fake_ip(address_text({p->ai_addr, static_cast<int>(p->ai_addrlen)})))
            return "fake";
    return "resolved";
}

unsigned IceOptions::route_index() const {
    // A VPN can replace the route without changing any adapter address. This
    // lookup only consults the local IP routing table and sends no probes.
    auto destination = server.substr(0, server.find(':'));
    IN_ADDR address{};
    if (InetPtonA(AF_INET, destination.c_str(), &address) != 1)
        InetPtonA(AF_INET, hint.c_str(), &address);
    DWORD index{};
    return GetBestInterface(address.s_addr, &index) == NO_ERROR ? index : 0;
}

bool IceOptions::refresh(std::vector<Interface> current, unsigned current_route) {
    const auto before = sources(*this, true);
    interfaces = std::move(current);
    system_route = current_route;
    return before != sources(*this, true);
}

// True if at most the chosen global IPv6 addresses differ. `dns` is left out:
// it returns to "pending" on every network change, whatever the cause.
bool IceOptions::same_networks(const IceOptions& next) const {
    return policy == next.policy && server == next.server && hint == next.hint &&
           sources(*this, false) == sources(next, false);
}

// A second physical network can become available while an earlier bind is
// still checking. A new temporary IPv6 address alone is not another network.
bool IceOptions::gained_source(std::span<const Interface> previous, int peer_family) const {
    for (const auto& card : interfaces) {
        if (policy == "auto" ? !card.physical() : card.id != policy)
            continue;
        const bool v4 = peer_family != 6 && !card.address.empty();
        const bool v6 = peer_family != 4 && !card.ipv6.empty();
        if (!v4 && !v6)
            continue;
        auto old = std::find_if(previous.begin(), previous.end(),
                                [&](const auto& was) { return was.id == card.id; });
        const bool gateway = (v4 && ip_family(card.gateway) == 4) || (v6 && ip_family(card.gateway) == 6);
        if (old == previous.end() || (gateway && card.gateway != old->gateway) ||
            (v4 && (card.address != old->address || card.index != old->index)) ||
            (v6 && (old->ipv6.empty() || card.index6 != old->index6)))
            return true;
    }
    return false;
}

// The unbound slot follows the system's IPv4 route, so another usable route is
// another network even if no hardware changed. Compare the adapters behind the
// indexes: a tunnel recreated with the same address is still the old network.
bool IceOptions::gained_route(std::span<const Interface> previous, unsigned old_route,
                              int peer_family) const {
    if (policy != "auto" || peer_family == 6 || !system_route)
        return false;
    auto now = std::find_if(interfaces.begin(), interfaces.end(), [&](const auto& card) {
        return card.index == system_route && !card.address.empty();
    });
    if (now == interfaces.end())
        return false;
    auto old = std::find_if(previous.begin(), previous.end(),
                            [&](const auto& card) { return old_route && card.index == old_route; });
    return old == previous.end() || now->id != old->id || now->address != old->address ||
           (ip_family(now->gateway) == 4 && now->gateway != old->gateway);
}

int IceOptions::single_family() const {
    // A system socket is unbound, but it cannot produce a usable global
    // IPv6 candidate on a machine with only IPv4 addresses (or vice versa).
    bool v4 = false, v6 = false;
    for (const auto& card : interfaces) {
        if (policy != "auto" && policy != "system" && policy != card.id)
            continue;
        v4 |= !card.address.empty();
        v6 |= !card.ipv6.empty();
    }
    return v4 == v6 ? 0 : v4 ? 4 : 6;
}

std::vector<IcePath> IceOptions::paths(unsigned rotation, int peer_family) const {
    std::vector<IcePath> result;
    string stun = stun_endpoint(server) ? "stun:" + server : "";
    string numeric = stun;
    if (!stun.empty() && !source_address(server.substr(0, server.find(':')))) {
        if (public_stun_ip(hint))
            numeric = "stun:" + hint + server.substr(server.find(':'));
        else if (dns == "fake")
            numeric.clear(); // A physical socket cannot use the TUN's synthetic destination.
    }
    if (dns == "fake" && source_address(server.substr(0, server.find(':'))))
        numeric.clear();
    // Keep the operator's system route. A validated numeric address avoids
    // handing a synthetic DNS destination to the STUN implementation.
    if (!numeric.empty() && (policy == "auto" || dns == "fake"))
        stun = numeric;
    if (policy != "system") {
        for (auto& card : interfaces) {
            if (policy == "auto" ? !card.physical() : policy != card.id)
                continue;
            if (peer_family != 6 && !card.address.empty())
                result.push_back({card.address, card.kind, card.physical() ? numeric : stun, card.index});
            // The configured STUN endpoint is IPv4. A global IPv6 host candidate
            // can be checked directly and must not query it through a v6-only bind.
            if (peer_family != 4 && !card.ipv6.empty())
                result.push_back({card.ipv6, card.kind, "", card.index6});
        }
    }
    if (policy == "auto") {
        // Multiple physical adapters can share an address. Don't spend a slot
        // probing the same source twice, or include the product's virtual NIC.
        std::vector<string> used;
        std::erase_if(result, [&](const auto& path) {
            if (std::find(used.begin(), used.end(), path.bind) != used.end())
                return true;
            used.push_back(path.bind);
            return false;
        });
    }
    if (policy == "auto" && result.size() > 2) {
        std::rotate(result.begin(), result.begin() + rotation % result.size(), result.end());
        result.resize(2);
    }
    if (policy == "system" || policy == "auto")
        result.push_back({"", "system", stun, 0, single_family()});
    // A missing pinned adapter must never silently switch to a different one.
    return result;
}

// In automatic mode an IPv6 bind can come back in the final round and
// meet exactly the same physical IPv6 bind as in the first. Unlike IPv4,
// these checks do not gain coordinated timing on the last attempt.
AlternatePair IceOptions::alternate_ipv4() const {
    if (policy != "auto")
        return {};
    const auto first = paths();
    if (first.size() != 3 || first[0].family() != 4 || first[1].family() != 6)
        return {};
    const auto last = paths(4);
    int slot = 1;
    if (last[0].family() != 4 || last[1].bind != first[1].bind) {
        // With three physical binds, rotation moves the first IPv6
        // source to slot zero. Never replace an untried IPv6 source.
        if (last[0].bind != first[1].bind)
            return {};
        slot = 0;
    }
    auto v4 = paths(0, 4);
    if (v4.size() < 2)
        return {};
    // Choose the last physical path, keeping the system route in its own slot.
    auto& selected = v4[v4.size() - 2];
    if (!selected.index || selected.stun.empty())
        return {};
    return {std::move(selected), slot, int(v4.size()) - 1};
}

// The system socket can still use the configured host when Fake-IP DNS
// prevents a pinned socket from probing without a public address hint.
bool IceOptions::spare_system() const {
    if (policy != "auto")
        return false;
    const auto first = paths();
    if (first.size() != 3 || first[0].family() != 4 || first[1].family() != 6 || first.back().stun.empty())
        return false;
    const auto last = paths(4);
    return last[0].family() == 4 && last[1].bind == first[1].bind && paths(0, 4).size() == 2;
}

string IceOptions::interface_kind(const string& address) const {
    for (auto& card : interfaces)
        if (!address.empty() && (same_address(card.address, address) || same_address(card.ipv6, address)))
            return card.kind;
    return "system";
}

bool IceOptions::on_lan(const string& local, const string& remote) const {
    IN6_ADDR a6{}, b6{};
    if (InetPtonA(AF_INET6, local.c_str(), &a6) == 1 && InetPtonA(AF_INET6, remote.c_str(), &b6) == 1) {
        for (const auto& card : interfaces) {
            if (!card.physical() || !card.prefix6 || card.prefix6 > 128 || !same_address(card.ipv6, local))
                continue;
            for (unsigned bit = 0; bit < card.prefix6; ++bit)
                if ((a6.s6_addr[bit / 8] ^ b6.s6_addr[bit / 8]) & (0x80u >> (bit % 8)))
                    return false;
            return true;
        }
        return false;
    }
    IN_ADDR a{}, b{};
    if (InetPtonA(AF_INET, local.c_str(), &a) != 1 || InetPtonA(AF_INET, remote.c_str(), &b) != 1)
        return false;
    for (auto& card : interfaces) {
        if (card.address == local && card.physical() && card.prefix > 0 && card.prefix <= 32) {
            auto different = ntohl(a.s_addr ^ b.s_addr);
            return (different >> (32 - card.prefix)) == 0;
        }
    }
    return false;
}
} // namespace nl::win

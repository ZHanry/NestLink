#include "ice.hpp"
#include <iphlpapi.h>
#include <netioapi.h>
#include <cwctype>

namespace nl::win {
namespace {
string ipv4(const SOCKET_ADDRESS& address) {
    if (!address.lpSockaddr || address.lpSockaddr->sa_family != AF_INET)
        return {};
    char ip[INET_ADDRSTRLEN]{};
    auto addr = &reinterpret_cast<const sockaddr_in*>(address.lpSockaddr)->sin_addr;
    return InetNtopA(AF_INET, addr, ip, sizeof(ip)) ? ip : "";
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
} // namespace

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

std::vector<Interface> network_interfaces() {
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
        auto result = GetAdaptersAddresses(AF_INET, flags, nullptr, adapters, &bytes);
        if (result == NO_ERROR)
            break;
        if (result != ERROR_BUFFER_OVERFLOW || i == 2)
            return {};
    }
    std::vector<Interface> cards;
    for (auto a = adapters; a && cards.size() < 64; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || !a->Ipv4Enabled ||
            !a->AdapterName || !a->FriendlyName || !a->Description ||
            _wcsicmp(a->FriendlyName, L"NestLink") == 0)
            continue;
        string gateway = a->FirstGatewayAddress ? ipv4(a->FirstGatewayAddress->Address) : "";
        for (auto p = a->FirstUnicastAddress; p; p = p->Next) {
            auto address = ipv4(p->Address);
            if (p->DadState != IpDadStatePreferred || !source_address(address) ||
                address.starts_with("169.254.") || address.starts_with("127."))
                continue;
            cards.push_back({a->AdapterName, address, interface_type(*a), gateway, a->FriendlyName,
                             p->OnLinkPrefixLength, a->Ipv4Metric});
            break;
        }
    }
    std::sort(cards.begin(), cards.end(), [](const auto& a, const auto& b) {
        if (a.gateway.empty() != b.gateway.empty())
            return !a.gateway.empty();
        return std::tie(a.metric, a.id) < std::tie(b.metric, b.id);
    });
    return cards;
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
        if (fake_ip(ipv4({p->ai_addr, static_cast<int>(p->ai_addrlen)})))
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

std::vector<IcePath> IceOptions::paths(unsigned rotation) const {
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
            result.push_back({card.address, card.kind, card.physical() ? numeric : stun});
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
        result.push_back({"", "system", stun});
    // A missing pinned adapter must never silently switch to a different one.
    return result;
}

string IceOptions::interface_kind(const string& address) const {
    for (auto& card : interfaces)
        if (card.address == address)
            return card.kind;
    return "system";
}

bool IceOptions::on_lan(const string& local, const string& remote) const {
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

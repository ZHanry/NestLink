#include "mesh.hpp"

namespace nl::win {
ServicePolicy::ServicePolicy(const string& role, const Json& rules) {
    full = role == "member";
    provider = role == "provider";
    check((full || provider || role == "guest") && rules.is_array() && rules.empty() == full &&
              rules.size() <= 32,
          "policy");
    for (auto& rule : rules) {
        auto type = str(rule, "protocol");
        int service = number(rule, "port");
        check((type == "tcp" || type == "udp") && port(service), "policy");
        services.emplace(type == "tcp" ? 6 : 17, service);
    }
}

bool ServicePolicy::may_connect(int service, int protocol) const {
    return port(service) && (protocol == 6 || protocol == 17) &&
           (full || (!provider && services.contains({protocol, service})));
}

bool ServicePolicy::permit(string_view packet, bool sending) {
    // The caller has already checked the IPv4 envelope, including source, destination
    // and total length. Guest traffic must have a complete, unfragmented TCP/UDP header.
    if (full)
        return true;
    if (packet.size() < 28)
        return false;
    auto b = reinterpret_cast<const uint8_t*>(packet.data());
    auto word = [&](int at) { return (int(b[at]) << 8) + b[at + 1]; };
    if (b[0] != 0x45 || (word(6) & 0xbfff) != 0)
        return false;
    int protocol = b[9];
    bool tcp = protocol == 6;
    if (tcp) {
        if (packet.size() < 40 || b[32] >> 4 < 5 || 20u + size_t(b[32] >> 4) * 4 > packet.size())
            return false;
    } else if (protocol != 17 || size_t(word(24)) != packet.size() - 20)
        return false;
    bool request = provider != sending;
    int client = word(request ? 20 : 22), service = word(request ? 22 : 20);
    Rule rule{protocol, service};
    if (!client || !services.contains(rule))
        return false;
    auto key = std::make_pair(rule, client);
    auto now = Clock::now();
    std::lock_guard guard(lock);
    auto it = flows.find(key);
    if (it == flows.end() || it->second <= now) {
        if (!request || (tcp && (b[33] & 0x17) != 0x02))
            return false;
        if (flows.size() >= 1024) {
            std::erase_if(flows, [&](const auto& item) { return item.second <= now; });
            if (flows.size() >= 1024)
                return false;
        }
    }
    if (tcp && (b[33] & 4))
        flows.erase(key);
    else
        flows[key] = now + (tcp ? 7200s : 60s);
    return true;
}

string service_check(IP local, IP remote, int service) {
    if (!virtual_ip(local) || !virtual_ip(remote) || !port(service) || local == remote ||
        !std::equal(local.begin(), local.begin() + 3, remote.begin()))
        return "route";
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                          WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET)
        return "route";
    sockaddr_in src{}, dst{};
    src.sin_family = dst.sin_family = AF_INET;
    memcpy(&src.sin_addr, local.data(), 4);
    memcpy(&dst.sin_addr, remote.data(), 4);
    dst.sin_port = htons(static_cast<unsigned short>(service));
    string result = "route";
    u_long mode = 1;
    if (bind(s, reinterpret_cast<const sockaddr*>(&src), sizeof(src)) == 0 &&
        ioctlsocket(s, FIONBIO, &mode) == 0) {
        int error =
            connect(s, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) == 0 ? 0 : WSAGetLastError();
        if (error == WSAEWOULDBLOCK) {
            fd_set write{}, failed{};
            FD_SET(s, &write);
            FD_SET(s, &failed);
            timeval timeout{4, 0};
            int len = sizeof(error);
            if (select(0, nullptr, &write, &failed, &timeout) <= 0 ||
                getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &len) != 0)
                error = WSAETIMEDOUT;
        }
        result = error == 0                 ? "available"
                 : error == WSAECONNREFUSED ? "refused"
                 : error == WSAETIMEDOUT    ? "timeout"
                                            : "route";
    }
    closesocket(s);
    return result;
}
} // namespace nl::win

#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <nlohmann/json.hpp>

namespace nl {
using Json = nlohmann::json;
using std::string;
using std::string_view;
inline constexpr string_view version = NESTLINK_VERSION;

inline constexpr bool supported_protocol(string_view requested) {
    return requested == version;
}

inline constexpr size_t max_text = 64 * 1024;
inline constexpr size_t max_snapshot = 512 * 1024;
// Only small, explicitly marked, encrypted negotiation messages can cross
// the control socket. Media and mesh use WebRTC or a separate authenticated socket.
inline constexpr size_t signal_limit = 1 + 16 + 2 + 24 + 32768;
inline constexpr size_t max_frame = 2 * 1024 * 1024;
inline constexpr size_t sid_size = 16;

inline bool signal_packet(string_view data) {
    return data.size() > 1 + sid_size + 2 + 24 && data.size() <= signal_limit &&
           (data[0] == 'R' || data[0] == 'P') && data.substr(1 + sid_size, 2) == "S2";
}

inline constexpr size_t mtu = 1380;
// One sealed record per binary WebSocket message. The desktop limit already
// includes the cipher header. Mesh carries one tagged packet or a heartbeat.
inline constexpr size_t relay_limit(bool mesh) { return mesh ? mtu + 1 + 24 : max_frame; }

inline constexpr size_t max_datagram = 65507;
inline constexpr size_t chunk = 32 * 1024;
// Limit each queue, reserving space for control messages during mesh pairing.
inline constexpr size_t packet_queue_bytes = 768 * 1024;
inline constexpr size_t packet_queue_count = 512;
inline constexpr size_t link_queue_bytes = 4 * 1024 * 1024;
inline constexpr size_t link_queue_count = 1024;
inline constexpr unsigned max_devices = 32;
inline constexpr unsigned max_tunnels = 12;
inline constexpr unsigned max_networks = 12;

// Check nesting while parsing so a tiny deeply nested message cannot exhaust the stack.
inline Json parse(string_view s, size_t limit = max_text) {
    if (s.empty() || s.size() > limit)
        return nullptr;
    try {
        auto j = Json::parse(
            s,
            [](int depth, Json::parse_event_t, Json&) {
                if (depth > 10)
                    throw std::length_error("message");
                return true;
            },
            false);
        if (j.is_object())
            return j;
    } catch (const std::exception&) {
    }
    return nullptr;
}

inline string str(const Json& j, string_view key) {
    auto it = j.find(key);
    return it != j.end() && it->is_string() ? it->get<string>() : string{};
}

inline int number(const Json& j, string_view key, int fallback = -1) {
    auto it = j.find(key);
    if (it != j.end() && it->is_number_integer() && *it >= -2147483647 && *it <= 2147483647)
        return it->get<int>();
    return fallback;
}

inline bool flag(const Json& j, string_view key) {
    auto it = j.find(key);
    return it != j.end() && it->is_boolean() && it->get<bool>();
}

inline bool alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

inline bool label(string_view s) {
    return !s.empty() && s.size() <= 32 && alnum(s.front()) && alnum(s.back()) && !s.starts_with("xn--") &&
           std::all_of(s.begin(), s.end(), [](char c) { return alnum(c) || c == '-'; });
}

inline bool website(string_view protocol) {
    return protocol == "https";
}

inline bool mapping_port(int n) {
    return n >= 30000 && n <= 30099;
}

inline int decimal(string_view s);

inline bool source_address(string_view input) {
    for (int i = 0; i < 4; ++i) {
        auto dot = input.find('.');
        if ((dot == string_view::npos) != (i == 3))
            return false;
        auto n = decimal(input.substr(0, dot));
        if (n < 0 || n > 255 || (i == 0 && (n == 0 || n >= 224)))
            return false;
        if (i < 3)
            input.remove_prefix(dot + 1);
    }
    return true;
}

inline bool username(string_view s) {
    return s.size() >= 2 && s.size() <= 32 && alnum(s.front()) &&
           std::all_of(s.begin(), s.end(),
                       [](char c) { return alnum(c) || c == '-' || c == '_' || c == '.'; });
}

inline bool display_name(string_view s) {
    return !s.empty() && s.size() <= 64 && s.front() != ' ' && s.back() != ' ' &&
           std::none_of(s.begin(), s.end(), [](unsigned char c) { return c < 32 || c == 127; }) &&
           s.find("\xe2\x80") == string_view::npos && s.find("\xe2\x81") == string_view::npos;
}

inline constexpr size_t assist_proof_size = 2 * (32 + 24);

inline bool assistance_code(string_view s) {
    return s.size() == 9 && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}

// JSON 解析器已验证 UTF-8。备注最多 32 个码点，空串表示清除。
inline bool device_note(string_view s) {
    if (s.size() > 128 || s.starts_with(' ') || s.ends_with(' '))
        return false;
    unsigned length = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 32 || c == 127 || ((c & 0xc0) != 0x80 && ++length > 32))
            return false;
        if (c == 0xc2 && i + 1 < s.size() && static_cast<unsigned char>(s[i + 1]) < 0xa0)
            return false;
        // 禁止换行与双向文本控制，保留普通标点。
        if (c == 0xe2 && i + 2 < s.size()) {
            const auto b = static_cast<unsigned char>(s[i + 2]);
            if ((s[i + 1] == '\x80' && b >= 0xa8 && b <= 0xae) ||
                (s[i + 1] == '\x81' && b >= 0xa6 && b <= 0xa9))
                return false;
        }
    }
    return true;
}

inline bool hex_id(string_view s, size_t len = sid_size) {
    return s.size() == len && std::all_of(s.begin(), s.end(), [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

inline int decimal(string_view s) {
    int result = 0;
    if (s.empty() || (s.size() > 1 && s[0] == '0'))
        return -1;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), result);
    return (r.ec == std::errc{} && r.ptr == s.data() + s.size() && result >= 0) ? result : -1;
}

inline bool port(int p) {
    return p > 0 && p <= 65535;
}

// Only a plain DNS name or canonical IPv4 plus a UDP port. In particular this is
// not a user-supplied ICE URL, TURN credential or arbitrary URI.
inline bool stun_endpoint(string_view value) {
    auto colon = value.find(':');
    if (colon == string_view::npos || !port(decimal(value.substr(colon + 1))))
        return false;
    auto host = value.substr(0, colon);
    if (host.empty() || host.size() > 253 || host.back() == '.')
        return false;
    if (source_address(host))
        return true;
    if (host.find('.') == string_view::npos)
        return false;
    for (;;) {
        auto dot = host.find('.');
        auto part = host.substr(0, dot);
        if (part.empty() || part.size() > 63 || !alnum(part.front()) || !alnum(part.back()) ||
            !std::all_of(part.begin(), part.end(), [](char c) { return alnum(c) || c == '-'; }))
            return false;
        if (dot == string_view::npos)
            return part.front() >= 'a' && part.front() <= 'z';
        host.remove_prefix(dot + 1);
    }
}

inline bool fake_ip(string_view address) {
    return (address.starts_with("198.18.") || address.starts_with("198.19.")) && source_address(address);
}

// Only a routable unicast address may be used as a server-supplied DNS hint.
// Explicitly configured test/LAN STUN endpoints do not use this hint.
inline bool public_stun_ip(string_view ip) {
    if (!source_address(ip) || fake_ip(ip))
        return false;
    auto second = ip.substr(ip.find('.') + 1);
    int b = decimal(second.substr(0, second.find('.')));
    return !(ip.starts_with("10.") || ip.starts_with("127.") || ip.starts_with("169.254.") ||
             ip.starts_with("192.168.") || ip.starts_with("192.0.0.") || ip.starts_with("192.0.2.") ||
             ip.starts_with("198.51.100.") || ip.starts_with("203.0.113.") ||
             (ip.starts_with("100.") && b >= 64 && b <= 127) ||
             (ip.starts_with("172.") && b >= 16 && b <= 31));
}

using IP = std::array<uint8_t, 4>;

inline IP network_address(int net, int n) {
    return {100, static_cast<uint8_t>(96 + (net / 256) % 16), static_cast<uint8_t>(net % 256),
            static_cast<uint8_t>(n)};
}

inline bool virtual_ip(const IP& ip) {
    return ip[0] == 100 && ip[1] >= 96 && ip[1] <= 111 && ip[3] >= 2 && ip[3] <= 254;
}

inline std::optional<IP> parse_ip(string_view s) {
    IP ip{};
    for (size_t i = 0; i < ip.size(); ++i) {
        const auto dot = s.find('.');
        if ((dot == string_view::npos) != (i == 3))
            return {};
        const int x = decimal(s.substr(0, dot));
        if (x < 0 || x > 255)
            return {};
        ip[i] = static_cast<uint8_t>(x);
        if (i < 3)
            s.remove_prefix(dot + 1);
    }
    if (!virtual_ip(ip))
        return {};
    return ip;
}

inline string format_ip(IP ip) {
    return std::to_string(ip[0]) + "." + std::to_string(ip[1]) + "." + std::to_string(ip[2]) + "." +
           std::to_string(ip[3]);
}

// Only unicast within the assigned /24. Check again at the adapter boundary.
inline bool packet(string_view bytes, const IP& local, bool outgoing, IP* other = nullptr) {
    if (bytes.size() < 20 || bytes.size() > mtu || !virtual_ip(local))
        return false;
    auto p = reinterpret_cast<const uint8_t*>(bytes.data());
    if (p[0] != 0x45 || (size_t(p[2]) << 8 | p[3]) != bytes.size() || p[8] == 0 ||
        (p[9] != 1 && p[9] != 6 && p[9] != 17))
        return false;
    IP src{}, dst{};
    std::copy_n(p + 12, 4, src.begin());
    std::copy_n(p + 16, 4, dst.begin());
    if ((outgoing ? src : dst) != local || src == dst ||
        !std::equal(src.begin(), src.begin() + 3, dst.begin()))
        return false;
    const auto peer = outgoing ? dst : src;
    if (!virtual_ip(peer))
        return false;
    if (other)
        *other = peer;
    return true;
}

inline bool input_event(const Json& j) {
    const auto type = str(j, "kind");
    if (type == "reset")
        return true;
    if (type == "key") {
        const auto key = number(j, "key");
        return key >= 8 && key <= 254 && j.contains("down") && j["down"].is_boolean();
    }
    if (type == "wheel") {
        int delta = number(j, "delta", 0);
        return delta && delta >= -2400 && delta <= 2400;
    }
    if (type != "move" && type != "button")
        return false;
    int x = number(j, "x"), y = number(j, "y");
    if (x < 0 || x > 65535 || y < 0 || y > 65535)
        return false;
    return type == "move" || (number(j, "button") >= 0 && number(j, "button") <= 2 && j.contains("down") &&
                              j["down"].is_boolean());
}
} // namespace nl

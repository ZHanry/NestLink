#pragma once
#include "ice.hpp"
#include <algorithm>

namespace nl::win::udp_compare {
using Bytes = std::span<const uint8_t>;

struct Endpoint {
    IP ip{};
    uint16_t port{};
    bool operator==(const Endpoint&) const = default;
};

using Mapping = std::optional<Endpoint>;

inline size_t word(Bytes data, size_t at) {
    return size_t{data[at]} << 8 | data[at + 1];
}

// Only the two mapped-address attributes are understood. Any other required one, including TURN peer
// data, refuses the reply. Plain MAPPED-ADDRESS is never used: middleboxes may rewrite it.
inline Mapping xor_mapped(Bytes reply) {
    if (reply.size() < 20 || reply.size() % 4 || word(reply, 0) != 0x0101 ||
        word(reply, 2) != reply.size() - 20)
        return {};
    std::optional<Bytes> plain, coded;
    for (size_t at = 20; at < reply.size();) {
        const size_t kind = word(reply, at), size = word(reply, at + 2), start = at + 4;
        at = start + ((size + 3) & ~size_t{3});
        if (at > reply.size())
            return {};
        if (kind >= 0x8000)
            continue; // Comprehension-optional.
        auto& seen = kind == 0x0020 ? coded : plain;
        if ((kind != 0x0001 && kind != 0x0020) || seen)
            return {};
        seen = reply.subspan(start, size);
    }
    if (!coded || coded->size() != 8 || (*coded)[1] != 1)
        return {};
    constexpr IP cookie{0x21, 0x12, 0xa4, 0x42};
    Endpoint result{{}, static_cast<uint16_t>(word(*coded, 2) ^ 0x2112)};
    for (size_t i = 0; i < cookie.size(); ++i)
        result.ip[i] = static_cast<uint8_t>((*coded)[4 + i] ^ cookie[i]);
#ifdef NL_DIRECT_LOOPBACK
    return result.port && format_ip(result.ip) == "127.0.0.1" ? Mapping(result) : Mapping();
#else
    return result.port && public_stun_ip(format_ip(result.ip)) ? Mapping(result) : Mapping();
#endif
}

} // namespace nl::win::udp_compare

namespace nl::win::paired_udp {
using udp_compare::Endpoint;
using udp_compare::Mapping;
using udp_compare::word;

struct Reply {
    udp_compare::Endpoint mapping, origin, other;
};

inline bool global(const udp_compare::Endpoint& e) {
#ifdef NL_DIRECT_LOOPBACK
    return e.port && (format_ip(e.ip) == "127.0.0.1" || format_ip(e.ip) == "127.0.0.2");
#else
    return e.port && public_stun_ip(format_ip(e.ip));
#endif
}

// Validate the entire STUN envelope before accessing attributes. The caller
// additionally checks the transaction, actual source, advertised source and
// expected source for each request. Never follow a redirect or contact OTHER-IP.
inline std::optional<Reply> decode(udp_compare::Bytes data) {
    if (data.size() < 20 || word(data, 4) != 0x2112 || word(data, 6) != 0xa442)
        return {};
    // xor_mapped validates the success type, aligned body length and
    // every attribute (including trailing optional data) before this pass.
    auto mapping = udp_compare::xor_mapped(data);
    if (!mapping)
        return {};
    Reply out{*mapping};
    for (size_t i = 20; i < data.size();) {
        auto k = word(data, i), len = word(data, i + 2);
        const auto p = i + 4;
        i = p + ((len + 3) & ~size_t{3});
        if (k != 0x802b && k != 0x802c)
            continue;
        auto& e = k == 0x802b ? out.origin : out.other;
        if (e.port || len != 8 || data[p] != 0 || data[p + 1] != 1)
            return {};
        e.port = uint16_t(word(data, p + 2));
        std::copy_n(data.data() + p + 4, 4, e.ip.begin());
        if (!global(e))
            return {};
    }
    return out;
}

} // namespace nl::win::paired_udp

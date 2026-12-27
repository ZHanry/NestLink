#pragma once
#include "secure.hpp"
#include <algorithm>
#include <array>
#include <optional>
#include <vector>

namespace nl::win::paired_udp::proof {
// One state machine per authorized path. The caller checks the source IP,
// authenticates the whole record, and enforces the receiving slot first.
enum class Side : char { narrow = 'N', wide = 'W' };
enum class Kind : char { ask = 'A', echo = 'E', receipt = 'R' };

struct Probe {
    Side from{};
    Kind kind{};
    std::uint8_t slot = 0, sequence = 0;
    std::string token;
};

inline constexpr std::uint8_t kMaxPaths = 8, kMaxScheduled = 6;

inline std::string encode(const Probe& p) { // always 36 bytes, so a reply never exceeds its request
    return std::string{char(p.from), char(p.kind), char('0' + p.slot), char('0' + p.sequence)} + p.token;
}

inline std::optional<Probe> decode(std::string_view s) {
    if (s.size() != 36 || (s[0] != 'N' && s[0] != 'W') || (s[1] != 'A' && s[1] != 'E' && s[1] != 'R') ||
        s[2] < '0' || s[2] >= '0' + kMaxPaths || s[3] < '0' || s[3] >= '0' + kMaxScheduled ||
        !hex_id(s.substr(4), 32))
        return std::nullopt;
    return Probe{Side(s[0]), Kind(s[1]), std::uint8_t(s[2] - '0'), std::uint8_t(s[3] - '0'),
                 std::string(s.substr(4))};
}

class PathProof {
public:
    // peer_ports: the peer's signaled ports by slot (on the wide side, one port repeated).
    PathProof(Side self, std::uint8_t slot, std::vector<std::uint16_t> peer_ports)
        : self_(self)
        , slot_(slot)
        , ports_(std::move(peer_ports)) {
        if (ports_.size() > kMaxPaths || slot_ >= ports_.size() || ports_[slot_] == 0)
            throw std::invalid_argument("PathProof: bad slot or ports");
        target_ = ports_[slot_];
    }

    // emit(const Probe&, std::uint16_t port): the caller seals it and sends it to the approved IP.
    template <class Emit> void tick(Emit&& emit) {
        if (scheduled_ == kMaxScheduled)
            return;
        const std::uint8_t n = scheduled_++;
        if (proven_)
            return send_receipt(emit); // repeats a receipt that may have been lost
        asked_[n] = {utf8(random_name()), target_};
        if (!emit(Probe{self_, Kind::ask, slot_, n, asked_[n].token}, target_))
            asked_[n] = {};
    }

    // Call only after Cipher::open, decode, the local-slot check and the exact exit-IP check.
    template <class Emit> bool receive(const Probe& p, std::uint16_t port, Emit&& emit) {
        const bool sibling =
            port != ports_[slot_] && std::find(ports_.begin(), ports_.end(), port) != ports_.end();
        if (port == 0 || sibling || p.from == self_ || p.slot != slot_ || p.sequence >= kMaxScheduled ||
            !hex_id(p.token, 32))
            return false;
        if (port != ports_[slot_] && variant_ && port != variant_)
            return false;
        Mark &asked = asked_[p.sequence], &echoed = echoed_[p.sequence];
        if (p.kind == Kind::ask) {
            if (!echoed.token.empty())
                return false; // one echo per question, ever
            echoed = {p.token, port};
            if (port != ports_[slot_])
                variant_ = port;
            if (!proven_ && (!variant_ || port == variant_))
                target_ = port; // a learned port is a candidate, not a proof
            if (!emit(Probe{self_, Kind::echo, slot_, p.sequence, p.token}, port))
                echoed = {};
        } else if (p.kind == Kind::echo) {
            if (proven_ || asked.token != p.token)
                return false;
            if (asked.port != port) {
                if (port != ports_[slot_])
                    variant_ = port;
                target_ = port;
                return true;
            } // moved: ask again there
            proven_ = p.sequence;
            send_receipt(emit);
        } else {
            if (p.kind != Kind::receipt || echoed.token != p.token || echoed.port != port)
                return false;
            if (!ready_port())
                confirmed_ = port;
        }
        return true;
    }

    std::uint16_t verified_echo() const { return proven_ ? asked_[*proven_].port : 0; }

    // Set only if our own challenge came back from this port AND the peer's receipt came from it too.
    std::optional<std::uint16_t> ready_port() const {
        if (proven_ && asked_[*proven_].port == confirmed_)
            return confirmed_;
        return std::nullopt;
    }

private:
    struct Mark {
        std::string token;
        std::uint16_t port = 0;
    };

    template <class Emit> void send_receipt(Emit& emit) {
        emit(Probe{self_, Kind::receipt, slot_, *proven_, asked_[*proven_].token}, asked_[*proven_].port);
    }

    Side self_;
    std::uint8_t slot_, scheduled_ = 0;
    std::vector<std::uint16_t> ports_;
    std::uint16_t target_ = 0, confirmed_ = 0, variant_ = 0;
    std::array<Mark, kMaxScheduled> asked_, echoed_;
    std::optional<std::uint8_t> proven_;
};
} // namespace nl::win::paired_udp::proof

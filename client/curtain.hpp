#pragma once
#include "console.hpp"
#include <chrono>
#include <optional>
#include <utility>

namespace nl::win {

struct CurtainPort {
    virtual ~CurtainPort() = default;
    virtual LoginSurface surface() = 0;
    virtual string nonce() = 0;
    virtual bool idle() = 0;
    virtual unsigned press() = 0;
    virtual bool lift() = 0;
};

// UI thread only. One offer allows at most one Space pair. Scope 0 means
// "not eligible"; any other value identifies one publication of rights.
class CurtainGate {
    CurtainPort& port;
    LoginSurface bound;
    uint64_t scope{};
    string offer;
    Clock::time_point expires{}, quiet{};
    unsigned presses{}, automatic{limit}, manual{};
    bool owed{};

    void lift() {
        // If only the down event was inserted, a release must still target
        // the same verified clock. Never release into an unrelated app.
        if (owed && (port.surface() != bound || port.lift()))
            owed = false;
    }

    std::optional<string> withdraw() {
        if (offer.empty())
            return std::nullopt;
        offer.clear();
        return string{};
    }

public:
    static constexpr std::chrono::seconds lifetime{30}, settle{2};
    static constexpr unsigned limit = 3; // Per appearance and grant.

    explicit CurtainGate(CurtainPort& target)
        : port(target) {}

    // A grant refresh or a temporary route loss must not keep waking an
    // unattended machine. Only a real unlock or a new call resets this.
    void reset() { automatic = limit; }

    void arrived() { automatic = 0; }

    // Keep a single-use fallback only for a clock that returns after
    // sign-in or remains visible after the automatic attempts.
    bool automatic_pending() const { return automatic != 0; }

    bool advance(uint64_t current, Clock::time_point now) {
        if (!automatic || offer.empty() || !current || current != scope || now >= expires)
            return false;
        const auto ticket = offer;
        const auto before = presses;
        use(ticket, current, now);
        if (presses > before)
            --automatic;
        return true;
    }

    std::optional<string> tick(uint64_t current, Clock::time_point now) {
        lift();
        if (!current || current != scope) {
            presses = manual = 0;
            if (!current)
                return withdraw();
        }
        const auto seen = port.surface();
        if (!seen.valid() || seen.kind != "curtain") {
            presses = manual = 0;
            return withdraw();
        }
        if (!offer.empty() && seen == bound && current == scope && now < expires)
            return std::nullopt;
        if (owed || now < quiet || manual >= limit)
            return withdraw();
        bound = seen;
        scope = current;
        expires = now + lifetime;
        offer = port.nonce();
        return offer;
    }

    // True: the pair was inserted. It does not mean the curtain opened.
    bool use(string_view reply, uint64_t current, Clock::time_point now) {
        // A late duplicate must not spend the current offer.
        if (offer.empty() || reply != offer)
            return false;
        offer.clear(); // Spent before anything below can fail.
        if (!current || current != scope || now >= expires || owed)
            return false;
        quiet = now + settle;
        if (!port.idle() || port.surface() != bound)
            return false;
        if (!automatic)
            ++manual;
        ++presses;
        const auto sent = port.press();
        owed = sent == 1;
        lift();
        return sent == 2;
    }
};

// The user's existing desktop process owns these operations. There is no
// network-supplied key code, mouse position, text or image in this API.
class CurtainDesk final : public CurtainPort {
public:
    LoginSurface surface() override { return curtain_identity(); }

    string nonce() override { return utf8(random_name()); }

    bool idle() override;
    unsigned press() override;
    bool lift() override;
};
} // namespace nl::win

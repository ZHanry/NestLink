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
    unsigned presses{};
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
    static constexpr unsigned limit = 3; // Per appearance of the curtain.

    explicit CurtainGate(CurtainPort& target)
        : port(target) {}

    // A value must be sent to the viewer; an empty one withdraws the button.
    std::optional<string> tick(uint64_t current, Clock::time_point now) {
        if (!current || current != scope) {
            owed = false;
            presses = 0;
            if (!current)
                return withdraw();
        }
        lift();
        const auto seen = port.surface();
        if (!seen.valid() || seen.kind != "curtain") {
            presses = 0;
            return withdraw();
        }
        if (!offer.empty() && seen == bound && current == scope && now < expires)
            return std::nullopt;
        if (owed || now < quiet || presses >= limit)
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

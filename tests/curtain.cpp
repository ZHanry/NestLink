#include "curtain.hpp"
#include <functional>
#include <iostream>

namespace nl::win {
struct FakeCurtain final : CurtainPort {
    LoginSurface now{"curtain", 41};
    unsigned accepts = 2, serial{}, presses{}, lifts{};
    bool clean = true, liftable = true, down{};
    std::function<void()> on_release;

    LoginSurface surface() override { return now; }

    string nonce() override { return "offer-" + std::to_string(++serial); }

    bool idle() override {
        if (on_release)
            on_release();
        return clean;
    }

    unsigned press() override {
        ++presses;
        down = accepts == 1;
        return accepts;
    }

    bool lift() override {
        ++lifts;
        if (liftable)
            down = false;
        return liftable;
    }
};

void curtain_tests() {
    using namespace std::chrono_literals;
    Clock::time_point t{};
    t += 1h;
    { // One budget across grants, temporary outages and clock restarts.
        FakeCurtain os;
        CurtainGate gate(os);
        check(!gate.tick(0, t) && !gate.advance(0, t), "no eligibility");
        for (unsigned i = 0; i < CurtainGate::limit; ++i) {
            auto now = t + i * 4s;
            check(gate.tick(i + 1, now).has_value() && gate.advance(i + 1, now), "no automatic lift");
            check(!gate.advance(i + 1, now) && !gate.tick(i + 1, now + 1s), "repeated lift");
            gate.tick(0, now + 1s);
        }
        auto fallback = gate.tick(44, t + 20s);
        check(fallback && !gate.advance(44, t + 20s) && os.presses == 3, "unattended loop");
        check(gate.use(*fallback, 44, t + 20s), "manual retry after exhaustion");
        gate.tick(0, t + 21s);
        gate.reset();
        check(gate.tick(45, t + 23s) && gate.advance(45, t + 23s), "fresh lock");
        gate.arrived();
        check(gate.tick(46, t + 1h) && !gate.advance(46, t + 1h), "clock came back while idle");
    }
    { // One gesture, one press, no replay.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        check(gate.tick(7, t) == "offer-1" && !gate.tick(7, t + 1s), "one offer");
        check(gate.use("offer-1", 7, t) && os.presses == 1 && !os.down, "press");
        check(!gate.use("offer-1", 7, t) && os.presses == 1, "replay");
        check(!gate.tick(7, t + 1s), "settle");
        check(gate.tick(7, t + 2s) == "offer-2", "new offer");
        check(!gate.use("offer-1", 7, t + 2s) && !gate.use("", 7, t + 2s), "stale text");
        check(gate.use("offer-2", 7, t + 2s) && os.presses == 2, "stale text spent the offer");
    }
    { // Nothing is offered without eligibility or the exact curtain.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        check(!gate.tick(0, t), "ineligible");
        for (LoginSurface other : {LoginSurface{"logon", 41}, LoginSurface{"other"},
                                   LoginSurface{"foreground"}, LoginSurface{"curtain", 0}}) {
            os.now = other;
            check(!gate.tick(7, t), "wrong surface");
        }
        os.now = {"curtain", 41};
        check(gate.tick(7, t).has_value(), "offer");
        os.now = {"logon", 9};
        check(gate.tick(7, t) == "" && !gate.tick(7, t), "withdraw once");
        check(!gate.use("offer-1", 7, t) && !os.presses, "withdrawn");
    }
    { // Expiry, renewal, another session and lost permission.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        gate.tick(7, t);
        check(!gate.use("offer-1", 7, t + 30s), "expired");
        check(gate.tick(7, t + 30s) == "offer-2" && gate.tick(7, t + 60s) == "offer-3", "renew");
        check(!gate.use("offer-2", 7, t + 60s), "renewed");
        check(!gate.use("offer-3", 8, t + 60s), "other session");
        check(gate.tick(8, t + 60s) == "offer-4" && !gate.use("offer-4", 0, t + 60s), "revoked");
        check(gate.tick(8, t + 60s) == "offer-5" && gate.tick(9, t + 60s) == "offer-6", "new rights");
        check(!os.presses, "stale press");
    }
    { // The surface changes between the click and the input.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        gate.tick(7, t);
        os.on_release = [&] { os.now.pid = 42; };
        check(!gate.use("offer-1", 7, t) && !os.presses, "surface race");
    }
    { // Never turn a held modifier into a shortcut or release it on behalf of its owner.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        os.clean = false;
        for (unsigned i = 0; i < CurtainGate::limit + 2; ++i, t += CurtainGate::settle) {
            const auto ticket = gate.tick(7, t).value();
            check(!gate.use(ticket, 7, t) && !gate.use(ticket, 7, t), "held key");
            check(!gate.tick(7, t + 1s), "held key cooldown");
        }
        check(!os.presses && !os.lifts, "modified the held key");
        os.clean = true;
        check(gate.use(gate.tick(7, t).value(), 7, t) && os.presses == 1, "retry after held key");
    }
    { // Another window of the same process cannot use a previous ticket.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        os.now.window = reinterpret_cast<HWND>(INT_PTR{1});
        gate.tick(7, t);
        os.on_release = [&] { os.now.window = reinterpret_cast<HWND>(INT_PTR{2}); };
        check(!gate.use("offer-1", 7, t) && !os.presses, "window race");
    }
    { // Refused input stays bounded. New rights start again.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        os.accepts = 0;
        for (unsigned i = 0; i < CurtainGate::limit; ++i, t += 3s)
            check(!gate.use(gate.tick(7, t).value(), 7, t) && !os.down, "refused");
        check(!gate.tick(7, t) && os.presses == CurtainGate::limit, "refused limit");
        check(gate.tick(8, t).has_value(), "new rights");
    }
    { // The release for a partial write still targets the same authorized window.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        gate.tick(7, t);
        os.accepts = 1;
        os.liftable = false;
        check(!gate.use("offer-1", 7, t) && os.down, "half");
        check(!gate.tick(7, t + 5s), "no offer while a key is owed");
        os.liftable = true;
        check(gate.tick(7, t + 6s) == "offer-2" && !os.down, "lift");
        os.liftable = false;
        check(!gate.use("offer-2", 7, t + 6s) && os.down, "another partial pair");
        os.liftable = true;
        os.now = {"logon", 22};
        gate.tick(7, t + 9s);
        check(os.down, "release leaked to another desktop");
    }
    { // Bounded attempts until the curtain really leaves.
        FakeCurtain os;
        CurtainGate gate(os);
        gate.arrived();
        for (unsigned i = 0; i < CurtainGate::limit; ++i, t += 3s)
            check(gate.use(gate.tick(7, t).value(), 7, t), "attempt");
        check(!gate.tick(7, t + 100s) && os.presses == CurtainGate::limit, "limit");
        os.now = {"logon", 9};
        gate.tick(7, t);
        os.now = {"curtain", 41};
        check(gate.tick(7, t).has_value(), "limit resets");
    }
}
} // namespace nl::win

int main() {
    try {
        nl::win::curtain_tests();
        std::cout << "curtain ok\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}

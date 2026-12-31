#include "relays.hpp"
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace nl;
using namespace std::chrono_literals;

static void check(bool ok, const char* what) {
    if (!ok)
        throw std::runtime_error(what);
}

static string tag(size_t n) {
    auto s = std::to_string(n);
    return string(16 - s.size(), '0') + s;
}

int main() {
    try {
        const auto t = Relays::Clock::now();
        const string call(16, 'a'), edge(16, 'b'), a(16, '1'), b(16, '2'), c(16, '3');
        std::vector<string> stopped;
        Relays r;
        // The server calls back in the same way while it closes the sockets.
        r.stopped = [&](const string& id) {
            stopped.push_back(id);
            r.drop(id);
        };

        auto first = r.issue(call, tag(1), b, a, false, t);
        auto second = r.issue(call, tag(1), a, b, false, t);
        check(hex_id(first, 32) && hex_id(second, 32) && first != second, "distinct tickets");
        check(r.issue(call, tag(1), a, b, false, t).empty(), "duplicate request");
        check(r.issue(call, tag(1), c, a, false, t).empty(), "third device");
        auto x = r.redeem(second, t), y = r.redeem(first, t);
        check(x && y && x->id == y->id && x->side != y->side && !x->mesh, "either side first");
        check(!r.redeem(first, t) && !r.redeem(second, t), "single use");
        check(r.issue(call, tag(1), a, b, false, t).empty(), "one socket per side");
        r.expire(t + 1h);
        check(stopped.empty(), "an active pair has no deadline");

        auto lone = r.issue(call, tag(2), a, b, false, t);
        check(r.redeem(lone, t + Relays::wait - 1ms).has_value(), "valid until the deadline");
        r.expire(t + Relays::wait);
        check(stopped.size() == 1 && stopped[0] == call + tag(2), "lone socket expires");
        auto late = r.issue(call, tag(3), a, b, false, t);
        check(!r.redeem(late, t + Relays::wait), "expired ticket without a sweep");

        r.issue(edge, tag(1), a, b, true, t);
        auto joined = r.issue(edge, tag(1), b, a, true, t + 9s);
        r.expire(t + 18s);
        auto seat = r.redeem(joined, t + 18s);
        check(seat && seat->mesh, "second request restarts the wait");

        stopped.clear();
        auto pending = r.issue(call, tag(4), a, b, false, t + 18s);
        r.stop(call);
        check(stopped == std::vector<string>{call + tag(1), call + tag(4)}, "stops active and pending");
        check(!r.redeem(pending, t + 18s), "stopped ticket");
        r.stop(edge);
        check(stopped.size() == 3, "other sessions stop separately");

        for (size_t i = 0; i < Relays::max_device; ++i)
            check(!r.issue(call, tag(i), a, b, false, t).empty(), "within the device limit");
        check(r.issue(call, tag(999), a, b, false, t).empty(), "device limit");
        check(!r.issue(call, tag(999), b, a, false, t).empty(), "limit is charged to the opener");
        for (size_t i = 0; i < Relays::max_total; ++i)
            r.issue(edge, tag(i), tag(i), a, true, t);
        check(r.issue(edge, tag(5000), tag(5000), a, true, t).empty(), "total limit");
        std::cout << "PASS: relay tickets\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}

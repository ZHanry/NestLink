#include "video.hpp"
#include <iostream>
using namespace nl;
using namespace nl::win;

namespace {
struct SimulatedPath {
    struct Frame {
        Clock::time_point sent, acked;
        size_t bytes;
    };
    FramePacing p;
    LinkHealth health;
    std::deque<Frame> flying;
    Clock::time_point now = Clock::now(), free = now, due = now, paced = now;
    int rtt = 30, handling = 15;
    unsigned capacity = 100000000;
    size_t frame{};
    bool slow_viewer{}, poor{};
    int delivered{}, flips{};
    Clock::duration worst{};

    explicit SimulatedPath(int mbps, int network = 30)
        : rtt(network) {
        tier(mbps);
        p.start(rtt, now);
    }

    void tier(int mbps) {
        p.mbps = mbps;
        frame = size_t(mbps) * 1000000 / 8 / 60;
    }

    void run(Clock::duration length, bool motion = true) {
        const int edge = p.edge();
        const unsigned quality = p.quality();
        delivered = flips = 0;
        worst = {};
        for (const auto end = now + length; now < end; now += 1ms) {
            bool trouble = p.baseline >= 400;
            while (!flying.empty() && flying.front().acked <= now) {
                const auto f = flying.front();
                flying.pop_front();
                p.observe(rtt, f.sent, f.acked, f.bytes, slow_viewer);
                ++delivered;
                worst = std::max(worst, f.acked - f.sent);
            }
            if (flying.empty())
                p.drained(now);
            else {
                const auto& f = flying.front();
                trouble = trouble || (!slow_viewer && p.stalled(f.sent, now));
                if (p.overdue(f.sent, f.bytes, now))
                    p.slow(now, !slow_viewer);
            }
            size_t bytes{};
            for (const auto& f : flying)
                bytes += f.bytes;
            const bool ready = now >= paced && (now >= due || (p.limited() && flying.empty()));
            const bool room =
                flying.empty() || (flying.size() < p.window() && bytes < p.byte_window());
            if (motion && ready && room) {
                free = std::max(free, now) +
                       std::chrono::microseconds(uint64_t(frame) * 8000000 / capacity);
                flying.push_back({now, free + std::chrono::milliseconds(rtt + handling), frame});
                trouble = trouble || p.starved(frame);
                paced = now + p.interval();
                due = std::max(paced, p.charge(frame, now));
            }
            const bool next = health.note(trouble, now);
            flips += next != poor;
            poor = next;
            check(flying.size() <= max_video_window, "unbounded frames in flight");
            check(p.edge() == edge && p.quality() == quality, "the network changed the picture");
        }
    }
};

void healthy() {
    for (int mbps : video_bitrates) {
        SimulatedPath link(mbps);
        link.run(5s);
        check(link.delivered >= 270 && !link.poor && !link.flips, "healthy link");
    }
    SimulatedPath wan(14, 200); // a cautious start is not a weak network
    wan.run(5s);
    check(!wan.poor && !wan.flips && wan.delivered >= 100, "long healthy path");
}

void slow_links() {
    for (unsigned capacity : {400000u, 1000000u, 2000000u, 3000000u, 6000000u}) {
        SimulatedPath link(14);
        link.capacity = capacity;
        link.run(3s);
        check(link.poor, "red on a slow link");
        link.run(10s);
        const auto wire = std::chrono::microseconds(uint64_t(link.frame) * 8000000 / capacity);
        check(link.delivered >= 0.6 * 10e6 / double(wire.count()), "the link was left idle");
        check(link.worst <= 2 * wire + 95ms, "a queue instead of a lower frame rate");
        check(link.poor && !link.flips, "flickering signal");
        link.capacity = 100000000;
        link.run(6s);
        check(!link.poor && !link.p.limited(), "recovery");
        link.run(2s);
        check(link.delivered >= 110, "full frame rate after recovery");
    }
}

void interruptions() {
    SimulatedPath link(14);
    link.run(2s);
    link.free = link.now + 2s;
    link.run(2s);
    check(link.poor, "red during an outage");
    link.run(6s);
    check(!link.poor && !link.p.limited(), "green after an outage");

    SimulatedPath lossy(14);
    int flips{};
    for (int i = 0; i < 10; ++i) {
        lossy.run(800ms);
        flips += lossy.flips;
        lossy.free = std::max(lossy.free, lossy.now) + 150ms;
    }
    check(!flips && !lossy.p.limited(), "isolated retransmissions");
}

void viewer_not_network() {
    SimulatedPath link(14);
    link.capacity = 3000000; // the decoder's pace, not the path's
    link.slow_viewer = true;
    link.run(6s);
    check(!link.poor && link.p.limited(), "a slow decoder is not a weak network");
}

void switching() {
    SimulatedPath link(30);
    link.capacity = 9000000;
    link.run(3s);
    check(link.poor, "9 Mbps can't carry the 30M tier");
    link.tier(8);
    link.run(4s);
    check(!link.poor, "the smaller tier fits");
    link.run(3s);
    check(link.delivered >= 150 && !link.flips, "smooth smaller tier");
    link.tier(30);
    link.run(3s);
    check(link.poor, "red again after switching back");
}

void idle_and_relay() {
    SimulatedPath link(14);
    link.capacity = 3000000;
    link.run(3s);
    link.run(3s, false);
    check(!link.poor && link.p.limited(), "idle clears the signal but keeps the estimate");
    link.run(2s);
    check(link.poor, "motion on the same slow link");

    SimulatedPath path(14, 10);
    path.run(2s);
    path.p.codec_limit = 1920;
    path.flying.clear();
    path.free = path.now;
    path.rtt = 220;
    path.p.reroute(220, path.now);
    path.run(5s);
    check(!path.poor && path.p.baseline == 220 && path.p.edge() == 1920, "healthy relay");
    path.capacity = 2000000;
    path.run(5s);
    check(path.poor, "the relay reports the same weak signal");
}

void hold() {
    const auto t = Clock::now();
    LinkHealth h;
    check(!h.note(true, t) && !h.note(false, t + 300ms), "one spike");
    check(h.note(true, t + 500ms) && h.note(false, t + 2400ms) && !h.note(false, t + 2500ms),
          "hysteresis");
    SignalHold s;
    check(s.update(true, t) && s.update(false, t + 1499ms) && !s.update(false, t + 1500ms), "hold");
}
} // namespace

int main() {
    try {
        healthy();
        slow_links();
        interruptions();
        viewer_not_network();
        switching();
        idle_and_relay();
        hold();
        std::cout << "PASS pacing" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "FAIL " << e.what() << std::endl;
        return 1;
    }
}

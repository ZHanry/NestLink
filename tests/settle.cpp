#include "video.hpp"
#include <iostream>
using namespace nl;
using namespace nl::win;

namespace {
constexpr unsigned budget = 30000000;

Picture page(BYTE light) {
    Picture p;
    p.width = 256;
    p.height = 160;
    p.nv12.resize(size_t(p.width) * p.height * 3 / 2, light);
    return p;
}

void settled() {
    Settle s;
    const auto t = Clock::now();
    s.refill(budget, t);
    check(!s.ready(t, false), "nothing to refine yet");
    s.changed(page(70), false, false, t);
    check(!s.ready(t + 119ms, false), "started before quiet");
    check(!s.ready(t + 120ms, true) && s.ready(t + 520ms, true), "input deferral");
    for (int i = 0; i < 16; ++i) {
        auto now = t + 120ms + i * 25ms;
        check(s.ready(now, false), "do not stop at a tiny delta");
        s.refined(500, false, now);
    }
    check(!s.ready(t + 600ms, false) && !s.sharpen(t + 600ms, true) && s.sharpen(t + 600ms, false),
          "one sharp update after motion");
    s.refined(950000, true, t + 600ms);
    s.refill(budget, t + 1h);
    check(!s.sharpen(t + 1h, false), "no repeated refresh");
    s.changed(page(140), true, true, t + 1h);
    check(!s.sharpen(t + 2h, false), "already detailed key");
}

void fade() {
    Settle s;
    auto t = Clock::now();
    s.refill(budget, t);
    s.changed(page(40), true, true, t);
    for (int i = 0; i < 16; ++i)
        s.refined(500, false, t);
    for (int v = 44; v <= 200; v += 4) {
        t += 16667us;
        s.changed(page(BYTE(v)), false, false, t);
    }
    s.refill(budget, t + 1s);
    check(s.sharpen(t + 1s, false), "fade must re-arm refinement");
}

void traffic() {
    // Worst case: large changes and an encoder that never converges.
    Settle s;
    auto t = Clock::now();
    uint64_t extra{};
    for (int tick = 0; tick < 3600; ++tick, t += 16667us) {
        s.refill(budget, t);
        if (tick % 30 == 0)
            s.changed(page(tick % 60 ? 160 : 32), false, false, t);
        else if (s.ready(t, false)) {
            extra += 250000;
            s.refined(250000, false, t);
        }
    }
    check(extra <= budget / 16 + uint64_t(budget / 32) * 60 + 250000, "unbounded refinement");

    // The reported case: a caret at 4 FPS.
    Settle caret;
    auto text = page(190);
    caret.changed(text, true, true, t);
    for (int i = 0; i < 16; ++i)
        caret.refined(500, false, t);
    int changes{}, passes{};
    for (int tick = 0; tick < 3600; ++tick, t += 16667us) {
        caret.refill(budget, t);
        if (tick % 15 == 0) {
            ++changes;
            for (unsigned y = 0; y < 22; ++y)
                std::fill_n(text.nv12.data() + y * text.width + 1, 2, changes % 2 ? 16 : 190);
            caret.changed(text, false, false, t);
        } else if (caret.ready(t, false)) {
            ++passes;
            caret.refined(500, false, t);
        }
    }
    check(passes == 0 && changes == 240 && !caret.sharpen(t, false), "caret refinement");
    caret.changed(page(90), false, false, t);
    check(caret.sharpen(t + 1s, false), "real movement rearms refinement");
}

void motion() {
    FramePacing p;
    const auto begin = Clock::now();
    p.mbps = 30;
    p.start(15, begin);
    check(p.roomy() && p.detailed_key(), "good link");
    uint64_t bytes{};
    int frames{};
    for (auto t = begin; t < begin + 10s; ++frames) {
        bytes += 125000; // twice the 60 FPS share
        t = std::max<Clock::time_point>(t + p.interval(), p.charge(125000, t));
    }
    check(bytes * 8 <= uint64_t(budget) * 102 / 10, "motion exceeded its tier");
    check(frames >= 290, "frame rate collapsed");
    p.slow(begin + 10s);
    check(!p.roomy() && !p.detailed_key(), "congestion must lift the ceiling");
}

// Mirrors the send decision in Host::stream with a virtual clock.
struct Idle {
    FramePacing p;
    Settle s;
    int probes{}, keys{};
    Clock::duration key_after{};

    void run(bool caret, bool probing, int ack, bool twice = false) {
        auto t = Clock::now();
        p.mbps = 30;
        p.start(15, t);
        p.slow(t);
        if (twice) {
            t += 2s;
            p.slow(t);
        }
        for (int i = 0; i < 70; ++i, t += 33ms) {
            s.refill(p.budget(), t);
            s.changed(page(i % 2 ? 140 : 60), false, false, t);
            p.observe(15, 40, t);
        }
        const auto stop = t;
        auto sent = t, blink = t;
        Clock::time_point due{};
        bool waiting{}, key{};
        for (; t < stop + 20s; t += 16667us) {
            if (waiting) {
                if (t < due)
                    continue;
                waiting = false;
                if (!key)
                    p.observe(15, ack, t);
            }
            s.refill(p.budget(), t);
            const bool blinked = caret && t < stop + 3s && t >= blink;
            const bool captured = blinked || t - sent >= 4s;
            const bool sharpen = !captured && p.detailed_key() && s.sharpen(t, false);
            const bool pass = sharpen || (!captured && p.roomy() && s.ready(t, false));
            const bool probe = probing && !captured && !pass && p.needs_probe(true, t) && s.probe(t, false);
            if (!captured && !pass && !probe)
                continue;
            if (blinked)
                blink = t + 250ms;
            if (captured)
                s.changed(page(140), false, false, t);
            else if (probe) {
                s.probed(406, t);
                ++probes;
            } else
                s.refined(sharpen ? 1000000 : 500, sharpen, t);
            if (sharpen && !keys++)
                key_after = t - stop;
            if (!probe)
                sent = t;
            key = sharpen;
            waiting = true;
            due = t + (sharpen ? 250ms : std::chrono::milliseconds(ack));
        }
    }
};

void recovery() {
    for (bool caret : {false, true}) {
        Idle before, after;
        before.run(caret, false, 40);
        check(before.keys == 0, "control must reproduce the stall");
        after.run(caret, true, 40);
        check(after.keys == 1 && after.key_after < 6s && after.probes <= 20, "idle recovery");
    }
    Idle twice;
    twice.run(false, true, 40, true);
    check(twice.keys == 1 && twice.key_after < 18s && twice.probes <= 40, "two rate drops");
    Idle busy;
    busy.run(false, true, 200);
    check(busy.keys == 0 && busy.probes <= 8 && busy.p.budget() <= 15000000,
          "probes must respect congestion");

    FramePacing p;
    const auto t = Clock::now();
    p.mbps = 30;
    p.start(15, t);
    check(!p.needs_probe(true, t), "healthy link");
    p.slow(t);
    check(!p.needs_probe(true, t + 1s) && p.needs_probe(true, t + 2s), "back-off pause");
    p.mbps = 14;
    check(!p.needs_probe(true, t + 2s), "other tiers");
    p.mbps = 30;
    p.bitrate = 5000000;
    check(!p.needs_probe(true, t + 2s), "resolution floor");
}

void large_desktop() {
    Settle s;
    const auto t = Clock::now();
    s.refill(budget, t);
    Picture p;
    p.width = 3840;
    p.height = 2160;
    p.nv12.resize(size_t(p.width) * p.height * 3 / 2, 160);
    check(predictive_detail(p.width, p.height) && !predictive_detail(2560, 1440) &&
              !predictive_detail(3440, 1440),
          "refinement mode");
    s.changed(p, true, true, t);
    check(!s.sharpen(t + 119ms, false) && !s.sharpen(t + 120ms, true) && s.sharpen(t + 120ms, false),
          "first 4K prediction");
    s.refined(300000, true, t + 120ms);
    check(!s.sharpen(t + 4s, false), "one boost only");
    std::fill(p.nv12.begin(), p.nv12.end(), 80);
    s.changed(p, false, false, t + 500ms);
    check(!s.sharpen(t + 3s, false) && s.sharpen(t + 3120ms, false), "4K detail cooldown");
}

void geometry() {
    auto is = [](SIZE s, LONG w, LONG h) { return s.cx == w && s.cy == h; };
    check(is(present_size(2560, 1440, 2560, 1440), 2560, 1440), "exact");
    check(is(present_size(2560, 1440, 2800, 1600), 2560, 1440), "snap to 1:1");
    check(is(present_size(2560, 1440, 3840, 2160), 3840, 2160), "enlarge");
    const auto fitted = present_size(2560, 1440, 1912, 1010);
    check(fitted.cx <= 1912 && fitted.cy == 1010, "fit");
}
} // namespace

int main() {
    try {
        settled();
        fade();
        traffic();
        motion();
        geometry();
        large_desktop();
        recovery();
        std::cout << "PASS settle" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "FAIL " << e.what() << std::endl;
        return 1;
    }
}

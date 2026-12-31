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
    check(p.detailed_key(), "good link");
    uint64_t bytes{};
    int frames{};
    for (auto t = begin; t < begin + 10s; ++frames) {
        bytes += 125000; // twice the 60 FPS share
        t = std::max<Clock::time_point>(t + p.interval(), p.charge(125000, t));
    }
    check(bytes * 8 <= uint64_t(budget) * 102 / 10, "motion exceeded its tier");
    check(frames >= 290, "frame rate collapsed");
    p.slow(begin + 10s, true);
    check(p.limited() && p.detailed_key(), "one hiccup keeps the bonus");
    p.slow(begin + 11s, true);
    check(!p.detailed_key() && p.quality() == budget && p.edge() == 3840, "tier unchanged");
}

void recovery() {
    for (int mbps : video_bitrates) {
        FramePacing p;
        const auto t = Clock::now();
        p.mbps = mbps;
        p.start(15, t);
        p.slow(t, true);
        p.slow(t + 1s, true);
        Settle s;
        s.refill(p.quality(), t);
        s.changed(page(60), false, false, t);
        int passes{};
        for (auto now = t; now < t + 5s; now += 100ms) {
            s.refill(p.quality(), now);
            if (s.ready(now, false)) {
                s.refined(p.quality() / 8 / 60, false, now);
                ++passes;
            }
        }
        check(passes == 16, "every tier refines, also on a slow path");
    }
}

void low_estimate() {
    FramePacing p;
    const auto t = Clock::now();
    p.mbps = 30;
    p.start(15, t);
    p.slow(t, false);
    p.slow(t + 1s, false); // 7.5 Mbps
    Settle s;
    s.refill(p.quality(), t);
    s.changed(page(60), false, false, t);
    for (int i = 0; i < 48; ++i) {
        const auto sent = t + 2s + i * 250ms;
        p.observe(15, sent, sent + 30ms, 2000);
    }
    check(p.budget() == 7500000 && !p.detailed_key(), "idle frames prove nothing");
    const auto rest = p.refine_after();
    check(p.refines() && !s.sharpen(t + 1000ms, false, rest) &&
              s.sharpen(t + 1100ms, false, rest), "delayed, not cancelled");
    s.refined(1000000, true, t + 1100ms);
    s.refill(p.quality(), t + 1h);
    check(!s.sharpen(t + 1h, false, rest), "one detail picture");
    const auto sent = t + 15s;
    p.observe(15, sent, sent + 215ms, 1000000); // 40 Mbps
    check(!p.limited(), "one large frame repairs the estimate");
}

void standard_tiers() {
    const auto t = Clock::now();
    for (int mbps : {8, 14}) {
        FramePacing p;
        p.mbps = mbps;
        p.start(15, t);
        p.slow(t, true);
        p.slow(t + 1s, true);
        p.slow(t + 2s, true);
        Settle s;
        s.refill(p.quality(), t);
        s.changed(page(70), true, true, t);
        check(!s.sharpen(t + 3s, false), "no duplicate opening key");
        s.changed(page(140), false, true, t + 3s);
        check(p.refines() && !p.detailed_key() && !s.sharpen(t + 3400ms, false, p.refine_after()),
              "wait for scrolling to stop");
        for (int i = 0; i < 16; ++i)
            s.refined(2000, false, t + 3300ms);
        s.refill(p.quality(), t + 5s);
        check(s.repeat(t + 5s, false, false, p.refines(), p.refine_after()) == Settle::Repeat::detail,
              "ordinary deltas do not block HD detail");
        s.refined(mbps == 8 ? 180000 : 400000, true, t + 5s);
        s.refill(p.quality(), t + 1h);
        check(!s.sharpen(t + 1h, false), "one key per settled page");
    }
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

void first_repeat() {
    using Repeat = Settle::Repeat;
    const auto t = Clock::now();
    FramePacing p;
    p.mbps = 30;
    p.start(15, t);
    p.slow(t, false);
    p.slow(t + 1s, false); // 7.5 Mbps
    const auto rest = p.refine_after();
    check(p.refines() && !p.detailed_key() && rest > 1s, "low estimate");
    auto shot = [](unsigned w, unsigned h, BYTE light) {
        Picture f;
        f.width = w;
        f.height = h;
        f.nv12.resize(size_t(w) * h * 3 / 2, light);
        return f;
    };

    // Field trace: last motion +3825, ACK and queued input near +4095,
    // first repeat +4112.
    Settle s;
    s.refill(p.quality(), t);
    s.changed(shot(3840, 2160, 160), true, true, t + 1322ms);
    s.changed(shot(3840, 2160, 80), false, false, t + 3825ms);
    s.refill(p.quality(), t + 4095ms);
    check(s.repeat(t + 4095ms, true, true, true, rest) == Repeat::none, "input now");
    check(s.ready(t + 4112ms, false) && !s.sharpen(t + 4112ms, true, rest),
          "the old order sent an ordinary repeat here");
    check(s.repeat(t + 4112ms, false, true, true, rest) == Repeat::detail, "boost goes first");
    s.refined(900000, true, t + 4112ms);

    int normal{};
    for (auto now = t + 4210ms; now < t + 5600ms; now += 100ms) {
        s.refill(p.quality(), now);
        const auto r = s.repeat(now, false, false, true, rest);
        check(r != Repeat::detail, "one boost");
        if (r == Repeat::normal) {
            ++normal;
            s.refined(300, false, now);
        }
    }
    check(normal == 12, "ordinary repeats follow the boost");

    s.changed(shot(3840, 2160, 160), false, false, t + 5600ms);
    check(s.repeat(t + 5720ms, false, false, true, rest) == Repeat::none, "held in cooldown");
    check(s.repeat(t + 5720ms, false, false, false, rest) == Repeat::normal, "no boost available");
    s.refill(p.quality(), t + 7112ms);
    check(s.repeat(t + 7112ms, false, false, true, rest) == Repeat::detail, "boost after cooldown");

    Settle k;
    k.refill(p.quality(), t);
    k.changed(shot(2560, 1440, 80), false, false, t);
    check(k.repeat(t + 120ms, false, false, true, rest) == Repeat::normal &&
              k.repeat(t + 1100ms, false, false, true, rest) == Repeat::detail,
          "1440p unchanged");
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
        standard_tiers();
        large_desktop();
        recovery();
        low_estimate();
        first_repeat();
        std::cout << "PASS settle" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "FAIL " << e.what() << std::endl;
        return 1;
    }
}

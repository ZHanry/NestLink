#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <random>
#include "../client/direct/sequence_rule.hpp"

namespace {
using namespace nl::win::paired_udp::sequence;
using Rows = std::array<Row, max_controls>;

struct Samples {
    Labels r{}, s{};
    int block;
    bool live;

    Samples(int k, int step, int first)
        : block(k)
        , live(k == max_controls) {
        int p = first;
        for (int i = 0; i < slots; ++i) {
            r[i] = std::uint16_t(p);
            if (i < gaps && layout(live, k, i) != Kind::blank) {
                p += step;
                if (layout(live, k, i) == Kind::service)
                    s[i] = std::uint16_t(p);
            }
            p += step ? step : 1;
        }
    }

    Row row() const { return summarize(r, s, live, block); }
};

Rows profile(int step, int first) {
    Rows rows{};
    for (int k = 0; k < max_controls; ++k)
        rows[k] = Samples(k, step, first + k * 256).row();
    return rows;
}

void fixed_blocks() {
    constexpr int start = 12000;
    for (int step : {0, 1, -1, 2, -2}) {
        const auto truth = !step ? Model::measured : step * step == 1 ? Model::unit : Model::even;
        const auto full = profile(step, start);
        assert(classify(full) == truth);
        for (int n = 0; n < max_controls; ++n)
            assert(classify(std::span(full).first(n)) == Model::none);
        for (int mask = 0; mask < 1 << max_controls; ++mask) {
            auto rows = full;
            for (int k = 0; k < max_controls; ++k)
                if (!(mask & bit(k)))
                    rows[k] = summarize({}, {}, false, k);
            const bool enough = std::popcount(unsigned(mask)) >= (truth == Model::even ? 4 : 3) &&
                                (!step || ((mask | (mask >> 3)) & 7) == 7);
            assert(classify(rows) == (enough ? truth : Model::none));
        }
        for (int k = 0; k < max_controls; ++k) {
            auto rows = full;
            rows[k].block = (k + 1) % max_controls;
            assert(classify(rows) == Model::none);
            rows = full;
            rows[k].fault = Fault::changed;
            assert(classify(rows) == Model::none);
            rows = full;
            rows[k] = profile(step ? 0 : 1, start)[k];
            assert(classify(rows) == Model::none);
            rows[k].elapsed = 200; // Late evidence cannot conceal a contradiction.
            assert(classify(rows) == Model::none);
        }
        const auto paired = Samples(max_controls, step, start).row();
        assert(matches(truth, score(full).direction, paired));
        for (int i = 0; i < slots; ++i) {
            auto bad = paired;
            bad.primary &= ~bit(i);
            assert(!matches(truth, score(full).direction, bad));
        }
        if (!step)
            continue;
        for (int gap = 0; gap < gaps; ++gap) {
            for (int v = 0; v <= int(Gap::odd); ++v) {
                auto bad = paired;
                bad.gap[gap] = Gap(v);
                assert(matches(truth, score(full).direction, bad) == (bad.gap == paired.gap));
            }
        }
        const int direction = score(full).direction;
        assert(!matches(truth, -direction, paired));
        for (const auto gap : {46, 200}) {
            auto late = paired;
            late.elapsed = late.worst = gap;
            assert(late.late() && matches(truth, direction, late));
            assert(!matches(truth, -direction, late));
            auto bad = late;
            bad.service = 0;
            assert(!matches(truth, direction, bad));
            bad = late;
            bad.primary &= ~bit(0);
            assert(!matches(truth, direction, bad));
            bad = late;
            bad.fault = Fault::changed;
            assert(!matches(truth, direction, bad));
            bad = late;
            bad.gap[marker(max_controls)] = Gap::wider;
            assert(!matches(truth, direction, bad));
        }
    }
}

void partial_evidence() {
    // Complete, translated, reflected and partly observed runs. Hide a
    // contradictory middle value while keeping the visible jump on R.
    std::mt19937 rng(19);
    auto pick = [&](int n) { return int(rng() % unsigned(n)); };
    for (int n = 0; n < 3000; ++n) {
        const int sign = 1 - 2 * pick(2), step = (1 + pick(2)) * sign;
        const int start = 256 * (4 + pick(220)) + 80 + pick(64);
        const auto model = step * step == 1 ? Model::unit : Model::even;
        auto full = profile(step, start);
        assert(classify(full) == model);
        const int k = pick(max_controls), g = (k + 1 + pick(2)) % gaps;
        assert(layout(false, k + 1, (g + 1) % gaps) == layout(false, k, g));
        assert(layout(true, k + 1, (g + 1) % gaps) == layout(true, k, g));
        Samples bad(k, step, start);
        const int shift = sign * (1 + pick(40));
        for (int i = g + 1; i < slots; ++i) {
            bad.r[i] = std::uint16_t(bad.r[i] + shift);
            if (bad.s[i])
                bad.s[i] = std::uint16_t(bad.s[i] + shift);
        }
        full[k] = bad.row();
        assert(classify(full) == Model::none);
        bad.s[g] = 0;
        if (g < 2 && pick(2))
            bad.r[g + 1] = 0;
        full[k] = bad.row();
        assert(classify(full) == Model::none);
        full[k] = Samples(k, -step, start).row();
        assert(classify(full) == Model::none);
    }
}

void contiguous_ports() {
    for (int step : {1, -1, 2, -2}) {
        const auto model = step * step == 1 ? Model::unit : Model::even;
        int rejected = 0;
        for (int first = 12288; first < 12288 + 256; ++first) {
            Rows controls;
            for (int k = 0; k < max_controls; ++k)
                controls[k] = Samples(k, step, first + 6 * k * step).row();
            const auto live = Samples(max_controls, step, first + (6 * max_controls + 1) * step);
            if (classify(controls) != model || !matches(model, score(controls).direction, live.row()))
                ++rejected;
            auto jumped = live;
            jumped.r[2] = std::uint16_t(jumped.r[2] + 256);
            assert(!matches(model, score(controls).direction, jumped.row()));
            auto bad = Samples(2, step, first);
            bad.r[2] = std::uint16_t(bad.r[2] + 256);
            controls[2] = bad.row();
            assert(classify(controls) == Model::none);
        }
        std::printf("stride=%d rejected=%d/256\n", step, rejected);
        assert(!rejected);
    }
}

void interrupted_controls() {
    for (int step : {1, -1, 2, -2}) {
        for (int k = 0; k < max_controls; ++k) {
            Samples sample(k, step, 12286);
            assert(!interrupted_step(sample.r, sample.s, k));
            for (int split = 1; split < slots + 2; ++split) {
                auto shifted = [&](int extra) {
                    auto changed = sample;
                    int n = 0;
                    for (int i = 0; i < slots; ++i) {
                        for (auto p : {&changed.r[i], &changed.s[i]})
                            if (*p && n++ >= split)
                                *p = std::uint16_t(int(*p) + extra);
                    }
                    return changed;
                };
                for (int extra : {step, 2 * step, 3 * step}) {
                    auto gap = shifted(extra);
                    assert(interrupted_step(gap.r, gap.s, k) == step);
                    auto controls = profile(step, 12286);
                    controls[k] = gap.row();
                    assert(classify(controls) == Model::none); // Never predict using the disturbed row.
                    gap.r[0] = 0;
                    assert(!interrupted_step(gap.r, gap.s, k));
                }
                for (int extra : {-step, -2 * step, -4 * step}) {
                    auto bad = shifted(extra);
                    assert(!interrupted_step(bad.r, bad.s, k));
                }
                if (step == 2 || step == -2) {
                    auto odd = shifted(step / 2);
                    assert(!interrupted_step(odd.r, odd.s, k));
                }
            }
        }
    }
}

void validation() {
    Samples bad(1, 1, 3000);
    bad.s[1] = 3003;
    assert(bad.row().fault == Fault::order);
    bad = Samples(1, 1, 3000);
    bad.s[0] = bad.r[2];
    assert(bad.row().fault == Fault::order);
    bad = Samples(1, 1, 3000);
    bad.r[2] = 1;
    assert(bad.row().fault == Fault::reply);
    auto controls = profile(1, 3000);
    auto jump = Samples(1, 1, 3070);
    jump.r[3] += 256;
    controls[1] = jump.row();
    assert(classify(controls) == Model::none);
    assert(!matches(Model::none, 1, Samples(max_controls, 1, 3000).row()));
}
} // namespace

int main() {
    contiguous_ports();
    fixed_blocks();
    interrupted_controls();
    partial_evidence();
    validation();
}

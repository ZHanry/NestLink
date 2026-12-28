#pragma once
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <span>

namespace nl::win::paired_udp::sequence {
// Four sockets and three equally spaced gaps per block. Rotate the empty
// gap. Only the last, paired block may replace one control with a marker.
// Two rotations ensure one late or lost control cannot erase the only
// observation of a particular blank position.
constexpr int slots = 4, gaps = slots - 1, max_controls = 2 * gaps;
constexpr int min_label = 1024, all_primary = (1 << slots) - 1, all_gaps = (1 << gaps) - 1;
enum class Kind { blank, service, marker };
enum class Fault { none, bind, io, reply, changed, exit, card, order };

constexpr int bit(int i) {
    return 1 << i;
}

constexpr Kind layout(bool live, int block, int gap) {
    const int cell = (gap + gaps - block % gaps) % gaps;
    return cell == 0 ? Kind::blank : live && cell == 1 ? Kind::marker : Kind::service;
}

constexpr int marker(int block) {
    return (block + 1) % gaps;
}

constexpr int services(bool live, int block) {
    return all_gaps & ~bit(block % gaps) & ~(live ? bit(marker(block)) : 0);
}

using Labels = std::array<std::uint16_t, slots>;

// Values are local to B. Only the categories and the current primary
// transport endpoint are needed on the control channel.
enum class Gap { absent, boundary, repeat, outside, one, two, midpoint, double_step, wider, odd };

struct Row {
    Fault fault{};
    int block{}, primary{}, service{}, elapsed{}, worst{}, direction{}, same{}, bands{};
    int sent{}, answered{}, contradicted{};
    std::array<Gap, gaps> gap{};

    bool late() const { return elapsed > 150 || worst > 45; }

    int confirmed() const { return std::popcount(unsigned(primary)) + std::popcount(unsigned(service)); }

    bool complete(bool live) const { return primary == all_primary && service == services(live, block); }
};

// A zero label means an unconfirmed observation. A service reply may
// disprove an expectation but cannot supply the unknown marker value.
inline Row summarize(const Labels& r, const Labels& s, bool live, int block) {
    Row out;
    out.block = block;
    std::array<int, slots + gaps> used{};
    int n = 0;
    int prior = 0, step = 0, last_step = 0;
    auto note = [&](int p) {
        if (p < min_label) {
            out.fault = Fault::reply;
            return;
        }
        bool fresh_band = true;
        for (int j = 0; j < n; ++j) {
            if (used[j] == p)
                out.fault = Fault::order;
            fresh_band &= used[j] / 256 != p / 256;
        }
        out.bands += int(fresh_band);
        used[n++] = p;
        // Even with lost STUN replies the remaining labels bound how
        // many allocations the scheduled sends could have accounted for.
        // A port is a 16-bit integer. Crossing the low-byte boundary
        // changes neither allocation order nor the number of intervening sends.
        if (prior) {
            const int d = p - prior;
            const int width = d > 0 ? d : -d;
            const int sign = d > 0 ? 1 : -1;
            const int attempts = step - last_step;
            if (width > attempts)
                out.contradicted |= 1;
            if (width > 2 * attempts || width % 2)
                out.contradicted |= 2;
            out.direction = out.direction && sign != out.direction ? 2 : sign;
        }
        prior = p;
        last_step = step;
    };
    for (int i = 0; i < slots; ++i) {
        ++step;
        if (r[i]) {
            note(r[i]);
            out.primary |= bit(i);
        }
        if (i < gaps && layout(live, block, i) != Kind::blank)
            ++step;
        if (s[i]) {
            if (i >= gaps || layout(live, block, i) != Kind::service) {
                out.fault = Fault::order;
                return out;
            }
            out.service |= bit(i);
            if (s[i] == r[i])
                out.same |= bit(i);
            else
                note(s[i]);
        }
    }
    for (int i = 0; i < gaps; ++i) {
        auto& detail = out.gap[i];
        const auto kind = layout(live, block, i);
        const int l = r[i], h = r[i + 1];
        if (!l || !h)
            continue;
        if (l == h) {
            detail = Gap::repeat;
            continue;
        }
        const int sign = h > l ? 1 : -1;
        const int width = sign * (h - l);
        const int offset = sign * (s[i] - l);
        if (kind == Kind::service && s[i] && !offset)
            detail = Gap::repeat;
        else if (kind == Kind::service && s[i] && (offset < 0 || offset >= width))
            detail = Gap::outside;
        else if (l / 256 != h / 256 && width > 4)
            detail = Gap::boundary;
        else if (kind == Kind::service) {
            if (!s[i])
                continue;
            if (width == 2 && offset == 1)
                detail = Gap::midpoint;
            else if (width == 4 && offset == 2)
                detail = Gap::double_step;
            else
                detail = Gap::wider;
        } else {
            detail = width == 1   ? Gap::one
                     : width == 2 ? Gap::two
                     : width == 4 ? Gap::double_step
                     : width % 2  ? Gap::odd
                                  : Gap::wider;
        }
    }
    return out;
}

enum class Model { none, measured, unit, even };

// A control has six confirmed allocations in send order. Four equal
// steps and one wider step in the same direction can be caused by another
// flow. This is only a reason to repeat the control, never to predict a port.
inline int interrupted_step(const Labels& r, const Labels& s, int block) {
    if (block < 0 || block >= max_controls)
        return 0;
    std::array<int, slots + 2> ports{};
    int n = 0;
    for (int i = 0; i < slots; ++i) {
        ports[n++] = r[i];
        if (i < gaps && layout(false, block, i) == Kind::service)
            ports[n++] = s[i];
    }
    if (std::any_of(ports.begin(), ports.end(), [](int p) { return p < min_label; }))
        return 0;
    for (int step : {1, -1, 2, -2}) {
        int wider = 0;
        for (int i = 1; i < n; ++i) {
            int delta = ports[i] - ports[i - 1];
            if (delta == step)
                continue;
            if (delta % step || delta / step < 2) {
                wider = -1;
                break;
            }
            ++wider;
        }
        if (wider == 1)
            return step;
    }
    return 0;
}

struct Evidence {
    int exact{}, complete{}, blanks{}, positions{}, conflicts{}, missing{}, late{}, boundaries{};
    int direction{}, measured{}, repeated{}, compared{}, faults{};
};

inline Evidence score(std::span<const Row> rows, bool even = false) {
    Evidence out;
    for (int k = 0; k < int(rows.size()); ++k) {
        const auto& row = rows[k];
        out.missing += slots + 2 - row.confirmed();
        out.late += int(row.late());
        if (row.fault != Fault::none || row.block != k) {
            ++out.faults;
            continue;
        }
        out.repeated += std::popcount(unsigned(row.same));
        out.compared += std::popcount(unsigned(row.primary & row.service));
        if (row.complete(false) && !row.late() && row.same == row.service)
            ++out.measured;
        bool conflict = row.same || (row.contradicted & (even ? 2 : 1)) || row.direction == 2 ||
                        (row.direction && out.direction && row.direction != out.direction);
        if (!out.direction)
            out.direction = row.direction;
        bool exact = row.complete(false) && !row.late() && row.bands >= 1 && row.bands <= 2;
        for (int i = 0; i < gaps; ++i) {
            const auto gap = row.gap[i];
            if (gap == Gap::absent || gap == Gap::boundary) {
                out.boundaries += int(gap == Gap::boundary);
                exact = false;
            } else if (layout(false, k, i) == Kind::blank && gap == (even ? Gap::two : Gap::one)) {
                ++out.blanks;
            } else if (layout(false, k, i) == Kind::service &&
                       gap == (even ? Gap::double_step : Gap::midpoint)) {
                ++out.exact;
            } else {
                conflict = true;
            }
        }
        out.conflicts += int(conflict);
        if (exact && !conflict) {
            ++out.complete;
            out.positions |= bit(k % gaps);
        }
    }
    return out;
}

// Fix the sample count before starting. Do not stop at the first passing
// prefix. Missing answers cannot erase a contradictory observation.
inline Model classify(std::span<const Row> rows) {
    if (rows.size() != max_controls)
        return Model::none;
    const auto a = score(rows);
    if (a.faults)
        return Model::none;
    if (a.measured >= 3 && a.compared == a.repeated)
        return Model::measured;
    if ((a.direction != 1 && a.direction != -1) || a.boundaries)
        return Model::none;
    if (!a.conflicts && a.complete >= 3 && a.positions == all_gaps)
        return Model::unit;
    const auto b = score(rows, true);
    if (!b.conflicts && b.complete >= 4 && b.positions == all_gaps)
        return Model::even;
    return Model::none;
}

// Each live block must stand on its own, including the blank and service
// checks. An authenticated source takes precedence over this expectation.
inline bool matches(Model model, int direction, const Row& row) {
    // A scheduler pause alone cannot contradict a complete, exact live
    // sequence. Any extra allocation that changes a gap still fails below.
    // Controls retain their timing checks. Fresh binding and proof follow.
    if (row.block != max_controls || row.fault != Fault::none || !row.complete(true))
        return false;
    if (model == Model::measured)
        return row.same == row.service;
    if ((model != Model::unit && model != Model::even) || (direction != 1 && direction != -1) ||
        row.direction != direction || row.bands < 1 || row.bands > 2 || row.same ||
        (row.contradicted & (model == Model::even ? 2 : 1)))
        return false;
    const bool even = model == Model::even;
    return row.gap[marker(row.block)] == (even ? Gap::double_step : Gap::two) &&
           row.gap[row.block % gaps] == (even ? Gap::two : Gap::one) &&
           row.gap[(row.block + 2) % gaps] == (even ? Gap::double_step : Gap::midpoint);
}
} // namespace nl::win::paired_udp::sequence

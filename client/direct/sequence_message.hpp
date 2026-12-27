#pragma once
#include "sequence_rule.hpp"
#include "platform.hpp"

namespace nl::win::paired_udp::sequence {
inline Json encode(const Row& row) {
    return Json::array({row.block, int(row.fault), row.primary, row.service, row.elapsed, row.worst,
                        row.direction, row.same, row.bands, row.sent, row.answered, int(row.gap[0]),
                        int(row.gap[1]), int(row.gap[2]), row.contradicted});
}

inline Row read(const Json& j, int block) {
    auto value = [](const Json& item, int lo, int hi) {
        check(item.is_number_integer() && item >= lo && item <= hi, "protocol");
        return item.get<int>();
    };
    check(j.is_array() && j.size() == 15 && block >= 0 && block <= max_controls, "protocol");
    const bool live = block == max_controls;
    Row row;
    row.block = value(j[0], block, block);
    row.fault = Fault(value(j[1], 0, int(Fault::order)));
    row.primary = value(j[2], 0, all_primary);
    row.service = value(j[3], 0, all_gaps);
    row.elapsed = value(j[4], 0, 120000);
    row.worst = value(j[5], 0, 120000);
    row.direction = value(j[6], -1, 2);
    row.same = value(j[7], 0, all_gaps);
    row.bands = value(j[8], 0, slots + 2);
    const int count = live ? 10 : 12;
    row.sent = value(j[9], 0, count);
    row.answered = value(j[10], 0, row.sent);
    row.contradicted = value(j[14], 0, 3);
    check(!(row.service & ~services(live, block)) && !(row.same & ~(row.service & row.primary)) &&
              row.confirmed() * 2 <= row.answered && row.bands <= row.confirmed() &&
              (!row.confirmed() || row.bands) && (row.fault != Fault::none || row.sent == count),
          "protocol");
    for (int i = 0; i < gaps; ++i) {
        const auto g = row.gap[i] = Gap(value(j[11 + i], 0, int(Gap::odd)));
        const bool pair = (row.primary & (3 << i)) == (3 << i);
        const bool service = layout(live, block, i) == Kind::service;
        check(pair || g == Gap::absent, "protocol");
        if (!pair)
            continue;
        if (service && !(row.service & bit(i))) {
            check(g == Gap::absent || g == Gap::boundary, "protocol");
            continue;
        }
        check(g != Gap::absent && (!(row.same & bit(i)) || g == Gap::repeat) &&
                  (g != Gap::boundary || row.bands > 1) &&
                  (service ? g != Gap::one && g != Gap::two && g != Gap::odd
                           : g != Gap::midpoint && g != Gap::outside),
              "protocol");
    }
    return row;
}

} // namespace nl::win::paired_udp::sequence

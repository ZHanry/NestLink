#pragma once
#include "platform.hpp"

namespace nl::win {
struct IceOptions;
struct IcePath;
struct Interface;

namespace paired_udp {
struct Calibration;
}

// One device profile. Only the channel owner thread updates these hints.
// A hint can change priority, never supply a candidate or authorize traffic.
struct RouteHistory {
    Json entries = Json::array();
    bool dirty{};
    bool prefer(const string& peer, IceOptions& settings) const;
    void record(const string& peer, const IceOptions&, const IcePath& selected, bool enhanced);
    void load(const Json& rows);
    static string fingerprint(const string& peer, const Interface& card, const IceOptions&);
    std::shared_ptr<const paired_udp::Calibration> calibration;

    // Serialize local allocation measurements across mesh and desktop peers.
    struct Survey {
        std::stop_source stop;
        bool desktop{}, committed{};
    };

    std::weak_ptr<Survey> survey;
};
} // namespace nl::win

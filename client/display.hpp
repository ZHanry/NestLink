#pragma once
#include "platform.hpp"

namespace nl::win {
// Hardware / PnP paths are local identifiers. Only the current topology
// revision, ordinal, friendly label and choices go over the direct channel.
struct Resolution {
    int width{}, height{};
    auto operator<=>(const Resolution&) const = default;

    bool valid() const { return width >= 320 && height >= 200 && width <= 32768 && height <= 32768; }
};

struct MonitorInfo {
    wstring name;
    Resolution size;
    int scale{};
    bool operator==(const MonitorInfo&) const = default;
};

struct Output {
    RECT area{};
    wstring device, identity;
    MonitorInfo info;
    LUID adapter{};
    UINT32 source{};
    int hz{}; // Local rollback only. 0 means the driver did not specify a rate.
    std::vector<Resolution> modes;
    std::vector<int> scales;

    bool same_source(const Output& other) const {
        return EqualRect(&area, &other.area) && device == other.device && identity == other.identity &&
               adapter.HighPart == other.adapter.HighPart && adapter.LowPart == other.adapter.LowPart &&
               source == other.source && info == other.info;
    }

    bool operator==(const Output& other) const {
        return same_source(other) && hz == other.hz && modes == other.modes && scales == other.scales;
    }
};

// Windows numbers these relative to the recommended index. Only offer
// percentages we can map in both directions on this particular source.
inline constexpr std::array scale_steps{100, 125, 150, 175, 200, 225, 250, 300, 350, 400, 450, 500};

struct ScaleRange {
    int minimum{}, current{}, maximum{};

    bool valid() const {
        return minimum <= 0 && minimum > -int(scale_steps.size()) && maximum >= 0 &&
               maximum < int(scale_steps.size()) + minimum && current >= minimum && current <= maximum;
    }

    int percent() const { return valid() ? scale_steps[current - minimum] : 0; }

    std::optional<int> relative(int value) const {
        if (valid())
            for (int i = minimum; i <= maximum; ++i)
                if (scale_steps[i - minimum] == value)
                    return i;
        return {};
    }
};

struct DisplayList {
    int revision{};
    std::vector<MonitorInfo> monitors;
    std::vector<Resolution> modes;
    std::vector<int> scales;

    bool operator==(const DisplayList&) const = default;
    static std::optional<DisplayList> parse(const Json& msg);
};

// The same connector can be reused by a new monitor. A PnP arrival
// timestamp binds rollback to a single lifetime of the virtual target.
struct VirtualMark {
    wstring path;
    uint64_t arrival{};
    bool operator==(const VirtualMark&) const = default;

    bool empty() const { return path.empty(); }

    // A clone group has more than one path and must never match.
    wstring identity() const { return path + L'\n'; }
};

struct SessionSettings {
    bool allowed{}, shade{}, mute{}, lock{}, super{}, driver{}, modified{}, busy{};
    string error, cover;
    bool operator==(const SessionSettings&) const = default;

    bool safety_error() const {
        return !cover.empty() || error == "shade" || error == "mute" || error == "unmuted" ||
               error == "lock" || error == "hotkey" || error == "guard" || error == "restore" ||
               error == "slow" || error == "timeout";
    }

    Json message() const;
    static SessionSettings read(const Json& msg);
};

std::vector<Output> scan_outputs(bool choices, std::span<const Output> previous = {});
std::vector<Output> screens(std::span<const Output> previous);
int follow_output(const std::vector<Output>& before, int previous, const std::vector<Output>& after);
Json display_list(const std::vector<Output>& outputs, int selected, int revision, int first);
std::optional<ScaleRange> scale_range(const Output& output);
bool set_scale(const Output& output, int percent);
bool set_resolution(const Output& output, Resolution size, int preferred_hz);

// Build a new, bounded request. No device paths, shell arguments or
// caller-provided driver selections are ever accepted from a remote peer.
std::optional<Json> setting_request(const Json& msg, const std::vector<Resolution>& modes,
                                    const std::vector<int>& scales);

inline bool displayed_frame(int first, int serial, int shown) {
    return first > 0 && first <= shown && shown <= serial;
}

inline bool can_configure(bool authorized, bool same_account, bool controlling, bool ordinary,
                          bool choosing, const string& grant) {
    return authorized && same_account && controlling && ordinary && !choosing && hex_id(grant);
}
} // namespace nl::win

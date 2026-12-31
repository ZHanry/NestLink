#pragma once
#include "platform.hpp"

namespace nl::win {
inline constexpr std::array video_rates{30, 60, 90, 120, 144};
inline constexpr int default_video_rate = 60;
inline constexpr size_t max_video_window = 16;
inline constexpr int default_video_mbps = 14;
inline constexpr std::array video_bitrates{8, 14, 30};
inline constexpr unsigned max_video_edge = 3840, max_video_pixels = 3840 * 2160;

inline bool video_bitrate(int mbps) {
    return std::find(video_bitrates.begin(), video_bitrates.end(), mbps) != video_bitrates.end();
}

inline wstring video_tier(int mbps) {
    return mbps == 8 ? L"高清" : mbps == 14 ? L"超清" : mbps == 30 ? L"原画" : L"";
}

// Highest HEVC QP a tier may use. Past it a frame grows and waits instead
// of turning to mush. Drivers that do not implement this control still receive the full tier.
inline unsigned video_ceiling(int mbps) {
    return mbps == 8 ? 38 : mbps == 14 ? 35 : 32;
}

inline bool video_rate(int rate) {
    return std::find(video_rates.begin(), video_rates.end(), rate) != video_rates.end();
}

// Use the calling media thread's timer without changing system-wide resolution.
void video_wait_until(Clock::time_point deadline);

struct Picture {
    unsigned width{}, height{};
    std::vector<unsigned char> bgra;
    // Only the encoder input may instead be a GPU-converted NV12 image.
    std::vector<unsigned char> nv12;
    // True only for a picture that already contains a pointer.
    bool cursor{};
};

// Some hardware transforms black out the final width % 8 columns.
// Replicate edge pixels in the encoder input, never rescale the visible area.
inline constexpr unsigned padded_width(unsigned visible) {
    return (visible + 7u) & ~7u;
}

struct VideoFrame {
    int serial{}, monitor{};
    unsigned width{}, height{}, coded_width{};
    bool key{}, hardware{}, cursor{};
    string_view data;
    static std::optional<VideoFrame> parse(string_view packet);
};

// Prefer one video pixel per screen pixel over a slight enlargement.
inline SIZE present_size(unsigned pw, unsigned ph, int w, int h) {
    double factor = std::min(double(w) / pw, double(h) / ph);
    if (factor >= 1. && factor < 1.25)
        factor = 1.;
    return {std::clamp(LONG(pw * factor + .5), 1L, LONG(w)),
            std::clamp(LONG(ph * factor + .5), 1L, LONG(h))};
}

// At higher pixel counts a bounded IDR can have much less detail than
// the picture it replaces. Spend the extra budget on a prediction instead.
inline bool predictive_detail(unsigned width, unsigned height) {
    // A 3440 x 1440 text page still fits in a single detailed key.
    return width * height > 5'000'000u;
}

// Allow an unchanged desktop to converge without sending a continuous
// stream. Only substantial changes re-arm a single higher-detail picture.
class Settle {
    int passes{};
    unsigned width{}, height{};
    std::vector<BYTE> samples;
    bool sharp{};
    double credit{}, detail_credit{1200000};
    Clock::time_point due{}, moved{}, filled{}, next_detail{};

    // Encoded size is unreliable after a rate change. Sample one luma in
    // each 8x8 cell so a blinking caret can't re-arm a large keyframe.
    bool different(const Picture& frame) {
        constexpr unsigned step = 8;
        const bool resized = width != frame.width || height != frame.height;
        if (resized) {
            width = frame.width;
            height = frame.height;
            samples.resize(((width + step - 1) / step) * ((height + step - 1) / step));
        }
        size_t pos{}, differences{};
        const bool rgb = frame.nv12.empty();
        for (unsigned y = 0; y < height; y += step) {
            for (unsigned x = (y / step) % step; x < width; x += step) {
                const auto index = size_t(y) * width + x;
                BYTE value;
                if (rgb) {
                    const auto p = frame.bgra.data() + 4 * index;
                    value = BYTE(16 + ((25 * p[0] + 129 * p[1] + 66 * p[2] + 128) >> 8));
                } else
                    value = frame.nv12[index];
                // Accumulate small changes across a fade instead of comparing
                // only adjacent frames, which may differ by just one level.
                auto& old = samples[pos++];
                if (resized || std::abs(int(value) - int(old)) >= 12) {
                    old = value;
                    ++differences;
                }
            }
        }
        return resized || differences >= std::min<size_t>(16, pos);
    }

public:
    // One quarter of the selected tier, with a half-second burst allowance.
    void refill(unsigned budget, Clock::time_point now) {
        const double depth = budget / 16.;
        // Reserve at most a third of a second of the selected tier. A
        // fixed 1.2 MB threshold can never fit the 8 or 14 Mbps bucket.
        detail_credit = std::min(1200000., budget / 24.);
        if (filled == Clock::time_point{})
            credit = depth;
        else
            credit = std::min(depth,
                              credit + budget / 32. * std::chrono::duration<double>(now - filled).count());
        filled = now;
    }

    // Called only on real captures, after the encoder validated the planes.
    void changed(const Picture& frame, bool key, bool fine, Clock::time_point now) {
        if (different(frame) || key) {
            passes = 16;
            sharp = predictive_detail(width, height) || !(key && fine);
            moved = now;
            due = now + 120ms;
        }
    }

    bool ready(Clock::time_point now, bool interaction) const {
        return passes && credit > 0 && now >= due && (!interaction || now >= due + 400ms);
    }

    bool sharpen(Clock::time_point now, bool interaction, Clock::duration rest = {}) const {
        const Clock::duration pause = predictive_detail(width, height) ? 120ms : 600ms;
        return sharp && !interaction && credit >= detail_credit && now >= moved + std::max(pause, rest) &&
               now >= next_detail;
    }

    enum class Repeat { none, normal, detail };

    // `input` arrived in this iteration, `recent` within the last 400 ms.
    Repeat repeat(Clock::time_point now, bool input, bool recent, bool boost,
                  Clock::duration rest) const {
        const bool large = predictive_detail(width, height);
        if (boost && sharpen(now, large ? input : recent, large ? Clock::duration{} : rest))
            return Repeat::detail;
        // After an ordinary repeat the driver skips unchanged blocks, and a
        // later boost no longer helps. Keep the first repeat for the boost.
        if (boost && large && sharp)
            return Repeat::none;
        return ready(now, input) ? Repeat::normal : Repeat::none;
    }

    void refined(size_t bytes, bool detail, Clock::time_point now) {
        credit -= double(bytes);
        if (detail && sharp) {
            sharp = false;
            next_detail = now + 3s;
            passes = 12;
        } else if (passes)
            --passes;
        due = now;
    }
};

// The tier alone decides the picture. The path only decides when the next
// picture may leave, so a slow link costs frames and never sharpness.
struct FramePacing {
    static constexpr unsigned min_rate = 200000, max_rate = 30000000;

    int baseline{}, requested{default_video_rate};
    int mbps{default_video_mbps};
    int codec_limit{max_video_edge}; // hardware capability, not the network
    unsigned rate{max_rate};         // wire pace, never an encoder setting
    bool constrained{};              // the network was measured below the tier

    int edge() const {
        return std::min(codec_limit, mbps == 8 ? 1920 : mbps == 14 ? 2560 : int(max_video_edge));
    }

    bool smaller_mode(unsigned width, unsigned height) {
        const auto current = std::min(edge(), int(std::max(width, height)));
        if (current <= 960)
            return false;
        codec_limit = current > 1920 ? 1920 : current > 1280 ? 1280 : 960;
        return true;
    }

    unsigned quality() const { return unsigned(mbps) * 1000000u; } // encoder
    unsigned budget() const { return std::min(rate, quality()); }  // wire
    bool limited() const { return rate < quality(); }

    std::chrono::microseconds wire(size_t bytes) const {
        return std::chrono::microseconds(uint64_t(bytes) * 8000000 / budget());
    }

    // The estimate may sit up to 1.4x above the real rate, so 1.5 intervals
    // means roughly half the selected frame rate. Rates over 60 count as 60.
    bool starved(size_t bytes) const {
        return constrained && limited() &&
               wire(bytes) * 2 > 3 * std::max<std::chrono::microseconds>(interval(), 16667us);
    }

    // Urgent keyframes keep the tier even on a narrow path. Allow an extra
    // detailed picture when the desktop has settled and the queue is empty:
    // small repeated frames alone cannot repair a low bandwidth estimate.
    bool detailed_key() const { return mbps == 30 && baseline > 0 && budget() >= 15000000; }
    // The 8 and 14 Mbps tiers use one ordinary keyframe at their selected
    // bitrate. Only the 30 Mbps tier requests a temporary rate boost.
    bool refines() const { return mbps < 30 || (baseline > 0 && budget() >= 1000000); }

    Clock::duration refine_after() const {
        if (mbps < 30)
            return std::min<Clock::duration>(1500ms, wire(mbps == 8 ? 180000 : 400000));
        return detailed_key() ? Clock::duration{} : Clock::duration(wire(1000000));
    }

    // Small frames earn some credit for a later large one.
    Clock::time_point charge(size_t bytes, Clock::time_point now) {
        air = std::max<Clock::time_point>(air, now - (limited() ? 20ms : 100ms)) + wire(bytes);
        return air;
    }

    // Everything was acknowledged early: the estimate was too low.
    void drained(Clock::time_point now) {
        if (limited())
            air = std::min(air, now);
    }

    bool overdue(Clock::time_point sent, size_t bytes, Clock::time_point now) const {
        return now - std::max(sent, freed) > std::chrono::milliseconds(2 * baseline + 200) + wire(bytes);
    }

    bool stalled(Clock::time_point sent, Clock::time_point now) const {
        return now - std::max(sent, freed) > std::chrono::milliseconds(2 * baseline + 500);
    }

    void start(int network_ms, Clock::time_point now);
    void reroute(int network_ms, Clock::time_point now);
    // `sent` belongs to the first and `acked` to the last frame of a group.
    void observe(int network_ms, Clock::time_point sent, Clock::time_point acked, size_t bytes,
                 bool viewer_bound = false, int viewer_ms = 0);
    void passed(Clock::time_point acked);
    void slow(Clock::time_point now, bool network);

    int fps() const {
        return std::min(requested, baseline > 400 ? 15 : baseline > 150 ? 30 : 144);
    }

    size_t window() const {
        return std::clamp<size_t>(1 + ((baseline + 24) * fps() + 999) / 1000, 4, max_video_window);
    }

    size_t byte_window() const {
        const auto ms = std::clamp(baseline + 50, 70, 1000);
        return std::clamp<size_t>(size_t(budget()) * ms / 8000, 32 * 1024, link_queue_bytes / 4);
    }

    // A large picture can fill the byte window on its own. Only after
    // end-to-end delivery may one more overlap the viewer's decode time.
    bool admits(size_t count, size_t bytes, bool delivered) const {
        return !count || (count < window() &&
                          (bytes < byte_window() ||
                           (count == 1 && delivered && baseline && bytes <= link_queue_bytes / 4)));
    }

    std::chrono::microseconds interval() const { return 1000000us / fps(); }

private:
    void follow(unsigned value, bool network);
    void grow(unsigned value);

    int minimum{2500}, full{};
    unsigned long_sample{};
    size_t congested_bytes{};
    Clock::time_point air{}, freed{}, measured{}, last_sample{}, next_change{}, congested_since{},
        stable_since{};
};

// Red after 400 ms of repeated trouble, clear after 2 s without any.
class LinkHealth {
    Clock::time_point since{}, last{};
    bool poor{};

public:
    bool note(bool trouble, Clock::time_point now) {
        if (trouble) {
            if (now - last > 1s)
                since = now;
            last = now;
            poor = poor || now - since >= 400ms;
        } else if (now - last >= 2s)
            poor = false;
        return poor;
    }
};

// Bridges the gap between a local silence and the next host report.
struct SignalHold {
    Clock::time_point until{};
    bool update(bool poor, Clock::time_point now) {
        if (poor)
            until = now + 1500ms;
        return now < until;
    }
};

// A single HEVC Main Annex B access unit per encrypted message. The stream keeps
// its references across frames. Force an IDR when transport or desktop changes.
class VideoEncoder {
    struct Impl;
    std::unique_ptr<Impl> impl;
    const bool software_only, edge_padding;
    // A driver can produce a valid IDR but fail on every predictive frame.
    // Bound restarts of the same transform for the lifetime of this encoder.
    std::array<std::vector<unsigned>, 2> faults;
    bool boost_available{true}, ceiling_available{true};

public:
    bool boosted{};
    bool sharpens() const;
    explicit VideoEncoder(bool software_only = false, bool pad = true);
    ~VideoEncoder();
    string encode(const Picture& picture, int serial, int monitor, bool force, unsigned cap = 9000000,
                  int fps = 30, bool detail = false, unsigned ceiling = 0);
};

class VideoDecoder {
    struct Impl;
    std::unique_ptr<Impl> impl;

public:
    VideoDecoder();
    ~VideoDecoder();
    Picture decode(const VideoFrame& frame, Picture destination = {});
};
} // namespace nl::win

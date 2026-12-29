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

struct VideoFrame {
    int serial{}, monitor{};
    unsigned width{}, height{};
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
    int passes{}, probes{};
    unsigned width{}, height{};
    std::vector<BYTE> samples;
    bool sharp{};
    double credit{};
    Clock::time_point due{}, moved{}, filled{}, next_detail{}, next_probe{};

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
    // One quarter of the link budget, with a half-second burst allowance.
    void refill(unsigned budget, Clock::time_point now) {
        const double depth = budget / 16.;
        if (filled == Clock::time_point{})
            credit = depth;
        else
            credit = std::min(depth,
                              credit + budget / 32. * std::chrono::duration<double>(now - filled).count());
        filled = now;
    }

    // Called only on real captures, after the encoder validated the planes.
    void changed(const Picture& frame, bool key, bool fine, Clock::time_point now) {
        next_probe = now + 400ms;
        if (different(frame) || key) {
            passes = 16;
            probes = 40; // Up to four gradual rate increases after two backoffs.
            sharp = predictive_detail(width, height) || !(key && fine);
            moved = now;
            due = now + 120ms;
        }
    }

    bool probe(Clock::time_point now, bool interaction) const {
        return sharp && probes && credit > 0 && !interaction && now >= next_probe;
    }

    void probed(size_t bytes, Clock::time_point now) {
        credit -= double(bytes);
        --probes;
        next_probe = now + 400ms;
    }

    bool ready(Clock::time_point now, bool interaction) const {
        return passes && credit > 0 && now >= due && (!interaction || now >= due + 400ms);
    }

    bool sharpen(Clock::time_point now, bool interaction) const {
        // Refine large pictures before the encoder begins skipping static
        // blocks. Smaller pictures wait for the slower keyframe path.
        const auto pause = predictive_detail(width, height) ? 120ms : 600ms;
        return sharp && !interaction && credit >= 1200000 && now >= moved + pause && now >= next_detail;
    }

    void refined(size_t bytes, bool detail, Clock::time_point now) {
        next_probe = now + 400ms;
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

// Size the pipeline for propagation time only. Local buffering and a slow
// decoder must not cause us to send still more frames into a congested link.
struct FramePacing {
    int baseline{}, requested{default_video_rate};
    int mbps{default_video_mbps};
    int limit{max_video_edge}, codec_limit{max_video_edge}, cap{144};
    unsigned bitrate{30000000};

    int edge() const {
        return std::min({limit, codec_limit, mbps == 8 ? 1920 : mbps == 14 ? 2560 : int(max_video_edge)});
    }

    // Network recovery may raise limit again. Keep the encoder ceiling
    // separate so an unsupported mode cannot return every few seconds.
    bool smaller_mode(unsigned width, unsigned height) {
        const auto current = std::min(edge(), int(std::max(width, height)));
        if (current <= 960)
            return false;
        codec_limit = current > 1920 ? 1920 : current > 1280 ? 1280 : 960;
        return true;
    }

    unsigned budget() const { return std::min(bitrate, unsigned(mbps) * 1000000u); }
    Clock::time_point next_change{}, congested_since{}, stable_since{}, last_sample{}, measured{};
    int minimum{2500};

    Clock::time_point air{};

    // cap returns to 144 only after recovery from congestion.
    bool roomy() const {
        return mbps == 30 && baseline <= 55 && cap == 144 && budget() >= 14000000 &&
               congested_since == Clock::time_point{};
    }

    bool detailed_key() const { return roomy() && baseline > 0 && budget() == 30000000; }

    // Recovery needs an ACK at least every second. An idle screen normally
    // sends a refresh only every four seconds, leaving the rate stuck after
    // a single transient slowdown. Respect the cooldown and the lower tiers.
    bool needs_probe(bool hardware, Clock::time_point now) const {
        return mbps == 30 && baseline > 0 && baseline <= 55 && budget() > 5000000 &&
               !(hardware ? detailed_key() : roomy()) && (cap == 144 || now >= next_change);
    }

    // Small frames earn up to 100 ms of credit for a later large one.
    Clock::time_point charge(size_t bytes, Clock::time_point now) {
        air = std::max(air, now - 100ms) + std::chrono::microseconds(uint64_t(bytes) * 8000000 / budget());
        return air;
    }

    void start(int network_ms, Clock::time_point now);
    void observe(int network_ms, int ack_ms, Clock::time_point now);
    void slow(Clock::time_point now);

    int fps() const {
        const int ceiling = bitrate < 900000 ? 12 : baseline > 400 ? 15 : baseline > 150 ? 30 : 144;
        return std::min({requested, cap, ceiling});
    }

    size_t window() const {
        return std::clamp<size_t>(1 + ((baseline + 24) * fps() + 999) / 1000, 4, max_video_window);
    }

    size_t byte_window() const {
        // Even a single large IDR can fill several round trips of the link.
        const auto ms = std::clamp(baseline + 50, 70, 350);
        return std::clamp<size_t>(size_t(budget()) * ms / 8000, 64*1024, link_queue_bytes / 4);
    }

    std::chrono::microseconds interval() const { return 1000000us / fps(); }
};

// A single HEVC Main Annex B access unit per encrypted message. The stream keeps
// its references across frames. Force an IDR when transport or desktop changes.
class VideoEncoder {
    struct Impl;
    std::unique_ptr<Impl> impl;
    const bool software_only;
    // A driver can produce a valid IDR but fail on every predictive frame.
    // Bound restarts of the same transform for the lifetime of this encoder.
    std::array<std::vector<unsigned>, 2> faults;
    bool boost_available{true};

public:
    bool boosted{};
    bool sharpens() const;
    explicit VideoEncoder(bool software_only = false);
    ~VideoEncoder();
    string encode(const Picture& picture, int serial, int monitor, bool force, unsigned cap = 9000000,
                  int fps = 30, bool detail = false);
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

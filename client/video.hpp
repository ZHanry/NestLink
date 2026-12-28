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

public:
    explicit VideoEncoder(bool software_only = false);
    ~VideoEncoder();
    string encode(const Picture& picture, int serial, int monitor, bool force, unsigned cap = 9000000,
                  int fps = 30);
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

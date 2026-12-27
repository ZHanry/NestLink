#pragma once
#include "platform.hpp"

namespace nl::win {
// Use the calling media thread's timer without changing system-wide resolution.
void video_wait_until(Clock::time_point deadline);

struct Picture {
    unsigned width{}, height{};
    std::vector<unsigned char> bgra;
};

struct VideoFrame {
    int serial{}, monitor{};
    unsigned width{}, height{};
    bool key{}, hardware{};
    string_view data;
    static std::optional<VideoFrame> parse(string_view packet);
};

// Size the pipeline for propagation time only. Local buffering and a slow
// decoder must not cause us to send still more frames into a congested link.
struct FramePacing {
    int baseline{}, pressure{}, stable{};
    int limit{1920};
    unsigned bitrate{9000000};
    Clock::time_point next_change{};

    void observe(int network_ms, int ack_ms, Clock::time_point now);

    size_t window() const { return std::clamp<size_t>(1 + (baseline * 15 + 999) / 1000, 4, 16); }

    std::chrono::milliseconds interval() const {
        return bitrate < 900000 ? 83ms : baseline > 400 ? 66ms : baseline > 150 ? 50ms : 33ms;
    }
};

// A single H.264 Annex B access unit per encrypted message. The stream keeps
// its references across frames. Force an IDR when transport or desktop changes.
class VideoEncoder {
    struct Impl;
    std::unique_ptr<Impl> impl;
    std::future<std::unique_ptr<Impl>> warming;
    bool software;

public:
    explicit VideoEncoder(bool software_only = false);
    ~VideoEncoder();
    string encode(const Picture& picture, int serial, int monitor, bool force, unsigned cap = 9000000);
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

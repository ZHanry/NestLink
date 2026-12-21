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
    string encode(const Picture& picture, int serial, int monitor, bool force);
};

class VideoDecoder {
    struct Impl;
    std::unique_ptr<Impl> impl;

public:
    VideoDecoder();
    ~VideoDecoder();
    Picture decode(const VideoFrame& frame);
};
} // namespace nl::win

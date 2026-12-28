#pragma once
#include "video.hpp"
#include <ostream>

namespace nl::win::fixture {
inline Picture sample() {
    Picture image{1280, 720, {}};
    image.bgra.resize(1280 * 720 * 4);
    for (unsigned y = 0; y < image.height; ++y)
        for (unsigned x = 0; x < image.width; ++x) {
            auto i = (y * image.width + x) * 4;
            image.bgra[i] = static_cast<BYTE>((x + y) / 8);
            image.bgra[i + 1] = static_cast<BYTE>((x / 20 + y / 20) % 2 ? 80 : 160);
            image.bgra[i + 2] = static_cast<BYTE>(y / 4);
        }
    return image;
}

// A number in the image itself distinguishes a current frame from a black
// or frozen decoder surface even when the packet header has the right serial.
inline void mark_frame(Picture& image, uint32_t serial) {
    check(image.width == 1280 && image.height == 720 && image.bgra.size() == 1280 * 720 * 4,
          "test picture");
    for (unsigned bit = 0; bit < 32; ++bit)
        for (unsigned y = 32; y < 64; ++y)
            memset(image.bgra.data() + (y * image.width + bit * 32) * 4, serial & (1u << bit) ? 232 : 24,
                   32 * 4);
}

inline bool frame_matches(const Picture& image, uint32_t serial) {
    if (!serial || image.width != 1280 || image.height != 720 || image.bgra.size() != 1280 * 720 * 4)
        return false;
    // Ignore edges and allow for lossy color conversion.
    for (unsigned bit = 0; bit < 32; ++bit) {
        auto center = (48 * image.width + bit * 32 + 16) * 4;
        int expected = serial & (1u << bit) ? 232 : 24;
        for (int c = 0; c < 3; ++c)
            if (std::abs(int(image.bgra[center + c]) - expected) > 48)
                return false;
    }
    return true;
}

// The caller provides two real Channel instances and a bounded record reader.
template <typename Call>
Json video_loop(Call& call, int seconds, bool software, std::ostream& output,
                const std::atomic<bool>& cancelled) {
    Com apartment;
    check(seconds > 0, "empty stream trial");
    int moves = 0;
    VideoEncoder encoder(software);
    VideoDecoder decoder;
    auto source = sample();
    auto start = Clock::now();
    int i = 0;
    size_t total = 0;
    std::vector<int> latency, encoding, decoding, transport;
    int hardware = 0, switches = 0;
    Json first;
    bool previous_hardware = false;
    auto ms = [](auto delay) {
        return int(std::chrono::duration_cast<std::chrono::milliseconds>(delay).count());
    };
    while (Clock::now() - start < std::chrono::seconds(seconds)) {
        check(!cancelled, "stream cancelled");
        auto t = Clock::now();
        mark_frame(source, i + 1);
        for (unsigned y = 120; y < 440; ++y)
            memset(source.bgra.data() + (y * source.width + (i * 13) % 1100) * 4, i % 255, 150 * 4);
        auto frame = encoder.encode(source, i + 1, 0, i % 90 == 0);
        auto encoded = Clock::now();
        total += frame.size();
        check(call.host.send(frame), "video send");
        auto clear = call.wait_record(true);
        check(clear == frame, "video payload");
        auto view = VideoFrame::parse(clear);
        check(view && view->serial == i + 1 && (i % 90 != 0 || view->key), "invalid H.265 frame");
        if (view->hardware != previous_hardware) {
            check(view->key, "missing IDR");
            previous_hardware = view->hardware;
            ++switches;
            output << "frame " << i + 1 << ": " << (view->hardware ? "GPU" : "software") << " IDR at "
                   << ms(Clock::now() - start) << " ms" << std::endl;
        }
        hardware += view->hardware;
        auto arrived = Clock::now();
        auto image = decoder.decode(*view);
        auto decoded = Clock::now();
        check(frame_matches(image, i + 1), "decoded picture mismatch");
        auto seen = "J" + Json{{"kind", "seen"}, {"frame", i + 1}}.dump();
        check(call.viewer.send(seen), "acknowledgement send");
        check(call.wait_record(false) == seen, "acknowledgement payload");
        auto acknowledged = Clock::now();
        if (!i) {
            first = {{"encodeMs", ms(encoded - t)},
                     {"receiveMs", ms(arrived - encoded)},
                     {"decodeMs", ms(decoded - arrived)},
                     {"ackMs", ms(acknowledged - decoded)}};
        }
        encoding.push_back(ms(encoded - t));
        transport.push_back(ms(arrived - encoded + (acknowledged - decoded)));
        decoding.push_back(ms(decoded - arrived));
        if (i % 10 == 0) {
            auto event = Json{{"kind", "move"}, {"x", i % 65536}, {"y", 4567}}.dump();
            check(call.viewer.send("J" + event), "input send");
            check(call.wait_record(false) == "J" + event, "input payload");
            ++moves;
        }
        latency.push_back(static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count()));
        if (++i % 300 == 0)
            output << "frames " << i << ", last " << latency.back() << " ms" << std::endl;
        video_wait_until(t + 33ms);
    }
    auto report = [&output](const char* stage, std::vector<int>& samples) {
        output << stage << " first " << samples.front();
        std::sort(samples.begin(), samples.end());
        output << ", p50/p95/max (ms) " << samples[samples.size() / 2] << "/"
               << samples[samples.size() * 95 / 100] << "/" << samples.back() << std::endl;
    };
    check(!latency.empty() && (seconds < 10 || moves >= 2), "insufficient video progress");
    report("encoding", encoding);
    report("transport + acknowledgement", transport);
    report("decoding", decoding);
    report("total", latency);
    check(switches <= 2 && (!software || !hardware), "unexpected encoder change");
    return {{"first", first},
            {"frames", i},
            {"hardware", hardware},
            {"switches", switches},
            {"moves", moves},
            {"videoBytes", total},
            {"p50Ms", latency[latency.size() / 2]},
            {"p95Ms", latency[latency.size() * 95 / 100]},
            {"maxMs", latency.back()}};
}

template <typename Call> Json soak(Call& call, int seconds, bool software, std::ostream& output) {
    // Match Runtime::play_video. Codec startup may outlast a heartbeat.
    // Keep both peers ticking, with their normal liveness thresholds.
    std::atomic<bool> cancelled{};
    auto work = std::async(std::launch::async,
                           [&] { return video_loop(call, seconds, software, output, cancelled); });
    const auto check_link = [&] {
        call.pump();
        check(call.host.direct() && call.viewer.direct(), "winner disconnected");
    };
    try {
        while (work.wait_for(10ms) != std::future_status::ready)
            check_link();
        auto result = work.get();
        check_link();
        int count = number(result, "frames");
        output << "PASS " << seconds << " s, " << count << " synthetic H.265 frames, "
               << result.at("videoBytes").template get<size_t>() / count << " bytes/frame, "
               << number(result, "hardware") << " GPU frames, " << number(result, "switches") << " switches"
               << std::endl;
        return result;
    } catch (...) {
        cancelled = true;
        throw;
    }
}
} // namespace nl::win::fixture

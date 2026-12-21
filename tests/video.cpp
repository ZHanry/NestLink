#include "video.hpp"
#include <deque>
#include <iostream>

using namespace nl;
using namespace nl::win;

namespace {
void run(bool software, unsigned width, unsigned height) {
    VideoEncoder encoder(software);
    VideoDecoder decoder;
    Picture source{width, height, std::vector<BYTE>(width * height * 4)};
    for (unsigned y = 0; y < height; ++y) {
        for (unsigned x = 0; x < width; ++x) {
            auto i = (y * width + x) * 4;
            source.bgra[i] = BYTE(x / 8);
            source.bgra[i + 1] = BYTE(y / 6);
            source.bgra[i + 2] = BYTE(x < width / 2 ? 180 : 40);
        }
    }
    size_t key_size = 0, deltas = 0;
    unsigned key_count = 0, delta_count = 0;
    bool hardware = false;
    auto start = Clock::now();
    auto steady = start;
    int frames = software ? 15 : 90;
    int first_hardware = 0;
    for (int n = 1; n <= frames; ++n) {
        for (unsigned y = 20; y < 64; ++y)
            memset(source.bgra.data() + (y * width + 16 * (n % 70)) * 4, 255, 16 * 4);
        bool key = n == 1 || n == 9;
        auto data = encoder.encode(source, n, 0, key);
        auto frame = VideoFrame::parse(data);
        check(frame && frame->serial == n && frame->monitor == 0 && (!key || frame->key),
              "H.264 frame type");
        check(!(software || n == 1) || !frame->hardware, "software startup");
        check(frame->key || hardware == frame->hardware, "encoder change requires an IDR");
        if (n == 1) {
            for (int pos : {0, 1, 5, 6, 7, 8, 9, 10}) {
                auto damaged = data;
                damaged[pos] = '\xff';
                check(!VideoFrame::parse(damaged), "invalid video header");
            }
            auto damaged = data;
            damaged[6] = 0;
            check(!VideoFrame::parse(damaged) && !VideoFrame::parse(data.substr(0, 14)), "invalid IDR");
        }
        if (frame->key) {
            ++key_count;
            key_size += frame->data.size();
            hardware = frame->hardware;
            if (hardware && !first_hardware)
                first_hardware = n;
        } else {
            ++delta_count;
            deltas += frame->data.size();
        }
        if (n == 7)
            continue;
        if (n == 8 && !frame->key) {
            bool refused = false;
            try {
                decoder.decode(*frame);
            } catch (const Failure&) {
                refused = true;
            }
            check(refused, "gap requires IDR");
            continue;
        }
        auto output = decoder.decode(*frame);
        check(output.width == width && output.height == height && output.bgra.size() == source.bgra.size(),
              "decoded resolution");
        int worst = 0;
        for (size_t pos : {width * (height / 4) + width / 4, width * (height * 3 / 4) + width * 3 / 4})
            for (size_t i = pos * 4; i < pos * 4 + 3; ++i)
                worst = std::max(worst, std::abs(int(output.bgra[i]) - int(source.bgra[i])));
        check(worst < 32, "H.264 color or row pitch");
        if (n == 1)
            steady = Clock::now();
    }
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start);
    check(delta_count && key_count >= 2, "interframe encoding");
    std::cout << "PASS: " << width << "x" << height << ", hardware=" << hardware << ", first GPU frame "
              << first_hardware << ", " << frames << " frames in " << elapsed.count() << "ms (warm: "
              << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - steady).count()
              << "ms for " << frames - 1 << "), mean IDR " << key_size / key_count << " bytes, mean P "
              << deltas / delta_count << " bytes\n";
    if (software)
        check(!hardware && deltas / delta_count < key_size / key_count, "predictive coding");
}
} // namespace

int main() {
    Com apartment;
    try {
        check(!VideoFrame::parse("invalid"), "frame bounds");
        // Reproduce 760 ms transport RTT and 822 ms frame acknowledgements
        // under continuous motion. This measures scheduling, not real throughput.
        FramePacing pacing;
        std::deque<Clock::time_point> in_flight;
        auto start = Clock::now(), due = start;
        int delivered = 0;
        for (auto t = start; t < start + 12s; t += 1ms) {
            while (!in_flight.empty() && t >= in_flight.front()) {
                in_flight.pop_front();
                pacing.observe(760, 822, t);
                if (t >= start + 2s)
                    ++delivered;
            }
            if (t >= due && in_flight.size() < pacing.window()) {
                in_flight.push_back(t + 822ms);
                due = t + pacing.interval();
            }
            check(in_flight.size() <= 16, "unbounded frames in flight");
        }
        check(delivered >= 140 && delivered <= 160, "long RTT stalled frame scheduling");
        FramePacing path;
        const auto now = Clock::now();
        path.observe(760, 822, now);
        check(path.window() == 13 && path.limit == 1280 && path.interval() == 66ms, "long RTT budget");
        for (int i = 1; i <= 10; ++i)
            path.observe(760, 1350, now + std::chrono::seconds(i));
        check(path.window() == 13 && path.bitrate == 400000 && path.limit == 800, "queue pressure");
        for (int i = 0; i < 500; ++i)
            path.observe(40, 60, now + 11s + i * 40ms);
        check(path.window() == 4 && path.limit == 1920 && path.bitrate > 1600000, "rate recovery");
        path.observe(12000, 15000, now + 45s);
        check(path.window() <= 16, "window limit");
        run(true, 1280, 720);
        run(true, 1920, 1080);
        run(false, 1920, 1080);
        run(true, 1366, 768);
    } catch (const std::exception& e) {
        std::cerr << "Video error: " << e.what() << '\n';
        return 1;
    }
}

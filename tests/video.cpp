#include "stream.hpp"
#include "hevc.hpp"
#include "texture.hpp"
#include "field/text_page.hpp"
#include "color.hpp"
#include <deque>
#include <iostream>
#include <random>

using namespace nl;
using namespace nl::win;

namespace {
void colors() {
    std::mt19937 random(26);
    auto fill = [&](std::vector<BYTE>& bytes) {
        for (auto& b : bytes)
            b = BYTE(random() & 255);
    };
    // The 2x2 path uses the original scalar BT.601 formulas. Compare it
    // against SIMD and mixed rows including unaligned and padded surfaces.
    for (unsigned w : {2, 6, 8, 10, 12, 14, 16, 642, 1366, 1920, 2560}) {
        constexpr unsigned h = 18;
        const unsigned stride = w + 6, rows = h + 14;
        Picture source{w, h, std::vector<BYTE>(w * h * 4)}, tile{2, 2, std::vector<BYTE>(16)};
        std::vector<BYTE> input(stride * rows * 3 / 2), converted(w * h * 3 / 2);
        fill(source.bgra);
        fill(input);
        color::nv12(source, converted.data());
        auto output = color::bgra(input.data(), stride, rows, w, h);
        for (unsigned y = 0; y < h; y += 2)
            for (unsigned x = 0; x < w; x += 2) {
                const auto offset = y * w + x;
                BYTE expected[6], decoded[16];
                for (unsigned row = 0; row < 2; ++row)
                    memcpy(tile.bgra.data() + row * 8, source.bgra.data() + 4 * (offset + row * w), 8);
                color::nv12(tile, expected);
                check(!memcmp(expected, converted.data() + offset, 2) &&
                          !memcmp(expected + 2, converted.data() + offset + w, 2) &&
                          !memcmp(expected + 4, converted.data() + w * h + y / 2 * w + x, 2),
                      "BGRA to NV12 mismatch");
                color::bgra(input.data() + stride * y + x, stride, rows - y / 2, 2, 2, decoded);
                check(!memcmp(decoded, output.bgra.data() + offset * 4, 8) &&
                          !memcmp(decoded + 8, output.bgra.data() + (offset + w) * 4, 8),
                      "NV12 to BGRA mismatch");
            }
    }
    std::cout << "PASS exact NV12 and BGRA, unaligned rows and scalar tails\n";
}

void textures(D3D_DRIVER_TYPE driver) {
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    if (FAILED(D3D11CreateDevice(nullptr, driver, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0,
                                 D3D11_SDK_VERSION, &device, nullptr, &context))) {
        check(driver == D3D_DRIVER_TYPE_HARDWARE, "WARP device");
        return;
    }
    // Only memory-backed textures are used. No output duplication or screen DC.
    TextureReader reader;
    Picture picture;
    for (auto [width, height] : {std::pair{1366u, 768u}, {1920u, 1080u}, {3840u, 2160u}}) {
        D3D11_TEXTURE2D_DESC desc{};
        desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        desc.MipLevels = desc.ArraySize = desc.SampleDesc.Count = 1;
        desc.Width = width;
        desc.Height = height;
        std::vector<unsigned> pixels(width * height);
        for (unsigned y = 0; y < height; ++y)
            for (unsigned x = 0; x < width; ++x)
                pixels[y * width + x] =
                    0xff102030u + (y >= height / 2 ? 96 : 0) + (x >= width / 2 ? 0x6000 : 0);
        D3D11_SUBRESOURCE_DATA data{pixels.data(), width * 4, 0};
        ComPtr<ID3D11Texture2D> texture;
        hr(device->CreateTexture2D(&desc, &data, &texture), "synthetic BGRA");
        check(reader.read(texture.Get(), picture, 1920, false) == CaptureResult::updated, "read texture");
        const auto w = std::min(width, 1920u), h = std::min(height, 1080u);
        check(picture.width == w && picture.height == h && picture.bgra.size() == size_t(w) * h * 4,
              "video limit");
        for (unsigned y : {0u, h / 4, 3 * h / 4, h - 1})
            for (unsigned x : {0u, w / 4, 3 * w / 4, w - 1}) {
                auto color = &picture.bgra[4 * (y * w + x)];
                check(color[0] == 48 + (y >= h / 2 ? 96 : 0) && color[1] == 32 + (x >= w / 2 ? 96 : 0) &&
                          color[2] == 16,
                      "video orientation, pitch or scaling");
            }
        check(reader.read(texture.Get(), picture, 1920, false) == CaptureResult::unchanged,
              "static texture");
        Picture encoded;
        check(reader.video(texture.Get(), encoded, 1920, false) == CaptureResult::updated &&
                  encoded.width == w && encoded.height == h, "video conversion");
        if (!encoded.nv12.empty()) {
            check(encoded.bgra.empty() && encoded.nv12.size() == size_t(w)*h*3/2, "NV12 layout");
            auto decoded = color::bgra(encoded.nv12.data(), w, h, w, h);
            for (unsigned y : {h/4, 3*h/4})
                for (unsigned x : {w/4, 3*w/4})
                    for (unsigned c : {0u, 1u, 2u}) {
                        auto p = (size_t(y)*w+x)*4+c;
                        check(std::abs(int(picture.bgra[p])-int(decoded.bgra[p])) <= 4, "GPU NV12 colors");
                    }
            std::cout << "PASS GPU NV12 colors " << w << "x" << h << "\n";
        } else
            check(encoded.bgra == picture.bgra, "BGRA video fallback");
        check(reader.video(texture.Get(), encoded, 1920, false) == CaptureResult::unchanged, "static video");
        auto start = Clock::now();
        for (int n = 0; n < 30; ++n)
            check(reader.read(texture.Get(), picture, 1920, true) == CaptureResult::updated,
                  "refresh texture");
        auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count();
        std::cout << "PASS texture " << (driver == D3D_DRIVER_TYPE_HARDWARE ? "GPU " : "WARP ") << width
                  << "x" << height << " -> " << w << "x" << h << ", mean " << elapsed / 30 << " us\n";
        D3D11_BOX box{width - 12, height - 12, 0, width, height, 1};
        const auto first = picture.bgra.front();
        context->UpdateSubresource(texture.Get(), 0, &box, pixels.data(), width * 4, 0);
        check(reader.read(texture.Get(), picture, 1920, false) == CaptureResult::updated &&
                  picture.bgra.front() == first && picture.bgra[picture.bgra.size() - 4] == 48,
              "late pixel update");
        desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        texture.Reset();
        hr(device->CreateTexture2D(&desc, &data, &texture), "unsupported synthetic texture");
        check(reader.read(texture.Get(), picture, 1920, true) == CaptureResult::fallback &&
                  picture.bgra.front() == first,
              "unsupported format fallback");
    }
}

void edge_text(unsigned w, unsigned h, bool switch_software) {
    const auto sheet = text_page::sheet(w, h);
    VideoEncoder preferred, software(true), legacy(false, false);
    VideoDecoder decoder;
    unsigned deltas{};
    bool padded{};
    for (int n = 1; n <= 9; ++n) {
        auto p = text_page::page(sheet, n * 9, false);
        text_page::mark_right_edge(p);
        if (!(n & 1)) {
            p.nv12.resize(size_t(w) * h * 3 / 2);
            color::nv12(p, p.nv12.data());
            p.bgra.clear();
        }
        const bool use_software = switch_software && n >= 4 && n < 7;
        auto& encoder = use_software ? software : preferred;
        const bool key = n == 1 || n == 4 || n == 7;
        auto data = encoder.encode(p, n, 0, key, 14000000, 60, false, video_ceiling(14));
        auto frame = VideoFrame::parse(data);
        check(frame && frame->width == w && frame->height == h && (!key || frame->key) &&
                  frame->coded_width == (frame->hardware ? padded_width(w) : w) &&
                  (!use_software || !frame->hardware) && data.size() <= max_frame, "visible video header");
        padded |= frame->coded_width > w;
        deltas += !frame->key;
        const auto picture = decoder.decode(*frame);
        check(picture.width == w && picture.height == h && picture.bgra.size() == size_t(w) * h * 4,
              "padded frame must display at visible size");
        for (unsigned y = 0; y < h; ++y) {
            const auto* edge = picture.bgra.data() + (size_t(y) + 1) * w * 4;
            for (unsigned c : {0, 1, 2}) {
                check(*(edge - 9 * 4 + c) < 90 && *(edge - 10 * 4 + c) > 180, "edge marker moved");
                for (unsigned i = 1; i <= 8; ++i)
                    check(*(edge - i * 4 + c) > 180, "truncated HEVC right edge");
            }
        }
    }
    check(deltas >= 3, "encoder rebuilt on every padded frame");
    auto first = text_page::page(sheet, 0, false);
    const auto data = legacy.encode(first, 1, 0, true);
    const auto legacy_frame = VideoFrame::parse(data);
    check(legacy_frame && legacy_frame->coded_width == w && !(data[6] & 16) &&
              decoder.decode(*legacy_frame).width == w, "viewer without padding support");
    std::cout << "PASS HEVC edge " << w << "x" << h << " padding=" << padded
              << " deltas=" << deltas << std::endl;
}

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
        const bool marked = width == 1280 && height == 720;
        if (marked)
            fixture::mark_frame(source, n);
        const auto before = Clock::now();
        source.cursor = n >= 4 && n < 10;
        auto data = encoder.encode(source, n, 0, key);
        const auto compressed = Clock::now();
        auto frame = VideoFrame::parse(data);
        check(frame && frame->serial == n && frame->monitor == 0 && (!key || frame->key),
              "H.265 frame type");
        check((data[6] & 4) && (!software || !frame->hardware), "HEVC from the first frame");
        check(frame->cursor == source.cursor, "cursor state on wire");
        check(frame->key || hardware == frame->hardware, "encoder change requires an IDR");
        if (n == 1) {
            for (int pos : {0, 1, 5, 6, 7, 8, 9, 10}) {
                auto damaged = data;
                damaged[pos] = '\xff';
                check(!VideoFrame::parse(damaged), "invalid video header");
            }
            auto damaged = data;
            damaged[6] &= ~4;
            check(!VideoFrame::parse(damaged), "missing HEVC marker");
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
        Picture output;
        try {
            output = decoder.decode(*frame);
        } catch (const Failure&) {
            const auto ms = [](Clock::duration d) {
                return std::chrono::duration_cast<std::chrono::milliseconds>(d).count();
            };
            std::cerr << "H.265 " << width << 'x' << height << " frame=" << n << " key=" << frame->key
                      << " hardware=" << frame->hardware << " bytes=" << frame->data.size()
                      << " encode/decode ms=" << ms(compressed - before) << '/'
                      << ms(Clock::now() - compressed) << '\n';
            throw;
        }
        check(output.cursor == source.cursor, "cursor state on displayed picture");
        check(output.width == width && output.height == height && output.bgra.size() == source.bgra.size(),
              "decoded resolution");
        int worst = 0;
        for (size_t pos : {width * (height / 4) + width / 4, width * (height * 3 / 4) + width * 3 / 4})
            for (size_t i = pos * 4; i < pos * 4 + 3; ++i)
                worst = std::max(worst, std::abs(int(output.bgra[i]) - int(source.bgra[i])));
        check(worst < 32, "H.265 color or row pitch");
        if (marked) {
            check(fixture::frame_matches(output, n), "current picture");
            check(!fixture::frame_matches(output, n + 1), "stale picture accepted");
            std::fill(output.bgra.begin(), output.bgra.end(), 0);
            check(!fixture::frame_matches(output, n), "black picture accepted");
        }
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

int main(int argc, char** argv) {
    Com apartment;
    try {
        if (argc == 2 && string_view(argv[1]) == "--repeat") {
            int errors = 0;
            for (int i = 0; i < 60; ++i) {
                try {
                    run(true, 1920, 1080);
                } catch (const Failure& e) {
                    std::cerr << "Iteration " << i << ": " << e.what() << '\n';
                    ++errors;
                }
            }
            return errors ? 1 : 0;
        }
        const test::HevcSupport support;
        if (argc == 2 && string_view(argv[1]) == "--codec") {
            if (!support.available()) {
                std::cout << "SKIP: no Windows HEVC transform pair, encoder (HW/SW)=" << support.hardware
                          << "/" << support.software << " decoder=" << support.decoder << '\n';
                return 77;
            }
            if (support.software) {
                run(true, 1280, 720);
                run(true, 1920, 1080);
                // A fresh HEVC encoder may take over on the same channel.
                // Its IDR must suffice without renegotiating the decoder.
                VideoEncoder preferred, software(true);
                VideoDecoder decoder;
                Picture source{640, 360, std::vector<BYTE>(640 * 360 * 4, 117)};
                for (int i = 1; i <= 12; ++i) {
                    source.cursor = i > 4 && i <= 8;
                    auto& encoder = source.cursor ? software : preferred;
                    auto packet = encoder.encode(source, i, 0, i == 1 || i == 5 || i == 9);
                    auto frame = VideoFrame::parse(packet);
                    check(frame && (!source.cursor || !frame->hardware) &&
                              decoder.decode(*frame).cursor == source.cursor,
                          "HEVC encoder transition");
                }
            }
            run(false, 1920, 1080);
            run(false, 1366, 768);
            edge_text(1366, 768, support.software);
            edge_text(2428, 1516, false);
            edge_text(1516, 2428, false);
            return 0;
        }
        if (!support.decoder) {
            try {
                VideoDecoder decoder;
                throw Failure("accepted missing decoder");
            } catch (const Failure& e) {
                check(string_view(e.what()) == "hevc_decoder", "missing HEVC decoder must be reported");
            }
        }
        if (!support.hardware && !support.software) {
            try {
                VideoEncoder encoder;
                Picture p{640, 360, std::vector<BYTE>(640 * 360 * 4)};
                encoder.encode(p, 1, 0, true);
                throw Failure("accepted missing encoder");
            } catch (const Failure& e) {
                check(string_view(e.what()) == "hevc_encoder", "missing HEVC encoder must be reported");
            }
        }
        check(!VideoFrame::parse("invalid"), "frame bounds");
        // Hand-built NAL headers test framing on every machine, including
        // headless runners. The codec test below uses real HEVC pictures.
        const string header{'V', 0, 0, 0, 1, 0, 5, 2, 0, 1, 0};
        const auto nal = [](int kind) { return string{0, 0, 1, char(kind << 1), 1, 8}; };
        auto packet = header + nal(32) + nal(33) + nal(34) + nal(19);
        for (int flags = 0; flags <= 255; ++flags) {
            packet[6] = char(flags);
            const auto frame = VideoFrame::parse(packet);
            check(bool(frame) == ((flags & 0xf5) == 5), "HEVC flags and IDR required");
            if (frame)
                check(frame->key && frame->cursor == bool(flags & 8) && frame->hardware == bool(flags & 2),
                      "HEVC flags");
        }
        auto unaligned = packet;
        unaligned[6] = 23; // HEVC, IDR, hardware, padded
        unaligned[8] = 6;
        const auto padded = VideoFrame::parse(unaligned);
        check(padded && padded->width == 518 && padded->coded_width == 520, "padded header");
        unaligned[6] = 21;
        check(!VideoFrame::parse(unaligned), "software padding flag");
        unaligned[6] = 23;
        // 2700 x 3072 fits exactly. Rounding to 2704 would exceed the cap.
        auto* bytes = reinterpret_cast<BYTE*>(unaligned.data());
        bytes[7] = 2700 >> 8;
        bytes[8] = 2700 & 255;
        bytes[9] = 3072 >> 8;
        bytes[10] = 0;
        check(!VideoFrame::parse(unaligned), "excessive padded surface");
        check(!VideoFrame::parse(header + nal(33) + nal(34) + nal(19)) &&
                  !VideoFrame::parse(header + nal(32) + nal(33) + nal(34) + nal(21)) &&
                  !VideoFrame::parse(header + nal(32) + nal(33) + nal(34) + nal(20) + nal(1)),
              "independent HEVC IDR required");
        packet = header + nal(1);
        packet[6] = 4;
        check(VideoFrame::parse(packet).has_value(), "HEVC delta");
        packet[15] = 0;
        check(!VideoFrame::parse(packet), "invalid HEVC temporal id");
        colors();
        textures(D3D_DRIVER_TYPE_HARDWARE);
        textures(D3D_DRIVER_TYPE_WARP);
        // Reproduce 760 ms transport RTT and 822 ms frame acknowledgements
        // under continuous motion. This measures scheduling, not real throughput.
        FramePacing pacing;
        std::deque<Clock::time_point> in_flight;
        auto start = Clock::now(), due = start;
        int delivered = 0;
        for (auto t = start; t < start + 12s; t += 1ms) {
            while (!in_flight.empty() && t >= in_flight.front()) {
                in_flight.pop_front();
                pacing.observe(760, t - 822ms, t, 6000);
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
        path.start(760, now);
        check(path.window() == 13 && path.fps() == 15 && path.edge() == 2560 &&
                  path.quality() == 14000000, "a long RTT changes the cadence only");
        for (int i = 1; i <= 20; ++i)
            path.slow(now + i * 1s, true);
        check(path.rate == FramePacing::min_rate && path.edge() == 2560 &&
                  path.quality() == 14000000, "pressure must not change the picture");
        path.observe(12000, now + 43s, now + 58s, 6000);
        check(path.window() <= 16, "window limit");
        FramePacing wan;
        wan.start(74, now);
        check(wan.edge() == 2560 && wan.fps() == 60 && wan.rate == 9000000 && !wan.constrained &&
                  wan.byte_window() < link_queue_bytes / 4, "WAN start");
        for (int rate : video_rates) {
            FramePacing high;
            high.requested = rate;
            high.start(6, now);
            check(high.fps() == rate && high.interval() == 1000000us / rate, "selected frame rate");
            check(high.window() >= 4 && high.window() <= 16, "bounded frame pipeline");
        }
        for (const auto mbps : video_bitrates) {
            FramePacing quality;
            quality.mbps = mbps;
            quality.start(6, now);
            for (int i = 0; i < 10; ++i)
                quality.slow(now + i * 1s, true);
            check(quality.edge() == (mbps == 8 ? 1920 : mbps == 14 ? 2560 : 3840) &&
                      quality.quality() == unsigned(mbps) * 1000000 &&
                      quality.budget() < quality.quality() && !video_tier(mbps).empty(), "video tier");
        }
        check(video_ceiling(8) > video_ceiling(14) && video_ceiling(14) > video_ceiling(30), "QP order");
        check(!video_bitrate(-1) && !video_bitrate(16) && !video_bitrate(31), "invalid quality");
        check(!video_rate(0) && !video_rate(59) && !video_rate(145), "invalid video rate");
        const auto native = capture_size(1366, 768, 2560);
        check(native.cx == 1366 && native.cy == 768, "do not rescale a native 1366 desktop");
        for (auto [w,h] : {std::pair{3840,2160},{2160,3840},{3000,3000},{2560,1920},{1920,1200},
                           {2560,1600},{1600,2560},{3840,2400}}) {
            const auto size = capture_size(w,h,2560);
            check(!(size.cx % 2 || size.cy % 2) && size.cx * size.cy <= 2560 * 1440 &&
                      size.cx <= w && size.cy <= h && !predictive_detail(size.cx, size.cy), "capture pixel budget");
            auto uhd = capture_size(w, h, 3840);
            check(padded_width(uhd.cx) * uhd.cy <= max_video_pixels, "UHD capture leaves padding space");
        }
        for (auto [w, h] :
             {std::pair{3840, 2160}, {2160, 3840}, {3440, 1440}, {5120, 1440}, {1920, 1200}}) {
            FramePacing modes;
            modes.mbps = 30;
            int retries = 0;
            for (;;) {
                const auto before = modes.edge();
                const auto size = capture_size(w, h, before);
                if (!modes.smaller_mode(size.cx, size.cy))
                    break;
                check(++retries <= 3 && modes.edge() < before, "bounded HEVC mode retries");
            }
            check(modes.edge() <= 960, "smallest HEVC mode");
        }
        std::cout << "PASS: HEVC framing, capability errors, color conversion, textures and frame pacing\n";
    } catch (const std::exception& e) {
        std::cerr << "Video error: " << e.what() << '\n';
        return 1;
    }
}

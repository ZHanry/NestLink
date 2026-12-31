// Optional extended regression. Only synthetic, memory-backed pixels go
// through the real encoder, packet parser and decoder. No screen access.
#include "video.hpp"
#include "color.hpp"
#include <cmath>
#include <iostream>

using namespace nl;
using namespace nl::win;

namespace {
Picture text_sheet(unsigned w, unsigned h) {
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = LONG(w);
    info.bmiHeader.biHeight = -LONG(h);
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    HDC dc = CreateCompatibleDC(nullptr);
    void* pixels{};
    auto bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
    check(dc && bitmap && pixels, "bitmap");
    auto prior = SelectObject(dc, bitmap);
    auto font = CreateFontW(-17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, FIXED_PITCH, L"Consolas");
    auto previous = SelectObject(dc, font);
    memset(pixels, 255, size_t(w) * h * 4);
    SetBkMode(dc, TRANSPARENT);
    for (unsigned y = 4; y + 18 < h; y += 23) {
        auto row = y / 23;
        for (unsigned x = 9; x < w; x += 592) {
            auto number = std::to_wstring((row * 77119 + x * 101) % 100000);
            auto line = std::to_wstring(row + 1000) + L"   " + (row % 3 ? L"// desktop " : L"   latency ") +
                        L"renderFrame(" + number + L", true)  画面 · 文件";
            SetTextColor(dc, (row + x) % 5 ? RGB(34, 33, 48) : RGB(90, 61, 185));
            TextOutW(dc, x + row % 4 * 11, y, line.c_str(), int(line.size()));
        }
    }
    GdiFlush();
    Picture result{w, h, std::vector<BYTE>(size_t(w) * h * 4)};
    memcpy(result.bgra.data(), pixels, result.bgra.size());
    SelectObject(dc, previous);
    SelectObject(dc, prior);
    DeleteObject(font);
    DeleteObject(bitmap);
    DeleteDC(dc);
    return result;
}

int luma(const BYTE* p) { return (29 * p[0] + 150 * p[1] + 77 * p[2] + 128) >> 8; }

void measure(unsigned w, unsigned h, int target, int fps, int count, bool software = false,
             bool sweep = false) {
    VideoEncoder encoder(software);
    VideoDecoder decoder;
    const auto sheet = text_sheet(w, h * 2);
    Picture source{w, h, std::vector<BYTE>(size_t(w) * h * 4)}, decoded;
    uint64_t bytes{}, samples{}, error{}, key_max{}, key_bytes{}, before{};
    std::vector<long long> times;
    constexpr std::array levels{30, 8, 2, 14, 30};
    constexpr int segment = 120;
    int keys{}, hardware{};
    int warm = 0, consecutive = 0;
    for (int serial = 1; ; ++serial) {
        // Do not mix software startup and cold hardware with measured data.
        if (!warm && (consecutive >= 60 || serial > 180))
            warm = serial - 1;
        int i = warm ? serial - warm : 0;
        if (i > count)
            break;
        if (sweep && i > 0)
            target = levels.at((i - 1) / segment);
        int scene = i ? (sweep ? (i - 1) % segment + 1 : i) : serial;
        const auto offset = unsigned(scene * 5 + 19 * (scene / 37)) % h;
        for (unsigned y = 0; y < h; ++y) {
            const unsigned line = y < 54 ? y : y + offset;
            auto output = source.bgra.data() + size_t(y) * w * 4;
            memcpy(output, sheet.bgra.data() + size_t(line) * w * 4, 4 * w);
            // A moving color panel competes for bits with the scrolling text.
            for (unsigned x = w * 2 / 3; x < w && y >= h / 3; ++x) {
                output[4*x] = BYTE(((x + 3 * scene) ^ (y + scene)) & 255);
                output[4*x+1] = BYTE(80 + ((x+unsigned(scene)) % 160));
                output[4*x+2] = BYTE(210 - ((y+3*scene) % 165));
            }
        }
        bool key = serial == 1 || i == 1 || i == 1371 || (sweep && (i == 121 || i == 361 || i == 481));
        source.nv12.resize(size_t(w)*h*3/2);
        color::nv12(source, source.nv12.data());
        auto start = Clock::now();
        const auto encoded = encoder.encode(source, serial, 0, key, target * 1000000u, fps);
        const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count();
        const auto frame = VideoFrame::parse(encoded);
        check(frame && frame->serial == serial && (!key || frame->key) && (encoded[6] & 4),
              "codec negotiation or missing IDR");
        decoded = decoder.decode(*frame, std::move(decoded));
        check(decoded.width == w && decoded.height == h && decoded.bgra.size() == source.bgra.size(),
              "decoded dimensions");
        if (!i) {
            consecutive = (software || frame->hardware) ? consecutive+1 : 0;
            continue;
        }
        if (!frame->key)
            times.push_back(micros);
        else
            key_bytes += encoded.size();
        hardware += frame->hardware;
        keys += frame->key;
        bytes += encoded.size();
        if (frame->key)
            key_max = std::max<uint64_t>(key_max, encoded.size());
        if (sweep && (i % fps == 0)) {
            std::cout << "HEVC switch target=" << target << " second=" << i / fps
                      << " Mbps=" << (bytes - before) * 8. / 1e6 << std::endl;
            before = bytes;
        }
        // Sample one quarter of the text area with a rotating horizontal offset.
        for (unsigned y = 60; y < h; ++y)
            for (unsigned x = i % 4; x < w * 2 / 3; x += 4) {
                const auto p = size_t(y * w + x) * 4;
                const int d = luma(&source.bgra[p]) - luma(&decoded.bgra[p]);
                error += d * d;
                ++samples;
            }
    }
    check(!times.empty(), "no delta samples");
    std::sort(times.begin(), times.end());
    double psnr = 10. * log10(255. * 255. * samples / std::max<uint64_t>(1, error));
    std::cout << w << "x" << h << " fps=" << fps << " target=" << target << " HEVC"
              << " frames=" << count << " hw=" << hardware << " warm=" << warm
              << " delta_Mbps=" << (bytes - key_bytes) * 8. * fps / (count - keys) / 1e6
              << " encode_p50_p95_us=" << times[times.size() / 2] << "/" << times[times.size() * 95 / 100]
              << " keys=" << keys << " largest_key=" << key_max
              << " bits_Mbps=" << bytes * 8. * fps / count / 1e6 << " text_PSNR_Y=" << psnr << std::endl;
    check(keys > 0 && psnr > 22 && (!software || !hardware), "HEVC fidelity or software encoder");
}

// How well does a paused desktop recover? The third scene ends on an
// abrupt change. Print individual frame sizes as well as text error so
// that repeating skipped blocks cannot masquerade as an improvement.
void detail(unsigned width, unsigned height, int fps, int mbps, bool software) {
    VideoEncoder encoder(software);
    VideoDecoder decoder;
    const auto sheet = text_sheet(width, height * 2);
    Picture image{width, height, std::vector<BYTE>(size_t(width) * height * 4)}, decoded;
    size_t total{};
    const auto large = predictive_detail(width, height);
    // Compare cold start, abrupt scene change and the settled desktop.
    // Large frames get an early prediction. Never discard the sharper
    // reference chain just to send a coarse key after motion has stopped.
    double settled{};
    for (int frame = 1; frame <= 112; ++frame) {
        const int age = frame <= 16 ? frame : frame <= 96 ? frame - 64 : frame - 96;
        const int offset = frame <= 16 ? 0 : frame <= 64 ? frame * 7 : 913;
        memcpy(image.bgra.data(), &sheet.bgra[size_t(offset % height) * width * 4], image.bgra.size());
        const bool force = frame == 1 || (!large && frame == 97);
        const bool detail = large ? frame == 2 || frame == 66 || frame == 97 : force;
        const auto data =
            encoder.encode(image, frame, 0, force, mbps * 1000000u, fps, detail && mbps == 30,
                           video_ceiling(mbps));
        auto view = VideoFrame::parse(data);
        check(view.has_value(), "detail frame");
        decoded = decoder.decode(*view, std::move(decoded));
        check(decoded.width == width && decoded.height == height, "detail resolution");
        if (age == 1)
            total = 0;
        total += data.size();
        if (age != 1 && age != 2 && age != 3 && age != 4 && age != 6 && age != 8 && age != 12 &&
            age != 16 && age != 32 && age != 0)
            continue;
        uint64_t error{}, count{}, severe{};
        for (size_t p = 0; p < image.bgra.size(); p += 4) {
            const auto y = luma(&image.bgra[p]);
            const int delta = y - luma(&decoded.bgra[p]);
            if (y < 225) {
                error += delta * delta;
                ++count;
                severe += std::abs(delta) >= 32;
            }
        }
        check(count != 0, "no glyphs");
        const auto psnr = 10. * log10(255. * 255. * count / std::max<uint64_t>(1, error));
        if (frame == 96)
            settled = psnr;
        if (frame == 97 && view->hardware)
            check(psnr + 2 >= settled, "detail pass blurred settled text");
        std::cout << width << "x" << height << " fps=" << fps << " mbps=" << mbps << " frame=" << frame
                  << " key=" << view->key << " hw=" << view->hardware << " bytes=" << data.size()
                  << " total=" << total << " glyph_PSNR=" << psnr << " severe_pct=" << 100. * severe / count
                  << std::endl;
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        Com apartment;
        if (argc == 2 && string_view(argv[1]) == "--detail") {
            for (auto size : {SIZE{2560, 1440}, SIZE{3440, 1440}, SIZE{3840, 2160}})
                for (int fps : {60, 144})
                    detail(size.cx, size.cy, fps, 30, false);
            return 0;
        }
        if (argc == 2 && string_view(argv[1]) == "--switch") {
            measure(1920, 1080, 30, 60, 600, false, true);
            return 0;
        }
        for (int tier : video_bitrates)
            measure(1920, 1080, tier, 60, 150);
        measure(1366, 768, 8, 144, 65, true);
        measure(1920, 1080, 14, 60, 1820);
        measure(3840, 2160, 30, 60, 120);
    } catch (const std::exception& error) {
        std::cerr << "FAIL " << error.what() << std::endl;
        return 1;
    }
}

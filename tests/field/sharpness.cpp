#include "video.hpp"
#include "color.hpp"
#include "text_page.hpp"
#include <iostream>
#include <fstream>
using namespace nl;
using namespace nl::win;

namespace {
using namespace nl::win::text_page;

struct Result {
    Score motion, rest;
    uint64_t motion_bytes{}, rest_bytes{};
    int passes{}, keys{};
    bool hardware{};

    double fps() const { return std::min(60., 30e6 * 60 / (8. * double(motion_bytes))); }
};

// Optional visual comparison. The fixture contains only generated text.
void save(const Picture& p, const char* name) {
    BITMAPINFOHEADER info{sizeof(BITMAPINFOHEADER), LONG(W), -LONG(H), 1, 32, BI_RGB};
    constexpr DWORD offset = sizeof(BITMAPFILEHEADER) + sizeof(info);
    const auto bytes = DWORD(p.bgra.size());
    BITMAPFILEHEADER header{0x4d42, offset + bytes, 0, 0, offset};
    std::ofstream file(name, std::ios::binary);
    file.write(reinterpret_cast<const char*>(&header), sizeof(header));
    file.write(reinterpret_cast<const char*>(&info), sizeof(info));
    file.write(reinterpret_cast<const char*>(p.bgra.data()), bytes);
    check(file.good(), "save comparison");
}

Result run(const Picture& text, bool enabled, bool compare) {
    VideoEncoder encoder;
    VideoDecoder decoder;
    FramePacing pacing;
    Settle settle;
    Picture decoded, current;
    Result r;
    int serial{};
    bool intra{};
    auto now = Clock::now();
    pacing.mbps = 30;
    pacing.start(15, now);
    auto send = [&](const Picture& p, bool key) {
        ++serial;
        const auto start = Clock::now();
        const auto packet =
            encoder.encode(p, serial, 0, key, pacing.quality(), 60, enabled && key && pacing.detailed_key(),
                           video_ceiling(pacing.mbps));
        const auto frame = VideoFrame::parse(packet);
        check(frame.has_value(), "packet");
        intra = frame->key;
        if (intra) {
            ++r.keys;
            std::cout << "detail key " << serial << " bytes=" << packet.size() << " us="
                      << std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count()
                      << std::endl;
        }
        r.hardware = frame->hardware;
        decoded = decoder.decode(*frame, std::move(decoded));
        return packet.size();
    };
    for (int i = 0; i < 180; ++i, now += 16667us) {
        current = page(text, unsigned(i * 7) % H, false);
        const auto bytes = send(current, !serial);
        settle.changed(current, intra, encoder.boosted, now);
        if (i >= 120) {
            r.motion.add(current, decoded);
            r.motion_bytes += bytes;
        }
    }
    // Scrolling has stopped. Three seconds with only a caret at 4 FPS.
    const unsigned offset = unsigned(179 * 7) % H;
    for (int tick = 0; tick < 180; ++tick, now += 16667us) {
        const bool fresh = tick % 15 == 0;
        if (fresh)
            current = page(text, offset, tick % 30 == 0);
        settle.refill(pacing.quality(), now);
        const bool sharp = !fresh && enabled && encoder.sharpens() && settle.sharpen(now, false);
        const bool refine = !fresh && enabled && (sharp || settle.ready(now, false));
        if (!fresh && !refine)
            continue;
        const auto bytes = send(current, sharp);
        r.rest_bytes += bytes;
        if (refine) {
            settle.refined(bytes, intra, now);
            ++r.passes;
        } else
            settle.changed(current, intra, false, now);
    }
    r.rest.add(current, decoded);
    if (compare)
        save(decoded, enabled ? "sharpness-after.bmp" : "sharpness-before.bmp");
    return r;
}

void print(const char* name, const Result& r) {
    std::cout << name << " hw=" << r.hardware << " rest_PSNR_Y=" << r.rest.psnr()
              << " rest_edge=" << r.rest.edge() << " rest_KB=" << r.rest_bytes / 1000
              << " passes=" << r.passes << " keys=" << r.keys << " motion_PSNR_Y=" << r.motion.psnr()
              << " motion_edge=" << r.motion.edge() << " motion_fps_at_30M=" << r.fps() << std::endl;
}
} // namespace

int main(int argc, char* argv[]) {
    try {
        Com apartment;
        const auto text = sheet();
        // The best any 4:2:0 codec can do, with no compression at all.
        const auto source = page(text, 0, false);
        std::vector<BYTE> yuv(size_t(W) * H * 3 / 2);
        color::nv12(source, yuv.data());
        Picture round;
        round.width = W;
        round.height = H;
        round.bgra.resize(source.bgra.size());
        color::bgra(yuv.data(), W, H, W, H, round.bgra.data());
        Score floor;
        floor.add(source, round);
        std::cout << "floor PSNR_Y=" << floor.psnr() << " edge=" << floor.edge() << std::endl;

        const bool compare = argc == 2 && string_view(argv[1]) == "--compare";
        check(argc == 1 || compare, "usage: video_sharpness_test [--compare]");
        const auto before = run(text, false, compare), after = run(text, true, compare);
        print("before", before);
        print("after ", after);
        const double target = std::min(38., floor.psnr() - 2);
        if (before.rest.psnr() >= target)
            std::cout << "NOTE codec was not limiting at rest: check scaling and chroma\n";
        check(after.rest.psnr() >= target, "rest fidelity: check hardware rate control");
        check(after.rest.edge() >= .95 * floor.edge(), "rest edges");
        check(after.rest.psnr() >= before.rest.psnr() - .2, "rest regression");
        check(after.motion.psnr() >= before.motion.psnr() - .2, "motion regression");
        check(after.fps() >= 30, "motion frame rate");
        check(after.keys <= 2, "extra detail key");
        check(after.rest_bytes <= 5500000, "refinement traffic");
        std::cout << "PASS sharpness" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "FAIL " << e.what() << std::endl;
        return 1;
    }
}

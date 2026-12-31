#pragma once
#include "texture.hpp"
#include "viewer.hpp"
#include "text_page.hpp"

// The motion executable replaces only OS-facing calls at link time. It
// never opens a desktop duplication output or delivers a real input event.
namespace nl::win {
namespace motion {
using Time = Clock::time_point;
inline unsigned width{1920}, height{1080};
inline std::atomic<unsigned> latest{};
inline std::atomic<bool> captured_local{}, captured_shade{};
inline bool multi{};
inline std::atomic<bool> miss_scan{}, delay_inventory{}, reading_inventory{};
inline RECT input_area{};
inline int shapes{};
inline Picture sheet;
inline PointerState resize;
inline std::atomic<int> cursor{};
inline std::atomic<unsigned> caret{};
inline std::function<void(const Json&)> on_pointer;

inline unsigned offset(unsigned frame) {
    return frame * 7 % height;
}

inline void prepare_detail(const string& mode) {
    const bool hd = mode.ends_with("-hd"), uhd = mode.ends_with("-4k");
    width = uhd ? 3840 : hd ? 1920 : text_page::W;
    height = uhd ? 2160 : hd ? 1080 : text_page::H;
    if (mode.ends_with("-16x10")) {
        // Generate text at the post-scaling dimensions to isolate the
        // codec's treatment of the final partial block from scaling loss.
        const auto scaled = capture_size(2560, 1600, 2560);
        width = scaled.cx;
        height = scaled.cy;
        check(width % 8 && !predictive_detail(width, height), "expected non-aligned 14M capture");
    }
    sheet = text_page::sheet(width, height);
    // A custom hotspot and shape, distinct from all shared system handles.
    PointerImage image{32, 32, 15, 12, 1, 96, int(width), std::vector<uint32_t>(1024)};
    for (int n = 1; n < 31; ++n) {
        image.bgra[n * 32 + 15] = 0xff102030;
        image.bgra[12 * 32 + n] = 0xff102030;
    }
    auto handle = make_cursor(image, {32, 32});
    resize = read_pointer(handle.get(), 96, int(width));
    check(resize.shape == pointer_custom && resize.image == image, "fixture cursor");
}
inline std::vector<Time> sent{Time{}};
inline std::vector<int> input_ms;
inline std::function<void(Picture&&)> show;
inline Time capture_start, capture_end;
inline std::mutex samples_mutex;
inline std::vector<int> readback_ms, encode_ms;
inline size_t compressed_bytes{}, keys{}, hardware{}, hevc{}, recovered{};
inline std::atomic<size_t> nv12{};
inline int damage{};
inline bool injected{};

inline int ms(Clock::duration d) {
    return int(std::chrono::duration_cast<std::chrono::milliseconds>(d).count());
}

inline void apply(const Json& input) {
    const int seq = number(input, "sequence");
    check(str(input, "kind") == "move" && seq > 0 && size_t(seq) < sent.size(),
          "unexpected synthetic input");
    input_ms.push_back(ms(Clock::now() - sent[seq]));
    latest = unsigned(seq);
}

inline int percentile(std::vector<int> values, size_t percent) {
    check(!values.empty(), "missing motion measurement");
    std::sort(values.begin(), values.end());
    return values[(values.size() - 1) * percent / 100];
}

inline bool record(string_view& packet) {
    static thread_local string damaged;
    static const bool trace = GetEnvironmentVariableA("NL_TRACE_MOTION", nullptr, 0);
    static const auto began = Clock::now();
    if (trace && (packet.starts_with('V') ||
                  (packet.starts_with('J') && (packet.find("\"seen\"") != string_view::npos ||
                                                packet.find("\"keyframe\"") != string_view::npos)))) {
        std::lock_guard lock(samples_mutex);
        std::cout << "media +" << ms(Clock::now() - began);
        if (const auto frame = VideoFrame::parse(packet))
            std::cout << " frame " << frame->serial << " w=" << frame->width << " key=" << frame->key
                      << " gpu=" << frame->hardware << " bytes=" << packet.size();
        else if (packet.find("\"seen\"") != string_view::npos) {
            const auto ack = parse(packet.substr(1));
            std::cout << " ack " << number(ack, "frame") << " held=" << number(ack, "heldMs");
        } else
            std::cout << " repair";
        std::cout << std::endl;
    }
    if (packet.starts_with('V') && packet.size() > 11) {
        const auto sent_at = Clock::now();
        std::lock_guard lock(samples_mutex);
        readback_ms.push_back(ms(capture_end - capture_start));
        encode_ms.push_back(ms(sent_at - capture_end));
        compressed_bytes += packet.size();
        keys += packet[6] & 1;
        hardware += bool(packet[6] & 2);
        hevc += bool(packet[6] & 4);
        if (injected && ((packet[6] & 1) || recovered))
            ++recovered;
        if (!injected && damage && (packet[6] & 4) && ((packet[6] & 1) == (damage == 1))) {
            // Preserve the outer packet and HEVC flag. Fail validation of
            // just this access unit, through the actual encrypted path.
            damaged = string(packet.substr(0, 11)) + "invalid";
            packet = damaged;
            injected = true;
        }
    }
    return true;
}
} // namespace motion

static std::vector<Output> simulated_screens() {
    Output test;
    test.area = {0, 0, LONG(motion::width), LONG(motion::height)};
    test.info = {L"Test", {int(motion::width), int(motion::height)}, 100};
    if (!motion::multi)
        return {test};
    test.device = test.identity = L"fixture-main";
    test.modes = {test.info.size, {1280, 720}};
    auto left = test;
    left.area = {-LONG(motion::width), -100, 0, LONG(motion::height) - 100};
    left.device = left.identity = L"fixture-other";
    left.info.name = L"Left";
    return {test, left};
}

std::vector<Output> screens() {
    if (motion::miss_scan.exchange(false))
        return {};
    auto geometry = simulated_screens();
    for (auto& screen : geometry) {
        screen.info.name.clear();
        screen.modes.clear();
        screen.identity.clear();
    }
    return geometry;
}

DetailLane& detail_lane() {
    static DetailLane lane([](std::span<const Output>) {
        motion::reading_inventory = true;
        const auto until = Clock::now() + 20s;
        while (motion::delay_inventory && Clock::now() < until)
            std::this_thread::sleep_for(10ms);
        motion::reading_inventory = false;
        return simulated_screens();
    });
    return lane;
}

bool ConsoleView::capture(Picture&, int, bool, bool) {
    throw Failure("unexpected console capture");
}

struct DesktopSurface::Impl {
    TextureReader reader;
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    ComPtr<ID3D11Texture2D> texture;
    std::vector<unsigned> region;
    unsigned previous{UINT_MAX}, blink{};

    Impl() {
        for (auto driver : {D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP})
            if (SUCCEEDED(D3D11CreateDevice(nullptr, driver, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                            nullptr, 0, D3D11_SDK_VERSION, &device, nullptr, &context)))
                break;
        check(bool(device), "fixture graphics");
        const auto w = motion::width, h = motion::height;
        std::vector<unsigned> background(w * h, 0xffeeeeeeu);
        for (unsigned y = 160; y < h; ++y)
            for (unsigned x = 0; x < w; ++x)
                if (x < w / 6 || (x < w * 5 / 6 && (x / 9 + y / 7) % 4 == 1 && y % 23 < 12))
                    background[y * w + x] = 0xff38384cu;
        CD3D11_TEXTURE2D_DESC desc(DXGI_FORMAT_B8G8R8A8_UNORM, w, h, 1, 1);
        D3D11_SUBRESOURCE_DATA pixels{background.data(), w * 4, 0};
        hr(device->CreateTexture2D(&desc, &pixels, &texture), "fixture texture");
        region.resize(w * 160);
    }
};

DesktopSurface::DesktopSurface()
    : impl(std::make_unique<Impl>()) {}

DesktopSurface::~DesktopSurface() = default;

bool DesktopSurface::tracked() const {
    return true;
}

const PointerState& DesktopSurface::pointer(const RECT&, Clock::time_point) {
    if (motion::sheet.width) {
        const int shape = motion::cursor.load();
        return reader.set(shape == pointer_custom ? motion::resize : PointerState{shape});
    }
    return reader.set({int((motion::latest / 60) % 3)});
}

bool DesktopSurface::capture(Picture& pic, const RECT&, int limit, bool force, bool local,
                             CaptureMethod& method) {
    motion::captured_local = local;
    motion::captured_shade = shaded;
    method = CaptureMethod::duplication;
    const auto value = motion::latest.load();
    const auto blink = motion::caret.load();
    if (!force && value == impl->previous && blink == impl->blink)
        return false;
    if (motion::sheet.width && (force || value != impl->previous)) {
        const auto offset = motion::offset(value);
        const auto pitch = motion::width * 4;
        impl->context->UpdateSubresource(impl->texture.Get(), 0, nullptr,
                                         motion::sheet.bgra.data() + offset * pitch, pitch, 0);
    }
    impl->blink = blink;
    impl->previous = value;
    // Encode the last applied input in the pixels, independently of the
    // encrypted frame header. Also move an opaque band across the picture.
    const auto w = motion::width;
    auto& pixels = impl->region;
    const unsigned left = (value * 15) % (w - 240);
    for (unsigned y = 0; y < 160; ++y) {
        auto row = pixels.data() + y * w;
        std::fill_n(row, w, 0xff252535u);
        if (y < 64)
            for (unsigned bit = 0; bit < 16; ++bit)
                std::fill_n(row + bit * 48, 48, value & (1u << bit) ? 0xffeeeeeeu : 0xff111111u);
        else
            std::fill_n(row + left, 240, 0xff28c2b5u);
    }
    if (blink % 2)
        for (unsigned y = 100; y < 122; ++y)
            std::fill_n(pixels.data() + y * w + 100, 2, 0xffeeeeeeu);
    D3D11_BOX box{0, 0, 0, w, 160, 1};
    impl->context->UpdateSubresource(impl->texture.Get(), 0, &box, pixels.data(), w * 4, 0);
    motion::capture_start = Clock::now();
    check(impl->reader.video(impl->texture.Get(), pic, limit, true) == CaptureResult::updated,
          "motion readback");
    // The production GDI view-only capture tags the frame only after
    // drawing its system cursor. Simulate that result without OS input.
    pic.cursor = !local;
    motion::capture_end = Clock::now();
    if (!pic.nv12.empty())
        ++motion::nv12;
    return true;
}

struct ScreenTest {
    Viewer viewer;
    std::vector<int> visual_ms, gaps;
    Clock::time_point previous{};
    bool pending{}, pause{}, rates{}, levels{}, extended{}, caret{}, continuous{}, constrained{};
    unsigned latest_frame{};
    bool relay{};

    ScreenTest(Runtime& runtime, const string& mode) {
        continuous = mode.starts_with("motion-15ms-caret");
        caret = continuous || mode.starts_with("motion-15ms-detail");
        relay = mode == "relay-quality";
        constrained = relay || mode.starts_with("motion-5ms-quality");
        if (caret || mode.starts_with("motion-15ms-still") || constrained)
            motion::prepare_detail(mode);
        else if (mode.ends_with("-4k")) {
            motion::width = 3840;
            motion::height = 2160;
        } else if (mode.ends_with("-1440p")) {
            motion::width = 2560;
            motion::height = 1440;
        }
        rates = mode == "motion-5ms-rates";
        if (rates) {
            motion::width = 960;
            motion::height = 540;
        }
        extended = mode == "motion-long-4k";
        levels = mode == "motion-5ms-levels-4k";
        motion::damage = mode == "motion-5ms-repair" ? 1 : mode == "motion-5ms-repair-p" ? 2 : 0;
        pause = mode == "motion-pause";
        viewer.window = CreateWindowExW(0, L"STATIC", L"Motion", WS_POPUP, 0, 0, 1600, 948, nullptr,
                                        nullptr, GetModuleHandleW(nullptr), nullptr);
        check(viewer.window && !IsWindowVisible(viewer.window), "hidden motion viewer");
        viewer.input = [&](Json command) {
            motion::sent.push_back(Clock::now());
            runtime.input(std::move(command));
        };
        viewer.sync(true, false, false, L"直连", 0, 1, L"传递");
        motion::on_pointer = [&](const Json& event) { viewer.pointer(event); };
        motion::show = [&](Picture&& p) {
            viewer.show(std::move(p));
            pending = true;
        };
    }

    ~ScreenTest() {
        motion::show = {};
        motion::on_pointer = {};
        viewer.close();
    }

    unsigned received_width() const { return viewer.picture.width; }

    bool embedded_pointer() const { return viewer.picture.cursor; }

    bool local_pointer() const { return viewer.pointer_icon({800, 450}) != nullptr; }

    void paint() {
        if (!std::exchange(pending, false))
            return;
        auto dc = GetDC(viewer.window);
        check(dc && WindowFromDC(dc) == viewer.window, "hidden window DC");
        viewer.paint(dc);
        ReleaseDC(viewer.window, dc);
        auto now = Clock::now();
        const auto& p = viewer.picture;
        unsigned value{};
        for (unsigned bit = 0; bit < 16; ++bit) {
            auto x = (bit * 48 + 24) * p.width / motion::width;
            auto y = 32 * p.height / motion::height;
            if (p.bgra[4 * (y * p.width + x)] > 128)
                value |= 1u << bit;
        }
        check(value <= motion::latest && value >= latest_frame, "stale or invalid video marker");
        if (value && value != latest_frame) {
            visual_ms.push_back(motion::ms(now - motion::sent.at(value)));
            if (previous != Clock::time_point{})
                gaps.push_back(motion::ms(now - previous));
            previous = now;
            latest_frame = value;
        }
    }

    void move_once() {
        paint();
        viewer.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(360, 435));
        viewer.flush_move();
    }

    template <class Pump> void detail(Runtime& host, Runtime& remote, Pump pump) {
        using text_page::Score;
        remote.set_video(60, 30);
        const auto start = Clock::now();
        auto serve = [&] {
            pump();
            check(remote.direct() && host.direct() && remote.controlling, "detail path lost");
            paint();
            video_wait_until(Clock::now() + 1ms);
        };
        int moves{};
        auto next = start;
        while (Clock::now() - start < 3s) {
            if (Clock::now() >= next) {
                viewer.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(260 + (++moves * 7) % 1024, 435));
                viewer.flush_move();
                next = Clock::now() + 16ms;
            }
            serve();
        }
        viewer.flush_move();
        const auto stopped = Clock::now();
        while (latest_frame + 1 < motion::sent.size() && Clock::now() - stopped < 3s)
            serve();
        std::cout << "detail motion moves=" << moves << " submitted=" << visual_ms.size()
                  << " presented=" << latest_frame << "/" << motion::sent.size() - 1
                  << " selected=" << remote.video_fps() << " fps " << remote.video_mbps()
                  << " Mbps" << std::endl;
        check(latest_frame + 1 == motion::sent.size() && visual_ms.size() > 10 &&
                  remote.video_fps() == 60 && remote.video_mbps() == 30,
              "detail motion");
        const auto expected = text_page::page(motion::sheet, motion::offset(latest_frame), false);
        auto score = [&](const char* stage) {
            Score sample;
            sample.add(expected, viewer.picture, 160); // exclude the motion marker
            std::cout << "detail " << stage << " ms=" << motion::ms(Clock::now() - stopped)
                      << " PSNR_Y=" << sample.psnr() << " edge=" << sample.edge()
                      << " network_rtt=" << utf8(host.quality().at(0).second) << std::endl;
            return sample;
        };
        const auto initial = score("last_move");
        const auto keys = [&] {
            std::lock_guard lock(motion::samples_mutex);
            return motion::keys;
        }();
        const auto still = Clock::now();
        for (unsigned i = 1; i <= 12; ++i) {
            while (Clock::now() < still + i * 250ms)
                serve();
            if (caret)
                motion::caret = i;
        }
        const auto rest = score(caret ? "caret_4fps" : "no_updates");
        if (continuous) {
            for (unsigned i = 13; i <= 60; ++i) {
                while (Clock::now() < still + i * 250ms)
                    serve();
                motion::caret = i;
            }
            score("caret_15s");
        }
        while (Clock::now() - still < (continuous ? 17s : 6s))
            serve();

        // The capture fixture now returns "unchanged" until the 4s refresh.
        // A cursor can still change without a new picture or local move.
        const auto before = motion::nv12.load();
        for (int shape : {pointer_custom, 6, 0}) {
            const auto sent = Clock::now();
            motion::cursor = shape;
            while (viewer.remote_pointer.index() != shape && Clock::now() - sent < 600ms)
                serve();
            check(viewer.remote_pointer.index() == shape && local_pointer(), "still cursor lost");
            if (shape == pointer_custom)
                check(viewer.pointer_icon({800, 450}) != LoadCursorW(nullptr, IDC_ARROW),
                      "custom cursor fell back to arrow");
            std::cout << "still cursor " << shape << " ms=" << motion::ms(Clock::now() - sent) << std::endl;
        }
        check(motion::nv12 == before, "pointer refresh forced a video frame");
        while (Clock::now() - still < (continuous ? 20s : 12s))
            serve();
        const auto final = score("idle_refresh");
        std::lock_guard lock(motion::samples_mutex);
        std::cout << "detail " << viewer.picture.width << "x" << viewer.picture.height
                  << " keys=" << motion::keys << " hw=" << motion::hardware << " hevc=" << motion::hevc
                  << " nv12=" << motion::nv12.load() << " bytes=" << motion::compressed_bytes
                  << " submitted=" << visual_ms.size()
                  << " readback_p50_ms=" << motion::percentile(motion::readback_ms, 50)
                  << " encode_p50_ms=" << motion::percentile(motion::encode_ms, 50) << std::endl;
        check(rest.psnr() >= initial.psnr() - .5, "detail regression");
        if (predictive_detail(motion::width, motion::height)) {
            check(rest.psnr() >= 32 && rest.edge() >= .85, "4K detail after three seconds");
            check(final.psnr() >= 32 && final.edge() >= .85, "4K detail convergence");
            check(motion::keys == keys, "4K detail should preserve the reference");
        } else {
            check(final.psnr() >= 37 && final.edge() >= .92, "detail convergence");
            check(motion::keys == keys + 1, "expected one detail key");
        }
        check(final.psnr() >= rest.psnr() - .5 && final.edge() >= rest.edge() - .01,
              "detail lost on static refresh");
    }

    // The ordered HEVC transport runs on a 1.76 Mbps shaped link or
    // a real server capped at 2 Mbps. Check both scrolling and a pause
    // before the throttle is released, then compare to the settled page.
    template <class Pump> void weak_path(Runtime& host, Runtime& remote, Pump pump) {
        const int mbps = motion::width == 1920 ? 8 : motion::width == 3840 ? 30 : 14;
        remote.set_video(60, mbps);
        const auto deadline = Clock::now() + 10s;
        while (viewer.picture.width != motion::width && Clock::now() < deadline) {
            pump();
            paint();
            video_wait_until(Clock::now() + 1ms);
        }
        check(viewer.picture.width == motion::width && remote.video_mbps() == mbps, "initial video tier");
        // Allow the real 1.4 MB UHD detail frame to traverse the 1.76 Mbps
        // link (plus the final motion frame) before taking measurements.
        const auto extra = mbps == 30 ? 8s : 0s;
        auto start = Clock::now(), next = start, logged = start;
        int moves{};
        bool poor{}, recovered{}, throttled{relay}, released{}, red{}, received_red{};
        size_t before{}, after{}, paused{}, resumed{};
        auto measure = [&](const char* name) {
            check(latest_frame && latest_frame + 1 == motion::sent.size(), "last text page not delivered");
            const auto page = text_page::page(motion::sheet, motion::offset(latest_frame), false);
            text_page::Score sample;
            sample.add(page, viewer.picture, 160);
            std::cout << "weak text " << name << " PSNR_Y=" << sample.psnr() << " edge=" << sample.edge()
                      << " marker=" << latest_frame << std::endl;
            return sample;
        };
        std::optional<text_page::Score> limited;
        while (Clock::now() < start + extra + 34s) {
            auto now = Clock::now();
            if (!throttled && now >= start + 3s) {
                std::cout << "THROTTLE" << std::endl;
                before = visual_ms.size();
                throttled = true;
            }
            if (!relay && !released && now >= start + extra + 21s) {
                std::cout << "DRAIN" << std::endl;
                after = visual_ms.size();
                released = true;
            }
            const bool resting = now >= start + 9s && now < start + extra + 15s;
            if (resting && !paused)
                paused = visual_ms.size();
            if (!limited && now >= start + extra + 15s) {
                limited = measure("during_limit");
                resumed = visual_ms.size();
            }
            if (now >= next && !resting && now < start + extra + 29s) {
                viewer.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(260 + (++moves * 7) % 1024, 435));
                viewer.flush_move(now);
                next = now + 32ms;
            }
            pump();
            paint();
            const bool path = relay ? host.relayed() && remote.relayed() : host.direct() && remote.direct();
            check(path && remote.controlling, "quality test disconnected");
            if (viewer.picture.width)
                check(viewer.picture.width == motion::width && viewer.picture.height == motion::height &&
                          remote.video_mbps() == mbps && remote.video_fps() == 60, "network lowered quality");
            if (host.weak_link() != red || remote.weak_link() != received_red || now >= logged) {
                red = host.weak_link();
                received_red = remote.weak_link();
                const auto host_panel = host.quality(true);
                std::cout << "health t=" << motion::ms(now - start) << " host=" << red << " viewer=" << received_red
                          << " RTT=" << utf8(host_panel.at(0).second) << " ACK=" << utf8(host_panel.at(1).second)
                          << " pictures=" << visual_ms.size() << std::endl;
                logged = now + 2s;
            }
            if (received_red && throttled && !released && !resting && now >= start + 5s)
                poor = true;
            if (!received_red && now > start + extra + 28s)
                recovered = true;
            video_wait_until(now + 1ms);
        }
        const auto final = measure(relay ? "second_stop" : "after_recovery");
        check(limited && paused > before + 2 && visual_ms.size() > resumed + 3,
              "movement before and after pause");
        const double minimum = mbps == 30 ? 32. : mbps == 14 ? 28. : 26.;
        const double edges = mbps == 30 ? .85 : .78;
        check(limited->psnr() >= minimum && limited->edge() >= edges && final.psnr() >= minimum &&
                  final.edge() >= edges, "unreadable settled text");
        if (relay) {
            std::cout << "2 Mbps relay, fixed 2560x1440 14M: pictures=" << visual_ms.size()
                      << " red=" << poor << std::endl;
            check(poor && visual_ms.size() > 12 && latest_frame + 1 == motion::sent.size(),
                  "slow relay signal and ordered delivery");
            return;
        }
        std::cout << "fixed " << motion::width << "x" << motion::height << " " << mbps
                  << "M: start=" << before << " shaped=" << after - before
                  << " recovered=" << visual_ms.size() - after << " red=" << poor << " green=" << recovered
                  << std::endl;
        check(poor && recovered && after > resumed + 2 && visual_ms.size() > after + 3, "weak link indication");
    }

    template <class Pump> void run(Runtime& host, Runtime& remote, Pump pump) {
        if (constrained)
            return weak_path(host, remote, pump);
        if (motion::sheet.width)
            return detail(host, remote, pump);
        paint();
        auto start = Clock::now(), next = start, timer = start;
        bool paused{};
        int moves{}, stage{-1}, updates{};
        auto changed = start;
        auto verify = [&](Clock::time_point now) {
            if (stage < 0)
                return;
            const int rate = rates ? video_rates.at(stage) : 30;
            const int mbps = levels ? video_bitrates.at(stage) : 14;
            const auto elapsed = motion::ms(now - changed);
            const int count = int(visual_ms.size()) - updates;
            std::cout << "selected " << rate << " fps " << mbps << " Mbps, " << count << " pictures in "
                      << elapsed << " ms, received " << viewer.picture.width << "x" << viewer.picture.height
                      << std::endl;
            check(remote.video_fps() == rate && remote.video_mbps() == mbps && count > 2 &&
                      count <= rate * elapsed / 1000 + 5, "selected frame ceiling");
            if (levels)
                check(viewer.picture.width == (stage == 0 ? 1920u : stage == 1 ? 2560u : 3840u),
                      "tier did not change the actual resolution");
        };
        if (rates || levels) {
            remote.set_video(59, 14);
            remote.set_video(144, 9);
            check(remote.video_fps() == 60 && remote.video_mbps() == 14, "illegal video settings");
        }
        for (;;) {
            auto now = Clock::now();
            if (now - start >= (extended ? 60s : 12s))
                break;
            const int desired = (rates || levels) ? motion::ms(now - start) / (rates ? 2400 : 4000) : -1;
            if (desired != stage) {
                verify(now);
                stage = desired;
                changed = now;
                updates = int(visual_ms.size());
                remote.set_video(rates ? video_rates.at(stage) : 30, levels ? video_bitrates.at(stage) : 14);
            }
            if (pause && !paused && now - start >= 5s) {
                paused = true;
                std::this_thread::sleep_for(300ms);
            }
            if (now >= next) {
                viewer.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(260 + (++moves * 7) % 1024, 435));
                if (rates)
                    viewer.flush_move(now); // Supply more than 144 distinct inputs/s for this sweep.
                next = now + (rates ? 3ms : 8ms);
            }
            if (now >= timer) {
                viewer.handle(WM_TIMER, 1, 0);
                timer = now + 12ms;
            }
            pump();
            check(remote.direct() && host.direct() && remote.controlling, "motion path lost");
            paint();
            video_wait_until(now + 1ms);
        }
        verify(Clock::now());
        viewer.flush_move();
        auto end = Clock::now();
        while (latest_frame + 1 < motion::sent.size() && Clock::now() - end < 3s) {
            pump();
            paint();
            video_wait_until(Clock::now() + 1ms);
        }
        check(motion::captured_local && motion::shapes >= 2 && latest_frame + 1 == motion::sent.size() &&
                  motion::input_ms.size() == latest_frame && visual_ms.size() > 12,
              "incomplete motion stream");
        std::lock_guard lock(motion::samples_mutex);
        check(motion::hevc == motion::encode_ms.size(), "non-HEVC frame in stream");
        if (motion::damage)
            check(motion::injected && motion::recovered >= 4, "missing recovery IDR and HEVC continuation");
        std::cout << "motion " << motion::width << "x" << motion::height
                  << " network_rtt=" << utf8(host.quality().at(0).second)
                  << " elapsed_ms=" << motion::ms(end - start) << " submitted=" << visual_ms.size()
                  << " moves=" << latest_frame << " pointer_shapes=" << motion::shapes
                  << " input_p50_p95_ms=" << motion::percentile(motion::input_ms, 50) << "/"
                  << motion::percentile(motion::input_ms, 95)
                  << " marker_p50_p95_ms=" << motion::percentile(visual_ms, 50) << "/"
                  << motion::percentile(visual_ms, 95) << " gap_p95_max_ms=" << motion::percentile(gaps, 95)
                  << "/" << motion::percentile(gaps, 100) << " received=" << viewer.picture.width << "x"
                  << viewer.picture.height << " frames=" << motion::encode_ms.size()
                  << " keys=" << motion::keys << " gpu=" << motion::hardware << " hevc=" << motion::hevc
                  << " nv12=" << motion::nv12.load() << " recovered=" << motion::recovered
                  << " bytes=" << motion::compressed_bytes
                  << " readback_ms=" << motion::percentile(motion::readback_ms, 50) << "/"
                  << motion::percentile(motion::readback_ms, 95)
                  << " encode_ms=" << motion::percentile(motion::encode_ms, 50) << "/"
                  << motion::percentile(motion::encode_ms, 95) << std::endl;
    }
};
} // namespace nl::win

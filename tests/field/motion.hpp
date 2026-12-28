#pragma once
#include "texture.hpp"
#include "viewer.hpp"

// The motion executable replaces only OS-facing calls at link time. It
// never opens a desktop duplication output or delivers a real input event.
namespace nl::win {
namespace motion {
using Time = Clock::time_point;
inline unsigned width{1920}, height{1080};
inline std::atomic<unsigned> latest{};
inline std::atomic<bool> captured_local{};
inline int shapes{};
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
        else
            std::cout << (packet.find("\"seen\"") != string_view::npos ? " ack" : " repair");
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

std::vector<RECT> screens() {
    return {{0, 0, LONG(motion::width), LONG(motion::height)}};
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
    unsigned previous{UINT_MAX};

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

int DesktopSurface::pointer(const RECT&) const {
    return int((motion::latest / 60) % 3);
}

bool DesktopSurface::capture(Picture& pic, const RECT&, int limit, bool force, bool local,
                             CaptureMethod& method) {
    motion::captured_local = local;
    method = CaptureMethod::duplication;
    const auto value = motion::latest.load();
    if (!force && value == impl->previous)
        return false;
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
    bool pending{}, pause{}, rates{}, levels{}, extended{};
    unsigned latest_frame{};

    ScreenTest(Runtime& runtime, const string& mode) {
        if (mode.ends_with("-4k")) {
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
        motion::show = [&](Picture&& p) {
            viewer.show(std::move(p));
            pending = true;
        };
    }

    ~ScreenTest() {
        motion::show = {};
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

    template <class Pump> void run(Runtime& host, Runtime& remote, Pump pump) {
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

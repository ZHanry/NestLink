#include "media.hpp"
#include <d3d11.h>
#include <dxgi1_2.h>

namespace nl::win {
namespace {
class DesktopChanges {
    ComPtr<IDXGIOutputDuplication> source;
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;

public:
    DesktopChanges() {
        if (FAILED(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
                                     D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0, D3D11_SDK_VERSION,
                                     &device, nullptr, &context)))
            return;
        ComPtr<IDXGIDevice> dxgi;
        ComPtr<IDXGIAdapter> adapter;
        if (FAILED(device.As(&dxgi)) || FAILED(dxgi->GetAdapter(&adapter)))
            return;
        for (UINT i = 0;; ++i) {
            ComPtr<IDXGIOutput> output;
            if (FAILED(adapter->EnumOutputs(i, &output)))
                break;
            DXGI_OUTPUT_DESC desc{};
            if (FAILED(output->GetDesc(&desc)) || !desc.AttachedToDesktop || desc.DesktopCoordinates.left ||
                desc.DesktopCoordinates.top)
                continue;
            ComPtr<IDXGIOutput1> desktop;
            if (SUCCEEDED(output.As(&desktop)))
                desktop->DuplicateOutput(device.Get(), &source);
            break;
        }
    }

    bool dirty() {
        if (!source)
            return true;
        DXGI_OUTDUPL_FRAME_INFO info{};
        ComPtr<IDXGIResource> resource;
        auto result = source->AcquireNextFrame(0, &info, &resource);
        if (result == DXGI_ERROR_WAIT_TIMEOUT)
            return false;
        if (FAILED(result)) {
            source.Reset();
            return true;
        }
        source->ReleaseFrame();
        return true;
    }

    bool available() const { return source != nullptr; }
};

struct Surface {
    HDC memory{};
    HBITMAP dib{};
    HGDIOBJ old{};
    BYTE* pixels{};
    unsigned width{}, height{};

    ~Surface() { clear(); }

    void clear() {
        if (old)
            SelectObject(memory, old);
        if (dib)
            DeleteObject(dib);
        if (memory)
            DeleteDC(memory);
        old = nullptr;
        dib = nullptr;
        memory = nullptr;
        pixels = nullptr;
    }

    void resize(HDC screen, unsigned w, unsigned h) {
        if (memory && width == w && height == h)
            return;
        clear();
        width = w;
        height = h;
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth = static_cast<LONG>(w);
        info.bmiHeader.biHeight = -static_cast<LONG>(h);
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        memory = CreateCompatibleDC(screen);
        dib =
            CreateDIBSection(screen, &info, DIB_RGB_COLORS, reinterpret_cast<void**>(&pixels), nullptr, 0);
        check(memory && dib && pixels, "capture");
        old = SelectObject(memory, dib);
        check(old != nullptr, "capture");
        SetStretchBltMode(memory, HALFTONE);
        SetBrushOrgEx(memory, 0, 0, nullptr);
    }

    void cursor(int source_width, int source_height, const RECT& area) {
        CURSORINFO current{sizeof(CURSORINFO)};
        if (!GetCursorInfo(&current) || !(current.flags & CURSOR_SHOWING))
            return;
        ICONINFO icon{};
        if (!GetIconInfo(current.hCursor, &icon))
            return;
        int x = MulDiv(current.ptScreenPos.x - area.left - static_cast<int>(icon.xHotspot), width,
                       source_width);
        int y = MulDiv(current.ptScreenPos.y - area.top - static_cast<int>(icon.yHotspot), height,
                       source_height);
        DrawIconEx(memory, x, y, current.hCursor,
                   MulDiv(GetSystemMetrics(SM_CXCURSOR), width, source_width),
                   MulDiv(GetSystemMetrics(SM_CYCURSOR), height, source_height), 0, nullptr, DI_NORMAL);
        if (icon.hbmMask)
            DeleteObject(icon.hbmMask);
        if (icon.hbmColor)
            DeleteObject(icon.hbmColor);
    }

    bool capture(Picture& picture, int limit, bool force, const RECT& area) {
        struct Screen {
            HDC dc{GetDC(nullptr)};

            ~Screen() {
                if (dc)
                    ReleaseDC(nullptr, dc);
            }
        } screen;

        const int w = area.right - area.left, h = area.bottom - area.top;
        check(screen.dc && w > 0 && h > 0, "capture");
        int scale = std::max({w, h, limit});
        // 4:2:0 video requires even dimensions. Keep the source area unchanged for input mapping.
        resize(screen.dc, std::max(2, MulDiv(w, limit, scale) & ~1),
               std::max(2, MulDiv(h, limit, scale) & ~1));
        BOOL ok = static_cast<int>(width) == w && static_cast<int>(height) == h
                      ? BitBlt(memory, 0, 0, w, h, screen.dc, area.left, area.top, SRCCOPY | CAPTUREBLT)
                      : StretchBlt(memory, 0, 0, width, height, screen.dc, area.left, area.top, w, h,
                                   SRCCOPY | CAPTUREBLT);
        check(ok != FALSE, "capture");
        cursor(w, h, area);
        GdiFlush();
        size_t size = size_t(width) * height * 4;
        if (!force && picture.width == width && picture.height == height &&
            memcmp(picture.bgra.data(), pixels, size) == 0)
            return false;
        picture.width = width;
        picture.height = height;
        picture.bgra.assign(pixels, pixels + size);
        return true;
    }
};
} // namespace

bool accessible_desktop() {
    auto desk = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!desk)
        return false;
    wchar_t name[128]{};
    DWORD n{};
    bool active = GetUserObjectInformationW(desk, UOI_NAME, name, sizeof(name), &n) &&
                  _wcsicmp(name, L"Default") == 0;
    CloseDesktop(desk);
    return active;
}

std::vector<RECT> screens() {
    std::vector<RECT> result;
    EnumDisplayMonitors(
        nullptr, nullptr,
        [](HMONITOR mon, HDC, LPRECT, LPARAM param) -> BOOL {
            MONITORINFO info{sizeof(info)};
            auto& list = *reinterpret_cast<std::vector<RECT>*>(param);
            if (GetMonitorInfoW(mon, &info) && !IsRectEmpty(&info.rcMonitor)) {
                if (info.dwFlags & MONITORINFOF_PRIMARY)
                    list.insert(list.begin(), info.rcMonitor);
                else
                    list.push_back(info.rcMonitor);
            }
            return list.size() < 16;
        },
        reinterpret_cast<LPARAM>(&result));
    return result;
}

void Host::ack(int frame) {
    std::lock_guard lock(mutex);
    if (frame > acknowledged && frame <= serial) {
        acknowledged = frame;
        received_at = Clock::now();
        changed.notify_one();
    }
}

void Host::keyframe() {
    std::lock_guard lock(mutex);
    auto now = Clock::now();
    if (now < request_after)
        return;
    request_after = now + 500ms;
    refresh = true;
    changed.notify_one();
}

void Host::select(int index) {
    if (index < 0 || index >= 16)
        return;
    std::lock_guard lock(mutex);
    active = {};
    refresh = true;
    selected = index;
    changed.notify_one();
}

RECT Host::bounds() {
    std::lock_guard lock(mutex);
    return active;
}

void Host::pause(bool value) {
    std::lock_guard lock(mutex);
    paused = value;
    refresh = true;
    if (value)
        active = {};
    changed.notify_all();
}

void Host::stop() {
    std::lock_guard lock(mutex);
    stopped = true;
    changed.notify_all();
}

void Host::stream(const std::shared_ptr<Channel>& channel, const Notify& notify) {
    Com com;
    try {
        std::optional<DesktopChanges> desktop;
        Surface surface;
        unsigned errors = 0;
        Picture previous;
        std::optional<VideoEncoder> encoder;

        struct Flight {
            int serial;
            Clock::time_point captured, transmitted;
            size_t bytes;
        };

        std::deque<Flight> pending;
        auto unresponsive = Clock::time_point{};
        bool previous_direct = false;
        bool starting = true;
        auto sent = Clock::now() - 10s;
        int limit = 1920, fast = 0, previous_screen = -1;
        Clock::time_point resize_after{};
        size_t previous_count = 0;
        auto monitors = screens();
        auto checked = Clock::now();
        RECT area{};
        auto interval = 33ms;
        for (;;) {
            auto start = Clock::now();
            bool direct = channel->direct(), key = direct != previous_direct;
            previous_direct = direct;
            {
                std::unique_lock lock(mutex);
                if (stopped)
                    return;
                if (std::exchange(refresh, false)) {
                    previous_screen = -1;
                    key = true;
                    unresponsive = {};
                }
                while (!pending.empty() && pending.front().serial <= acknowledged) {
                    unresponsive = {};
                    if (pending.front().serial == acknowledged) {
                        auto last_delay = int(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                  received_at - pending.front().captured)
                                                  .count());
                        channel->frame_time(last_delay,
                                            previous_screen == 0 && desktop && desktop->available());
                        auto delay = received_at - pending.front().transmitted;
                        // A cold decoder can hold several initial frames. Do
                        // not infer network congestion from this startup cost.
                        if (starting) {
                            starting = false;
                            resize_after = start + 1s;
                        }
                        if (start < resize_after)
                            fast = 0;
                        else if (delay > 250ms && limit > 960) {
                            limit = std::max(960, limit - 320);
                            fast = 0;
                            resize_after = start + 2s;
                        } else if (delay < 110ms && limit < 1920 && ++fast >= 60) {
                            limit = std::min(1920, limit + 320);
                            fast = 0;
                            resize_after = start + 2s;
                        } else if (delay >= 110ms)
                            fast = 0;
                    }
                    pending.pop_front();
                }
                const auto timeout = !acknowledged ? 3500ms : direct ? 900ms : 2500ms;
                if (!pending.empty() && start - pending.front().transmitted > timeout) {
                    if (unresponsive == Clock::time_point{})
                        unresponsive = start;
                    check(start - unresponsive < 40s, "timeout");
                    if (direct) {
                        channel->fallback();
                        previous_direct = false;
                    }
                    key = true;
                }
                if (key)
                    pending.clear();
                // Bounded pipelining avoids a one-frame-per-RTT limit. Never
                // build an unbounded video backlog on a slow or paused viewer.
                size_t bytes = 0;
                for (const auto& sent_frame : pending)
                    bytes += sent_frame.bytes;
                // Reserve room for a maximum-size IDR and control traffic on
                // the existing link. Acknowledgements release both budgets.
                if (pending.size() >= 4 || bytes >= link_queue_bytes / 4) {
                    changed.wait_for(lock, 33ms, [&] {
                        return stopped || refresh || acknowledged >= pending.front().serial;
                    });
                    continue;
                }
            }
            if (paused || !accessible_desktop()) {
                // Desktop duplication handles become invalid on a secure desktop switch.
                desktop.reset();
                encoder.reset();
                pending.clear();
                surface.clear();
                previous = {};
                errors = 0;
                std::unique_lock lock(mutex);
                active = {};
                previous_screen = -1;
                changed.wait_for(lock, 350ms, [&] { return stopped || refresh; });
                continue;
            }
            if (start - checked > 2s || previous_screen < 0) {
                monitors = screens();
                checked = start;
            }
            if (monitors.empty()) {
                std::unique_lock lock(mutex);
                active = {};
                previous_screen = -1;
                changed.wait_for(lock, 350ms, [&] { return stopped || refresh; });
                continue;
            }
            int monitor = selected.load();
            if (monitor >= static_cast<int>(monitors.size()))
                selected = monitor = 0;
            bool switched = monitor != previous_screen || !EqualRect(&area, &monitors[monitor]);
            area = monitors[monitor];
            if (switched || monitors.size() != previous_count) {
                // A hot-plug changes the selector even when the primary picture is unchanged.
                channel->tell({{"kind", "display"},
                               {"screen", monitor},
                               {"count", monitors.size()},
                               {"first", serial + 1LL}},
                              true);
                previous_count = monitors.size();
            }
            previous_screen = monitor;
            key = key || switched;
            bool force = key || start - sent >= 4s;
            // The first GDI frame does not need a desktop duplication device.
            if (!monitor && !desktop && previous.width)
                desktop.emplace();
            bool tracked = !monitor && desktop && desktop->available();
            auto delay = tracked ? 33ms : interval;
            bool captured = false;
            try {
                if (!tracked || desktop->dirty() || force) {
                    captured = surface.capture(previous, limit, force, area);
                    errors = 0;
                }
            } catch (const Failure&) {
                // BitBlt may lose access between the desktop check and a lock or a
                // monitor change. Discard the surface and retry only on the user desktop.
                surface.clear();
                previous_screen = -1;
                std::unique_lock lock(mutex);
                active = {};
                if (!paused && accessible_desktop() && ++errors >= 5)
                    throw;
                changed.wait_for(lock, 350ms, [&] { return stopped || refresh; });
                continue;
            }
            if (captured) {
                if (!encoder)
                    encoder.emplace();
                check(serial < INT_MAX, "frame");
                string payload;
                try {
                    payload = encoder->encode(previous, serial + 1, monitor, key);
                } catch (const Failure&) {
                    if (limit <= 960)
                        throw Failure("codec");
                    limit -= 320;
                    previous_screen = -1;
                    continue;
                }
                {
                    std::lock_guard lock(mutex);
                    if (stopped)
                        return;
                    if (refresh || paused || selected != monitor || !accessible_desktop()) {
                        previous_screen = -1;
                        continue;
                    }
                    active = area;
                    ++serial;
                }
                check(channel->send(payload), "disconnect");
                pending.push_back({serial, start, Clock::now(), payload.size()});
                sent = start;
                interval = 33ms;
            } else
                interval = std::min(160ms, interval + 16ms);
            if (captured) {
                video_wait_until(start + 33ms);
            } else {
                std::unique_lock lock(mutex);
                changed.wait_until(lock, start + delay, [&] { return stopped || refresh; });
            }
        }
    } catch (const std::exception& e) {
        notify({{"op", "host_error"}, {"code", e.what()}, {"sid", sid}});
    }
}
} // namespace nl::win

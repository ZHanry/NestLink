#include "media.hpp"
#include "texture.hpp"
#include <dxgi1_2.h>

namespace nl::win {
namespace {
class DesktopCapture {
    ComPtr<IDXGIOutputDuplication> source;
    TextureReader reader;
    bool readable{};
    bool have_frame{};
    bool separate_pointer{};

public:
    explicit DesktopCapture(const RECT& area) {
        // Laptop displays and an external monitor may belong to different
        // adapters. DuplicateOutput needs a device on this output's adapter.
        ComPtr<IDXGIFactory1> factory;
        if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory))))
            return;
        for (UINT a = 0;; ++a) {
            ComPtr<IDXGIAdapter1> adapter;
            if (FAILED(factory->EnumAdapters1(a, &adapter)))
                return;
            for (UINT i = 0;; ++i) {
                ComPtr<IDXGIOutput> output;
                if (FAILED(adapter->EnumOutputs(i, &output)))
                    break;
                DXGI_OUTPUT_DESC desc{};
                if (FAILED(output->GetDesc(&desc)) || !desc.AttachedToDesktop ||
                    !EqualRect(&desc.DesktopCoordinates, &area))
                    continue;
                ComPtr<IDXGIOutput1> desktop;
                ComPtr<ID3D11Device> device;
                if (SUCCEEDED(output.As(&desktop)) &&
                    SUCCEEDED(D3D11CreateDevice(adapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr,
                                                D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0,
                                                D3D11_SDK_VERSION, &device, nullptr, nullptr)) &&
                    SUCCEEDED(desktop->DuplicateOutput(device.Get(), &source))) {
                    readable = desc.Rotation == DXGI_MODE_ROTATION_IDENTITY;
                    return;
                }
            }
        }
    }

    CaptureResult next(Picture& picture, const RECT& area, int limit, bool force, bool local_pointer) {
        if (!source)
            return CaptureResult::fallback;
        DXGI_OUTDUPL_FRAME_INFO info{};
        ComPtr<IDXGIResource> resource;
        auto result = source->AcquireNextFrame(0, &info, &resource);
        const auto size = capture_size(area.right - area.left, area.bottom - area.top, limit);
        const bool cached = have_frame && local_pointer && !picture.cursor &&
                            picture.width == UINT(size.cx) && picture.height == UINT(size.cy);
        if (result == DXGI_ERROR_WAIT_TIMEOUT && !force)
            return CaptureResult::unchanged;
        if (result == DXGI_ERROR_WAIT_TIMEOUT) {
            // Re-encode the unchanged DXGI image on a periodic refresh.
            // Alternating GDI and GPU scaling makes static text look like
            // a large screen update to the inter-frame encoder.
            have_frame = cached;
            return cached ? CaptureResult::updated : CaptureResult::fallback;
        }
        if (FAILED(result)) {
            source.Reset();
            return CaptureResult::fallback;
        }

        struct Release {
            IDXGIOutputDuplication* output;

            ~Release() { output->ReleaseFrame(); }
        } release{source.Get()};

        // DXGI only updates PointerPosition on a mouse event. A visible
        // system pointer with no separate DXGI overlay may be part of the
        // desktop pixels. Capture without it via GDI on those drivers.
        if (info.LastMouseUpdateTime.QuadPart)
            separate_pointer = info.PointerPosition.Visible;
        if (local_pointer && !separate_pointer) {
            CURSORINFO pointer{sizeof(CURSORINFO)};
            // A cursor can straddle two displays with its hotspot outside this one.
            RECT margin = area;
            InflateRect(&margin, GetSystemMetrics(SM_CXCURSOR), GetSystemMetrics(SM_CYCURSOR));
            if (!GetCursorInfo(&pointer) ||
                ((pointer.flags & CURSOR_SHOWING) && PtInRect(&margin, pointer.ptScreenPos))) {
                have_frame = false;
                return CaptureResult::fallback;
            }
        }

        // Pointer-only notifications carry no changed screen pixels.
        // The controlling viewer already draws its own pointer. View-only
        // clients still get the remote pointer composed by the GDI path.
        if (local_pointer && !info.LastPresentTime.QuadPart) {
            if (cached)
                return force ? CaptureResult::updated : CaptureResult::unchanged;
            // A pointer update alone does not establish a first desktop image.
            return CaptureResult::fallback;
        }
        have_frame = false;
        if (!local_pointer || !readable)
            return CaptureResult::fallback;
        ComPtr<ID3D11Texture2D> frame;
        if (!resource || FAILED(resource.As(&frame)))
            return CaptureResult::fallback;
        D3D11_TEXTURE2D_DESC desc{};
        frame->GetDesc(&desc);
        if (desc.Width != UINT(area.right - area.left) || desc.Height != UINT(area.bottom - area.top))
            return CaptureResult::fallback;
        auto status = reader.video(frame.Get(), picture, limit, force);
        if (status == CaptureResult::fallback)
            readable = false;
        else
            have_frame = true;
        return status;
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

    bool cursor(int source_width, int source_height, const RECT& area) {
        CURSORINFO current{sizeof(CURSORINFO)};
        if (!GetCursorInfo(&current) || !(current.flags & CURSOR_SHOWING) ||
            !PtInRect(&area, current.ptScreenPos))
            return false;
        ICONINFO icon{};
        if (!GetIconInfo(current.hCursor, &icon))
            return false;
        int x = MulDiv(current.ptScreenPos.x - area.left - static_cast<int>(icon.xHotspot), width,
                       source_width);
        int y = MulDiv(current.ptScreenPos.y - area.top - static_cast<int>(icon.yHotspot), height,
                       source_height);
        // The hotspot and bitmap must use the same source DPI. A monochrome
        // cursor stores both AND and XOR planes in its double-height mask.
        BITMAP bitmap{};
        const bool sized = GetObjectW(icon.hbmColor ? icon.hbmColor : icon.hbmMask, sizeof(bitmap),
                                      &bitmap) == sizeof(bitmap);
        const int w = sized ? bitmap.bmWidth : GetSystemMetrics(SM_CXCURSOR);
        const int h = sized ? bitmap.bmHeight / (icon.hbmColor ? 1 : 2) : GetSystemMetrics(SM_CYCURSOR);
        const bool drawn =
            DrawIconEx(memory, x, y, current.hCursor, std::max(1, MulDiv(w, width, source_width)),
                       std::max(1, MulDiv(h, height, source_height)), 0, nullptr, DI_NORMAL) != FALSE;
        if (icon.hbmMask)
            DeleteObject(icon.hbmMask);
        if (icon.hbmColor)
            DeleteObject(icon.hbmColor);
        return drawn;
    }

    bool capture(Picture& picture, int limit, bool force, const RECT& area, bool with_cursor) {
        struct Screen {
            HDC dc{GetDC(nullptr)};

            ~Screen() {
                if (dc)
                    ReleaseDC(nullptr, dc);
            }
        } screen;

        const int w = area.right - area.left, h = area.bottom - area.top;
        check(screen.dc && w > 0 && h > 0, "capture");
        // 4:2:0 video requires even dimensions. Keep the source area unchanged for input mapping.
        const auto size = capture_size(w, h, limit);
        resize(screen.dc, size.cx, size.cy);
        BOOL ok = static_cast<int>(width) == w && static_cast<int>(height) == h
                      ? BitBlt(memory, 0, 0, w, h, screen.dc, area.left, area.top, SRCCOPY | CAPTUREBLT)
                      : StretchBlt(memory, 0, 0, width, height, screen.dc, area.left, area.top, w, h,
                                   SRCCOPY | CAPTUREBLT);
        check(ok != FALSE, "capture");
        const bool drawn = with_cursor && cursor(w, h, area);
        GdiFlush();
        size_t bytes = size_t(width) * height * 4;
        if (!force && picture.cursor == drawn && picture.width == width && picture.height == height &&
            picture.bgra.size() == bytes && memcmp(picture.bgra.data(), pixels, bytes) == 0)
            return false;
        picture.width = width;
        picture.height = height;
        picture.cursor = drawn;
        picture.nv12.clear();
        picture.bgra.assign(pixels, pixels + bytes);
        return true;
    }
};
} // namespace

// Runs only in the job-bound local helper. No sockets, account profile,
// codecs, clipboard, file access or Windows credential handling in this loop.
void console_frames(Pipe& pipe) {
    Surface surface;
    Picture previous;
    Control input(true);
    RECT primary{};
    // An input burst is followed by one frame request. Once the foreground
    // changes, discard the rest of that burst even if LogonUI returns quickly.
    bool interrupted = false;
    auto pause = [&] {
        previous = {};
        primary = {};
        interrupted = false;
        check(pipe.send("wait"), "pipe");
    };
    while (local_station() == Station::locked) {
        auto request = parse(pipe.receive(nullptr, 10000), 384);
        if (str(request, "kind") == "probe") {
            check(!previous.width, "capture");
            const auto kind = login_surface();
            // A key-down can dismiss the curtain. Release held keys only
            // after Windows presents a verified sign-in surface again.
            if (sign_in_surface(kind))
                input.reset();
            check(pipe.send(kind), "pipe");
            continue;
        }
        if (input_event(request)) {
            if (!previous.width || interrupted)
                continue;
            if (!input.apply(request, primary))
                interrupted = true;
            continue;
        }
        const auto limit = number(request, "limit");
        check(str(request, "kind") == "frame" && limit >= 320 && limit <= 1280, "capture");
        if (interrupted || !login_desktop()) {
            pause();
            continue;
        }
        primary = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
        const bool changed =
            surface.capture(previous, limit, flag(request, "force"), primary, flag(request, "cursor"));
        if (!login_desktop()) {
            pause();
            continue;
        }
        if (!changed) {
            check(pipe.send("same"), "pipe");
            continue;
        }
        Json header{{"width", previous.width}, {"height", previous.height}, {"cursor", previous.cursor}};
        check(pipe.send(header.dump()) &&
                  pipe.send(string_view(reinterpret_cast<const char*>(previous.bgra.data()),
                                        previous.bgra.size())),
              "pipe");
    }
}

bool accessible_desktop() {
    DWORD session{};
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || !session ||
        session != WTSGetActiveConsoleSessionId())
        return false;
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

struct DesktopSurface::Impl {
    Surface gdi;
    std::optional<DesktopCapture> desktop;
    RECT area{};
    Clock::time_point retry{};
};

DesktopSurface::DesktopSurface()
    : impl(std::make_unique<Impl>()) {}

DesktopSurface::~DesktopSurface() = default;

bool DesktopSurface::tracked() const {
    return impl->desktop && impl->desktop->available();
}

int DesktopSurface::pointer(const RECT& area) const {
    CURSORINFO cursor{sizeof(CURSORINFO)};
    if (!GetCursorInfo(&cursor) || !(cursor.flags & CURSOR_SHOWING) || !PtInRect(&area, cursor.ptScreenPos))
        return 0;
    static const auto known = [] {
        std::array<HCURSOR, std::size(pointer_shapes)> result{};
        for (size_t i = 0; i < result.size(); ++i)
            result[i] = LoadCursorW(nullptr, pointer_shapes[i]);
        return result;
    }();
    for (size_t i = 0; i < known.size(); ++i)
        if (cursor.hCursor && cursor.hCursor == known[i])
            return int(i);
    return 0;
}

bool DesktopSurface::capture(Picture& picture, const RECT& area, int limit, bool force, bool local_pointer,
                             CaptureMethod& method) {
    // Deliver the first frame without waiting for GPU initialization.
    // A permission refresh alone need not recreate the duplication device.
    if (!EqualRect(&impl->area, &area)) {
        impl->desktop.reset();
        impl->area = area;
        impl->retry = {};
    }
    if (!tracked() && picture.width && Clock::now() >= impl->retry) {
        impl->desktop.emplace(area);
        impl->retry = Clock::now() + 5s;
    }
    if (tracked()) {
        const auto result = impl->desktop->next(picture, area, limit, force, local_pointer);
        if (result != CaptureResult::fallback) {
            method = CaptureMethod::duplication;
            if (result == CaptureResult::updated)
                picture.cursor = false;
            return result == CaptureResult::updated;
        }
    }
    method = tracked() ? CaptureMethod::tracked : CaptureMethod::gdi;
    return impl->gdi.capture(picture, limit, force, area, !local_pointer);
}
} // namespace nl::win

#include "media.hpp"
#include <wincodec.h>
#include <d3d11.h>
#include <dxgi1_2.h>

namespace nl::win {
namespace {
ComPtr<IWICImagingFactory> imaging() {
    ComPtr<IWICImagingFactory> factory;
    hr(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)),
       "codec");
    return factory;
}

bool dimensions(unsigned width, unsigned height) {
    return width > 0 && height > 0 && width <= 2560 && height <= 2560 && width * height <= 2560 * 1440;
}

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
        resize(screen.dc, std::max(1, MulDiv(w, limit, scale)), std::max(1, MulDiv(h, limit, scale)));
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

string encode_jpeg(const Picture& p, float quality) {
    check(dimensions(p.width, p.height) && p.bgra.size() == size_t(p.width) * p.height * 4, "frame");
    auto factory = imaging();
    ComPtr<IWICBitmap> bitmap;
    hr(factory->CreateBitmapFromMemory(p.width, p.height, GUID_WICPixelFormat32bppBGR, p.width * 4,
                                       static_cast<UINT>(p.bgra.size()), const_cast<BYTE*>(p.bgra.data()),
                                       &bitmap),
       "codec");
    ComPtr<IWICBitmapSource> rgb;
    hr(WICConvertBitmapSource(GUID_WICPixelFormat24bppBGR, bitmap.Get(), &rgb), "codec");
    ComPtr<IStream> stream;
    hr(CreateStreamOnHGlobal(nullptr, TRUE, &stream), "codec");
    ComPtr<IWICBitmapEncoder> encoder;
    hr(factory->CreateEncoder(GUID_ContainerFormatJpeg, nullptr, &encoder), "codec");
    hr(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache), "codec");
    ComPtr<IWICBitmapFrameEncode> frame;
    ComPtr<IPropertyBag2> options;
    hr(encoder->CreateNewFrame(&frame, &options), "codec");
    PROPBAG2 property{};
    property.pstrName = const_cast<LPWSTR>(L"ImageQuality");
    VARIANT v{};
    v.vt = VT_R4;
    v.fltVal = quality;
    hr(options->Write(1, &property, &v), "codec");
    hr(frame->Initialize(options.Get()), "codec");
    hr(frame->SetSize(p.width, p.height), "codec");
    WICPixelFormatGUID format = GUID_WICPixelFormat24bppBGR;
    hr(frame->SetPixelFormat(&format), "codec");
    hr(frame->WriteSource(rgb.Get(), nullptr), "codec");
    hr(frame->Commit(), "codec");
    hr(encoder->Commit(), "codec");
    STATSTG stat{};
    hr(stream->Stat(&stat, STATFLAG_NONAME), "codec");
    check(stat.cbSize.QuadPart <= 16 * 1024 * 1024, "frame");
    string encoded(static_cast<size_t>(stat.cbSize.QuadPart), '\0');
    hr(stream->Seek({}, STREAM_SEEK_SET, nullptr), "codec");
    ULONG read{};
    hr(stream->Read(encoded.data(), static_cast<ULONG>(encoded.size()), &read), "codec");
    check(read == encoded.size(), "frame");
    return encoded;
}

Picture decode_jpeg(string_view bytes) {
    check(bytes.size() >= 4 && bytes.size() <= max_frame && bytes.starts_with("\xff\xd8"), "frame");
    auto factory = imaging();
    ComPtr<IWICStream> stream;
    hr(factory->CreateStream(&stream), "codec");
    hr(stream->InitializeFromMemory(reinterpret_cast<BYTE*>(const_cast<char*>(bytes.data())),
                                    static_cast<DWORD>(bytes.size())),
       "frame");
    ComPtr<IWICBitmapDecoder> decoder;
    hr(factory->CreateDecoder(GUID_ContainerFormatJpeg, nullptr, &decoder), "codec");
    hr(decoder->Initialize(stream.Get(), WICDecodeMetadataCacheOnDemand), "frame");
    ComPtr<IWICBitmapFrameDecode> frame;
    hr(decoder->GetFrame(0, &frame), "frame");
    Picture p;
    hr(frame->GetSize(&p.width, &p.height), "frame");
    check(dimensions(p.width, p.height), "frame");
    ComPtr<IWICBitmapSource> converted;
    hr(WICConvertBitmapSource(GUID_WICPixelFormat32bppBGR, frame.Get(), &converted), "frame");
    p.bgra.resize(size_t(p.width) * p.height * 4);
    hr(converted->CopyPixels(nullptr, p.width * 4, static_cast<UINT>(p.bgra.size()), p.bgra.data()),
       "frame");
    return p;
}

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
    if (frame == serial) {
        seen = true;
        changed.notify_one();
    }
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
        auto sent = Clock::now() - 10s;
        int limit = 1920, fast = 0, previous_screen = -1;
        size_t previous_count = 0;
        auto monitors = screens();
        auto checked = Clock::now();
        RECT area{};
        auto interval = 50ms;
        for (;;) {
            auto start = Clock::now();
            {
                std::lock_guard lock(mutex);
                if (stopped)
                    return;
                if (std::exchange(refresh, false))
                    previous_screen = -1;
            }
            if (paused || !accessible_desktop()) {
                // Desktop duplication handles become invalid on a secure desktop switch.
                desktop.reset();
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
                channel->tell({{"kind", "display"}, {"screen", monitor}, {"count", monitors.size()}}, true);
                previous_count = monitors.size();
            }
            previous_screen = monitor;
            bool force = switched || start - sent >= 4s;
            if (!monitor && !desktop)
                desktop.emplace();
            auto delay = monitor == 0 && desktop->available() ? 50ms : interval;
            bool captured = false;
            try {
                if (monitor != 0 || desktop->dirty() || force) {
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
                auto jpeg = encode_jpeg(previous, limit >= 1600 ? 0.82f : 0.70f);
                if (jpeg.size() + 64 > max_frame)
                    jpeg = encode_jpeg(previous, 0.55f);
                if (jpeg.size() + 64 > max_frame && limit > 960) {
                    limit -= 320;
                    previous_screen = -1;
                    continue;
                }
                check(jpeg.size() + 64 <= max_frame, "frame");
                {
                    std::lock_guard lock(mutex);
                    if (stopped)
                        return;
                    if (refresh || paused || selected != monitor || !accessible_desktop())
                        continue;
                    active = area;
                    seen = false;
                    ++serial;
                }
                string payload = "F" + std::to_string(serial) + "." + std::to_string(monitor) + "." + jpeg;
                check(channel->send(payload), "disconnect");
                sent = start;
                std::unique_lock lock(mutex);
                auto done = [&] { return stopped || seen || refresh; };
                if (!changed.wait_for(lock, 2500ms, done)) {
                    lock.unlock();
                    channel->fallback();
                    lock.lock();
                    if (!done() && !paused && accessible_desktop()) {
                        lock.unlock();
                        check(channel->send(payload, true), "disconnect");
                        lock.lock();
                    }
                    // Give the connection watchdog (21 s client, 35 s server) time to
                    // suspend the session. A frame timeout must not cancel recovery.
                    check(changed.wait_for(lock, 40s, done), "timeout");
                }
                if (stopped)
                    return;
                auto latency = Clock::now() - start;
                if (latency > 250ms) {
                    limit = std::max(960, limit - 320);
                    fast = 0;
                } else if (latency < 110ms && ++fast >= 12) {
                    limit = std::min(1920, limit + 320);
                    fast = 0;
                }
                interval = 50ms;
            } else
                interval = std::min(220ms, interval + 20ms);
            std::unique_lock lock(mutex);
            changed.wait_until(lock, start + delay, [&] { return stopped || refresh; });
        }
    } catch (const std::exception& e) {
        notify({{"op", "host_error"}, {"code", e.what()}, {"sid", sid}});
    }
}
} // namespace nl::win

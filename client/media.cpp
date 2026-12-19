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

    void cursor(int source_width, int source_height) {
        CURSORINFO current{sizeof(CURSORINFO)};
        if (!GetCursorInfo(&current) || !(current.flags & CURSOR_SHOWING))
            return;
        ICONINFO icon{};
        if (!GetIconInfo(current.hCursor, &icon))
            return;
        int x = MulDiv(current.ptScreenPos.x - static_cast<int>(icon.xHotspot), width, source_width);
        int y = MulDiv(current.ptScreenPos.y - static_cast<int>(icon.yHotspot), height, source_height);
        DrawIconEx(memory, x, y, current.hCursor,
                   MulDiv(GetSystemMetrics(SM_CXCURSOR), width, source_width),
                   MulDiv(GetSystemMetrics(SM_CYCURSOR), height, source_height), 0, nullptr, DI_NORMAL);
        if (icon.hbmMask)
            DeleteObject(icon.hbmMask);
        if (icon.hbmColor)
            DeleteObject(icon.hbmColor);
    }

    bool capture(Picture& picture, int limit, bool force) {
        struct Screen {
            HDC dc{GetDC(nullptr)};

            ~Screen() {
                if (dc)
                    ReleaseDC(nullptr, dc);
            }
        } screen;

        const int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
        check(screen.dc && w > 0 && h > 0, "capture");
        int scale = std::max({w, h, limit});
        resize(screen.dc, std::max(1, MulDiv(w, limit, scale)), std::max(1, MulDiv(h, limit, scale)));
        BOOL ok =
            static_cast<int>(width) == w && static_cast<int>(height) == h
                ? BitBlt(memory, 0, 0, w, h, screen.dc, 0, 0, SRCCOPY | CAPTUREBLT)
                : StretchBlt(memory, 0, 0, width, height, screen.dc, 0, 0, w, h, SRCCOPY | CAPTUREBLT);
        check(ok != FALSE, "capture");
        cursor(w, h);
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

void Host::ack() {
    std::lock_guard lock(mutex);
    seen = true;
    changed.notify_one();
}

void Host::stop() {
    std::lock_guard lock(mutex);
    stopped = true;
    changed.notify_all();
}

void Host::stream(const std::shared_ptr<Link>& link, const Notify& notify) {
    Com com;
    try {
        DesktopChanges desktop;
        Surface surface;
        Picture previous;
        auto sent = Clock::now() - 10s;
        int limit = 1920, fast = 0;
        auto interval = 50ms;
        for (;;) {
            auto start = Clock::now();
            {
                std::lock_guard lock(mutex);
                if (stopped)
                    return;
            }
            check(accessible_desktop(), "locked");
            bool force = start - sent >= 4s;
            auto delay = desktop.available() ? 50ms : interval;
            if ((desktop.dirty() || force) && surface.capture(previous, limit, force)) {
                auto jpeg = encode_jpeg(previous, limit >= 1600 ? 0.82f : 0.70f);
                if (jpeg.size() + sid_size + 1 > max_frame)
                    jpeg = encode_jpeg(previous, 0.55f);
                check(jpeg.size() + sid_size + 1 <= max_frame, "frame");
                {
                    std::lock_guard lock(mutex);
                    if (stopped)
                        return;
                    seen = false;
                }
                check(accessible_desktop() && link->send("F" + sid + jpeg, true), "disconnect");
                sent = start;
                std::unique_lock lock(mutex);
                check(changed.wait_for(lock, 15s, [&] { return stopped || seen; }), "timeout");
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
            if (changed.wait_until(lock, start + delay, [&] { return stopped; }))
                return;
        }
    } catch (const std::exception& e) {
        notify({{"op", "host_error"}, {"code", e.what()}, {"sid", sid}});
    }
}
} // namespace nl::win

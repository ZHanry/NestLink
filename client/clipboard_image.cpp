#include "clipboard_image.hpp"
#include <wincodec.h>
#include <shlwapi.h>

namespace nl::win {
namespace {
struct Pixels {
    UINT width{}, height{}, stride{};
    string data;

    bool allocate(UINT w, UINT h) {
        if (!w || !h || w > 16384 || h > 16384 || w * h > max_clipboard_bitmap / 4)
            return false;
        width = w;
        height = h;
        stride = (w * 3 + 3) & ~3u;
        data.resize(size_t(height) * stride);
        return true;
    }

    bool from_dib(string_view dib) {
        BITMAPINFOHEADER header{};
        if (dib.size() < sizeof(header))
            return false;
        memcpy(&header, dib.data(), sizeof(header));
        const auto bits = header.biBitCount;
        size_t offset = header.biSize;
        if ((offset != sizeof(header) && offset != sizeof(BITMAPV4HEADER) &&
             offset != sizeof(BITMAPV5HEADER)) ||
            offset > dib.size() || (bits != 24 && bits != 32) || header.biPlanes != 1 || header.biClrUsed ||
            header.biHeight == LONG_MIN || header.biWidth <= 0)
            return false;
        if (header.biCompression == BI_BITFIELDS) {
            constexpr DWORD masks[] = {0xff0000, 0xff00, 0xff};
            if (bits != 32 || dib.size() < sizeof(header) + sizeof(masks) ||
                memcmp(dib.data() + sizeof(header), masks, sizeof(masks)))
                return false;
            offset = std::max(offset, sizeof(header) + sizeof(masks));
        } else if (header.biCompression != BI_RGB)
            return false;
        if (offset == sizeof(BITMAPV5HEADER)) {
            BITMAPV5HEADER v5{};
            memcpy(&v5, dib.data(), sizeof(v5));
            if (v5.bV5ProfileData || v5.bV5ProfileSize)
                return false;
        }
        const auto rows = UINT(std::abs(header.biHeight));
        const auto pitch = (size_t(header.biWidth) * (bits / 8) + 3) & ~size_t(3);
        if (!rows || pitch > (dib.size() - offset) / rows || !allocate(header.biWidth, rows))
            return false;
        for (UINT y = 0; y < height; ++y) {
            auto src = dib.data() + offset + pitch * (header.biHeight > 0 ? height - 1 - y : y);
            auto dest = data.data() + stride * y;
            if (bits == 24)
                memcpy(dest, src, width * 3);
            else
                for (UINT x = 0; x < width; ++x)
                    memcpy(dest + 3 * x, src + 4 * x, 3);
        }
        return true;
    }

    bool from_png(string_view png) {
        if (png.size() < 33 || png.size() > clipboard_png_limit ||
            memcmp(png.data(), "\x89PNG\r\n\x1a\n", 8))
            return false;
        ComPtr<IStream> stream;
        stream.Attach(SHCreateMemStream(reinterpret_cast<const BYTE*>(png.data()), UINT(png.size())));
        ComPtr<IWICBitmapDecoder> decoder;
        ComPtr<IWICBitmapFrameDecode> frame;
        ComPtr<IWICBitmapSource> rgb;
        UINT w{}, h{};
        return stream &&
               SUCCEEDED(CoCreateInstance(CLSID_WICPngDecoder, nullptr, CLSCTX_INPROC_SERVER,
                                          IID_PPV_ARGS(&decoder))) &&
               SUCCEEDED(decoder->Initialize(stream.Get(), WICDecodeMetadataCacheOnDemand)) &&
               SUCCEEDED(decoder->GetFrame(0, &frame)) && SUCCEEDED(frame->GetSize(&w, &h)) &&
               allocate(w, h) &&
               SUCCEEDED(WICConvertBitmapSource(GUID_WICPixelFormat24bppBGR, frame.Get(), &rgb)) &&
               SUCCEEDED(rgb->CopyPixels(nullptr, stride, UINT(data.size()),
                                         reinterpret_cast<BYTE*>(data.data())));
    }

    string png() {
        ComPtr<IStream> output;
        ComPtr<IWICBitmapEncoder> encoder;
        ComPtr<IWICBitmapFrameEncode> frame;
        auto format = GUID_WICPixelFormat24bppBGR;
        STATSTG stat{};
        if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &output)) ||
            FAILED(CoCreateInstance(CLSID_WICPngEncoder, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_PPV_ARGS(&encoder))) ||
            FAILED(encoder->Initialize(output.Get(), WICBitmapEncoderNoCache)) ||
            FAILED(encoder->CreateNewFrame(&frame, nullptr)) || FAILED(frame->Initialize(nullptr)) ||
            FAILED(frame->SetSize(width, height)) || FAILED(frame->SetPixelFormat(&format)) ||
            format != GUID_WICPixelFormat24bppBGR ||
            FAILED(frame->WritePixels(height, stride, UINT(data.size()),
                                      reinterpret_cast<BYTE*>(data.data()))) ||
            FAILED(frame->Commit()) || FAILED(encoder->Commit()) ||
            FAILED(output->Stat(&stat, STATFLAG_NONAME)) || stat.cbSize.QuadPart > clipboard_png_limit ||
            FAILED(output->Seek({}, STREAM_SEEK_SET, nullptr)))
            return {};
        string result(stat.cbSize.LowPart, '\0');
        ULONG count{};
        if (FAILED(output->Read(result.data(), ULONG(result.size()), &count)) || count != result.size())
            return {};
        return result;
    }
};
} // namespace

string clipboard_png(string_view data, bool dib) {
    Pixels pixels;
    if (dib ? pixels.from_dib(data) : pixels.from_png(data))
        return pixels.png();
    return {};
}

string clipboard_dib(string_view png) {
    Pixels pixels;
    if (!pixels.from_png(png))
        return {};
    BITMAPINFOHEADER header{};
    header.biSize = sizeof(header);
    header.biWidth = pixels.width;
    header.biHeight = -LONG(pixels.height);
    header.biPlanes = 1;
    header.biBitCount = 24;
    header.biSizeImage = DWORD(pixels.data.size());
    pixels.data.insert(0, reinterpret_cast<const char*>(&header), sizeof(header));
    return std::move(pixels.data);
}
} // namespace nl::win

#pragma once
#include "video.hpp"
#include <cmath>

namespace nl::win::text_page {
constexpr unsigned W = 2560, H = 1440;

inline Picture sheet(unsigned width = W, unsigned height = H) {
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = LONG(width);
    info.bmiHeader.biHeight = -LONG(2 * height);
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    HDC dc = CreateCompatibleDC(nullptr);
    void* pixels{};
    auto bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
    check(dc && bitmap && pixels, "bitmap");
    auto old_bitmap = SelectObject(dc, bitmap);
    auto font =
        CreateFontW(-17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                    CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    auto old_font = SelectObject(dc, font);
    memset(pixels, 255, size_t(width) * height * 8);
    SetBkMode(dc, TRANSPARENT);
    for (unsigned y = 4, row = 0; y + 20 < 2 * height; y += 23, ++row)
        for (unsigned x = 9; x < width; x += 592) {
            const auto line = std::to_wstring(row + 1000) + L"  renderFrame(" +
                              std::to_wstring((row * 77119 + x * 101) % 100000) + L", true)  画面 · 文件";
            SetTextColor(dc, (row + x) % 5 ? RGB(34, 33, 48) : RGB(200, 40, 60));
            TextOutW(dc, int(x), int(y), line.c_str(), int(line.size()));
        }
    GdiFlush();
    Picture result;
    result.width = width;
    result.height = 2 * height;
    const auto* data = static_cast<const BYTE*>(pixels);
    result.bgra.assign(data, data + size_t(width) * height * 8);
    SelectObject(dc, old_font);
    SelectObject(dc, old_bitmap);
    DeleteObject(font);
    DeleteObject(bitmap);
    DeleteDC(dc);
    return result;
}

inline Picture page(const Picture& text, unsigned offset, bool caret) {
    const auto width = text.width, height = text.height / 2;
    Picture p;
    p.width = width;
    p.height = height;
    const auto first = text.bgra.begin() + ptrdiff_t(size_t(offset) * width * 4);
    p.bgra.assign(first, first + ptrdiff_t(size_t(width) * height * 4));
    for (unsigned y = 20; y < 40; ++y)
        memset(&p.bgra[(size_t(y) * width + 20) * 4], caret ? 0 : 255, 8);
    return p;
}

// A marker nine columns from the right and a bright final eight columns
// detect either a truncated hardware block or a rescaled padded picture.
inline void mark_right_edge(Picture& image) {
    for (unsigned y = 0; y < image.height; ++y) {
        auto end = image.bgra.data() + 4 * (size_t(y) + 1) * image.width;
        memset(end - 32 * 4, 255, 32 * 4);
        memset(end - 9 * 4, 0, 3);
    }
}

inline int luma(const BYTE* p) {
    return (29 * p[0] + 150 * p[1] + 77 * p[2] + 128) >> 8;
}

struct Score {
    uint64_t error{}, count{}, kept{}, original{};

    void add(const Picture& a, const Picture& b, unsigned first_row = 60) {
        check(a.width == b.width && a.height == b.height && a.bgra.size() == b.bgra.size(), "decoded size");
        for (unsigned y = first_row; y < a.height; ++y) // the caret is above this band
            for (unsigned x = 0; x + 1 < a.width; ++x) {
                const auto p = (size_t(y) * a.width + x) * 4;
                const int s = luma(&a.bgra[p]), d = luma(&b.bgra[p]);
                const int gs = luma(&a.bgra[p + 4]) - s, gd = luma(&b.bgra[p + 4]) - d;
                error += uint64_t((s - d) * (s - d));
                ++count;
                original += uint64_t(std::abs(gs));
                if (gs * gd > 0)
                    kept += uint64_t(std::min(std::abs(gs), std::abs(gd)));
            }
    }

    double psnr() const {
        return 10. * std::log10(255. * 255. * double(count) / double(std::max<uint64_t>(1, error)));
    }

    double edge() const { return double(kept) / double(std::max<uint64_t>(1, original)); }
};
} // namespace nl::win::text_page

#pragma once
#include "platform.hpp"
#include <d2d1.h>
#include <dwrite.h>
#include <map>
#include <tuple>

namespace nl::win {
using Color = uint32_t;
using Point = D2D1_POINT_2F;

namespace palette {
constexpr Color white = 0xffffff, backdrop = 0xf6f7fb, ink = 0x202136, mid = 0x535770, muted = 0x737991;
constexpr Color line = 0xe5e6ef, lavender = 0xefebff, purple = 0x6a46d8, purple_dark = 0x5532c1;
constexpr Color green = 0x148265, mint = 0xe5f8f0, red = 0xc83e56, rose = 0xffedf1, amber = 0xa5681d;
} // namespace palette

struct Box {
    float x{}, y{}, w{}, h{};

    float right() const { return x + w; }

    float bottom() const { return y + h; }

    Box inset(float px) const { return {x + px, y + px, w - 2 * px, h - 2 * px}; }

    D2D1_RECT_F rect() const { return {x, y, right(), bottom()}; }

    bool contains(float a, float b) const { return a >= x && a < right() && b >= y && b < bottom(); }
};
enum class Align { left, center, right };
enum class Icon {
    monitor,
    globe,
    network,
    add,
    copy,
    arrow,
    close,
    shield,
    check,
    chevron,
    back,
    logout,
    refresh,
    link,
    eye,
    eye_off,
    mute,
    more,
    trash,
    person,
    gear,
    alert,
    box,
    power,
    full,
    shrink,
    lock,
    server,
    key
};

class Canvas {
    ComPtr<ID2D1Factory> factory;
    ComPtr<IDWriteFactory> text_factory;
    ComPtr<ID2D1RenderTarget> target;
    ComPtr<ID2D1DCRenderTarget> dc_target;
    ComPtr<ID2D1HwndRenderTarget> window_target;
    ComPtr<ID2D1Bitmap> video;
    Clock::time_point retry_video{};
    ComPtr<ID2D1SolidColorBrush> brush;
    ComPtr<ID2D1StrokeStyle> rounded;
    std::map<std::tuple<float, bool, Align, bool>, ComPtr<IDWriteTextFormat>> fonts;
    ID2D1SolidColorBrush* color(Color c, float alpha = 1);
    void initialize();
    void start(float dpi);

public:
    void begin(HDC dc, const RECT& bounds, float dpi);
    bool begin_video(HWND window, const RECT& bounds, float dpi, const RECT& content, unsigned width,
                     unsigned height, const BYTE* pixels);
    bool draw_frame(float dpi, const RECT& content, unsigned width, unsigned height, const BYTE* pixels);
    void reset_target();
    bool end();
    void push(Box b);
    void pop();
    void rect(Box b, Color c, float radius = 0, float alpha = 1);
    void stroke(Box b, Color c, float radius = 0, float weight = 1);
    void gradient(Box b, Color from, Color to, float radius = 0);
    void circle(float x, float y, float r, Color c, float alpha = 1);
    void ring(float x, float y, float r, Color c, float width = 1);
    void line(float x, float y, float u, float v, Color c, float width = 1);
    void poly(std::initializer_list<Point> points, Color c, float width = 1);
    void text(Box b, wstring_view s, float size, Color c, bool strong = false, Align align = Align::left,
              bool wrap = false);
    void icon(Icon icon, float x, float y, float size, Color c, float thickness = 1.8f);
    void brand(float x, float y, float size);
    void illustration(float cx, float cy, float scale);
};
} // namespace nl::win

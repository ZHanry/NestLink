#include "canvas.hpp"
#include <cmath>

namespace nl::win {
using namespace palette;

namespace {
auto rgb(Color c, float alpha = 1) {
    return D2D1::ColorF(c, alpha);
}
} // namespace

void Canvas::initialize() {
    if (!factory) {
        hr(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, factory.GetAddressOf()), "display");
        hr(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                               reinterpret_cast<IUnknown**>(text_factory.GetAddressOf())),
           "display");
        auto style = D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND,
                                                 D2D1_CAP_STYLE_ROUND, D2D1_LINE_JOIN_ROUND);
        hr(factory->CreateStrokeStyle(style, nullptr, 0, &rounded), "display");
    }
}

void Canvas::reset_target() {
    brush.Reset();
    video.Reset();
    target.Reset();
    window_target.Reset();
    dc_target.Reset();
}

void Canvas::begin(HDC dc, const RECT& bounds, float dpi) {
    initialize();
    if (!dc_target) {
        reset_target();
        auto spec = D2D1::RenderTargetProperties(
            D2D1_RENDER_TARGET_TYPE_DEFAULT,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE));
        hr(factory->CreateDCRenderTarget(&spec, &dc_target), "display");
        target = dc_target;
        hr(target->CreateSolidColorBrush(rgb(white), &brush), "display");
    }
    hr(dc_target->BindDC(dc, &bounds), "display");
    start(dpi);
    target->Clear(rgb(white));
}

void Canvas::start(float dpi) {
    target->SetDpi(dpi, dpi);
    target->BeginDraw();
    target->SetTransform(D2D1::Matrix3x2F::Identity());
    target->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
}

bool Canvas::begin_video(HWND window, const RECT& bounds, float dpi, const RECT& content, unsigned width,
                         unsigned height, const BYTE* pixels) {
    if (Clock::now() < retry_video)
        return false;
    initialize();
    const auto size = D2D1::SizeU(bounds.right, bounds.bottom);
    auto fail = [&] {
        reset_target();
        retry_video = Clock::now() + 3s;
        return false;
    };
    if (!window_target || window_target->GetHwnd() != window) {
        reset_target();
        const auto spec = D2D1::RenderTargetProperties(
            D2D1_RENDER_TARGET_TYPE_HARDWARE,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE));
        const auto props = D2D1::HwndRenderTargetProperties(window, size, D2D1_PRESENT_OPTIONS_IMMEDIATELY);
        if (FAILED(factory->CreateHwndRenderTarget(spec, props, &window_target)) ||
            FAILED(window_target->CreateSolidColorBrush(rgb(white), &brush)))
            return fail();
        target = window_target;
    } else {
        const auto previous = window_target->GetPixelSize();
        if ((previous.width != size.width || previous.height != size.height) &&
            FAILED(window_target->Resize(size)))
            return fail();
    }
    start(dpi);
    if (draw_frame(dpi, content, width, height, pixels))
        return true;
    target->EndDraw();
    return fail();
}

bool Canvas::draw_frame(float dpi, const RECT& content, unsigned width, unsigned height,
                        const BYTE* pixels) {
    if (!video || video->GetPixelSize().width != width || video->GetPixelSize().height != height) {
        video.Reset();
        const auto props = D2D1::BitmapProperties(target->GetPixelFormat(), 96.f, 96.f);
        if (FAILED(target->CreateBitmap(D2D1::SizeU(width, height), props, &video)))
            return false;
    }
    if (FAILED(video->CopyFromMemory(nullptr, pixels, width * 4)))
        return false;
    target->Clear(rgb(0x161624));
    const auto factor = 96.f / dpi;
    const auto rect = D2D1::RectF(content.left * factor, content.top * factor, content.right * factor,
                                  content.bottom * factor);
    const bool exact =
        LONG(width) == content.right - content.left && LONG(height) == content.bottom - content.top;
    target->DrawBitmap(video.Get(), rect, 1.f,
                       exact ? D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR
                             : D2D1_BITMAP_INTERPOLATION_MODE_LINEAR);
    return true;
}

bool Canvas::end() {
    if (FAILED(target->EndDraw())) {
        if (window_target) {
            InvalidateRect(window_target->GetHwnd(), nullptr, FALSE);
            retry_video = Clock::now() + 3s;
        }
        reset_target();
        return false;
    }
    return true;
}

ID2D1SolidColorBrush* Canvas::color(Color c, float alpha) {
    brush->SetColor(rgb(c, alpha));
    return brush.Get();
}

void Canvas::push(Box b) {
    target->PushAxisAlignedClip(b.rect(), D2D1_ANTIALIAS_MODE_ALIASED);
}

void Canvas::pop() {
    target->PopAxisAlignedClip();
}

void Canvas::rect(Box b, Color c, float radius, float alpha) {
    if (radius)
        target->FillRoundedRectangle(D2D1::RoundedRect(b.rect(), radius, radius), color(c, alpha));
    else
        target->FillRectangle(b.rect(), color(c, alpha));
}

void Canvas::stroke(Box b, Color c, float radius, float weight) {
    target->DrawRoundedRectangle(D2D1::RoundedRect(b.rect(), radius, radius), color(c), weight);
}

void Canvas::gradient(Box b, Color from, Color to, float radius) {
    D2D1_GRADIENT_STOP stops[] = {{0, rgb(from)}, {1, rgb(to)}};
    ComPtr<ID2D1GradientStopCollection> collection;
    ComPtr<ID2D1LinearGradientBrush> fill;
    if (SUCCEEDED(target->CreateGradientStopCollection(stops, 2, &collection)) &&
        SUCCEEDED(target->CreateLinearGradientBrush(
            D2D1::LinearGradientBrushProperties({b.x, b.y}, {b.right(), b.bottom()}), collection.Get(),
            &fill)))
        target->FillRoundedRectangle(D2D1::RoundedRect(b.rect(), radius, radius), fill.Get());
    else
        rect(b, from, radius);
}

void Canvas::circle(float x, float y, float r, Color c, float alpha) {
    target->FillEllipse(D2D1::Ellipse({x, y}, r, r), color(c, alpha));
}

void Canvas::ring(float x, float y, float r, Color c, float weight) {
    target->DrawEllipse(D2D1::Ellipse({x, y}, r, r), color(c), weight);
}

void Canvas::line(float x, float y, float u, float v, Color c, float width) {
    target->DrawLine({x, y}, {u, v}, color(c), width, rounded.Get());
}

void Canvas::poly(std::initializer_list<Point> points, Color c, float width) {
    if (points.size() < 2)
        return;
    auto last = *points.begin();
    for (auto p = points.begin() + 1; p != points.end(); ++p) {
        line(last.x, last.y, p->x, p->y, c, width);
        last = *p;
    }
}

void Canvas::text(Box b, wstring_view s, float size, Color c, bool strong, Align align, bool wrap) {
    if (s.empty() || b.w <= 0 || b.h <= 0)
        return;
    auto& font = fonts[{size, strong, align, wrap}];
    if (!font) {
        hr(text_factory->CreateTextFormat(L"Microsoft YaHei UI", nullptr,
                                          strong ? DWRITE_FONT_WEIGHT_SEMI_BOLD : DWRITE_FONT_WEIGHT_NORMAL,
                                          DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size,
                                          L"zh-CN", &font),
           "display");
        font->SetTextAlignment(
            align == Align::left
                ? DWRITE_TEXT_ALIGNMENT_LEADING
                : (align == Align::right ? DWRITE_TEXT_ALIGNMENT_TRAILING : DWRITE_TEXT_ALIGNMENT_CENTER));
        font->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        font->SetWordWrapping(wrap ? DWRITE_WORD_WRAPPING_WRAP : DWRITE_WORD_WRAPPING_NO_WRAP);
        DWRITE_TRIMMING trim{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
        ComPtr<IDWriteInlineObject> ellipsis;
        if (SUCCEEDED(text_factory->CreateEllipsisTrimmingSign(font.Get(), &ellipsis)))
            font->SetTrimming(&trim, ellipsis.Get());
    }
    target->DrawText(s.data(), static_cast<UINT32>(s.size()), font.Get(), b.rect(), color(c),
                     D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void Canvas::icon(Icon icon, float x, float y, float size, Color c, float thickness) {
    D2D1_MATRIX_3X2_F old;
    target->GetTransform(&old);
    auto k = size / 24;
    target->SetTransform(D2D1::Matrix3x2F(k, 0, 0, k, x, y) * old);
    auto path = [&](std::initializer_list<Point> p) { poly(p, c, thickness); };
    auto dot = [&](float a, float b, float r) { ring(a, b, r, c, thickness); };
    auto box = [&](float a, float b, float w, float h, float r) { stroke({a, b, w, h}, c, r, thickness); };
    switch (icon) {
        case Icon::monitor:
            box(2, 3, 20, 14, 2);
            path({{12, 17}, {12, 21}});
            path({{7, 21}, {17, 21}});
            break;
        case Icon::globe:
            dot(12, 12, 9.5f);
            target->DrawEllipse(D2D1::Ellipse({12, 12}, 4.4f, 9.5f), color(c), thickness);
            path({{3, 9}, {21, 9}});
            path({{3, 15}, {21, 15}});
            break;
        case Icon::network:
            box(9, 2, 6, 6, 1.5f);
            box(2, 16, 6, 6, 1.5f);
            box(16, 16, 6, 6, 1.5f);
            path({{5, 16}, {5, 12}, {19, 12}, {19, 16}});
            path({{12, 8}, {12, 12}});
            break;
        case Icon::add:
            path({{5, 12}, {19, 12}});
            path({{12, 5}, {12, 19}});
            break;
        case Icon::copy:
            box(8, 8, 13, 13, 2);
            path({{5, 16}, {3, 16}, {3, 3}, {16, 3}, {16, 5}});
            break;
        case Icon::arrow:
            path({{4, 12}, {20, 12}});
            path({{13, 5}, {20, 12}, {13, 19}});
            break;
        case Icon::close:
            path({{6, 6}, {18, 18}});
            path({{6, 18}, {18, 6}});
            break;
        case Icon::shield:
            path({{12, 2}, {20, 5}, {20, 12}, {18, 17}, {12, 22}, {6, 17}, {4, 12}, {4, 5}, {12, 2}});
            path({{8, 12}, {11, 15}, {16, 9}});
            break;
        case Icon::check:
            path({{4, 12}, {10, 18}, {20, 6}});
            break;
        case Icon::chevron:
            path({{9, 5}, {16, 12}, {9, 19}});
            break;
        case Icon::back:
            path({{15, 5}, {8, 12}, {15, 19}});
            break;
        case Icon::logout:
            path({{11, 3}, {4, 3}, {4, 21}, {11, 21}});
            path({{9, 12}, {21, 12}});
            path({{16, 7}, {21, 12}, {16, 17}});
            break;
        case Icon::refresh:
            path({{21, 4}, {21, 10}, {15, 10}});
            path({{21, 10}, {18, 5}, {13, 3}, {8, 4}, {5, 6}, {3, 10}});
            path({{3, 20}, {3, 14}, {9, 14}});
            path({{3, 14}, {6, 19}, {11, 21}, {16, 20}, {19, 18}, {21, 14}});
            break;
        case Icon::link:
            path({{11, 7}, {14, 4}, {18, 3}, {21, 6}, {21, 10}, {16, 15}, {12, 15}});
            path({{13, 17}, {10, 20}, {6, 21}, {3, 18}, {3, 14}, {8, 9}, {12, 9}});
            path({{9, 15}, {15, 9}});
            break;
        case Icon::mute:
            path({{2, 9}, {6, 9}, {12, 4}, {12, 20}, {6, 15}, {2, 15}, {2, 9}});
            path({{16, 9}, {22, 15}});
            path({{16, 15}, {22, 9}});
            break;
        case Icon::eye:
        case Icon::eye_off:
            path({{2, 12}, {6, 7}, {12, 5}, {18, 7}, {22, 12}, {18, 17}, {12, 19}, {6, 17}, {2, 12}});
            dot(12, 12, 3);
            if (icon == Icon::eye_off)
                path({{3, 3}, {21, 21}});
            break;
        case Icon::more:
            for (float a : {5.f, 12.f, 19.f})
                circle(a, 12, 1.7f, c);
            break;
        case Icon::trash:
            path({{3, 6}, {21, 6}});
            path({{9, 6}, {9, 3}, {15, 3}, {15, 6}});
            path({{6, 7}, {7, 21}, {17, 21}, {18, 7}});
            path({{10, 10}, {10, 17}});
            path({{14, 10}, {14, 17}});
            break;
        case Icon::person:
            dot(12, 7, 4);
            path({{4, 21}, {4, 18}, {7, 15}, {17, 15}, {20, 18}, {20, 21}});
            break;
        case Icon::gear:
            dot(12, 12, 7.7f);
            dot(12, 12, 3);
            for (int i = 0; i < 8; i++) {
                auto a = static_cast<float>(i) * 0.78539816f;
                line(12 + std::cos(a) * 8, 12 + std::sin(a) * 8, 12 + std::cos(a) * 10,
                     12 + std::sin(a) * 10, c, thickness + 0.5f);
            }
            break;
        case Icon::alert:
            dot(12, 12, 9);
            path({{12, 7}, {12, 13}});
            circle(12, 17, 1, c);
            break;
        case Icon::box:
            box(3, 5, 18, 15, 2);
            path({{3, 10}, {21, 10}});
            break;
        case Icon::power:
            dot(12, 13, 8);
            path({{12, 2}, {12, 13}});
            break;
        case Icon::full:
            path({{3, 9}, {3, 3}, {9, 3}});
            path({{15, 3}, {21, 3}, {21, 9}});
            path({{3, 15}, {3, 21}, {9, 21}});
            path({{15, 21}, {21, 21}, {21, 15}});
            break;
        case Icon::shrink:
            path({{3, 9}, {9, 9}, {9, 3}});
            path({{15, 3}, {15, 9}, {21, 9}});
            path({{3, 15}, {9, 15}, {9, 21}});
            path({{15, 21}, {15, 15}, {21, 15}});
            break;
        case Icon::lock:
            box(4, 10, 16, 11, 2);
            path({{7, 10}, {7, 6}, {9, 3}, {15, 3}, {17, 6}, {17, 10}});
            path({{12, 14}, {12, 17}});
            break;
        case Icon::server:
            box(3, 3, 18, 7, 2);
            box(3, 14, 18, 7, 2);
            circle(7, 6.5f, 1, c);
            circle(7, 17.5f, 1, c);
            break;
        case Icon::key:
            dot(8, 15, 5);
            path({{12, 11}, {20, 3}, {22, 5}});
            path({{17, 6}, {20, 9}});
            break;
    }
    target->SetTransform(old);
}

void Canvas::brand(float x, float y, float size) {
    float s = size / 512;
    rect({x, y, size, size}, 0x7850b2, size * 0.23f);
    poly({{x + 154 * s, y + 342 * s}, {x + 154 * s, y + 196 * s}, {x + 200 * s, y + 150 * s}}, white,
         44 * s);
    poly({{x + 358 * s, y + 170 * s}, {x + 358 * s, y + 316 * s}, {x + 312 * s, y + 362 * s}}, white,
         44 * s);
    line(x + 190 * s, y + 190 * s, x + 322 * s, y + 322 * s, white, 44 * s);
}

void Canvas::illustration(float cx, float cy, float scale) {
    D2D1_MATRIX_3X2_F old;
    target->GetTransform(&old);
    target->SetTransform(D2D1::Matrix3x2F(scale, 0, 0, scale, cx, cy) * old);
    ring(0, 0, 151, 0xe0dbfc, 1.4f);
    circle(0, 0, 115, 0xdcd4fc, 0.38f);
    ring(0, 0, 113, 0xcfc4fa, 1.3f);
    circle(0, 0, 78, 0xc9bef8, 0.48f);
    circle(0, 0, 59, white, 0.78f);
    auto tile = [&](float x, float y, Icon glyph, Color c) {
        for (int i = 4; i <= 9; ++i)
            circle(x * i / 12, y * i / 12, 2, 0xb3a4ef);
        rect({x - 31, y - 24, 62, 62}, 0x5741a0, 18, 0.06f);
        rect({x - 29, y - 29, 58, 58}, white, 17);
        stroke({x - 29, y - 29, 58, 58}, 0xe6e2fd, 17);
        icon(glyph, x - 14, y - 14, 28, c);
    };
    tile(-123, -58, Icon::monitor, purple);
    tile(114, -82, Icon::globe, 0x337fc8);
    tile(95, 93, Icon::network, green);
    circle(-85, 76, 5, 0x9673eb);
    circle(10, -113, 5, 0x9d88eb);
    circle(-134, 70, 6, 0x73cfb8);
    circle(143, 48, 4, 0xb09aef);
    rect({-44, -35, 88, 90}, 0x6044b5, 22, 0.10f);
    brand(-43, -43, 86);
    circle(35, 34, 13, white);
    circle(35, 34, 9, 0x19b88a);
    target->SetTransform(old);
}
} // namespace nl::win

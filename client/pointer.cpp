#include "pointer.hpp"
#include <bit>
#include <cstring>
#include <cmath>
#include <shellscalingapi.h>
#include <wincrypt.h>

namespace nl::win {
namespace {
struct BitmapDeleter {
    void operator()(HBITMAP bitmap) const { DeleteObject(bitmap); }
};

using Bitmap = std::unique_ptr<std::remove_pointer_t<HBITMAP>, BitmapDeleter>;

struct ScreenDc {
    HDC dc = GetDC(nullptr);

    ~ScreenDc() {
        if (dc)
            ReleaseDC(nullptr, dc);
    }
};

bool read_plane(HDC dc, HBITMAP bitmap, int w, int h, std::vector<uint32_t>& out) {
    BITMAPINFO info{};
    info.bmiHeader = {sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB};
    out.resize(size_t(w) * h);
    return GetDIBits(dc, bitmap, 0, UINT(h), out.data(), &info, DIB_RGB_COLORS) == h;
}

// Area average with alpha weights: sharp when enlarged, smooth when reduced.
std::vector<uint32_t> resample(const std::vector<uint32_t>& in, int w, int h, int tw, int th) {
    std::vector<uint32_t> out(size_t(tw) * th);
    const double sx = double(w) / tw, sy = double(h) / th;
    for (int y = 0; y < th; ++y)
        for (int x = 0; x < tw; ++x) {
            const double x0 = x * sx, x1 = x0 + sx, y0 = y * sy, y1 = y0 + sy;
            double alpha = 0, sum[3]{};
            for (int j = int(y0); j < h && j < y1; ++j)
                for (int i = int(x0); i < w && i < x1; ++i) {
                    const uint32_t p = in[size_t(j) * w + i];
                    const double weight = (std::min(x1, i + 1.) - std::max(x0, double(i))) *
                                          (std::min(y1, j + 1.) - std::max(y0, double(j))) * (p >> 24);
                    alpha += weight;
                    for (int k = 0; k < 3; ++k)
                        sum[k] += weight * ((p >> (8 * k)) & 255);
                }
            const auto a = std::min(255u, unsigned(alpha / (sx * sy) + .5));
            if (!a)
                continue;
            uint32_t value = a << 24;
            for (int k = 0; k < 3; ++k)
                value |= std::min(255u, unsigned(sum[k] / alpha + .5)) << (8 * k);
            out[size_t(y) * tw + x] = value;
        }
    return out;
}

// Token below 128: token + 1 literal pixels. Otherwise a run of token - 126.
string pack(const std::vector<uint32_t>& px) {
    string out;
    const auto put = [&](size_t at, size_t n) {
        out.append(reinterpret_cast<const char*>(&px[at]), n * 4);
    };
    for (size_t i = 0; i < px.size();) {
        size_t run = 1;
        while (i + run < px.size() && run < 129 && px[i + run] == px[i])
            ++run;
        if (run > 1) {
            out += char(run + 126);
            put(i, 1);
            i += run;
            continue;
        }
        size_t end = i + 1;
        while (end < px.size() && end - i < 128 && (end + 1 == px.size() || px[end] != px[end + 1]))
            ++end;
        out += char(end - i - 1);
        put(i, end - i);
        i = end;
    }
    return out;
}

bool unpack(string_view in, size_t count, std::vector<uint32_t>& px) {
    px.clear();
    px.reserve(count);
    while (!in.empty()) {
        const auto token = uint8_t(in[0]);
        in.remove_prefix(1);
        const bool run = token >= 128;
        const size_t n = run ? token - 126u : token + 1u, bytes = run ? 4 : n * 4;
        if (n > count - px.size() || in.size() < bytes)
            return false;
        const auto at = px.size();
        px.resize(at + n);
        std::memcpy(&px[at], in.data(), bytes);
        if (run)
            std::fill(px.begin() + ptrdiff_t(at) + 1, px.end(), px[at]);
        in.remove_prefix(bytes);
    }
    return px.size() == count;
}

string to_base64(const string& in) {
    const auto bytes = reinterpret_cast<const BYTE*>(in.data());
    constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    DWORD size = 0;
    if (!CryptBinaryToStringA(bytes, DWORD(in.size()), flags, nullptr, &size))
        return {};
    string out(size, '\0');
    if (!CryptBinaryToStringA(bytes, DWORD(in.size()), flags, out.data(), &size))
        return {};
    out.resize(size);
    return out;
}

string from_base64(const string& in) {
    if (in.empty() || in.size() > max_pointer_text)
        return {};
    string out(max_pointer_bytes, '\0');
    DWORD size = DWORD(out.size());
    if (!CryptStringToBinaryA(in.data(), DWORD(in.size()), CRYPT_STRING_BASE64,
                              reinterpret_cast<BYTE*>(out.data()), &size, nullptr, nullptr))
        return {};
    out.resize(size);
    return out;
}

int system_shape(HCURSOR cursor) {
    static const auto known = [] {
        std::array<HCURSOR, std::size(pointer_shapes)> result{};
        for (size_t i = 0; i < result.size(); ++i)
            result[i] = LoadCursorW(nullptr, pointer_shapes[i]);
        return result;
    }();
    for (size_t i = 0; i < known.size(); ++i)
        if (cursor == known[i])
            return int(i);
    return pointer_custom;
}

PointerImage pointer_dot() {
    PointerImage dot{5, 5, 2, 2, 1, 96, 1, std::vector<uint32_t>(25, 0xff000000)};
    for (int y = 1; y < 4; ++y)
        for (int x = 1; x < 4; ++x)
            dot.bgra[size_t(y) * 5 + x] = 0xffffffff;
    return dot;
}

bool opaque_somewhere(const std::vector<uint32_t>& px) {
    return std::any_of(px.begin(), px.end(), [](uint32_t p) { return p >> 24; });
}
} // namespace

std::vector<uint32_t> pointer_pixels(const std::vector<uint32_t>& mask, const std::vector<uint32_t>& color,
                                     int w, int h) {
    if (w <= 0 || h <= 0 || w > max_pointer_source || h > max_pointer_source)
        return {};
    const size_t count = size_t(w) * h;
    if (mask.size() != (color.empty() ? count * 2 : count) || (!color.empty() && color.size() != count))
        return {};
    const bool mono = color.empty(), alpha = !mono && opaque_somewhere(color);
    std::vector<uint32_t> out(count);
    std::vector<size_t> inverted;
    for (size_t i = 0; i < count; ++i) {
        const uint32_t p = mono ? mask[count + i] : color[i], rgb = p & 0xffffff;
        if (alpha)
            out[i] = p >> 24 ? p : 0;
        else if (!(mask[i] & 0xffffff))
            out[i] = 0xff000000 | rgb;
        else if (rgb) {
            out[i] = 0xff000000;
            inverted.push_back(i);
        }
    }
    // Alpha cannot invert the desktop. Black on white is visible anywhere.
    for (const auto i : inverted) {
        const int x = int(i % w), y = int(i / w);
        for (int ny = std::max(0, y - 1); ny <= std::min(h - 1, y + 1); ++ny)
            for (int nx = std::max(0, x - 1); nx <= std::min(w - 1, x + 1); ++nx)
                if (auto& p = out[size_t(ny) * w + nx]; !p)
                    p = 0xffffffff;
    }
    return out;
}

PointerState read_pointer(HCURSOR cursor, int dpi, int span) {
    PointerState state; // The arrow is the fallback.
    ICONINFO info{};
    if (!cursor || !GetIconInfo(cursor, &info))
        return state;
    const Bitmap mask(info.hbmMask), color(info.hbmColor);
    BITMAP bitmap{};
    if (!mask || !GetObjectW(mask.get(), sizeof bitmap, &bitmap))
        return state;
    const int w = bitmap.bmWidth, h = color ? bitmap.bmHeight : bitmap.bmHeight / 2;
    if (w < 1 || h < 1 || w > max_pointer_source || h > max_pointer_source)
        return state;
    const ScreenDc screen;
    std::vector<uint32_t> and_plane, color_plane;
    if (!screen.dc || !read_plane(screen.dc, mask.get(), w, color ? h : h * 2, and_plane) ||
        (color && !read_plane(screen.dc, color.get(), w, h, color_plane)))
        return state;
    const auto pixels = pointer_pixels(and_plane, color_plane, w, h);
    if (!opaque_somewhere(pixels)) {
        state.shape = pointer_hidden; // Applications also hide with a blank cursor.
        return state;
    }
    for (int scale = 1;; scale *= 2) {
        const int tw = (w + scale - 1) / scale, th = (h + scale - 1) / scale;
        if (std::max(tw, th) > max_pointer_edge)
            continue;
        auto reduced = scale == 1 ? pixels : resample(pixels, w, h, tw, th);
        const auto packed = pack(reduced);
        if (packed.size() > max_pointer_bytes)
            continue; // 32 x 32 always fits, even as noise.
        state.data = to_base64(packed);
        if (state.data.empty() || !opaque_somewhere(reduced))
            return {};
        state.shape = pointer_custom;
        state.image = {tw,
                       th,
                       std::min(int(std::min<DWORD>(info.xHotspot, w - 1)) / scale, tw - 1),
                       std::min(int(std::min<DWORD>(info.yHotspot, h - 1)) / scale, th - 1),
                       scale,
                       std::clamp(dpi, 96, 960),
                       std::clamp(span, 1, 32768),
                       std::move(reduced)};
        return state;
    }
}

const PointerState& PointerReader::read(const RECT& area, Clock::time_point now) {
    CURSORINFO info{sizeof(CURSORINFO)};
    if (!GetCursorInfo(&info)) {
        seen = nullptr;
        return set({});
    }
    int shape = 0;
    if (PtInRect(&area, info.ptScreenPos)) {
        // Touch input or a missing mouse hides the pointer without the
        // application asking for it. Keep the real shape in both cases.
        const bool masked = (info.flags & CURSOR_SUPPRESSED) || !GetSystemMetrics(SM_MOUSEPRESENT);
        if (!info.hCursor)
            shape = masked ? 0 : pointer_hidden;
        else if (!(info.flags & CURSOR_SHOWING) && !masked)
            shape = pointer_hidden;
        else
            shape = system_shape(info.hCursor);
    }
    PointerState next{shape};
    if (shape == pointer_custom) {
        if (info.hCursor == seen && EqualRect(&area, &seen_area) && now < again)
            return state;
        UINT dpi = 96, unused = 96;
        GetDpiForMonitor(MonitorFromRect(&area, MONITOR_DEFAULTTONEAREST), MDT_EFFECTIVE_DPI, &dpi,
                         &unused);
        next = read_pointer(info.hCursor, int(dpi), int(area.right - area.left));
        seen = info.hCursor;
        seen_area = area;
        // Handles can be reused. Retry a failed read sooner.
        again = now + (next.shape ? 350ms : 100ms);
    } else
        seen = nullptr;
    return set(std::move(next));
}

const PointerState& PointerReader::set(PointerState next) {
    if (!(next == state)) {
        state = std::move(next);
        ++revision;
    }
    return state;
}

Json pointer_message(const PointerState& state, int monitor) {
    Json j{{"kind", "pointer"}, {"shape", state.shape}, {"screen", monitor}};
    if (state.shape == pointer_custom) {
        const auto& p = state.image;
        j["w"] = p.width;
        j["h"] = p.height;
        j["x"] = p.x;
        j["y"] = p.y;
        j["scale"] = p.scale;
        j["dpi"] = p.dpi;
        j["span"] = p.span;
        j["data"] = state.data;
    }
    return j;
}

bool pointer_update(const Json& j) {
    const int shape = number(j, "shape", -3);
    if (known_pointer(shape) || shape == pointer_hidden)
        return true;
    const auto data = j.find("data");
    return shape == pointer_custom && data != j.end() && data->is_string() &&
           data->get_ref<const string&>().size() <= max_pointer_text;
}

std::optional<PointerImage> PointerImage::parse(const Json& j) {
    if (!pointer_update(j) || number(j, "shape", -3) != pointer_custom)
        return {};
    PointerImage p{number(j, "w"),     number(j, "h"),   number(j, "x"),    number(j, "y"),
                   number(j, "scale"), number(j, "dpi"), number(j, "span"), {}};
    if (p.width < 1 || p.width > max_pointer_edge || p.height < 1 || p.height > max_pointer_edge ||
        p.x < 0 || p.x >= p.width || p.y < 0 || p.y >= p.height || p.scale < 1 || p.scale > 64 ||
        !std::has_single_bit(unsigned(p.scale)) || p.dpi < 96 || p.dpi > 960 || p.span < 1 ||
        p.span > 32768)
        return {};
    if (!unpack(from_base64(j.find("data")->get_ref<const string&>()), size_t(p.width) * p.height,
                p.bgra) ||
        !opaque_somewhere(p.bgra))
        return {};
    return p;
}

SIZE PointerImage::present(unsigned viewer_dpi, int content_width) const {
    const double edge = std::max(width, height), host = edge * scale;
    // Small art may not follow the host DPI. Do not shrink it twice.
    const double logical = std::max(host * 96 / dpi, std::min(host, 32.));
    // Icons match local cursors. Larger ones, such as brushes, match the picture.
    const double wanted =
        logical <= 64 ? logical * viewer_dpi / 96 : host * std::max(content_width, 1) / span;
    const double factor = std::clamp(wanted, std::min(edge, 8.), 256.) / edge;
    return {std::max(1L, std::lround(width * factor)), std::max(1L, std::lround(height * factor))};
}

UniqueCursor make_cursor(const PointerImage& image, SIZE size) {
    const int w = size.cx, h = size.cy;
    if (w < 1 || h < 1 || w > 256 || h > 256 || image.width < 1 || image.height < 1 ||
        image.width > max_pointer_source || image.height > max_pointer_source ||
        image.bgra.size() != size_t(image.width) * image.height)
        return {};
    const auto px = w == image.width && h == image.height
                        ? image.bgra
                        : resample(image.bgra, image.width, image.height, w, h);
    BITMAPV5HEADER head{};
    head.bV5Size = sizeof head;
    head.bV5Width = w;
    head.bV5Height = -h;
    head.bV5Planes = 1;
    head.bV5BitCount = 32;
    head.bV5Compression = BI_BITFIELDS;
    head.bV5RedMask = 0x00ff0000;
    head.bV5GreenMask = 0x0000ff00;
    head.bV5BlueMask = 0x000000ff;
    head.bV5AlphaMask = 0xff000000;
    void* bits{};
    const Bitmap color(
        CreateDIBSection(nullptr, reinterpret_cast<BITMAPINFO*>(&head), DIB_RGB_COLORS, &bits, nullptr, 0));
    const size_t stride = size_t(w + 15) / 16 * 2;
    std::vector<uint8_t> and_bits(stride * h);
    for (int y = 0; y < h; ++y)
        for (int x = 0; x < w; ++x)
            if ((px[size_t(y) * w + x] >> 24) < 128)
                and_bits[y * stride + x / 8] |= uint8_t(0x80 >> (x % 8));
    const Bitmap mask(CreateBitmap(w, h, 1, 1, and_bits.data()));
    if (!color || !mask)
        return {};
    std::memcpy(bits, px.data(), px.size() * 4);
    ICONINFO info{FALSE, DWORD(std::min(w - 1, int((image.x + .5) * w / image.width))),
                  DWORD(std::min(h - 1, int((image.y + .5) * h / image.height))), mask.get(), color.get()};
    return UniqueCursor(CreateIconIndirect(&info));
}

void RemotePointer::reset() {
    if (handle && GetCursor() == handle.get())
        SetCursor(LoadCursorW(nullptr, IDC_ARROW));
    handle.reset();
    image = {};
    built = {};
    shape = 0;
}

bool RemotePointer::update(const Json& j) {
    const int next = number(j, "shape", -3);
    if (!known_pointer(next)) {
        std::optional<PointerImage> parsed;
        if (next == pointer_hidden)
            parsed = pointer_dot();
        else
            parsed = PointerImage::parse(j);
        if (!parsed)
            return false;
        if (!(*parsed == image)) {
            image = std::move(*parsed);
            built = {};
        }
    }
    shape = next; // A known shape keeps the last custom handle ready.
    return true;
}

HCURSOR RemotePointer::icon(unsigned dpi, int content_width) {
    if (shape >= 0)
        return LoadCursorW(nullptr, pointer_shapes[shape]);
    const SIZE size = image.present(dpi, content_width);
    if (handle && size.cx == built.cx && size.cy == built.cy)
        return handle.get();
    auto next = make_cursor(image, size);
    const HCURSOR shown = next ? next.get() : LoadCursorW(nullptr, IDC_ARROW);
    // Never destroy the cursor that is on screen.
    if (handle && GetCursor() == handle.get())
        SetCursor(shown);
    handle = std::move(next);
    built = size;
    return shown;
}
} // namespace nl::win

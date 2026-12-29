#pragma once
#include "platform.hpp"

namespace nl::win {
// Stable wire indices. Application cursors cross only as bounded pixels.
inline const LPCWSTR pointer_shapes[]{IDC_ARROW,   IDC_IBEAM,  IDC_HAND,   IDC_WAIT,     IDC_APPSTARTING,
                                      IDC_CROSS,   IDC_SIZENS, IDC_SIZEWE, IDC_SIZENWSE, IDC_SIZENESW,
                                      IDC_SIZEALL, IDC_NO,     IDC_HELP,   IDC_UPARROW};
inline constexpr int pointer_hidden = -1, pointer_custom = -2;
inline constexpr int max_pointer_source = 512, max_pointer_edge = 128;
inline constexpr size_t max_pointer_bytes = 11 * 1024;
inline constexpr size_t max_pointer_text = (max_pointer_bytes + 2) / 3 * 4;

inline bool known_pointer(int shape) {
    return shape >= 0 && size_t(shape) < std::size(pointer_shapes);
}

struct CursorDeleter {
    void operator()(HCURSOR cursor) const { DestroyIcon(cursor); }
};

using UniqueCursor = std::unique_ptr<std::remove_pointer_t<HCURSOR>, CursorDeleter>;

struct PointerImage {
    int width{}, height{}, x{}, y{};
    int scale{1};               // Host pixels per image pixel.
    int dpi{96}, span{1};       // Host monitor DPI and width in pixels.
    std::vector<uint32_t> bgra; // Straight alpha, top-down.

    bool operator==(const PointerImage&) const = default;
    static std::optional<PointerImage> parse(const Json&);
    SIZE present(unsigned viewer_dpi, int content_width) const;
};

struct PointerState {
    int shape{};
    PointerImage image;
    string data; // Base64 of the packed pixels.
    bool operator==(const PointerState&) const = default;
};

// An empty color plane means a monochrome AND plane above an XOR plane.
std::vector<uint32_t> pointer_pixels(const std::vector<uint32_t>& mask, const std::vector<uint32_t>& color,
                                     int w, int h);
PointerState read_pointer(HCURSOR cursor, int dpi, int span);
UniqueCursor make_cursor(const PointerImage& image, SIZE size);
Json pointer_message(const PointerState& state, int monitor);
bool pointer_update(const Json& message); // Cheap check on the network thread.

// Host side, media thread only.
class PointerReader {
    HCURSOR seen{};
    RECT seen_area{};
    Clock::time_point again{};
    PointerState state;

public:
    uint64_t revision{1};
    const PointerState& set(PointerState next);
    const PointerState& read(const RECT& area, Clock::time_point now);
};

// The latest state wins. Known shapes are never throttled.
class PointerFeed {
    static constexpr double burst = 48 * 1024, rate = 32 * 1024;
    uint64_t last{};
    double credit{burst};
    Clock::time_point filled{}, repeat{};

public:
    bool due(uint64_t revision, size_t bytes, bool force, Clock::time_point now) {
        if (filled != Clock::time_point{})
            credit = std::min(burst, credit + rate * std::chrono::duration<double>(now - filled).count());
        filled = now;
        if (force)
            last = 0; // Stays due until a send succeeds.
        if (revision == last && (repeat == Clock::time_point{} || now < repeat))
            return false;
        return double(bytes) <= credit;
    }

    void sent(uint64_t revision, size_t bytes, Clock::time_point now) {
        credit -= double(bytes);
        // One repeat covers loss and a viewer reset that crossed this message.
        repeat = revision == last ? Clock::time_point{} : now + 250ms;
        last = revision;
    }
};

// Viewer side, UI thread only.
class RemotePointer {
    int shape{};
    PointerImage image;
    UniqueCursor handle;
    SIZE built{};

public:
    ~RemotePointer() { reset(); }

    int index() const { return shape; }

    void reset();
    bool update(const Json& message);
    HCURSOR icon(unsigned dpi, int content_width);
};
} // namespace nl::win

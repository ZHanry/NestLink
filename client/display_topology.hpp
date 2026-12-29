#pragma once // _WIN32_WINNT=0x0A00, link user32.lib
#include <windows.h>
#include <algorithm>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace nl::display {
using Path = DISPLAYCONFIG_PATH_INFO;
using Mode = DISPLAYCONFIG_MODE_INFO;

struct Size {
    UINT32 width{}, height{};
};

struct Target {
    LUID adapter{};
    UINT32 id{};
};

struct Config {
    std::vector<Path> paths;
    std::vector<Mode> modes;
};

inline constexpr UINT32 query_active = QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_MODE_AWARE;
inline constexpr UINT32 query_all = QDC_ALL_PATHS | QDC_VIRTUAL_MODE_AWARE;
inline constexpr UINT32 select_flags = SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES;
inline constexpr UINT32 restore_flags =
    SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_VIRTUAL_MODE_AWARE;

struct Ccd {
    virtual ~Ccd() = default;
    virtual LONG query(UINT32 flags, Config& out) = 0;
    virtual LONG set(Config config, UINT32 flags) = 0;
    virtual std::wstring monitor(const Target&) = 0;
};

struct SystemCcd final : Ccd {
    LONG query(UINT32 flags, Config& out) override {
        for (int i = 0; i < 5; ++i) { // topology can grow between the calls
            UINT32 p{}, m{};
            LONG e = GetDisplayConfigBufferSizes(flags, &p, &m);
            if (e)
                return e;
            out.paths.resize(p += 4);
            out.modes.resize(m += 8);
            e = QueryDisplayConfig(flags, &p, out.paths.data(), &m, out.modes.data(), nullptr);
            if (e == ERROR_INSUFFICIENT_BUFFER)
                continue;
            if (e)
                return e;
            out.paths.resize(p);
            out.modes.resize(m);
            return ERROR_SUCCESS;
        }
        return ERROR_INSUFFICIENT_BUFFER;
    }

    LONG set(Config c, UINT32 flags) override {
        return SetDisplayConfig(
            static_cast<UINT32>(c.paths.size()), c.paths.empty() ? nullptr : c.paths.data(),
            static_cast<UINT32>(c.modes.size()), c.modes.empty() ? nullptr : c.modes.data(), flags);
    }

    std::wstring monitor(const Target& t) override {
        DISPLAYCONFIG_TARGET_DEVICE_NAME n{};
        n.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME;
        n.header.size = sizeof(n);
        n.header.adapterId = t.adapter;
        n.header.id = t.id;
        if (DisplayConfigGetDeviceInfo(&n.header))
            return {};
        return n.monitorDevicePath;
    }
};

inline bool active(const Path& p) {
    return (p.flags & DISPLAYCONFIG_PATH_ACTIVE) != 0;
}

inline bool is(const Path& p, const Target& t) {
    const auto& i = p.targetInfo;
    return i.id == t.id && i.adapterId.LowPart == t.adapter.LowPart &&
           i.adapterId.HighPart == t.adapter.HighPart;
}

inline bool other_active(const Config& c, const Target& t) {
    return std::any_of(c.paths.begin(), c.paths.end(),
                       [&](const Path& p) { return active(p) && !is(p, t); });
}

inline bool packed_source(const Path& p) {
    // QDC_VIRTUAL_MODE_AWARE on Hyper-V can return flags=ACTIVE alone
    // with a packed source index (e.g. 0x0001ffff for index 1). Recognize
    // only an explicit invalid clone group and a non-invalid source index.
    return (p.flags & DISPLAYCONFIG_PATH_SUPPORT_VIRTUAL_MODE) ||
           (p.sourceInfo.cloneGroupId == DISPLAYCONFIG_PATH_CLONE_GROUP_INVALID &&
            p.sourceInfo.sourceModeInfoIdx != DISPLAYCONFIG_PATH_SOURCE_MODE_IDX_INVALID);
}

inline const DISPLAYCONFIG_SOURCE_MODE* source_mode(const Config& c, const Path& p) {
    const auto& src = p.sourceInfo;
    const UINT32 i = packed_source(p) ? src.sourceModeInfoIdx : src.modeInfoIdx;
    if (i >= c.modes.size())
        return nullptr;
    const auto& mode = c.modes[i];
    if (mode.infoType != DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE || mode.id != src.id ||
        mode.adapterId.LowPart != src.adapterId.LowPart ||
        mode.adapterId.HighPart != src.adapterId.HighPart)
        return nullptr;
    return &mode.sourceMode;
}

// Order- and index-independent. Clones appear as targets with equal rectangles.
using Row = std::tuple<LONG, DWORD, UINT32, LONG, LONG, UINT32, UINT32, int>;

inline std::vector<Row> signature(const Config& c) {
    std::vector<Row> rows;
    for (const auto& p : c.paths) {
        if (!active(p))
            continue;
        const auto* s = source_mode(c, p);
        const auto& t = p.targetInfo;
        rows.emplace_back(t.adapterId.HighPart, t.adapterId.LowPart, t.id, s ? s->position.x : 0,
                          s ? s->position.y : 0, s ? s->width : 0, s ? s->height : 0,
                          static_cast<int>(t.rotation));
    }
    std::sort(rows.begin(), rows.end());
    return rows;
}

inline bool resolved(const Config& c) {
    return std::all_of(c.paths.begin(), c.paths.end(), [&](const Path& path) {
        const auto* mode = source_mode(c, path);
        return !active(path) || (mode && mode->width && mode->height);
    });
}

// Two identical missing source modes are not evidence of restoration.
inline bool same_layout(const Config& a, const Config& b) {
    return resolved(a) && resolved(b) && signature(a) == signature(b);
}

inline bool plan(const Config& all, const Target& t, Size size, Config& out) {
    const Path* best{};
    for (const auto& p : all.paths)
        if (is(p, t) && p.targetInfo.targetAvailable && (!best || (active(p) && !active(*best))))
            best = &p;
    if (!best || !size.width || !size.height)
        return false;

    Path p{};
    p.flags = DISPLAYCONFIG_PATH_ACTIVE;
    p.sourceInfo.adapterId = best->sourceInfo.adapterId;
    p.sourceInfo.id = best->sourceInfo.id;
    p.sourceInfo.modeInfoIdx = 0;
    p.targetInfo.adapterId = t.adapter;
    p.targetInfo.id = t.id;
    p.targetInfo.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
    p.targetInfo.outputTechnology = best->targetInfo.outputTechnology;
    p.targetInfo.rotation = DISPLAYCONFIG_ROTATION_IDENTITY;
    p.targetInfo.scaling = DISPLAYCONFIG_SCALING_PREFERRED;
    // A zero refresh rate requires UNSPECIFIED; Windows then picks the rate.
    p.targetInfo.scanLineOrdering = DISPLAYCONFIG_SCANLINE_ORDERING_UNSPECIFIED;
    p.targetInfo.targetAvailable = TRUE;

    Mode m{};
    m.infoType = DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE;
    m.adapterId = p.sourceInfo.adapterId;
    m.id = p.sourceInfo.id;
    m.sourceMode.width = size.width;
    m.sourceMode.height = size.height;
    m.sourceMode.pixelFormat = DISPLAYCONFIG_PIXELFORMAT_32BPP;
    out.paths.assign(1, p); // position stays (0,0): the only, primary display
    out.modes.assign(1, m);
    return true;
}

enum class Error { none, busy, baseline, identity, query, missing, rejected, race, verify };
enum class Undo { idle, restored, recovered, superseded, failed };

struct Result {
    Error error{Error::none};
    LONG code{};
    Undo undo{Undo::idle};
};

// Use from one worker thread. No destructor I/O: the owner must call undo().
class Exclusive {
    Ccd& ccd_;
    Target target_{};
    Config before_;
    bool armed_{};
    LONG last_{};

    Undo finish(Undo u) {
        armed_ = false;
        return u;
    }

    bool verified(const std::wstring& path, Size size) {
        Config now;
        if (ccd_.query(query_active, now) || now.paths.size() != 1 || !active(now.paths[0]) ||
            !is(now.paths[0], target_))
            return false;
        const auto* s = source_mode(now, now.paths[0]);
        return s && s->width == size.width && s->height == size.height && ccd_.monitor(target_) == path;
    }

public:
    explicit Exclusive(Ccd& ccd)
        : ccd_(ccd) {}

    bool armed() const { return armed_; }

    LONG last_error() const { return last_; }

    // Capture baseline with query_active BEFORE adding the virtual monitor.
    Result activate(const Config& baseline, Target t, const std::wstring& path, Size size) {
        if (armed_)
            return {Error::busy};
        if (!other_active(baseline, t) || !resolved(baseline))
            return {Error::baseline};
        if (path.empty() || ccd_.monitor(t) != path)
            return {Error::identity};
        Config first, all, second, next;
        if (LONG e = ccd_.query(query_active, first))
            return {Error::query, e};
        if (LONG e = ccd_.query(query_all, all))
            return {Error::query, e};
        if (!plan(all, t, size, next))
            return {Error::missing};
        if (LONG e = ccd_.set(next, SDC_VALIDATE | select_flags))
            return {Error::rejected, e};
        if (LONG e = ccd_.query(query_active, second))
            return {Error::query, e};
        if (!same_layout(first, second) || ccd_.monitor(t) != path)
            return {Error::race};

        before_ = baseline;
        target_ = t;
        armed_ = true; // before mutation: even a failed call is rolled back
        if (LONG e = ccd_.set(next, SDC_APPLY | select_flags))
            return {Error::rejected, e, undo(true)};
        if (!verified(path, size))
            return {Error::verify, 0, undo(true)};
        return {};
    }

    // force=false respects a topology the local user or Windows chose meanwhile.
    Undo undo(bool force = false) {
        if (!armed_)
            return Undo::idle;
        Config now;
        if (!ccd_.query(query_active, now)) {
            if (same_layout(now, before_))
                return finish(Undo::restored);
            if (!force && other_active(now, target_))
                return finish(Undo::superseded);
        }
        for (UINT32 extra : {UINT32{0}, UINT32{SDC_ALLOW_CHANGES}}) {
            last_ = ccd_.set(before_, restore_flags | extra);
            if (last_ || ccd_.query(query_active, now))
                continue;
            if (same_layout(now, before_))
                return finish(Undo::restored);
            if (extra && other_active(now, target_))
                return finish(Undo::recovered);
        }
        // An original monitor may be gone: read (never write) the saved layout.
        last_ = ccd_.set({}, SDC_APPLY | SDC_USE_DATABASE_CURRENT);
        if (!last_ && !ccd_.query(query_active, now) && other_active(now, target_))
            return finish(Undo::recovered);
        return Undo::failed; // still armed: remove our monitor, then retry
    }
};
} // namespace nl::display

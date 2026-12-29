#pragma once
#include "connection.hpp"
#include "display.hpp"
#include "pointer.hpp"
#include "channel.hpp"
#include "video.hpp"
#include "console.hpp"
#include <bitset>

namespace nl::win {
bool accessible_desktop();
POINT absolute_point(const RECT& screen, const RECT& desktop, int x, int y);

class DesktopSurface {
    PointerReader reader;
    struct Impl;
    std::unique_ptr<Impl> impl;

public:
    DesktopSurface();
    ~DesktopSurface();
    bool shaded{};
    bool tracked() const;
    const PointerState& pointer(const RECT& area, Clock::time_point now);

    uint64_t pointer_revision() const { return reader.revision; }
    bool capture(Picture&, const RECT&, int limit, bool force, bool local_pointer, CaptureMethod&);
};

class Control {
    const bool console;
    LoginSurface expected; // Sign-in helper only.
    bool allowed() const;
    std::bitset<256> keys, extended_keys;
    std::bitset<3> buttons;

public:
    explicit Control(bool login = false)
        : console(login) {}

    ~Control() { reset(); }

    void expect(const LoginSurface& surface) { expected = surface; }

    bool reset(); // True when nothing is held any more.
    bool apply(const Json& command, const RECT& screen);
};

class Host {
    const int round;
    const bool pointer_shapes_enabled;
    std::mutex mutex;
    std::condition_variable changed;
    bool stopped{}, refresh{}, repair_pending{};
    int serial{}, acknowledged{};
    Clock::time_point request_after{}, received_at{};
    std::atomic<bool> input_pending{};
    RECT active{};
    std::vector<Output> catalog;
    int revision{};
    bool display_dirty{true}, configuring{}, shaded{};

    std::shared_ptr<ConsoleView> source;
    std::atomic<int> selected{};
    int requested_fps{default_video_rate}, requested_mbps{default_video_mbps};
    bool client_cursor{};
    std::atomic<bool> paused{}, capture_lost{};

public:
    const string sid;

    Host(string sid, int round, bool shapes)
        : round(round)
        , pointer_shapes_enabled(shapes)
        , sid(std::move(sid)) {}

    void ack(int frame);

    void request_video(int fps, int mbps) {
        if (!video_rate(fps) || !video_bitrate(mbps))
            return;
        std::lock_guard lock(mutex);
        if (requested_fps == fps && requested_mbps == mbps)
            return;
        requested_fps = fps;
        requested_mbps = mbps;
        // A choice can cross the lock notification. Remember it for the
        // next desktop refresh without requesting a frame from the console.
        if (paused || source)
            return;
        // Coalesce changes and refresh a still desktop at its new quality.
        repair_pending = true;
        changed.notify_one();
    }

    void on_input() {
        input_pending = true;
        changed.notify_one();
    }

    void keyframe();
    int switch_source(bool pause, const std::shared_ptr<ConsoleView>& view, bool local_pointer);
    void select(int index);

    bool unavailable() const { return capture_lost; }

    int monitor() const { return selected; }

    bool can_select(int index, int generation) {
        std::lock_guard lock(mutex);
        return !configuring && !display_dirty && revision == generation && index >= 0 &&
               index < int(catalog.size());
    }

    std::optional<Output> selected_output(int index, int generation) {
        std::lock_guard lock(mutex);
        if (configuring || display_dirty || selected != index || revision != generation ||
            index < 0 || index >= int(catalog.size()) || IsRectEmpty(&active))
            return {};
        return catalog[index];
    }

    bool accepts_display(int generation) {
        std::lock_guard lock(mutex);
        return !configuring && (source || (!revision && !generation) ||
               (!display_dirty && generation == revision && !IsRectEmpty(&active)));
    }

    // Invalidate the old rectangle before reconfiguring the desktop. Resume
    // from a new IDR and a new display revision even for same-sized panels.
    int configure_display(bool hold, bool shade) {
        std::lock_guard lock(mutex);
        configuring = hold;
        shaded = shade;
        display_dirty = refresh = true;
        active = {};
        changed.notify_one();
        return serial;
    }

    void rescan() {
        std::lock_guard lock(mutex);
        if (source || stopped)
            return;
        active = {};
        display_dirty = refresh = true;
        changed.notify_one();
    }

    bool decoded_after(int first) {
        std::lock_guard lock(mutex);
        return acknowledged > first;
    }

    RECT bounds();
    void stop();
    void stream(const std::shared_ptr<Channel>& channel, const Notify& notify);
};
} // namespace nl::win

#pragma once
#include "ball.hpp"
#include "media.hpp"
#include "shortcuts.hpp"
#include "signal_popup.hpp"
#include "drop_target.hpp"
#include <bitset>

namespace nl::win {
class Viewer {
    friend struct ScreenTest;
    HWND window{};
    Picture picture;
    RECT content{};
    WINDOWPLACEMENT restore{sizeof(WINDOWPLACEMENT)};
    bool full{}, drag{}, pending_move{}, control{true}, locked{}, recovering{};
    int monitor{}, displays{1}, fps{default_video_rate}, mbps{default_video_mbps};
    static constexpr int caption_height = 38;
    enum class Tool {
        none,
        quality,
        monitor,
        center,
        transfer,
        minimize,
        maximize,
        safety,
        stop,
        retry,
        logs
    };

    struct Toolbar {
        Box peer, monitor, quality, status, tip, center, transfer, minimize, maximize, safety, stop, retry,
            logs;
        Tool at(float x, float y) const;
    } tools;

    Tool hovered{}, pressed{};
    bool tool_down{};
    Clock::time_point connected{}, handoff_hint{};
    bool returning{}, handoff_drawn{};
    int elapsed{};
    std::bitset<3> remote_buttons;
    FloatingBall ball;
    void draw_ball();
    bool ball_mouse(UINT, WPARAM, float, float, Clock::time_point);
    enum class Panel { none, safety, displays };
    Panel panel{};
    Box panel_box{};
    int panel_hover{-1}, panel_pressed{-1}, panel_focus{-1};
    bool picker{};
    DisplayList inventory;
    SessionSettings options;
    Clock::time_point setting_warning{};
    void draw_warning(float width, float height);
    bool assistance{};
    void show_panel(Panel next);
    void close_panel();
    void draw_panel(float width, float height);
    int panel_row(float x, float y) const;
    bool panel_enabled(int row) const;
    void panel_action(int row);
    void panel_mouse(UINT msg, float x, float y);
    void panel_key(WPARAM key);
    wstring screen_label(int index, bool details) const;
    void pick(int row, const std::vector<wstring>& labels, int current);
    Toolbar layout(float width) const;
    void draw_toolbar(float width);
    LRESULT hit_test(POINT screen) const;
    void activate(Tool tool);
    void control_center();
    HMENU make_menu() const;
    void menu_choice(int id);
    static bool streaming(const string& stage) { return stage == "direct" || stage == "relay"; }
    bool failed_path() const { return phase == "failed" || phase == "relay_failed"; }
    bool weak{};
    SignalHold weak_signal;
    void draw_weak_badge(float width);
    bool media_available() const;
    bool curtain() const;
    WPARAM curtain_key{};
    std::bitset<512> forwarded_keys;
    void reset_input();
    int header{}, bar_pixels{}, last_x{-1}, last_y{-1};
    int bar_height() const;
    void backdrop(HDC dc, const RECT& bounds) const;
    wstring badge;
    Clock::time_point progress_since{};
    bool settle_badge(Clock::time_point now);
    Clock::time_point next_move{};
    mutable RemotePointer remote_pointer;
    void refresh_pointer();
    bool painted_cursor{};
    HCURSOR pointer_icon(POINT point) const;
    bool set_pointer() const;
    std::function<void()> end;
    std::function<void(Json)> input;
    ViewerKeys keys;
    unsigned local_menus{};
    std::optional<DWORD> menu_closed;
    bool key_error{};
    bool may_type() const;
    void update_keys();
    void local_menu(bool enter);
    void key(unsigned event);
    void shortcut(WPARAM generation, LPARAM data);
    string desktop, phase;
    wstring name, route, share = L"传递";
    Canvas canvas;
    SignalPopup metrics;
    DropRegistration drops;
    DropHooks drop_hooks;
    DropState drop_state{};
    Clock::time_point failed_drop{};
    void drop_change(DropState next);
    wstring copy_message;
    Clock::time_point copy_until{};
    string chosen_ticket;
    std::vector<wstring> chosen_files;
    void cancel_position();
    std::function<SignalView()> measure;
    void open_metrics();
    void close_metrics();
    wstring status_text() const;
    bool actual_size{};
    POINT offset{};
    bool pan(POINT client, RECT viewport);

    void toggle();
    void paint(HDC dc);
    void flush_move(Clock::time_point now = Clock::now());
    void mouse(UINT msg, WPARAM wp, LPARAM lp, Clock::time_point now = Clock::now());
    static LRESULT CALLBACK procedure(HWND, UINT, WPARAM, LPARAM);
    LRESULT handle(UINT, WPARAM, LPARAM);

public:
    void copy_notice(wstring message);
    void choose_position(const string& ticket, std::vector<wstring> paths);
    std::optional<POINT> drop_position(POINTL screen) const;
    void set_drop(DropHooks hooks) { drop_hooks = std::move(hooks); }

    void set_metrics(std::function<SignalView()> source) { measure = std::move(source); }
    void open(const wstring& peer, std::function<void(Json)> input, std::function<void()> end);
    void show(Picture&& p);
    void configure(const DisplayList& list, const SessionSettings& state, bool temporary, bool waiting = false);
    void pointer(const Json& update);
    void link(bool poor);
    void sync(bool operate, bool hidden, bool offline, const wstring& path, int selected, int count,
              const wstring& transfer, const string& state = {}, const string& phase = "direct",
              int target_fps = default_video_rate, int target_mbps = default_video_mbps,
              bool new_grant = false);

    const wstring& path() const { return route; }

    HWND owner() const { return window; }

    void close();
};
} // namespace nl::win

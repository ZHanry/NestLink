#pragma once
#include "canvas.hpp"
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
        fullscreen,
        stop,
        retry
    };

    struct Toolbar {
        Box peer, monitor, quality, status, tip, center, transfer, minimize, maximize, fullscreen, stop,
            retry;
        Tool at(float x, float y) const;
    } tools;

    Tool hovered{}, pressed{};
    bool hide_bar{}, over_bar{}, tool_down{}, full_tip{};
    Clock::time_point hide_after{}, edge_since{}, connected{};
    int elapsed{};
    void auto_hide(Clock::time_point);
    Toolbar layout(float width) const;
    void draw_toolbar(float width);
    LRESULT hit_test(POINT screen) const;
    void activate(Tool tool);
    void control_center();
    void select_monitor();
    HMENU make_menu() const;
    void menu_choice(int id);
    bool media_available() const;
    bool curtain() const;
    WPARAM curtain_key{};
    std::bitset<512> forwarded_keys;
    void reset_input();
    int header{}, bar_pixels{}, last_x{-1}, last_y{-1};
    int bar_height() const;
    void backdrop(HDC dc, const RECT& bounds) const;
    bool resting_on_bar() const;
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
    void set_drop(DropHooks hooks) { drop_hooks = std::move(hooks); }

    void set_metrics(std::function<SignalView()> source) { measure = std::move(source); }
    void open(const wstring& peer, std::function<void(Json)> input, std::function<void()> end);
    void show(Picture&& p);
    void pointer(const Json& update);
    void sync(bool operate, bool hidden, bool offline, const wstring& path, int selected, int count,
              const wstring& transfer, const string& state = {}, const string& phase = "direct",
              int target_fps = default_video_rate, int target_mbps = default_video_mbps,
              bool new_grant = false);

    const wstring& path() const { return route; }

    HWND owner() const { return window; }

    void close();
};
} // namespace nl::win

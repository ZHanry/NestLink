#pragma once
#include "caption_press.hpp"
#include "runtime.hpp"
#include "pulse.hpp"
#include "viewer.hpp"
#include "file_window.hpp"
#include "file_progress.hpp"
#include <commctrl.h>

namespace nl::win {
inline wstring build_label() {
    return L"NestLink " + wide(version);
}

constexpr wchar_t window_class[] = L"NestLink.Desktop";
constexpr UINT bring_message = WM_APP + 21;
constexpr UINT tray_message = WM_APP + 22;
constexpr UINT tick_message = WM_APP + 24;
enum class Page { remote, tunnels, networks };
enum class Modal {
    none,
    settings,
    connection,
    quality,
    publish,
    create,
    device_note,
    services,
    diagnose,
    decline,
    remove_device,
    remove_route,
    remove_network,
    assist,
    history,
    waiting,
    logout
};
enum class Style { primary, normal, danger, quiet };

enum class Tone { info, good, warn, bad };

// Layout estimate only: full-width glyphs are one em, Latin about 0.56.
inline float label_width(wstring_view text, float size) {
    float em = 0;
    for (const wchar_t c : text)
        em += c < 0x2010 ? 0.56f : 1.f;
    return em * size;
}

struct Hit {
    Box box;
    string key;
};

class Window {
    friend struct ScreenTest;
    CaptionPress caption_press;
    HWND window{}, strip{}, visitor{};
    Pulse pulse;
    unsigned timer_ms{500};
    struct AssistLayout {
        static constexpr float card_w = 520, card_h = 472;
        std::array<Box, 2> tabs;
        Box device, code, side, copy, state, secret, random, secret_note, days_label, steps, steps_small;
        std::array<Box, 4> days;
        Box server, server_card, server_switch, server_back, peer, pass, route_label, route_note;
        std::array<Box, 3> routes;
        Box feedback, forget, close, primary;
        AssistLayout(float x, float y);
    };

    struct AssistUi {
        guest::Tab tab{guest::Tab::host};
        std::array<bool, 2> other{};   // server field opened, per tab
        std::array<wstring, 2> server; // its text while the other tab shows
        wstring code;                  // kept for a retry; the password never is
        string route{"auto"};
        int days{1};
        bool pending{}, secret{}, retry{}, closed{};
        int invalid{-1};       // EDIT the current validation refers to
        bool needs_password{}; // a password attempt failed; approval needs an explicit choice
        wstring done;          // inline success, cleared by the next edit
    } assist_ui;

    struct GuestPort {
        std::function<bool(bool, const string&)> listen;
        std::function<bool(const string&, int)> password;
        std::function<bool()> forget;
        std::function<bool(const guest::Target&)> connect;
    } guest_port;

    std::optional<std::array<wstring, 2>> login_draft; // server and account, never the password
    bool dialog_backdrop{};                            // drawing the page behind a dialog

    struct Option {
        Box box;
        string key;
        wstring_view text;
        bool on{};
        bool enabled{true};
    };

    struct Tip {
        RECT area{};
        wstring text;
    };

    std::vector<std::vector<string>> groups; // arrow-key siblings, rebuilt by paint
    std::vector<Tip> tips, shown_tips;
    HWND tooltip{};
    void choices(std::initializer_list<Option> options);
    void feedback(Box b, wstring_view text, Tone tone);
    void tip(Box area, wstring text);
    void sync_tips();
    bool assist_locked() const;
    wstring assist_action() const;
    void assist_steps(Box b);
    void draw_assist_waiting(float x, float y, float w);
    void choice(Box box, const string& key, wstring_view text, bool on, bool enabled = true);
    void draw_assist(float x, float y);
    void draw_assist_host(const AssistLayout& at);
    void draw_assist_view(const AssistLayout& at);
    bool assist_server_shown() const;
    bool assist_relay() const;
    void assist_open();
    void assist_leave(Modal next);
    void assist_focus(int index = -1);
    void assist_tab(guest::Tab tab);
    void assist_command(const string& key);
    void assist_submit();
    void assist_failed(const string& code);
    void assist_shared();
    void mask_secret(bool masked);

    bool show_diagnostics{};
    bool desktop_shared{};
    int restore_main{SW_HIDE};
    void share_desktop(bool on);
    int visitor_down{}, history_offset{};
    enum class StripAction { none, fold, finish, permission, share, quality };

    // DIP. The folded tab is a piece of the card's right rail, so the arrow
    // keeps its screen position and nothing else is ever under it.
    struct StripLayout {
        static constexpr int card_w = 272, card_h = 152, rail = 32, tab_h = 44, gap = 12;
        Box fold, finish, permission, share, quality, status, peer;
        Point arrow{};
        StripLayout(float w, float h, bool folded);
        StripAction hit(float x, float y) const;
    };

    StripAction strip_down{}, strip_hover{};
    bool strip_folded{}, strip_control{}, strip_toggled{};
    bool strip_local{}, strip_controller{};
    Clock::time_point grant_ready{}, strip_local_until{}, strip_notice{};
    FileActivity strip_activity{};
    std::optional<DWORD> strip_menu_closed;
    static RECT strip_bounds(RECT work, UINT dpi, bool folded);
    void place_strip(HWND wnd, UINT dpi);
    void fold_strip(bool folded);
    void reveal_strip();
    void strip_button(StripAction hit, UINT message, bool local, bool controller = false);
    void paint_strip(HDC dc, RECT bounds, UINT dpi);
    Json history = Json::array();
    bool history_more{};
    Clock::time_point visitor_deadline{};
    void show_visitor(bool on);
    void paint_visitor(Canvas& c);
    void draw_history(float x, float y, float w);
    void update_viewer(bool new_grant = false);
    static LRESULT CALLBACK visitor_proc(HWND, UINT, WPARAM, LPARAM);
    HINSTANCE instance{};
    Runtime runtime;
    Viewer viewer;
    FileWindow file_window;
    CopyProgress copy_progress{[this](const CopyResult& result) {
        viewer.copy_notice(copy_text(result));
    }};
    bool drop_files(const string& ticket, std::vector<wstring> paths, POINTL point);
    bool open_files(std::vector<wstring> paths = {});
    SignalPopup strip_metrics;
    SignalView signal() const;
    Canvas canvas;
    HFONT font{};
    std::array<HWND, 3> edits{};
    std::array<wstring, 3> hints;
    std::array<bool, 3> visible{};
    std::vector<Hit> hits;
    std::vector<string> tab_order;
    float width{}, height{}, scale = 1, sidebar = 204, scroll{}, max_scroll{}, clip_start{}, clip_end{};
    bool clipped{}, show_password{}, testing{}, exiting{}, tracking{}, tray_present{};
    string share_protocol = "https";
    std::vector<Interface> cards;
    string ice_policy, route_draft{"auto"};
    static constexpr float relay_block = 130;
    wstring connection_mode() const;
    std::pair<wstring, bool> relay_note() const;
    bool paired_connection{}, advanced_routes{}, restore_routes{};
    bool can_enhance() const;
    void draw_connection(float x, float y, float w);
    Clock::time_point retry_after{};
    void pick_interface();
    bool share_public{};
    Page page = Page::remote;
    Modal modal = Modal::none;
    string hover, pressed, focused, selection;
    string note_before;
    wstring note_value() const;
    const Json* selected_device() const;
    wstring toast, validation;
    bool failed{};
    Clock::time_point toast_until{};
    UINT taskbar_created{};
    void setup();
    void paint(HDC dc, UINT dpi);
    void draw_login();
    void draw_sidebar();
    void draw_page();
    void draw_remote(Box space);
    void draw_tunnels(Box space);
    void draw_networks(Box space);
    void draw_services(float x, float y, float w);
    void draw_diagnostics(float x, float y, float w);
    int grant_offset{};
    string grant_protocol = "tcp";
    bool application_pending{}, application_udp{};
    int observed_port{};
    wstring application_result;
    void draw_modal();
    void layout_edits();
    void field(int index, Box area, wstring_view caption, wstring_view hint, bool eye = false);
    void reset_edits();
    void set_edit(int index, wstring_view value);
    wstring edit(int index) const;
    void add(Box area, const string& key);
    void button(Box box, const string& key, wstring_view text, Style style = Style::normal,
                std::optional<Icon> icon = {}, bool enabled = true);
    void action_icon(Box box, const string& key, Icon icon, Color color = palette::mid);
    void focus(Box box, const string& key, float radius = 8);
    void card(Box b, float radius = 14);
    void chip(float x, float y, float w, wstring_view caption, Color c, Color bg);
    void empty(Box b, Icon icon, wstring_view headline, wstring_view description);
    void start_list(Box box, float content);
    void end_list(Box box);
    void set_modal(Modal which, string id = {});
    void show();
    void show_strip(bool on);
    void tray(bool on);
    HMENU make_tray_menu() const;
    void tray_menu();
    void event(const Json& j);
    void command(const string& key);
    void export_log(HWND owner = nullptr);
    bool exporting{};
    void share(HWND owner);
    void primary();
    void cancel();
    void notice(wstring msg, bool error = false);
    void copy(const wstring& text);
    void key(WPARAM code);
    string hit(POINT p) const;

    void invalidate() { InvalidateRect(window, nullptr, FALSE); }

    LRESULT handle(UINT, WPARAM, LPARAM);
    static LRESULT CALLBACK procedure(HWND, UINT, WPARAM, LPARAM);
    static LRESULT CALLBACK edit_proc(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
    static LRESULT CALLBACK strip_proc(HWND, UINT, WPARAM, LPARAM);

public:
    bool translate(MSG& message) { return file_window.translate(message); }
    bool can_hide() const { return tray_present && (runtime.signed_in() || runtime.profile.anonymous); }

    HWND create(HINSTANCE app, bool preview = false);
};

wstring explain(const string& code);
} // namespace nl::win

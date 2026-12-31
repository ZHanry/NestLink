#include "viewer.hpp"
#include <windowsx.h>

namespace nl::win {
using namespace palette;

namespace {
constexpr int menu_quality = 1, menu_share = 2, menu_fullscreen = 3, menu_end = 4, menu_files = 5,
              menu_size = 6, menu_safety = 4000, menu_displays = 4001, menu_ball_left = 4002,
              menu_ball_right = 4003, menu_place = 4004;
constexpr int bitrate_base = 1000;

wstring duration_label(int seconds) {
    wchar_t time[24]{};
    swprintf_s(time, L"%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60);
    return time;
}
} // namespace

Viewer::Tool Viewer::Toolbar::at(float x, float y) const {
    if (minimize.contains(x, y))
        return Tool::minimize;
    if (maximize.contains(x, y))
        return Tool::maximize;
    if (stop.contains(x, y))
        return Tool::stop;
    if (center.contains(x, y))
        return Tool::center;
    if (safety.contains(x, y))
        return Tool::safety;
    if (transfer.contains(x, y))
        return Tool::transfer;
    if (quality.contains(x, y))
        return Tool::quality;
    if (monitor.contains(x, y))
        return Tool::monitor;
    if (logs.contains(x, y))
        return Tool::logs;
    if (retry.contains(x, y))
        return Tool::retry;
    return Tool::none;
}

bool Viewer::media_available() const {
    return !locked && !recovering && desktop.empty() && streaming(phase);
}

bool Viewer::curtain() const {
    return desktop == "lock_curtain" && locked && control && !recovering && streaming(phase);
}

wstring Viewer::status_text() const {
    if (recovering)
        return L"重连中";
    if (desktop == "negotiating")
        return L"未连接";
    if (desktop == "console")
        return L"Windows 登录";
    if (locked)
        return L"已暂停";
    if (control && weak && streaming(phase))
        return L"网络较弱";
    if (phase == "relay" && control)
        return L"中转";
    return control ? L"" : L"仅查看";
}

Viewer::Toolbar Viewer::layout(float width) const {
    Toolbar bar;
    float right = width;
    auto take = [&](float size) {
        right -= size;
        return Box{right, 0, size, caption_height};
    };
    bar.stop = take(46);
    bar.maximize = take(46);
    bar.minimize = take(46);
    right -= 6;
    bar.center = take(width < 610 ? 40.f : 100.f);
    right -= 8;
    // Keep the transfer state in sight while copying or awaiting consent.
    // Idle actions stay in Control Center, including the clipboard toggle.
    if (media_available() && !badge.empty()) {
        bar.transfer = take(64);
        right -= 6;
    }
    // Reserve drag space even at the minimum width. Shrink the device name
    // and the resolution before removing the time or the access mode.
    const auto status_width = status_text().empty() ? 0.f : desktop == "console" ? 90.f : weak ? 68.f : 52.f;
    const auto core = 90 + 8 + status_width;
    float wanted = 0;
    for (auto ch : name)
        wanted += ch < 0x80 ? 9.f : 13.f;
    const float name_width =
        std::clamp(wanted, 26.f, std::clamp(right - (74 + 88 + 9 + core), 26.f, 148.f));
    bar.peer = {40, 0, name_width, caption_height};
    bar.safety = {bar.peer.right() + 2, 5, 28, 28};
    const float left = bar.peer.right() + 34;
    const auto available = right - left - 9 - core;
    bar.monitor = {left, 6, available >= 232 ? 232.f : available >= 128 ? 128.f : 88.f, 32};
    float x = bar.monitor.right() + 9;
    float space = right - x;
    bar.quality = {x, 4, space >= core ? 90.f : 28.f, 30};
    x = bar.quality.right() + 8;
    if (status_width && right - x >= status_width) {
        bar.status = {x, 0, status_width, caption_height};
        x += status_width + 12;
    }
    bar.tip = {x, 0, std::max(0.f, right - x), caption_height};
    return bar;
}

LRESULT Viewer::hit_test(POINT screen) const {
    if (full || drag)
        return HTCLIENT;
    auto p = screen;
    RECT bounds{};
    if (!ScreenToClient(window, &p) || !GetClientRect(window, &bounds) || !PtInRect(&bounds, p))
        return DefWindowProcW(window, WM_NCHITTEST, 0, MAKELPARAM(screen.x, screen.y));
    const auto dpi = GetDpiForWindow(window);
    const auto scale = dpi / 96.f;
    if (!IsZoomed(window) && p.y < MulDiv(5, dpi, 96)) {
        const int corner =
            GetSystemMetricsForDpi(SM_CXSIZEFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
        return p.x < corner ? HTTOPLEFT : p.x >= bounds.right - corner ? HTTOPRIGHT : HTTOP;
    }
    if (p.y >= MulDiv(caption_height, dpi, 96))
        return HTCLIENT;
    switch (layout(bounds.right / scale).at(p.x / scale, p.y / scale)) {
        case Tool::minimize:
            return HTMINBUTTON;
        case Tool::maximize:
            return HTMAXBUTTON;
        case Tool::stop:
            return HTCLOSE;
        case Tool::none:
            return HTCAPTION;
        case Tool::monitor:
            case Tool::safety:
            return media_available() ? HTCLIENT : HTCAPTION;
        default:
            return HTCLIENT;
    }
}

void Viewer::draw_toolbar(float width) {
    const auto& bar = tools;
    constexpr Color title = 0xe4e7ed, text = 0x242934, hover = 0xd3d8e2;
    const bool failed = failed_path() || phase == "disabled" || phase == "relay_off";
    const bool poor = failed || recovering || (weak && streaming(phase));
    const auto signal = poor ? red : !streaming(phase) ? amber : green;
    canvas.rect({0, 0, width, caption_height}, title);
    canvas.brand(12, 10, 18);
    canvas.text(bar.peer, name, 12.5f, text, true);
    if (hovered == Tool::safety || panel == Panel::safety)
        canvas.rect(bar.safety, hover, 7);
    const auto safety_color = options.safety_error() ? red : !options.allowed ? mid :
                              options.shade && options.mute && options.lock ? green : amber;
    canvas.icon(Icon::shield, bar.safety.x + 5, 10, 18, safety_color);
    canvas.circle(bar.safety.right() - 6, 25, 4, title);
    canvas.circle(bar.safety.right() - 6, 25, 3, safety_color);

    const auto tab = bar.monitor;
    const bool selectable = media_available();
    const auto tab_fill = selectable && (hovered == Tool::monitor || panel == Panel::displays) ? 0xf7f5ff : white;
    canvas.rect(tab, tab_fill, 9);
    canvas.rect({tab.x, 17, tab.w, 21}, tab_fill);
    canvas.icon(Icon::monitor, tab.x + 10, 14, 16, text);
    auto label = tab.w >= 200 ? screen_label(monitor, false) :
                 options.super ? L"超级屏" :
                 (tab.w < 110 ? L"" : L"显示屏 ") + std::to_wstring(monitor + 1);
    if (!options.super && tab.w < 200 && displays > 1)
        label += L"/" + std::to_wstring(displays);
    canvas.text({tab.x + 30, 6, tab.w - (selectable ? 49 : 36), 32}, label, 12.f, text, false,
                tab.w < 110 ? Align::center : Align::left);
    if (selectable) {
        const float x = tab.right() - 14;
        canvas.poly({{x - 3, 20}, {x, 23}, {x + 3, 20}}, mid, 1.3f);
    }

    auto highlight = [&](Box box, Tool tool) {
        if (hovered == tool || (tool == Tool::quality && metrics.is_open()))
            canvas.rect({box.x, 5, box.w, 28}, hover, 6);
    };
    highlight(bar.quality, Tool::quality);
    const auto x = bar.quality.x;
    for (int i = 0; i < 3; ++i)
        canvas.rect({x + 8 + 4.f * i, 20 - 3.f * i, 2, 5 + 3.f * i}, poor && i ? Color(0xb9bfcc) : signal);
    if (bar.quality.w >= 90)
        canvas.text({x + 27, 0, 63, caption_height}, duration_label(elapsed), 12, mid);
    if (bar.status.w)
        canvas.text(bar.status, status_text(), 12, signal, false, Align::center);
    if (key_error && bar.tip.w >= 122)
        canvas.text(bar.tip, L"系统快捷键由本机处理", 12, amber);
    if (bar.transfer.w) {
        const bool offer = badge == L"待接收";
        if (offer)
            canvas.rect(bar.transfer.inset(4), purple, 6);
        else
            highlight(bar.transfer, Tool::transfer);
        const bool warning = badge == L"未同步" || badge == L"未粘贴";
        canvas.text(bar.transfer, badge, 12, offer ? white : warning ? red : mid, offer, Align::center);
    }
    highlight(bar.center, Tool::center);
    const float cx = bar.center.x + 12;
    for (int i = 0; i < 2; ++i) {
        float y = 15.5f + 7 * i;
        canvas.line(cx, y, cx + 14, y, text, 1.3f);
        canvas.circle(cx + 4 + i * 6, y, 2.6f, text);
        canvas.circle(cx + 4 + i * 6, y, 1.3f, title);
    }
    if (bar.center.w > 50)
        canvas.text({cx + 22, 0, 60, caption_height}, L"控制中心", 12.5f, text);
    {
        if (hovered == Tool::minimize)
            canvas.rect(bar.minimize, hover);
        if (hovered == Tool::maximize)
            canvas.rect(bar.maximize, hover);
        canvas.line(bar.minimize.x + 18, 19.5f, bar.minimize.x + 28, 19.5f, text);
        const auto mx = bar.maximize.x + 18.5f;
        if (IsZoomed(window)) {
            canvas.poly(
                {{mx + 2, 16}, {mx + 2, 13.5f}, {mx + 10, 13.5f}, {mx + 10, 21.5f}, {mx + 8, 21.5f}}, text);
            canvas.stroke({mx, 15.5f, 8, 8}, text);
        } else
            canvas.stroke({mx, 14.5f, 9, 9}, text);
    }
    if (hovered == Tool::stop)
        canvas.rect(bar.stop, 0xc42b1c);
    canvas.icon(Icon::close, bar.stop.x + 13, 9, 20, hovered == Tool::stop ? white : text, 1.35f);
}

HMENU Viewer::make_menu() const {
    auto menu = CreatePopupMenu();
    if (!menu)
        return nullptr;
    AppendMenuW(menu, MF_STRING, menu_quality, (L"连接质量\t" + route).c_str());
    if (media_available()) {
        auto submenu = [&](const wstring& label) {
            HMENU child = CreatePopupMenu();
            if (child && !AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(child), label.c_str())) {
                DestroyMenu(child);
                return HMENU{};
            }
            return child;
        };
        if (auto levels = submenu(L"画质上限\t" + video_tier(mbps))) {
            for (int value : video_bitrates) {
                auto label = video_tier(value) + L"（" + std::to_wstring(value) + L"M）";
                AppendMenuW(levels, MF_STRING | (mbps == value ? MF_CHECKED : 0), bitrate_base + value,
                            label.c_str());
            }
        }
        if (auto rates = submenu(L"帧率上限\t" + std::to_wstring(fps) + L" FPS")) {
            for (int rate : video_rates)
                AppendMenuW(rates, MF_STRING | (fps == rate ? MF_CHECKED : 0), rate,
                            (std::to_wstring(rate) + L" FPS").c_str());
        }
        AppendMenuW(menu, MF_STRING, menu_share, (L"剪贴板与传输\t" + share).c_str());
        AppendMenuW(menu, MF_STRING, menu_files, L"文件传输…");
        if (drop_hooks.ticket && !drop_hooks.ticket().empty())
            AppendMenuW(menu, MF_STRING, menu_place, L"选择文件并点选位置…");
        AppendMenuW(menu, MF_STRING | (actual_size ? MF_CHECKED : 0), menu_size,
                    L"原始大小 1:1\t移到边缘平移");
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_STRING, menu_safety, L"安全状态…");
        AppendMenuW(menu, MF_STRING, menu_displays, L"显示设置…");
    }
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, menu_fullscreen, full ? L"退出全屏" : L"全屏");
    if (full) {
        if (auto sides = CreatePopupMenu()) {
            const bool left = ball.dock().side == BallSide::left;
            AppendMenuW(sides, MF_STRING | (left ? MF_CHECKED : 0), menu_ball_left, L"左侧");
            AppendMenuW(sides, MF_STRING | (!left ? MF_CHECKED : 0), menu_ball_right, L"右侧");
            if (!AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(sides), L"悬浮球位置"))
                DestroyMenu(sides);
        }
    }
    if (keys.active() || (control && picture.width && media_available()))
        AppendMenuW(menu, MF_STRING | MF_DISABLED, 0, L"返回本机\tCtrl+Alt+Home");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, menu_end, L"结束远控");
    return menu;
}

void Viewer::menu_choice(int id) {
    if (id == menu_fullscreen)
        toggle();
    else if (id == menu_end && end)
        end();
    else if (id == menu_quality)
        open_metrics();
    else if (full && (id == menu_ball_left || id == menu_ball_right)) {
        ball.put({id == menu_ball_left ? BallSide::left : BallSide::right, ball.dock().along}, Clock::now());
        InvalidateRect(window, nullptr, FALSE);
    } else if (id == menu_safety || id == menu_displays)
        show_panel(id == menu_safety ? Panel::safety : Panel::displays);
    else if (input && media_available()) {
        if (id == menu_share)
            input({{"kind", "share"}});
        else if (id == menu_files)
            input({{"kind", "files"}});
        else if (id == menu_place)
            input({{"kind", "place_files"}});
        else if (id == menu_size) {
            actual_size = !actual_size;
            offset = {};
            if (window)
                InvalidateRect(window, nullptr, FALSE);
        } else if (video_rate(id))
            input({{"kind", "video"}, {"fps", id}, {"mbps", mbps}});
        else if (video_bitrate(id - bitrate_base))
            input({{"kind", "video"}, {"fps", fps}, {"mbps", id - bitrate_base}});
    }
}

void Viewer::control_center() {
    auto menu = make_menu();
    if (!menu)
        return;
    auto owner = window;
    const int dpi = GetDpiForWindow(owner);
    POINT anchor{MulDiv(int(tools.center.right()), dpi, 96), header};
    UINT flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTALIGN;
    if (full) {
        const auto b = ball.anchor();
        const bool left = ball.dock().side == BallSide::left;
        flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_VCENTERALIGN | (left ? TPM_LEFTALIGN : TPM_RIGHTALIGN);
        anchor = {MulDiv(int(left ? b.right() + 8 : b.x - 8), dpi, 96),
                  MulDiv(int(b.y + b.h / 2), dpi, 96)};
    }
    ClientToScreen(owner, &anchor);
    int choice = TrackPopupMenu(menu, flags, anchor.x, anchor.y, 0, owner, nullptr);
    DestroyMenu(menu);
    if (owner != window)
        return;
    if (choice)
        menu_choice(choice);
}

void Viewer::activate(Tool tool) {
    if (tool == Tool::stop) {
        if (end)
            end();
    } else if (tool == Tool::minimize || tool == Tool::maximize) {
        const auto command = tool == Tool::minimize ? SC_MINIMIZE
                             : IsZoomed(window)     ? SC_RESTORE
                                                    : SC_MAXIMIZE;
        SendMessageW(window, WM_SYSCOMMAND, command, 0);
    } else if (tool == Tool::monitor || tool == Tool::safety)
        show_panel(tool == Tool::safety ? Panel::safety : Panel::displays);
    else if (tool == Tool::retry && failed_path() && input)
        input({{"kind", "retry_direct"}});
    else if (tool == Tool::quality) {
        if (metrics.is_open())
            close_metrics();
        else
            open_metrics();
    } else if (tool != Tool::none) {
        // Popup menus can pump rights, display changes and even a disconnect.
        // Keep all of their key events local and re-check state after closing.
        const auto owner = window;
        const bool popup =
            tool == Tool::center || tool == Tool::transfer;
        local_menu(true);
        if (tool == Tool::center)
            control_center();
        else if (tool == Tool::transfer)
            menu_choice(menu_share);
        else if (tool == Tool::logs && failed_path() && input) {
            // Save As can dispatch a disconnect and destroy this viewer.
            const auto request = input;
            request({{"kind", "export_log"}});
        }
        if (owner == window) {
            // The clipboard command can open a second TPM_NONOTIFY menu.
            // Stamp after the last popup, including the direct transfer button.
            if (popup)
                menu_closed = GetTickCount();
            local_menu(false);
        }
    }
}
} // namespace nl::win

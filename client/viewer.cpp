#include "viewer.hpp"
#include <windowsx.h>
#include <imm.h>

namespace nl::win {
using namespace palette;

void Viewer::open(const wstring& peer, std::function<void(Json)> send, std::function<void()> stop) {
    close();
    input = std::move(send);
    end = std::move(stop);
    name = peer;
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = procedure;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(101));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"NestLink.Viewer";
    RegisterClassExW(&wc);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int w = (work.right - work.left) * 9 / 10, h = (work.bottom - work.top) * 9 / 10;
    auto handle = CreateWindowExW(0, wc.lpszClassName, (peer + L"  ·  NestLink").c_str(),
                                  WS_OVERLAPPEDWINDOW, work.left + (work.right - work.left - w) / 2,
                                  work.top + (work.bottom - work.top - h) / 2, w, h, nullptr, nullptr,
                                  wc.hInstance, this);
    if (!handle || !SetTimer(handle, 1, 12, nullptr)) {
        end();
        return;
    }
    // Let the remote user's IME compose the forwarded physical keys. Do
    // not change the input method of any other local window.
    ImmAssociateContextEx(handle, nullptr, 0);
    ShowWindow(handle, SW_SHOWNORMAL);
    SetForegroundWindow(handle);
}

void Viewer::sync(bool operate, bool hidden, bool offline, const wstring& path, int selected, int count,
                  const wstring& transfer, const string& state, const string& stage, int target_fps, int target_mbps,
                  bool new_grant) {
    // A refreshed grant can keep the same visible access mode. Never
    // assign its credentials to key messages from the previous grant.
    if (new_grant)
        keys.stop();
    const bool switched = desktop != state;
    if (switched)
        picture = {};
    desktop = state;
    phase = stage;
    share = transfer;
    control = operate;
    locked = hidden;
    recovering = offline;
    route = path;
    displays = count;
    fps = target_fps;
    mbps = target_mbps;
    if (locked || recovering || monitor != selected)
        picture = {};
    if (switched || !control || locked || recovering || monitor != selected) {
        pending_move = drag = false;
        shape = 0;
        next_move = {};
        last_x = last_y = -1;
        if (window && GetCapture() == window)
            ReleaseCapture();
    }
    monitor = selected;
    update_keys();
    if (!picture.width || locked || recovering || share == L"待接收") {
        hide_bar = false;
        hide_after = Clock::now() + 2s;
    }
    if (window)
        InvalidateRect(window, nullptr, FALSE);
}

void Viewer::show(Picture&& p) {
    if (!window)
        return;
    std::swap(picture, p);
    if (!p.width)
        update_keys();
    InvalidateRect(window, nullptr, FALSE);
    // Let Windows coalesce repaints and dispatch keyboard and mouse input
    // first. Never synchronously scale every queued frame in Runtime::dispatch.
}

void Viewer::close() {
    keys.stop();
    local_menus = 0;
    key_error = false;
    canvas.reset_target();
    if (window)
        DestroyWindow(window);
    window = nullptr;
    picture = {};
    full = drag = pending_move = false;
    hide_bar = over_bar = tool_down = stop_pressed = full_tip = false;
    hovered = Tool::none;
    edge_since = hide_after = {};
    tools = {};
    shape = 0;
    painted_cursor = false;
    next_move = {};
    content = {};
    last_x = last_y = -1;
}

void Viewer::toggle() {
    if (!full) {
        if (!GetWindowPlacement(window, &restore))
            return;
        MONITORINFO info{sizeof(info)};
        GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &info);
        auto r = info.rcMonitor;
        SetWindowLongPtrW(window, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        SetWindowPos(window, HWND_TOP, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_FRAMECHANGED);
    } else {
        SetWindowLongPtrW(window, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        SetWindowPlacement(window, &restore);
        SetWindowPos(window, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOSIZE | SWP_NOMOVE);
    }
    full = !full;
    full_tip = full;
    hide_bar = over_bar = false;
    edge_since = {};
    hide_after = Clock::now() + 2s;
    InvalidateRect(window, nullptr, FALSE);
}

void Viewer::paint(HDC dc) {
    RECT bounds{};
    GetClientRect(window, &bounds);
    auto dpi = GetDpiForWindow(window);
    auto scale = static_cast<float>(dpi) / 96;
    // Full-screen controls float above the image. Revealing them must not
    // rescale the picture or change the mapping of remote coordinates.
    const auto old_header = header;
    header = full && hide_bar && picture.width ? 0 : MulDiv(48, dpi, 96);
    const int inset = full ? 0 : header;
    int w = bounds.right, h = bounds.bottom - inset;
    if (w <= 0 || h <= 0)
        return;
    int pw = 0, ph = 0;
    if (picture.width) {
        double factor = std::min(double(w) / picture.width, double(h) / picture.height);
        pw = std::max(1, int(picture.width * factor));
        ph = std::max(1, int(picture.height * factor));
    }
    RECT updated{(w - pw) / 2, inset + (h - ph) / 2, (w - pw) / 2 + pw, inset + (h - ph) / 2 + ph};
    bool redraw = memcmp(&updated, &content, sizeof(RECT)) != 0 || !picture.width;
    content = updated;
    // Present the picture and toolbar together. A memory DC or unavailable
    // GPU still uses the original compatible renderer.
    const bool gpu = picture.width && WindowFromDC(dc) == window &&
                     canvas.begin_video(window, bounds, float(dpi), content, picture.width, picture.height,
                                        picture.bgra.data());
    if (!gpu && redraw) {
        auto background = CreateSolidBrush(RGB(22, 22, 36));
        FillRect(dc, &bounds, background);
        DeleteObject(background);
    } else if (!gpu) {
        auto background = CreateSolidBrush(RGB(22, 22, 36));
        for (auto area :
             {RECT{0, inset, w, content.top}, RECT{0, content.top, content.left, content.bottom},
              RECT{content.right, content.top, w, content.bottom},
              RECT{0, content.bottom, w, bounds.bottom}})
            FillRect(dc, &area, background);
        DeleteObject(background);
    }
    if (picture.width && !gpu) {
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth = static_cast<LONG>(picture.width);
        info.bmiHeader.biHeight = -static_cast<LONG>(picture.height);
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        SetStretchBltMode(dc, HALFTONE);
        SetBrushOrgEx(dc, 0, 0, nullptr);
        [[maybe_unused]] const auto rows =
            StretchDIBits(dc, content.left, content.top, pw, ph, 0, 0, picture.width, picture.height,
                          picture.bgra.data(), &info, DIB_RGB_COLORS, SRCCOPY);
    }
    RECT bar{0, 0, w, picture.width ? header : bounds.bottom};
    float width = w / scale;
    tools = {};
    if (!gpu && bar.bottom)
        canvas.begin(dc, bar, static_cast<float>(dpi));
    if (!picture.width && phase == "failed" && !recovering) {
        const float cy = bounds.bottom / scale / 2;
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        canvas.text({0, cy - 44, width, 30}, L"暂时无法直连", 19, white, true, Align::center);
        canvas.text({12, cy - 6, width - 24, 24}, L"请检查两台电脑的网络，或换一个网络后重试。", 14,
                    0xc4c6da, false, Align::center);
        tools.retry = {width / 2 - 70, cy + 35, 140, 40};
        canvas.rect(tools.retry, hovered == Tool::retry ? purple_dark : purple, 9);
        canvas.text(tools.retry, L"重新连接", 14, white, true, Align::center);
    } else if (!picture.width) {
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        canvas.text({0, 0, width, bounds.bottom / scale},
                    recovering                  ? L"网络暂时中断，正在恢复会话…"
                    : desktop == "negotiating"  ? (phase == "disabled" ? L"所选网卡不可用，请检查直连设置"
                                                   : phase == "retry"  ? L"正在恢复连接…"
                                                                       : L"正在建立直连…")
                    : desktop == "console"      ? L"正在连接 Windows 登录界面…"
                    : desktop == "offline"      ? L"等待对方的 Windows 用户会话恢复"
                    : desktop == "secure"       ? L"请在对方电脑完成系统确认，随后自动继续"
                    : desktop == "display"      ? L"暂时无法获取显示画面，正在重试"
                    : desktop == "lock_service" ? L"锁屏服务暂不可用，正在自动恢复…"
                    : desktop == "lock_waiting" ? L"正在等待 Windows 登录界面…"
                    : desktop == "lock_system"  ? L"请在对方电脑完成系统确认，随后自动继续"
                    : desktop == "lock_off"     ? L"被控电脑已锁屏，本机解锁后自动继续"
                    : desktop == "lock_authorization" ? L"当前 Windows 会话未授权，需在本机解锁"
                    : locked                          ? L"对方电脑已锁屏，解锁后自动继续"
                                                      : L"正在准备 H.265 画面…",
                    16, white, false, Align::center);
    }
    if (header)
        draw_toolbar(width);
    if (gpu || bar.bottom)
        canvas.end();
    // Permission messages can precede the new picture. Keep the cursor
    // paired with the pixels that are actually on screen, including when
    // the mouse has not moved since a grant or a display change.
    const bool embedded = picture.width && picture.cursor;
    if (painted_cursor != embedded || redraw || old_header != header) {
        painted_cursor = embedded;
        set_pointer();
    }
}

Viewer::Tool Viewer::Toolbar::at(float x, float y) const {
    if (quality.contains(x, y))
        return Tool::quality;
    if (rate.contains(x, y))
        return Tool::rate;
    if (transfer.contains(x, y))
        return Tool::transfer;
    if (monitor.contains(x, y))
        return Tool::monitor;
    if (fullscreen.contains(x, y))
        return Tool::fullscreen;
    if (stop.contains(x, y))
        return Tool::stop;
    if (retry.contains(x, y))
        return Tool::retry;
    return Tool::none;
}

void Viewer::draw_toolbar(float width) {
    const bool narrow = width < 800.f;
    const bool compact = width < 625.f;
    float right = width - 12;
    auto take = [&](float w) {
        Box b{right - w, 8, w, 32};
        right = b.x - 8;
        return b;
    };
    auto paint = [&](Box b, Tool tool, wstring_view text, Color fill = 0x403e58) {
        canvas.rect(b, hovered == tool ? tool == Tool::stop ? 0xa22c45 : 0x565372 : fill, 7);
        if (!text.empty())
            canvas.text(b, text, 13, white, true, Align::center);
    };
    canvas.rect({0, 0, width, 48}, 0x25263b);
    const bool failed = phase == "failed" || phase == "disabled";
    const auto dot = failed ? 0xff8695 : recovering || phase != "direct" ? 0xf1bf69 : 0x64dbb6;
    canvas.circle(18, 24, 4, dot);
    tools.quality = {32, 8, compact ? 102.f : 132.f, 32};
    const float state_left = tools.quality.right() + 14;
    paint(tools.quality, Tool::quality, L"");
    if (!compact)
        canvas.icon(Icon::network, 42, 17, 14, dot);
    canvas.text({compact ? 34.f : 60.f, 8, 99, 32}, route, 13, white, true, Align::center);
    tools.stop = take(86);
    paint(tools.stop, Tool::stop, L"结束远控", 0xbc3e55);
    tools.fullscreen = take(narrow ? 36.f : full ? 104.f : 78.f);
    paint(tools.fullscreen, Tool::fullscreen, L"");
    canvas.icon(full ? Icon::shrink : Icon::full, tools.fullscreen.x + 10, 16, 16, white);
    if (!narrow)
        canvas.text({tools.fullscreen.x + 34, 8, tools.fullscreen.w - 40, 32}, full ? L"退出全屏" : L"全屏",
                    13, white, true);
    if (displays > 1) {
        tools.monitor = take(narrow ? 58.f : 88.f);
        paint(tools.monitor, Tool::monitor,
              (narrow ? L"" : L"屏幕 ") + std::to_wstring(monitor + 1) + L"/" + std::to_wstring(displays));
    }
    if (desktop != "console" && desktop != "negotiating" && !locked && !recovering) {
        tools.transfer = take(compact ? 62.f : 80.f);
        paint(tools.transfer, Tool::transfer, share == L"传递" ? L"传输" : share,
              share == L"待接收" ? purple : 0x403e58);
        const float rate_width = narrow ? 113.f : 145.f;
        const bool short_label = right - rate_width - 8 < state_left + 42;
        tools.rate = take(short_label ? 62.f : rate_width);
        const auto rate = std::to_wstring(fps) + L" FPS";
        paint(tools.rate, Tool::rate, short_label ? rate : video_tier(mbps) + L" · " + rate +
                                                               (narrow ? L"" : L"  ▾"));
    }
    const auto state = wstring(desktop == "negotiating" ? L"未连接"
                               : desktop == "console"   ? L"Windows 登录"
                               : control                ? L"可操作"
                                                        : L"仅查看");
    const float remaining = right - state_left;
    if (remaining >= 42) {
        auto caption = state;
        if (key_error && remaining >= 205)
            caption += L"   系统快捷键由本机处理";
        else if (keys.active() && remaining >= 330 && full_tip)
            caption += L"   顶部中央唤出工具栏，Ctrl+Alt+Home 返回本机";
        else if (keys.active() && remaining >= 225)
            caption += L"   Ctrl+Alt+Home 返回本机";
        else if (keys.active() && remaining >= 156)
            caption += L"   Ctrl+Alt+Home";
        else if (full_tip && remaining >= 278 && !may_type())
            caption += L"   顶部中央唤出工具栏，F11 退出全屏";
        else if (full_tip && remaining >= 154 && !may_type())
            caption += L"   F11 退出全屏";
        else if (remaining > 148)
            caption += L"   " + name;
        canvas.text({state_left, 0, remaining, 48}, caption, 13, white, true);
    }
}

void Viewer::auto_hide(Clock::time_point now) {
    if (!full || drag || tool_down || !picture.width || recovering || locked || share == L"待接收")
        return;
    if (hide_bar && edge_since != Clock::time_point{} && now - edge_since >= 300ms) {
        hide_bar = false;
        over_bar = true;
        edge_since = {};
        hide_after = now + 2s;
    } else if (!hide_bar && !over_bar && now >= hide_after) {
        hide_bar = true;
        full_tip = false;
        hovered = Tool::none;
    } else
        return;
    if (window)
        InvalidateRect(window, nullptr, FALSE);
}

HCURSOR Viewer::pointer_icon(POINT point) const {
    if (point.y < header)
        return LoadCursorW(nullptr, hovered != Tool::none && !drag ? IDC_HAND : IDC_ARROW);
    if (locked || recovering || !picture.width || !PtInRect(&content, point))
        return LoadCursorW(nullptr, IDC_ARROW);
    if (painted_cursor)
        return nullptr;
    return LoadCursorW(nullptr, control ? pointer_shapes[shape] : IDC_ARROW);
}

bool Viewer::set_pointer() const {
    POINT point{};
    RECT bounds{};
    if (!window || !GetCursorPos(&point) || WindowFromPoint(point) != window ||
        !ScreenToClient(window, &point) || !GetClientRect(window, &bounds) || !PtInRect(&bounds, point))
        return false;
    SetCursor(pointer_icon(point));
    return true;
}

void Viewer::pointer(int index) {
    if (!control || locked || recovering || !known_pointer(index))
        return;
    shape = index;
    set_pointer();
}

void Viewer::flush_move(Clock::time_point now) {
    if (std::exchange(pending_move, false) && input && control && !recovering && !locked) {
        next_move = now + 8ms;
        input({{"kind", "move"}, {"x", last_x}, {"y", last_y}});
    }
}

bool Viewer::may_type() const {
    return picture.width && input && control && !recovering && !locked && !local_menus;
}

void Viewer::update_keys() {
    // Console logon retains its existing window-message input path.
    if (!may_type() || !desktop.empty() || !ViewerKeys::focused(window)) {
        if (keys.stop() && input && control && !locked && !recovering)
            input({{"kind", "reset"}});
    } else if (!key_error)
        keys.start(window);
}

void Viewer::local_menu(bool enter) {
    if (enter) {
        const bool reset = may_type();
        ++local_menus;
        keys.stop();
        if (reset)
            input({{"kind", "reset"}});
    } else if (local_menus && !--local_menus)
        update_keys();
}

void Viewer::key(unsigned event) {
    if (!may_type())
        return;
    flush_move();
    Json command{{"kind", "key"},
                 {"key", event & 255u},
                 {"down", bool(event & ViewerKeys::down)},
                 {"extended", bool(event & ViewerKeys::extended)}};
    if (event & ViewerKeys::paste) {
        command["paste"] = true;
        command["repeat"] = bool(event & ViewerKeys::repeat);
    }
    input(std::move(command));
}

void Viewer::shortcut(WPARAM generation, LPARAM data) {
    if (!keys.accepts(generation))
        return;
    // Posted messages precede hardware input in GetMessage. Deliver older
    // clicks and pre-focus modifier releases before the new shortcut.
    const DWORD when = DWORD(uint64_t(data) >> 32);
    MSG next{};
    while (keys.accepts(generation) &&
           PeekMessageW(&next, window, 0, 0, PM_NOREMOVE | PM_QS_INPUT) &&
           next.message != WM_QUIT && LONG(when - next.time) > 0 &&
           PeekMessageW(&next, window, 0, 0, PM_REMOVE | PM_QS_INPUT)) {
        DispatchMessageW(&next);
    }
    if (!keys.accepts(generation) || !ViewerKeys::focused(window) || !desktop.empty())
        return;
    if (unsigned(data) == ViewerKeys::leave)
        ShowWindow(window, SW_MINIMIZE);
    else
        key(unsigned(data));
}

void Viewer::mouse(UINT msg, WPARAM wp, LPARAM lp, Clock::time_point now) {
    POINT position{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
    // Wheel coordinates are in screen space, including on a secondary monitor.
    if (msg == WM_MOUSEWHEEL && window && !ScreenToClient(window, &position))
        return;
    const int x = position.x, y = position.y;
    const float scale = window ? GetDpiForWindow(window) / 96.f : 1.f;
    const auto tool = tools.at(x / scale, y / scale);
    if (msg == WM_MOUSEMOVE && !drag && window) {
        if (!(wp & MK_LBUTTON))
            tool_down = stop_pressed = false;
        RECT client{};
        // Keep the top corners available for remote menus and window buttons.
        if (full && hide_bar && y >= 0 && y < 2 && !(wp & (MK_LBUTTON | MK_RBUTTON | MK_MBUTTON)) &&
            GetClientRect(window, &client) && x >= client.right / 3 && x < 2 * client.right / 3) {
            if (edge_since == Clock::time_point{}) {
                edge_since = now;
                TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, window, 0};
                TrackMouseEvent(&track);
            }
        } else
            edge_since = {};
        if (over_bar != (y < header)) {
            over_bar = y < header;
            if (over_bar) {
                TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, window, 0};
                TrackMouseEvent(&track);
            } else
                hide_after = now + 800ms;
        }
        if (hovered != tool) {
            hovered = tool;
            InvalidateRect(window, nullptr, FALSE);
        }
    }
    if (msg == WM_LBUTTONUP && std::exchange(tool_down, false)) {
        if (std::exchange(stop_pressed, false) && tool == Tool::stop && end)
            end();
        return;
    }
    if (msg == WM_LBUTTONDOWN)
        tool_down = stop_pressed = false;
    if ((y < header || tool == Tool::retry) && !drag) {
        if (msg == WM_LBUTTONDOWN) {
            pending_move = false;
            edge_since = {};
            tool_down = true;
            stop_pressed = tool == Tool::stop;
            if (tool == Tool::fullscreen)
                toggle();
            else if (input && !recovering) {
                // TrackPopupMenu with TPM_NONOTIFY keeps our focus and may
                // not deliver WM_ENTERMENULOOP. Give the whole dialog to Windows.
                const bool local = tool == Tool::rate || tool == Tool::transfer || tool == Tool::quality;
                if (local)
                    local_menu(true);
                if (tool == Tool::quality)
                    input({{"kind", "quality"}});
                else if (tool == Tool::rate && !locked && desktop.empty())
                    input({{"kind", "rate_menu"}});
                else if (tool == Tool::retry && phase == "failed")
                    input({{"kind", "retry_direct"}});
                else if (tool == Tool::transfer && desktop != "console" && desktop != "negotiating" &&
                         !locked)
                    input({{"kind", "share"}});
                else if (tool == Tool::monitor && displays > 1)
                    input({{"kind", "select"}, {"screen", (monitor + 1) % displays}});
                if (local)
                    local_menu(false);
            }
        }
        return;
    }
    if (!picture.width || !input || !control || recovering || locked || tool_down)
        return;
    auto w = content.right - content.left, h = content.bottom - content.top;
    if (w < 2 || h < 2 || (!drag && !PtInRect(&content, position)))
        return;
    int rx = std::clamp(MulDiv(x - content.left, 65535, w - 1), 0, 65535);
    int ry = std::clamp(MulDiv(y - content.top, 65535, h - 1), 0, 65535);
    if (msg == WM_MOUSEWHEEL) {
        if (last_x != rx || last_y != ry) {
            last_x = rx;
            last_y = ry;
            pending_move = true;
        }
        flush_move(now);
        input({{"kind", "wheel"}, {"delta", GET_WHEEL_DELTA_WPARAM(wp)}});
        return;
    }
    if (msg == WM_MOUSEMOVE) {
        if (last_x == rx && last_y == ry)
            return;
        last_x = rx;
        last_y = ry;
        // A WM_TIMER is low priority and can be starved by video or further
        // moves. Send the first position immediately, sample during motion,
        // and use the timer only to flush the final position.
        pending_move = true;
        if (now >= next_move)
            flush_move(now);
        return;
    }
    int key = msg == WM_LBUTTONDOWN || msg == WM_LBUTTONUP
                  ? 0
                  : (msg == WM_MBUTTONDOWN || msg == WM_MBUTTONUP ? 1 : 2);
    bool down = msg == WM_LBUTTONDOWN || msg == WM_MBUTTONDOWN || msg == WM_RBUTTONDOWN;
    // A toolbar click or a lost capture can end over the picture. Only a
    // button press delivered to the host can have a matching remote release.
    if (!down && !drag)
        return;
    pending_move = false;
    last_x = rx;
    last_y = ry;
    if (down) {
        SetCapture(window);
        drag = true;
    } else if (!(wp & (MK_LBUTTON | MK_RBUTTON | MK_MBUTTON))) {
        drag = false;
        ReleaseCapture();
    }
    input({{"kind", "button"}, {"x", rx}, {"y", ry}, {"button", key}, {"down", down}});
}

LRESULT CALLBACK Viewer::procedure(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto self = reinterpret_cast<Viewer*>(GetWindowLongPtrW(wnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        self = static_cast<Viewer*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        self->window = wnd;
        SetWindowLongPtrW(wnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (self)
        return self->handle(msg, wp, lp);
    return DefWindowProcW(wnd, msg, wp, lp);
}

LRESULT Viewer::handle(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_SETCURSOR:
            if (LOWORD(lp) == HTCLIENT && set_pointer())
                return TRUE;
            break;
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            auto dc = BeginPaint(window, &ps);
            paint(dc);
            EndPaint(window, &ps);
            return 0;
        }
        case WM_SIZE:
            update_keys();
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_SETFOCUS:
            key_error = false;
            update_keys();
            InvalidateRect(window, nullptr, FALSE);
            break;
        case WM_ENTERMENULOOP:
        case WM_ENTERSIZEMOVE:
            local_menu(true);
            break;
        case WM_EXITMENULOOP:
        case WM_EXITSIZEMOVE:
            local_menu(false);
            break;
        case ViewerKeys::message:
            shortcut(wp, lp);
            return 0;
        case WM_MOUSELEAVE:
            hovered = Tool::none;
            over_bar = false;
            tool_down = stop_pressed = false;
            edge_since = {};
            hide_after = Clock::now() + 800ms;
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_TIMER:
            if (keys.unavailable()) {
                keys.stop();
                key_error = true;
                if (may_type())
                    input({{"kind", "reset"}});
                InvalidateRect(window, nullptr, FALSE);
            }
            // Windows can finish a local menu or desktop change after the
            // corresponding focus notification, without another SETFOCUS.
            update_keys();
            flush_move();
            auto_hide(Clock::now());
            return 0;
        case WM_GETMINMAXINFO:
            reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {MulDiv(565, GetDpiForWindow(window), 96),
                                                                 MulDiv(320, GetDpiForWindow(window), 96)};
            return 0;
        case WM_CLOSE:
            end();
            return 0;
        case WM_CAPTURECHANGED:
            tool_down = stop_pressed = false;
            if (!drag)
                return 0;
            [[fallthrough]];
        case WM_KILLFOCUS:
            if (msg == WM_KILLFOCUS) {
                keys.stop();
                if (window)
                    InvalidateRect(window, nullptr, FALSE);
            }
            tool_down = stop_pressed = false;
            over_bar = false;
            hovered = Tool::none;
            edge_since = {};
            pending_move = false;
            next_move = {};
            last_x = last_y = -1;
            if (input)
                input({{"kind", "reset"}});
            drag = false;
            if (GetCapture() == window)
                ReleaseCapture();
            return 0;
        case WM_MOUSEMOVE:
        case WM_LBUTTONDOWN:
        case WM_MBUTTONDOWN:
        case WM_RBUTTONDOWN:
        case WM_LBUTTONUP:
        case WM_MBUTTONUP:
        case WM_RBUTTONUP:
        case WM_MOUSEWHEEL:
            mouse(msg, wp, lp);
            return 0;
        case WM_SYSCHAR:
            // Alt+Space belongs to the controlled desktop, not our system menu.
            if (may_type())
                return 0;
            break;
        case WM_KEYDOWN:
        case WM_KEYUP:
        case WM_SYSKEYDOWN:
        case WM_SYSKEYUP: {
            bool down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            const bool local = !may_type() || !desktop.empty();
            if (local && wp == VK_F11) {
                if (down && !(lp & (1 << 30)))
                    toggle();
                return 0;
            }
            if (local && wp == VK_F4 && (lp & (1 << 29))) {
                if (down && !(lp & (1 << 30)))
                    end();
                return 0;
            }
            const bool paste = down && ((wp == 'V' && GetKeyState(VK_CONTROL) < 0) ||
                                        (wp == VK_INSERT && GetKeyState(VK_SHIFT) < 0));
            key(unsigned(wp) | (down ? ViewerKeys::down : 0) | (lp & (1 << 24) ? ViewerKeys::extended : 0) |
                (paste ? ViewerKeys::paste : 0) | (lp & (1 << 30) ? ViewerKeys::repeat : 0));
            return 0;
        }
        case WM_DPICHANGED: {
            auto r = reinterpret_cast<RECT*>(lp);
            SetWindowPos(window, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
                         SWP_NOZORDER);
            return 0;
        }
    }
    return DefWindowProcW(window, msg, wp, lp);
}
} // namespace nl::win

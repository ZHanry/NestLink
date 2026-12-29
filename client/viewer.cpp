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
    SetWindowPos(handle, nullptr, 0, 0, 0, 0,
                 SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(handle, SW_SHOWNORMAL);
    SetForegroundWindow(handle);
}

void Viewer::sync(bool operate, bool hidden, bool offline, const wstring& path, int selected, int count,
                  const wstring& transfer, const string& state, const string& stage, int target_fps,
                  int target_mbps, bool new_grant) {
    // A refreshed grant can keep the same visible access mode. Never
    // assign its credentials to key messages from the previous grant.
    if (new_grant)
        keys.stop();
    const bool switched = desktop != state;
    if (switched || new_grant || !operate || hidden || offline)
        forwarded_keys.reset();
    if (switched || new_grant) {
        curtain_key = 0;
        if (pressed == Tool::signin) {
            pressed = Tool::none;
            tool_down = false;
            if (window && GetCapture() == window)
                ReleaseCapture();
        }
    }
    if (switched)
        picture = {};
    desktop = state;
    phase = stage;
    if (phase == "direct" && connected == Clock::time_point{})
        connected = Clock::now();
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
        const bool remote_drag = std::exchange(drag, false);
        pending_move = false;
        shape = 0;
        next_move = {};
        last_x = last_y = -1;
        // Windows also captures this HWND for caption clicks, moves and
        // resizing. A view-only status refresh must not cancel those.
        if (remote_drag && window && GetCapture() == window)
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
    menu_closed.reset();
    forwarded_keys.reset();
    curtain_key = 0;
    key_error = false;
    canvas.reset_target();
    if (window)
        DestroyWindow(window);
    window = nullptr;
    picture = {};
    full = drag = pending_move = false;
    hide_bar = over_bar = tool_down = full_tip = false;
    hovered = pressed = Tool::none;
    edge_since = hide_after = connected = {};
    elapsed = header = 0;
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
        full = true;
        SetWindowLongPtrW(window, GWL_STYLE, WS_POPUP | WS_VISIBLE);
        SetWindowPos(window, HWND_TOP, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_FRAMECHANGED);
    } else {
        full = false;
        SetWindowLongPtrW(window, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        SetWindowPlacement(window, &restore);
        SetWindowPos(window, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOSIZE | SWP_NOMOVE);
    }
    full_tip = full;
    hovered = pressed = Tool::none;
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
    header = full && hide_bar && picture.width ? 0 : MulDiv(caption_height, dpi, 96);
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
    tools = header ? layout(width) : Toolbar{};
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
    } else if (!picture.width && curtain()) {
        // This is local UI. Nothing on the locked user's desktop is mirrored.
        const float cy = (bounds.bottom + header) / (2 * scale);
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        canvas.circle(width / 2, cy - 70, 25, 0x322b51);
        canvas.icon(Icon::lock, width / 2 - 12, cy - 82, 24, 0xc6b7ff);
        canvas.text({0, cy - 36, width, 30}, L"对方电脑已锁屏", 19, white, true, Align::center);
        canvas.text({10, cy - 2, width - 20, 26}, L"点击下方按钮或按空格键，然后按 Windows 提示验证身份。",
                    13, 0xc4c6da, false, Align::center);
        tools.signin = {width / 2 - 104, cy + 43, 208, 42};
        canvas.rect(tools.signin, hovered == Tool::signin ? purple_dark : purple, 8);
        canvas.text(tools.signin, L"显示 Windows 登录界面", 14, white, true, Align::center);
    } else if (!picture.width && desktop == "lock_waiting" && !recovering) {
        const float cy = (bounds.bottom + header) / (2 * scale);
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        canvas.text({0, cy - 29, width, 27}, L"正在等待 Windows 登录界面…", 16, white, false,
                    Align::center);
        canvas.text({10, cy + 5, width - 20, 24}, L"若长时间没有变化，请重新连接或在被控电脑上按键唤醒。",
                    13, 0xc4c6da, false, Align::center);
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

void Viewer::auto_hide(Clock::time_point now) {
    if (!full || drag || tool_down || local_menus || !picture.width || recovering || locked ||
        share == L"待接收")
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
    if (hovered == Tool::signin && curtain())
        return LoadCursorW(nullptr, IDC_HAND);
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
    const bool ready = may_type();
    if (!ready || !desktop.empty() || !ViewerKeys::focused(window)) {
        const bool interrupted = !ready && forwarded_keys.any();
        if ((keys.stop() || interrupted) && input && control && !locked && !recovering)
            reset_input();
    } else if (!key_error)
        keys.start(window);
}

void Viewer::local_menu(bool enter) {
    if (enter) {
        curtain_key = 0;
        const bool reset = may_type();
        pending_move = false;
        ++local_menus;
        keys.stop();
        if (reset)
            reset_input();
    } else if (local_menus && !--local_menus)
        update_keys();
}

void Viewer::reset_input() {
    forwarded_keys.reset();
    curtain_key = 0;
    input({{"kind", "reset"}});
}

void Viewer::key(unsigned event) {
    if (!may_type())
        return;
    // Windows may keep repeating a key first pressed on the lock screen.
    // Only a fresh down in the current grant can start a remote key press.
    const auto code = event & 255u;
    const auto id = code + ((event & ViewerKeys::extended) ? 256u : 0u);
    const bool down = event & ViewerKeys::down;
    if ((!down || (event & ViewerKeys::repeat)) && !forwarded_keys.test(id))
        return;
    forwarded_keys.set(id, down);
    flush_move();
    Json command{
        {"kind", "key"}, {"key", code}, {"down", down}, {"extended", bool(event & ViewerKeys::extended)}};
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
    while (keys.accepts(generation) && PeekMessageW(&next, window, 0, 0, PM_NOREMOVE | PM_QS_INPUT) &&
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
    if (local_menus)
        return;
    // TrackPopupMenu may leave the outside press queued for this window.
    // Only clicks that started after the menu closed belong to the viewer.
    if (menu_closed && (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN)) {
        const DWORD cutoff = *std::exchange(menu_closed, std::nullopt);
        if (LONG(DWORD(GetMessageTime()) - cutoff) <= 0)
            return;
    }
    POINT position{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
    // Wheel coordinates are in screen space, including on a secondary monitor.
    if (msg == WM_MOUSEWHEEL && window && !ScreenToClient(window, &position))
        return;
    const int x = position.x, y = position.y;
    const float scale = window ? GetDpiForWindow(window) / 96.f : 1.f;
    const auto tool = tools.at(x / scale, y / scale);
    if (msg == WM_MOUSEMOVE && !drag && window) {
        if (!(wp & MK_LBUTTON) && GetCapture() != window)
            tool_down = false;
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
        const auto down = std::exchange(pressed, Tool::none);
        if (window && GetCapture() == window)
            ReleaseCapture();
        if (tool != Tool::none && down == tool)
            activate(tool);
        return;
    }
    if ((y < header || tool == Tool::retry || tool == Tool::signin) && !drag) {
        if (msg == WM_LBUTTONDOWN) {
            pending_move = false;
            edge_since = {};
            tool_down = true;
            pressed = tool;
            if (window)
                SetCapture(window);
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
        case WM_NCCALCSIZE: {
            if (full)
                break;
            // Keep Windows' side and bottom sizing frame. Reclaim only the
            // caption, leaving the same off-screen inset on all sides when
            // maximized. rgrc[0] is also the first member of NCCALCSIZE_PARAMS.
            auto area = reinterpret_cast<RECT*>(lp);
            const auto outer = *area;
            DefWindowProcW(window, msg, wp, lp);
            area->top = outer.top + (IsZoomed(window) ? outer.bottom - area->bottom : 0);
            return 0;
        }
        case WM_NCACTIVATE:
            return DefWindowProcW(window, msg, wp, -1);
        case WM_NCHITTEST:
            return hit_test({GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
        case WM_NCMOUSEMOVE: {
            auto tool = wp == HTMINBUTTON   ? Tool::minimize
                        : wp == HTMAXBUTTON ? Tool::maximize
                        : wp == HTCLOSE     ? Tool::stop
                                            : Tool::none;
            if (!drag && tool != hovered) {
                hovered = tool;
                TRACKMOUSEEVENT track{sizeof(track), TME_NONCLIENT | TME_LEAVE, window, 0};
                TrackMouseEvent(&track);
                InvalidateRect(window, nullptr, FALSE);
            }
            break;
        }
        case WM_NCLBUTTONDOWN:
        case WM_NCLBUTTONDBLCLK:
        case WM_NCLBUTTONUP:
            if (wp == HTMINBUTTON || wp == HTMAXBUTTON || wp == HTCLOSE) {
                POINT p{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
                if (!full && !drag && ScreenToClient(window, &p))
                    mouse(msg == WM_NCLBUTTONUP ? WM_LBUTTONUP : WM_LBUTTONDOWN,
                          msg == WM_NCLBUTTONUP ? 0 : MK_LBUTTON, MAKELPARAM(p.x, p.y));
                return 0;
            }
            break;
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
            if (wp != SIZE_MINIMIZED) {
                auto dpi = GetDpiForWindow(window);
                header = full && hide_bar && picture.width ? 0 : MulDiv(caption_height, dpi, 96);
                tools = header ? layout(LOWORD(lp) * 96.f / dpi) : Toolbar{};
            }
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
            menu_closed = GetTickCount();
            [[fallthrough]];
        case WM_EXITSIZEMOVE:
            local_menu(false);
            break;
        case ViewerKeys::message:
            shortcut(wp, lp);
            return 0;
        case WM_NCMOUSELEAVE:
        case WM_MOUSELEAVE:
            hovered = Tool::none;
            over_bar = false;
            if (GetCapture() != window) {
                tool_down = false;
                pressed = Tool::none;
            }
            edge_since = {};
            hide_after = Clock::now() + 800ms;
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_TIMER: {
            if (keys.unavailable()) {
                keys.stop();
                key_error = true;
                if (may_type())
                    reset_input();
                InvalidateRect(window, nullptr, FALSE);
            }
            // Windows can finish a local menu or desktop change after the
            // corresponding focus notification, without another SETFOCUS.
            update_keys();
            flush_move();
            auto now = Clock::now();
            auto_hide(now);
            if (connected != Clock::time_point{}) {
                const int seconds =
                    int(std::chrono::duration_cast<std::chrono::seconds>(now - connected).count());
                if (seconds != std::exchange(elapsed, seconds) && header && window && !IsIconic(window)) {
                    RECT area{};
                    GetClientRect(window, &area);
                    area.bottom = header;
                    InvalidateRect(window, &area, FALSE);
                }
            }
            return 0;
        }
        case WM_GETMINMAXINFO:
            reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = {MulDiv(565, GetDpiForWindow(window), 96),
                                                                 MulDiv(320, GetDpiForWindow(window), 96)};
            return 0;
        case WM_CLOSE:
            end();
            return 0;
        case WM_CANCELMODE:
            if (tool_down && GetCapture() == window)
                ReleaseCapture();
            break;
        case WM_CAPTURECHANGED:
            tool_down = false;
            pressed = Tool::none;
            if (!drag)
                return 0;
            [[fallthrough]];
        case WM_KILLFOCUS:
            curtain_key = 0;
            if (msg == WM_KILLFOCUS) {
                keys.stop();
                if (window)
                    InvalidateRect(window, nullptr, FALSE);
            }
            tool_down = false;
            pressed = Tool::none;
            over_bar = false;
            hovered = Tool::none;
            edge_since = {};
            pending_move = false;
            next_move = {};
            last_x = last_y = -1;
            if (input)
                reset_input();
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
            if (curtain() && !local_menus && (wp == VK_SPACE || wp == VK_RETURN) &&
                (msg == WM_KEYDOWN || msg == WM_KEYUP)) {
                if (down && !(lp & (1 << 30)))
                    curtain_key = wp;
                else if (!down && std::exchange(curtain_key, WPARAM{}) == wp)
                    activate(Tool::signin);
                return 0;
            }
            const bool local = !may_type() || !desktop.empty();
            if (local && wp == VK_F11) {
                if (down && !(lp & (1 << 30)))
                    toggle();
                return 0;
            }
            if (local && down && wp == VK_F4 && (lp & (1 << 29))) {
                if (!(lp & (1 << 30)))
                    end();
                return 0;
            }
            const bool paste = down && ((wp == 'V' && GetKeyState(VK_CONTROL) < 0) ||
                                        (wp == VK_INSERT && GetKeyState(VK_SHIFT) < 0));
            key(unsigned(wp) | (down ? ViewerKeys::down : 0) | (lp & (1 << 24) ? ViewerKeys::extended : 0) |
                (paste ? ViewerKeys::paste : 0) | (lp & (1 << 30) ? ViewerKeys::repeat : 0));
            return 0;
        }
        case WM_DISPLAYCHANGE:
        case WM_DPICHANGED: {
            RECT r{};
            if (full) {
                MONITORINFO info{sizeof(info)};
                if (!GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &info))
                    break;
                r = info.rcMonitor;
            } else if (msg == WM_DPICHANGED)
                r = *reinterpret_cast<RECT*>(lp);
            else
                break;
            SetWindowPos(window, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        }
    }
    return DefWindowProcW(window, msg, wp, lp);
}
} // namespace nl::win

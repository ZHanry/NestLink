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
    if (drop_hooks.ticket) {
        auto hooks = drop_hooks;
        hooks.changed = [this](DropState next) { drop_change(next); };
        drops.attach(handle, std::move(hooks));
    }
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
    if (new_grant || hidden || offline || !state.empty() || !streaming(stage))
        close_panel();
    const bool switched = desktop != state;
    if (new_grant || switched || !operate || hidden || offline || monitor != selected) {
        cancel_position();
        copy_message.clear();
    }
    const bool repaint = switched || new_grant || control != operate || locked != hidden ||
                         recovering != offline || monitor != selected || displays != count ||
                         phase != stage;
    if (switched || new_grant || monitor != selected || offline || hidden) {
        close_metrics();
        offset = {};
    }
    if (switched || new_grant || !operate || hidden || offline)
        forwarded_keys.reset();
    if (switched || new_grant)
        curtain_key = 0;
    // Hide old pixels immediately. Only a live direct path can cross
    // between Windows surfaces without reporting a connection change.
    if (offline || !streaming(stage) || !streaming(phase)) {
        handoff_hint = {};
        returning = false;
    } else if (switched) {
        const bool login = state == "console" || state == "lock_waiting";
        returning =
            state.empty() && (desktop == "console" || desktop.starts_with("lock_") || desktop == "locked");
        if (login || returning) {
            if (handoff_hint == Clock::time_point{}) {
                handoff_hint = Clock::now() + 900ms;
                handoff_drawn = false;
            }
        } else {
            // Prompts for Space, UAC, service and authorization require
            // immediate feedback, even inside the quiet interval.
            handoff_hint = {};
        }
    }
    if (switched)
        picture = {};
    desktop = state;
    if (!streaming(stage) || phase != stage) {
        weak_signal = {};
        weak = false;
    }
    phase = stage;
    if (streaming(phase) && connected == Clock::time_point{})
        connected = Clock::now();
    share = transfer;
    if (switched || new_grant)
        progress_since = {};
    const bool changed_badge = settle_badge(Clock::now());
    control = operate;
    locked = hidden;
    recovering = offline;
    route = path;
    displays = count;
    fps = target_fps;
    mbps = target_mbps;
    if (locked || recovering || monitor != selected)
        picture = {};
    if (new_grant || switched || !control || locked || recovering || monitor != selected) {
        remote_buttons.reset();
        const bool remote_drag = std::exchange(drag, false);
        pending_move = false;
        remote_pointer.reset();
        next_move = {};
        last_x = last_y = -1;
        // Windows also captures this HWND for caption clicks, moves and
        // resizing. A view-only status refresh must not cancel those.
        if (remote_drag && window && GetCapture() == window)
            ReleaseCapture();
    }
    monitor = selected;
    refresh_pointer();
    update_keys();
    if (window && (repaint || changed_badge))
        InvalidateRect(window, nullptr, FALSE);
}

void Viewer::show(Picture&& p) {
    if (!window || locked || recovering)
        return;
    if (picture.width != p.width || picture.height != p.height)
        offset = {};
    std::swap(picture, p);
    handoff_hint = {};
    returning = false;
    if (!p.width)
        update_keys();
    InvalidateRect(window, nullptr, FALSE);
    // Let Windows coalesce repaints and dispatch keyboard and mouse input
    // first. Never synchronously scale every queued frame in Runtime::dispatch.
}

void Viewer::copy_notice(wstring message) {
    if (!window)
        return;
    copy_message = std::move(message);
    copy_until = Clock::now() + 4s;
    InvalidateRect(window, nullptr, FALSE);
}

void Viewer::choose_position(const string& ticket, std::vector<wstring> paths) {
    if (!window || paths.empty() || ticket.empty() || !drop_hooks.ticket || ticket != drop_hooks.ticket())
        return;
    if (paths.size() > drop_limit) {
        copy_notice(L"一次最多选择 128 个文件");
        return;
    }
    chosen_files = std::move(paths);
    chosen_ticket = ticket;
    copy_message.clear();
    local_menu(true);
    InvalidateRect(window, nullptr, FALSE);
}

void Viewer::cancel_position() {
    if (chosen_ticket.empty())
        return;
    chosen_ticket.clear();
    chosen_files.clear();
    local_menu(false);
    if (window)
        InvalidateRect(window, nullptr, FALSE);
}

std::optional<POINT> Viewer::drop_position(POINTL screen) const {
    POINT pt{screen.x, screen.y};
    RECT bounds{};
    if (!window || !picture.width || !control || locked || recovering || !desktop.empty() ||
        panel != Panel::none || !ScreenToClient(window, &pt) || !GetClientRect(window, &bounds) ||
        pt.y < header || !PtInRect(&bounds, pt) || !PtInRect(&content, pt))
        return {};
    const float factor = 96.f / GetDpiForWindow(window);
    if (full && ball.owns(pt.x * factor, pt.y * factor))
        return {};
    const auto w = content.right - content.left, h = content.bottom - content.top;
    if (w < 2 || h < 2)
        return {};
    return POINT{MulDiv(pt.x - content.left, 65535, w - 1), MulDiv(pt.y - content.top, 65535, h - 1)};
}

void Viewer::drop_change(DropState next) {
    const auto active = [](DropState state) {
        return state == DropState::ready || state == DropState::refused;
    };
    if (active(drop_state) != active(next))
        local_menu(active(next));
    drop_state = next;
    if (next == DropState::failed)
        failed_drop = Clock::now() + 2s;
    if (window)
        InvalidateRect(window, nullptr, FALSE);
}

void Viewer::close() {
    drops.reset();
    chosen_files.clear();
    chosen_ticket.clear();
    copy_message.clear();
    drop_state = {};
    failed_drop = {};
    metrics.close();
    actual_size = false;
    offset = {};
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
    tool_down = picker = false;
    panel = Panel::none;
    panel_box = {};
    panel_hover = panel_focus = panel_pressed = -1;
    remote_buttons.reset();
    inventory = {};
    options = {};
    setting_warning = {};
    const auto dock = ball.dock();
    ball = {};
    ball.put(dock, Clock::now());
    hovered = pressed = Tool::none;
    connected = handoff_hint = {};
    returning = false;
    desktop.clear();
    phase.clear();
    elapsed = header = bar_pixels = 0;
    progress_since = {};
    badge.clear();
    tools = {};
    remote_pointer.reset();
    painted_cursor = false;
    next_move = {};
    content = {};
    last_x = last_y = -1;
}

void Viewer::close_metrics() {
    if (metrics.is_open()) {
        metrics.close();
        if (window)
            InvalidateRect(window, nullptr, FALSE);
    }
}

void Viewer::open_metrics() {
    if (!window || (!full && !tools.quality.w))
        return;
    const int dpi = GetDpiForWindow(window);
    const LONG x = MulDiv(int(tools.quality.x) + 14, dpi, 96);
    POINT origin{};
    MONITORINFO monitor_info{sizeof(monitor_info)};
    if (!ClientToScreen(window, &origin) ||
        !GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &monitor_info))
        return;
    RECT anchor{origin.x + x, origin.y, origin.x + x, origin.y + header};
    if (full) {
        const auto b = ball.anchor();
        const LONG center_x = origin.x + MulDiv(int(b.x + b.w / 2), dpi, 96);
        anchor = {center_x, origin.y + MulDiv(int(b.y), dpi, 96), center_x,
                  origin.y + MulDiv(int(b.bottom()), dpi, 96)};
    }
    metrics.open(window, anchor, full ? monitor_info.rcMonitor : monitor_info.rcWork, [this] {
        auto view = measure ? measure() : SignalView{};
        if (picture.width && !locked && !recovering && content.right > content.left) {
            auto scale = MulDiv(content.right - content.left, 100, picture.width);
            view.scale = actual_size ? L"原始大小 1:1" : L"适应窗口 · " + std::to_wstring(scale) + L"%";
        }
        return view;
    });
    InvalidateRect(window, nullptr, FALSE);
}

bool Viewer::pan(POINT client, RECT viewport) {
    const auto factor = window ? 96.f / GetDpiForWindow(window) : 1.f;
    if ((full && (ball.active() || ball.owns(client.x * factor, client.y * factor))) ||
        !actual_size || !picture.width || !media_available() || tool_down || local_menus ||
        metrics.is_open() || !PtInRect(&viewport, client))
        return false;
    const auto start = offset;
    const auto shift = [](LONG at, LONG span, LONG image, LONG current) {
        constexpr LONG margin = 24;
        LONG step = at < margin ? at - margin : at >= span - margin ? at + margin + 1 - span : 0;
        return std::clamp(current + step, 0L, std::max(0L, image - span));
    };
    offset.x = shift(client.x - viewport.left, viewport.right - viewport.left, picture.width, offset.x);
    offset.y = shift(client.y - viewport.top, viewport.bottom - viewport.top, LONG(picture.height), offset.y);
    return start.x != offset.x || start.y != offset.y;
}

void Viewer::toggle() {
    close_panel();
    close_metrics();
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
    BOOL animate = TRUE;
    SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &animate, 0);
    ball.motion(animate != FALSE);
    ball.enable(full, Clock::now());
    hovered = pressed = Tool::none;
    InvalidateRect(window, nullptr, FALSE);
}

int Viewer::bar_height() const {
    return full ? 0 : MulDiv(caption_height, window ? GetDpiForWindow(window) : 96, 96);
}

bool Viewer::settle_badge(Clock::time_point now) {
    // Don't move the controls for a one-frame clipboard progress report.
    // Offers, errors and cancelable manual transfers stay actionable.
    if (share.ends_with(L'%')) {
        if (progress_since == Clock::time_point{})
            progress_since = now;
        if (now - progress_since < 400ms && badge != L"等待接收" && badge != L"待接收")
            return false;
    } else
        progress_since = {};
    const wstring next =
        share == L"剪贴板开" || share == L"剪贴板关" || share == L"传递" ? wstring{} : share;
    if (badge == next)
        return false;
    badge = next;
    return true;
}

void Viewer::backdrop(HDC dc, const RECT& bounds) const {
    // Only the completed D2D composition may replace an existing toolbar.
    // This also protects it from fullscreen and panned 1:1 software blits.
    const auto saved = SaveDC(dc);
    if (saved)
        ExcludeClipRect(dc, 0, 0, bounds.right, std::min(bar_pixels, header));
    auto background = CreateSolidBrush(RGB(22, 22, 36));
    RECT visible{};
    if (!picture.width || !IntersectRect(&visible, &bounds, &content))
        FillRect(dc, &bounds, background);
    else {
        for (auto area :
             {RECT{0, 0, bounds.right, visible.top}, RECT{0, visible.top, visible.left, visible.bottom},
              RECT{visible.right, visible.top, bounds.right, visible.bottom},
              RECT{0, visible.bottom, bounds.right, bounds.bottom}})
            if (!IsRectEmpty(&area))
                FillRect(dc, &area, background);
        BITMAPINFO info{};
        info.bmiHeader = {
            sizeof(BITMAPINFOHEADER), LONG(picture.width), -LONG(picture.height), 1, 32, BI_RGB};
        SetStretchBltMode(dc, HALFTONE);
        SetBrushOrgEx(dc, 0, 0, nullptr);
        StretchDIBits(dc, content.left, content.top, content.right - content.left,
                      content.bottom - content.top, 0, 0, picture.width, picture.height,
                      picture.bgra.data(), &info, DIB_RGB_COLORS, SRCCOPY);
    }
    DeleteObject(background);
    if (saved)
        RestoreDC(dc, saved);
}

void Viewer::paint(HDC dc) {
    RECT bounds{};
    GetClientRect(window, &bounds);
    auto dpi = GetDpiForWindow(window);
    auto scale = static_cast<float>(dpi) / 96;
    // Full-screen controls float above the image. Revealing them must not
    // rescale the picture or change the mapping of remote coordinates.
    const auto old_header = header;
    header = bar_height();
    const int inset = full ? 0 : header;
    int w = bounds.right, h = bounds.bottom - inset;
    if (w <= 0 || h <= 0)
        return;
    int pw = 0, ph = 0;
    if (picture.width) {
        const auto size = actual_size && media_available()
                              ? SIZE{LONG(picture.width), LONG(picture.height)}
                              : present_size(picture.width, picture.height, w, h);
        pw = size.cx;
        ph = size.cy;
    }
    offset.x = std::clamp(offset.x, 0L, LONG(std::max(0, pw - w)));
    offset.y = std::clamp(offset.y, 0L, LONG(std::max(0, ph - h)));
    const LONG left = std::max(0, w - pw) / 2 - offset.x;
    const LONG top = inset + std::max(0, h - ph) / 2 - offset.y;
    RECT updated{left, top, left + pw, top + ph};
    bool redraw = memcmp(&updated, &content, sizeof(RECT)) != 0 || !picture.width;
    content = updated;
    // Present the picture and toolbar together. A memory DC or unavailable
    // GPU still uses the original compatible renderer.
    const bool gpu = picture.width && WindowFromDC(dc) == window &&
                     canvas.begin_video(window, bounds, float(dpi), content, picture.width, picture.height,
                                        picture.bgra.data());
    const float width = w / scale, height = bounds.bottom / scale;
    ball.resize(width, height, Clock::now());
    ball.enable(full, Clock::now());
    tools = header ? layout(width) : Toolbar{};
    // The DC renderer clears its target. Composite video and overlays in
    // the same pass instead of clearing pixels behind the floating ball.
    const bool warning = (setting_warning != Clock::time_point{} || !options.cover.empty()) &&
                         panel == Panel::none &&
                         media_available() && drop_state == DropState::none;
    const bool overlay = full || panel != Panel::none || warning;
    const RECT bar{0, 0, w, picture.width && !overlay ? header : bounds.bottom};
    if (!gpu) {
        if (!overlay)
            backdrop(dc, bounds);
        canvas.begin(dc, bar, static_cast<float>(dpi));
        if (overlay && picture.width && !canvas.draw_frame(float(dpi), content, picture.width,
                                                          picture.height, picture.bgra.data()))
            canvas.rect({0, 0, width, height}, 0x161624);
    }
    if (!picture.width && failed_path() && !recovering) {
        const float cy = bounds.bottom / scale / 2;
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        canvas.text({0, cy - 44, width, 30}, phase == "relay_failed" ? L"暂时无法中转" : L"暂时无法直连", 19, white, true, Align::center);
        canvas.text({12, cy - 6, width - 24, 24}, L"请检查两台电脑的网络，或换一个网络后重试。", 14,
                    0xc4c6da, false, Align::center);
        tools.retry = {width / 2 - 146, cy + 35, 140, 40};
        tools.logs = {width / 2 + 6, cy + 35, 140, 40};
        canvas.rect(tools.retry, hovered == Tool::retry ? purple_dark : purple, 9);
        canvas.text(tools.retry, L"重新连接", 14, white, true, Align::center);
        canvas.rect(tools.logs, hovered == Tool::logs ? 0x3a3a52 : 0x26263a, 9);
        canvas.stroke(tools.logs, 0x5c5c7a, 9);
        canvas.text(tools.logs, L"导出脱敏日志", 14, white, true, Align::center);
    } else if (!picture.width && handoff_hint != Clock::time_point{}) {
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        if (Clock::now() >= handoff_hint) {
            handoff_drawn = true;
            canvas.text({0, 0, width, bounds.bottom / scale},
                        returning ? L"正在返回桌面…" : L"正在打开 Windows 登录界面…", 16, white, false,
                        Align::center);
        }
    } else if (!picture.width && (desktop == "lock_waiting" || curtain() || desktop == "console") &&
               !recovering) {
        const float cy = (bounds.bottom + header) / (2 * scale);
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        canvas.text({0, cy - 19, width, 38}, L"正在打开 Windows 登录界面…", 16, white, false,
                    Align::center);
        if (curtain())
            canvas.text({0, cy + 20, width, 26}, L"按空格键继续", 13, 0xc4c6da, false, Align::center);
    } else if (!picture.width) {
        canvas.rect({0, 0, width, bounds.bottom / scale}, 0x161624);
        canvas.text({0, 0, width, bounds.bottom / scale},
                    recovering                  ? L"网络暂时中断，正在恢复会话…"
                    : desktop == "negotiating"  ? (phase == "disabled" ? L"所选网卡不可用，请检查直连设置"
                                                    : phase == "relaying" ? L"正在连接服务器中转…"
                                                   : phase == "relay_off" ? L"管理员未开启中转，请在连接设置中选择自动或仅直连"
                                                   : phase == "retry"  ? L"正在恢复连接…"
                                                                       : L"正在建立直连…")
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
    const bool feedback = drop_state != DropState::none || !chosen_ticket.empty() || !copy_message.empty();
    const bool ready = drop_state == DropState::ready;
    auto label = !chosen_ticket.empty() ? wstring(L"单击远端桌面或文件夹 · Esc 取消")
                 : drop_state == DropState::none ? copy_message
                 : ready                           ? wstring(L"松开复制到远端桌面或文件夹")
                 : drop_state == DropState::failed ? wstring(L"未发送，请拖到远端桌面或文件夹内")
                                                   : wstring(L"当前无法接收文件");
    const float notice_width = std::min(420.f, width - 12);
    const auto feedback_box = Box{(width - notice_width) / 2, header / scale + 12, notice_width, 46};
    if ((gpu || overlay) && feedback) {
        if (ready)
            canvas.stroke({3, header / scale + 3, width - 6, (bounds.bottom - header) / scale - 6}, purple,
                          6, 3);
        canvas.rect(feedback_box, ready ? purple : ink, 14);
        canvas.text(feedback_box.inset(8), label, 14, white, true, Align::center);
    }
    if (warning)
        draw_warning(width, height);
    if (full) {
        draw_ball();
        draw_weak_badge(width);
    }
    if (panel != Panel::none)
        draw_panel(width, height);
    const bool presented = canvas.end();
    bar_pixels = presented ? header : 0;
    if (presented)
        ball.presented();
    if (!gpu && !overlay && feedback) {
        RECT box{LONG(feedback_box.x * scale), LONG(feedback_box.y * scale),
                 LONG(feedback_box.right() * scale), LONG(feedback_box.bottom() * scale)};
        SetDCBrushColor(dc, RGB(106, 70, 216));
        FillRect(dc, &box, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
        SetTextColor(dc, RGB(255, 255, 255));
        SetBkMode(dc, TRANSPARENT);
        DrawTextW(dc, label.c_str(), -1, &box,
                  DT_VCENTER | DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    }
    // Permission messages can precede the new picture. Keep the cursor
    // paired with the pixels that are actually on screen, including when
    // the mouse has not moved since a grant or a display change.
    const bool embedded = picture.width && picture.cursor;
    if (painted_cursor != embedded || redraw || old_header != header) {
        painted_cursor = embedded;
        refresh_pointer();
    }
}

void Viewer::link(bool poor) {
    poor = weak_signal.update(poor, Clock::now());
    if (std::exchange(weak, poor) != poor && window)
        InvalidateRect(window, nullptr, FALSE);
}

// Full screen has no toolbar. Call last when painting.
void Viewer::draw_weak_badge(float width) {
    if (!full || !weak || recovering || !streaming(phase))
        return;
    const Box box{width / 2 - 52, 10, 104, 26};
    canvas.rect(box, 0x25263b, 8);
    for (int i = 0; i < 3; ++i)
        canvas.rect({box.x + 12 + 4.f * i, box.y + 13 - 3.f * i, 2, 5 + 3.f * i}, i ? mid : red);
    canvas.text({box.x + 32, box.y, 66, 26}, L"网络较弱", 12, white);
}

void Viewer::draw_ball() {
    const Box b = ball.view();
    const float cx = b.x + b.w / 2, cy = b.y + b.h / 2, r = b.w / 2;
    const bool offer = share == L"待接收";
    const bool privacy = !options.cover.empty();
    const bool attention = privacy || offer || recovering || !streaming(phase);
    canvas.circle(cx, cy, r, ink, ball.hot() ? 1.f : .88f);
    canvas.ring(cx, cy, r - 1, privacy ? red : attention ? amber : white, attention ? 2.f : 1.f);
    if (ball.compact()) {
        const float x = ball.dock().side == BallSide::left ? b.right() - 6 : b.x + 6;
        canvas.line(x, cy - 7, x, cy + 7, white, 2.5f);
        return;
    }
    canvas.brand(cx - 11, cy - 11, 22);
    if (attention) {
        canvas.circle(cx + 15, cy - 15, 6, white);
        canvas.circle(cx + 15, cy - 15, 4.5f, privacy ? red : offer ? purple : amber);
    }
}

HCURSOR Viewer::pointer_icon(POINT point) const {
    const bool live = !locked && !recovering && picture.width;
    const bool inside = PtInRect(&content, point);
    if (!(live && control && drag)) {
        const float factor = window ? 96.f / GetDpiForWindow(window) : 1.f;
        const auto x = point.x * factor, y = point.y * factor;
        if (panel != Panel::none)
            return LoadCursorW(nullptr, panel_enabled(panel_row(x, y)) ? IDC_HAND : IDC_ARROW);
        if (full && (ball.active() || ball.owns(x, y)))
            return LoadCursorW(nullptr, IDC_HAND);
        if (point.y < header)
            return LoadCursorW(nullptr, hovered != Tool::none ? IDC_HAND : IDC_ARROW);
        if (!live || !inside)
            return LoadCursorW(nullptr, IDC_ARROW);
    }
    if (painted_cursor && inside)
        return nullptr;
    return control
               ? remote_pointer.icon(window ? GetDpiForWindow(window) : 96, content.right - content.left)
               : LoadCursorW(nullptr, IDC_ARROW);
}

bool Viewer::set_pointer() const {
    POINT point{};
    RECT bounds{};
    const bool captured = drag && window && GetCapture() == window;
    if (!window || !GetCursorPos(&point) || (!captured && WindowFromPoint(point) != window) ||
        !ScreenToClient(window, &point) || !GetClientRect(window, &bounds) ||
        (!captured && !PtInRect(&bounds, point)))
        return false;
    SetCursor(pointer_icon(point));
    return true;
}

void Viewer::refresh_pointer() {
    if (!window || local_menus)
        return;
    if (!drag) {
        POINT at{};
        if (GetCapture() || !GetCursorPos(&at) || hit_test(at) != HTCLIENT)
            return;
    }
    set_pointer();
}

void Viewer::pointer(const Json& update) {
    if (control && !locked && !recovering && remote_pointer.update(update))
        refresh_pointer();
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
        if (ball.cancel(Clock::now()).consumed && window && GetCapture() == window)
            ReleaseCapture();
        close_metrics();
        curtain_key = 0;
        const bool reset = may_type();
        pending_move = false;
        ++local_menus;
        keys.stop();
        if (reset)
            reset_input();
    } else if (local_menus && !--local_menus) {
        update_keys();
    }
}

void Viewer::reset_input() {
    forwarded_keys.reset();
    curtain_key = 0;
    input({{"kind", "reset"}});
}

void Viewer::key(unsigned event) {
    if (metrics.is_open() && (event & 255u) == VK_ESCAPE && (event & ViewerKeys::down) &&
        !(event & ViewerKeys::repeat) && GetKeyState(VK_CONTROL) >= 0 && GetKeyState(VK_SHIFT) >= 0 &&
        GetKeyState(VK_MENU) >= 0) {
        close_metrics();
        return;
    }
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
    else if (unsigned(data) == ViewerKeys::center)
        activate(Tool::center);
    else
        key(unsigned(data));
}

bool Viewer::ball_mouse(UINT msg, WPARAM wp, float bx, float by, Clock::time_point now) {
    const bool left = (wp & MK_LBUTTON) != 0;
    const auto reply = msg == WM_LBUTTONDOWN ? ball.press(bx, by, now)
                       : msg == WM_LBUTTONUP ? ball.release(bx, by, now)
                       : msg == WM_MOUSEMOVE ? ball.move(bx, by, left, now)
                                             : ball.other(bx, by, left);
    if (window && reply.redraw)
        InvalidateRect(window, nullptr, FALSE);
    if (window && msg == WM_MOUSEMOVE && ball.hot()) {
        TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, window, 0};
        TrackMouseEvent(&track);
    }
    if (reply.consumed) {
        if (msg == WM_LBUTTONDOWN) {
            pending_move = false;
            close_metrics();
            if (window && GetCapture() != window)
                SetCapture(window);
        } else if (msg == WM_LBUTTONUP) {
            // The gesture has ended, so WM_CAPTURECHANGED cannot cancel it.
            if (window && GetCapture() == window)
                ReleaseCapture();
            if (reply.event == BallEvent::open)
                activate(Tool::center);
        }
        return true;
    }
    return false;
}

void Viewer::mouse(UINT msg, WPARAM wp, LPARAM lp, Clock::time_point now) {
    if (!chosen_ticket.empty()) {
        if (msg == WM_RBUTTONDOWN) {
            cancel_position();
        } else if (msg == WM_LBUTTONDOWN) {
            auto ticket = chosen_ticket;
            auto paths = std::move(chosen_files);
            POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            cancel_position();
            if (!ClientToScreen(window, &pt) || !drop_hooks.dropped ||
                !drop_hooks.dropped(ticket, std::move(paths), {pt.x, pt.y}))
                copy_notice(L"未复制，请点选远端桌面或文件夹");
        }
        return;
    }
    if (local_menus && (panel == Panel::none || picker || local_menus > 1))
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
    if (panel != Panel::none) {
        panel_mouse(msg, x / scale, y / scale);
        return;
    }
    if (full && !drag && !tool_down && ball_mouse(msg, wp, x / scale, y / scale, now))
        return;
    // Reserve both old and new caption rows during a full-screen transition.
    // A press on either belongs to the viewer, never to the host.
    const int band = window ? std::max(header, bar_height()) : header;
    const auto tool = tools.at(x / scale, y / scale);
    if (metrics.is_open()) {
        if (msg == WM_MOUSEWHEEL && metrics.contains({GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}))
            return;
        const bool press = msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN;
        if (press && tool != Tool::quality) {
            close_metrics();
            if (tool == Tool::none)
                return;
        }
    }
    if (msg == WM_MOUSEMOVE && !drag && window) {
        if (!(wp & MK_LBUTTON) && GetCapture() != window)
            tool_down = false;
        if (tool != Tool::none && hovered != tool) {
            TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, window, 0};
            TrackMouseEvent(&track);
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
    if ((y < band || tool == Tool::retry || tool == Tool::logs) && !drag) {
        if (msg == WM_LBUTTONDOWN) {
            pending_move = false;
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
    RECT viewport{};
    if (actual_size && window && !drag && GetClientRect(window, &viewport) &&
        !PtInRect(&viewport, position))
        return;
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
    if (!down && !remote_buttons.test(key))
        return;
    remote_buttons.set(key, down);
    pending_move = false;
    last_x = rx;
    last_y = ry;
    if (down) {
        SetCapture(window);
        drag = true;
    } else if (remote_buttons.none()) {
        drag = false;
        ReleaseCapture();
        refresh_pointer();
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
            if (msg != WM_NCLBUTTONUP) {
                close_metrics();
                close_panel();
            }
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
        case WM_MOVE:
            close_panel();
            close_metrics();
            break;
        case WM_SIZE:
            close_metrics();
            if (wp != SIZE_MINIMIZED) {
                auto dpi = GetDpiForWindow(window);
                ball.resize(LOWORD(lp) * 96.f / dpi, HIWORD(lp) * 96.f / dpi, Clock::now());
                header = bar_height();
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
        case WM_MOUSELEAVE: {
            const bool nc = msg == WM_NCMOUSELEAVE;
            const bool caption =
                !full && (hovered == Tool::minimize || hovered == Tool::maximize || hovered == Tool::stop);
            if (hovered != Tool::none && nc != caption) {
                if (nc)
                    return 0;
            } else if (std::exchange(hovered, Tool::none) != Tool::none)
                InvalidateRect(window, nullptr, FALSE);
            if (ball.leave(Clock::now()))
                InvalidateRect(window, nullptr, FALSE);
            if (GetCapture() != window) {
                tool_down = false;
                pressed = Tool::none;
            }
                return 0;
        }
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
            if (!handoff_drawn && handoff_hint != Clock::time_point{} && now >= handoff_hint)
                InvalidateRect(window, nullptr, FALSE);
            if (!copy_message.empty() && now >= copy_until) {
                copy_message.clear();
                InvalidateRect(window, nullptr, FALSE);
            }
            if (drop_state == DropState::failed && now >= failed_drop)
                drop_change(DropState::none);
            if (setting_warning != Clock::time_point{} && now >= setting_warning) {
                setting_warning = {};
                InvalidateRect(window, nullptr, FALSE);
            }
            if (progress_since != Clock::time_point{} && badge != share && settle_badge(now) && header)
                InvalidateRect(window, nullptr, FALSE);
            if (full) {
                bool changed = ball.hold(local_menus || metrics.is_open() || !picture.width ||
                                         recovering || locked || !options.cover.empty() || share == L"待接收", now);
                if (ball.tick(now) || changed) {
                    InvalidateRect(window, nullptr, FALSE);
                    refresh_pointer();
                }
            }
            if (actual_size && picture.width && !local_menus && !IsIconic(window)) {
                POINT pt{};
                RECT bounds{};
                if (GetCursorPos(&pt) && WindowFromPoint(pt) == window && ScreenToClient(window, &pt) &&
                    GetClientRect(window, &bounds)) {
                    bounds.top = header;
                    if (pan(pt, bounds))
                        InvalidateRect(window, nullptr, FALSE);
                }
            }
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
            if ((ball.cancel(Clock::now()).consumed || tool_down || panel_pressed >= 0) &&
                GetCapture() == window)
                ReleaseCapture();
            if (!picker)
                close_panel();
            break;
        case WM_CAPTURECHANGED:
            panel_pressed = -1;
            if (ball.cancel(Clock::now()).redraw)
                InvalidateRect(window, nullptr, FALSE);
            tool_down = false;
            pressed = Tool::none;
            if (!drag)
                return 0;
            [[fallthrough]];
        case WM_KILLFOCUS:
            curtain_key = 0;
            if (msg == WM_KILLFOCUS) {
                cancel_position();
                ball.cancel(Clock::now());
                close_panel();
                close_metrics();
                keys.stop();
                if (window)
                    InvalidateRect(window, nullptr, FALSE);
            }
            tool_down = false;
            pressed = Tool::none;
            hovered = Tool::none;
            pending_move = false;
            next_move = {};
            last_x = last_y = -1;
            if (input)
                reset_input();
            drag = false;
            remote_buttons.reset();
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
            if (!chosen_ticket.empty()) {
                if (wp == VK_ESCAPE && down)
                    cancel_position();
                return 0;
            }
            if (panel != Panel::none) {
                if (down && !picker && !(lp & (1 << 30)))
                    panel_key(wp);
                return 0;
            }
            if (down && wp == VK_HOME && GetKeyState(VK_CONTROL) < 0 &&
                GetKeyState(VK_LMENU) < 0 && GetKeyState(VK_SHIFT) < 0 && !local_menus) {
                if (!(lp & (1 << 30)))
                    activate(Tool::center);
                return 0;
            }
            if (curtain() && input && !local_menus && wp == VK_SPACE &&
                (msg == WM_KEYDOWN || msg == WM_KEYUP)) {
                if (down && !(lp & (1 << 30)))
                    curtain_key = wp;
                else if (!down && std::exchange(curtain_key, WPARAM{}) == wp)
                    input({{"kind", "showLogin"}});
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
            close_panel();
            close_metrics();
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

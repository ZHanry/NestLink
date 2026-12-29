#include "ui.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>

namespace nl::win {
struct ScreenTest {
    Window app;
    std::filesystem::path out;
    Picture example;

    void preview(const char* name, const BITMAPINFO& info, const void* pixels) const {
        if (out.empty())
            return;
        BITMAPFILEHEADER file{};
        file.bfType = 0x4d42;
        file.bfOffBits = sizeof(file) + sizeof(BITMAPINFOHEADER);
        const DWORD bytes = info.bmiHeader.biWidth * -info.bmiHeader.biHeight * 4;
        file.bfSize = file.bfOffBits + bytes;
        std::ofstream image(out / (string(name) + ".bmp"), std::ios::binary);
        image.write(reinterpret_cast<char*>(&file), sizeof(file));
        image.write(reinterpret_cast<const char*>(&info.bmiHeader), sizeof(BITMAPINFOHEADER));
        image.write(static_cast<const char*>(pixels), bytes);
        check(image.good(), "preview");
    }

    void viewer_layout() {
        Viewer v;
        const auto dpi = GetDpiForWindow(app.window);
        const int w = MulDiv(960, dpi, 96), h = MulDiv(608, dpi, 96);
        v.window = CreateWindowExW(0, L"STATIC", L"Offline", WS_POPUP, 79, 143, w, h, nullptr, nullptr,
                                   GetModuleHandleW(nullptr), nullptr);
        check(v.window && !IsWindowVisible(v.window), "hidden viewer");
        const auto dc = CreateCompatibleDC(nullptr);
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth = w;
        info.bmiHeader.biHeight = -h;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        void* pixels{};
        const auto dib = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
        auto previous = SelectObject(dc, dib);
        check(dc && dib && previous, "viewer surface");
        auto draw = [&](const char* file) {
            v.paint(dc);
            GdiFlush();
            preview(file, info, pixels);
        };
        v.name = L"Office-PC";
        v.sync(false, false, false, L"直连失败", 0, 1, L"传递", "negotiating", "failed");
        draw("viewer-retry");
        string action;
        Json sent;
        v.input = [&](Json event) {
            action = str(event, "kind");
            sent = std::move(event);
        };
        auto click = [&](Box box) {
            const auto pos =
                MAKELPARAM(int((box.x + box.w / 2) * dpi / 96), int((box.y + box.h / 2) * dpi / 96));
            v.mouse(WM_LBUTTONDOWN, 0, pos);
            v.mouse(WM_LBUTTONUP, 0, pos);
        };
        click(v.tools.retry);
        check(action == "retry_direct", "retry in viewer");
        v.sync(true, false, false, L"直连 · 5 ms", 0, 2, L"传递");
        v.show(std::move(example));
        v.connected = Clock::now() - 70s;
        v.handle(WM_TIMER, 1, 0);
        draw("viewer-connected");
        check(v.elapsed == 70 && v.header == MulDiv(38, dpi, 96), "single caption and timer");
        auto hit = [&](Box box) {
            POINT p{LONG((box.x + box.w / 2) * dpi / 96), LONG((box.y + box.h / 2) * dpi / 96)};
            check(ClientToScreen(v.window, &p), "caption hit position");
            return v.handle(WM_NCHITTEST, 0, MAKELPARAM(p.x, p.y));
        };
        check(hit(v.tools.peer) == HTCAPTION && hit(v.tools.monitor) == HTCLIENT &&
                  hit(v.tools.quality) == HTCLIENT && hit(v.tools.center) == HTCLIENT &&
                  hit(v.tools.minimize) == HTMINBUTTON && hit(v.tools.maximize) == HTMAXBUTTON &&
                  hit(v.tools.stop) == HTCLOSE && hit({250, 0, 10, 2}) == HTTOP,
              "caption controls, drag region and resize edge");
        click(v.tools.monitor);
        check(action == "select" && number(sent, "screen") == 1, "switch monitor click");
        auto menu = v.make_menu();
        check(menu && GetMenuItemCount(GetSubMenu(menu, 1)) == int(video_bitrates.size()) &&
                  GetMenuItemCount(GetSubMenu(menu, 2)) == int(video_rates.size()),
              "control center choices");
        v.menu_choice(GetMenuItemID(menu, 3));
        check(action == "share", "transfer menu");
        v.menu_choice(GetMenuItemID(GetSubMenu(menu, 1), 0));
        check(action == "video" && number(sent, "mbps") == 8 && number(sent, "fps") == v.fps, "quality");
        v.menu_choice(GetMenuItemID(GetSubMenu(menu, 2), 0));
        check(action == "video" && number(sent, "fps") == 30 && number(sent, "mbps") == v.mbps, "rate");
        DestroyMenu(menu);
        click(v.tools.quality);
        check(action == "quality", "quality click");
        v.handle(WM_ENTERMENULOOP, TRUE, 0);
        action.clear();
        auto picture_click = MAKELPARAM(w / 2, h / 2);
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, picture_click);
        v.mouse(WM_LBUTTONUP, 0, picture_click);
        v.handle(WM_EXITMENULOOP, TRUE, 0);
        // Re-dispatch of the queued outside press can be delayed by a
        // frame upload, so the decision must follow the original timestamp.
        Sleep(300);
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, picture_click);
        v.mouse(WM_LBUTTONUP, 0, picture_click);
        check(action.empty() && !v.drag, "menu dismissal clicked the remote desktop");
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, picture_click);
        v.mouse(WM_LBUTTONUP, 0, picture_click);
        check(action == "button" && !flag(sent, "down"), "next remote click was swallowed");
        auto wheel = [&](int x, int y) {
            POINT at{x, y};
            check(ClientToScreen(v.window, &at), "wheel position");
            v.mouse(WM_MOUSEWHEEL, MAKEWPARAM(0, WHEEL_DELTA), MAKELPARAM(at.x, at.y));
        };
        action.clear();
        wheel(w / 2, v.header / 2);
        wheel(w / 2, h + 8);
        check(action.empty(), "wheel forwarded outside picture");
        wheel(w / 2, h / 2);
        check(action == "wheel", "wheel over picture");
        action.clear();
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(4, 8));
        v.mouse(WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(w / 2, h / 2));
        v.handle(WM_MOUSELEAVE, 0, 0);
        v.mouse(WM_LBUTTONUP, 0, MAKELPARAM(w / 2, h / 2));
        check(action.empty() && !v.tool_down, "local mouse release leaked into remote session");
        bool ended = false;
        v.end = [&] { ended = true; };
        auto stop = v.tools.stop;
        const auto place =
            MAKELPARAM(int((stop.x + stop.w / 2) * dpi / 96), int((stop.y + stop.h / 2) * dpi / 96));
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, place);
        check(!ended, "ended on press");
        v.mouse(WM_LBUTTONUP, 0, MAKELPARAM(w / 2, h / 2));
        check(!ended, "ended on drag-out");
        click(stop);
        check(ended, "end session click");
        v.full = v.full_tip = true;
        const auto start = Clock::now();
        v.hide_after = start + 2s;
        v.paint(dc);
        const auto area = v.content;
        draw("viewer-fullscreen");
        check(hit(v.tools.peer) == HTCLIENT && v.tools.fullscreen.w && !v.tools.maximize.w,
              "fullscreen must not drag or maximize a local window");
        v.auto_hide(start + 3s);
        v.paint(dc);
        check(!v.header && EqualRect(&v.content, &area) && !v.tools.stop.w, "fullscreen auto-hide");
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(w - 2, 0), start + 3100ms);
        v.auto_hide(start + 3700ms);
        check(v.hide_bar, "toolbar covered a remote corner");
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(w / 2, 0), start + 4s);
        v.auto_hide(start + 4400ms);
        v.paint(dc);
        check(v.header && v.tools.stop.w && EqualRect(&v.content, &area), "toolbar changed mapping");
        v.auto_hide(start + 7s);
        check(!v.hide_bar, "stationary edge hover lost");
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(w / 2, h / 2), start + 7500ms);
        v.auto_hide(start + 8500ms);
        check(v.hide_bar, "toolbar did not close after leaving");
        v.sync(true, false, false, L"直连", 0, 2, L"待接收");
        v.auto_hide(start + 10s);
        check(!v.hide_bar, "transfer notice hidden");
        check(v.handle(WM_SYSCHAR, VK_SPACE, 0) == 0, "system menu consumed Alt+Space");
        SetWindowPos(v.window, nullptr, 0, 0, MulDiv(548, dpi, 96), MulDiv(320, dpi, 96),
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        v.full = false;
        v.sync(false, false, false, L"直连 · 5 ms", 0, 2, L"传递", "", "direct", 144, 30);
        draw("viewer-narrow");
        auto check_status = [&] {
            check(v.tools.monitor.w && v.tools.quality.x > v.tools.monitor.right() && v.tools.status.w &&
                      v.tools.status.right() <= v.tools.center.x &&
                      v.tools.center.right() <= v.tools.minimize.x,
                  "compact caption overlap");
        };
        check_status();
        v.sync(true, false, false, L"直连 · 5 ms", 0, 2, L"剪贴板开", "", "direct", 144, 30);
        draw("viewer-sharing");
        check_status();
        for (auto label : {L"可粘贴", L"未同步", L"未粘贴", L"100%", L"等待接收"}) {
            v.sync(true, false, false, L"直连", 0, 2, label);
            for (int width = 544; width <= 960; ++width) {
                auto bar = v.layout(float(width));
                check(bar.transfer.w && bar.status.w && bar.transfer.x >= bar.status.right() &&
                          bar.transfer.right() < bar.center.x,
                      "narrow transfer status");
            }
        }
        v.sync(true, false, false, L"直连", 0, 2, L"待接收");
        draw("viewer-offer");
        check(v.tools.transfer.w && v.tools.transfer.x >= v.tools.quality.right(), "offer action hidden");
        v.menu_closed.reset();
        click(v.tools.transfer);
        check(action == "share", "narrow viewer clipboard offer");
        check(v.menu_closed.has_value(), "missing transfer popup dismissal cutoff");
        action.clear();
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, picture_click);
        v.mouse(WM_LBUTTONUP, 0, picture_click);
        check(action.empty() && !v.drag, "queued transfer popup dismissal reached remote");
        menu = v.make_menu();
        auto old_share = GetMenuItemID(menu, 3);
        DestroyMenu(menu);
        v.sync(false, true, false, L"直连", 0, 1, L"传递", "secure");
        v.paint(dc);
        action.clear();
        v.menu_choice(old_share);
        v.menu_choice(60);
        menu = v.make_menu();
        check(action.empty() && !v.tools.transfer.w && !GetSubMenu(menu, 1) && !GetSubMenu(menu, 2),
              "media controls on a protected desktop");
        DestroyMenu(menu);
        SetWindowPos(v.window, nullptr, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        v.sync(true, true, false, L"直连 · 5 ms", 0, 1, L"传递", "lock_curtain");
        draw("viewer-clock");
        check(v.tools.signin.w > 0 && !v.may_type() && !v.media_available(), "clock prompt");
        v.key('A' | ViewerKeys::down);
        v.handle(WM_KEYDOWN, VK_SPACE, 1 << 30);
        v.handle(WM_KEYUP, VK_SPACE, 0);
        check(action.empty(), "typing while waiting activated sign-in");
        click(v.tools.signin);
        check(action == "showLogin" && sent.size() == 1, "clock action exposed raw input");
        action.clear();
        v.handle(WM_KEYDOWN, VK_SPACE, 0);
        v.handle(WM_KEYUP, VK_SPACE, 0);
        check(action == "showLogin", "clock prompt keyboard activation");
        action.clear();
        auto old_button = v.tools.signin;
        v.sync(false, true, false, L"直连", 0, 1, L"传递", "lock_waiting", "direct", 60, 14, true);
        v.paint(dc);
        click(old_button);
        check(!v.tools.signin.w && action.empty(), "stale prompt after revocation");
        for (auto peer : {L"HL", L"张三的电脑", L"DESKTOP-OFFICE-LONG-LABEL", L"客户端开发工作站"}) {
            v.name = peer;
            for (auto state : {"", "console", "secure"}) {
                bool normal = string_view(state).empty();
                v.sync(true, string_view(state) == "secure", false, L"直连", 0, normal ? 16 : 1, L"传递",
                       state);
                for (int width = 544; width <= 2000; ++width) {
                    auto bar = v.layout(float(width));
                    check(bar.monitor.x >= bar.peer.right() && bar.quality.x >= bar.monitor.right() &&
                              bar.status.w && bar.status.x >= bar.quality.right() &&
                              bar.status.right() <= bar.center.x && bar.center.right() <= bar.minimize.x &&
                              bar.stop.right() == width && (!normal || bar.quality.w >= 90),
                          "responsive title bar");
                }
            }
        }
        v.close();
        SelectObject(dc, previous);
        DeleteObject(dib);
        DeleteDC(dc);
    }

    void caption_window() {
        // Opening a real top-level viewer is restricted to the private
        // preview desktop. Never take focus on the user's own desktop.
        if (out.empty())
            return;
        Viewer v;
        bool closed{};
        int commands{};
        v.open(
            L"NestLink",
            [&](Json event) {
                if (str(event, "kind") != "reset")
                    ++commands;
            },
            [&] { closed = true; });
        v.sync(false, false, false, L"直连", 0, 1, L"传递");
        const auto window = v.owner();
        check(window && !closed, "native viewer");
        const auto dpi = GetDpiForWindow(window);
        auto caption = [&](int code, Box box, bool cancel = false) {
            POINT p{LONG((box.x + box.w / 2) * dpi / 96), LONG((box.y + box.h / 2) * dpi / 96)};
            auto local = MAKELPARAM(p.x, p.y);
            check(ClientToScreen(window, &p), "window coordinate");
            auto screen = MAKELPARAM(p.x, p.y);
            check(SendMessageW(window, WM_NCHITTEST, 0, screen) == code, "nonclient button hit");
            SendMessageW(window, WM_NCLBUTTONDOWN, code, screen);
            check(GetCapture() == window, "caption capture");
            v.sync(false, false, false, L"直连 · 9 ms", 0, 1, L"传递");
            check(GetCapture() == window, "view-only refresh cancelled caption click");
            SendMessageW(window, WM_LBUTTONUP, 0, cancel ? MAKELPARAM(20, 150) : local);
            check(GetCapture() != window && !commands, "caption click escaped");
        };
        RECT outer{}, client{};
        auto bounds = [&] {
            GetWindowRect(window, &outer);
            GetClientRect(window, &client);
            MapWindowPoints(window, nullptr, reinterpret_cast<POINT*>(&client), 2);
        };
        bounds();
        check(outer.top == client.top && outer.left < client.left && outer.bottom > client.bottom,
              "duplicate native caption or missing sizing frame");
        auto initial = outer;
        caption(HTCLOSE, v.tools.stop, true);
        check(!closed, "drag-out closed viewer");
        caption(HTMAXBUTTON, v.tools.maximize);
        check(IsZoomed(window), "maximize caption");
        MONITORINFO monitor{sizeof(monitor)};
        GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &monitor);
        bounds();
        check(EqualRect(&client, &monitor.rcWork), "maximized viewer does not respect work area");
        v.toggle();
        bounds();
        check(v.full && EqualRect(&client, &monitor.rcMonitor), "fullscreen sizing");
        auto suggested = client;
        InflateRect(&suggested, 160, 90);
        SendMessageW(window, WM_DPICHANGED, MAKELONG(144, 144), reinterpret_cast<LPARAM>(&suggested));
        bounds();
        check(EqualRect(&client, &monitor.rcMonitor), "fullscreen DPI scaling");
        SetWindowPos(window, nullptr, 0, 0, 910, 670, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        SendMessageW(window, WM_DISPLAYCHANGE, 32, 0);
        bounds();
        check(EqualRect(&client, &monitor.rcMonitor), "fullscreen display change");
        v.toggle();
        check(!v.full && IsZoomed(window), "lost maximized position after fullscreen");
        caption(HTMAXBUTTON, v.tools.maximize);
        bounds();
        check(!IsZoomed(window) && EqualRect(&outer, &initial), "restore caption");
        caption(HTMINBUTTON, v.tools.minimize);
        check(IsIconic(window), "minimize caption");
        ShowWindow(window, SW_RESTORE);
        caption(HTCLOSE, v.tools.stop);
        check(closed, "close caption");
        v.close();
    }

    void sharing_card() {
        using Action = Window::StripAction;
        using Layout = Window::StripLayout;

        for (UINT dpi : {96u, 106u, 110u, 120u, 144u, 168u, 192u, 288u})
            for (RECT work : {RECT{-1920, -100, 0, 940}, RECT{0, 0, 1024, 728}}) {
                const float s = dpi / 96.f;
                const RECT card = Window::strip_bounds(work, dpi, false);
                const RECT tab = Window::strip_bounds(work, dpi, true);
                const LONG cw = card.right - card.left, ch = card.bottom - card.top;
                const LONG tw = tab.right - tab.left, th = tab.bottom - tab.top;
                check(card.right == work.right &&
                          card.bottom == work.bottom - MulDiv(Layout::gap, dpi, 96) &&
                          card.left >= work.left && card.top >= work.top &&
                          cw == MulDiv(Layout::card_w, dpi, 96) && ch == MulDiv(Layout::card_h, dpi, 96) &&
                          cw < 2 * ch,
                      "compact bottom-right card");
                check(tab.right == card.right && tab.left > card.left && tab.top > card.top &&
                          tab.bottom < card.bottom && tw == MulDiv(Layout::rail, dpi, 96) &&
                          tw <= MulDiv(36, dpi, 96) && th <= MulDiv(48, dpi, 96),
                      "tab is not part of the card's right rail");

                const Layout open(cw / s, ch / s, false), shut(tw / s, th / s, true);
                check(std::abs(card.left + open.arrow.x * s - (tab.left + shut.arrow.x * s)) < .51f &&
                          std::abs(card.top + open.arrow.y * s - (tab.top + shut.arrow.y * s)) < .51f,
                      "arrow moved between modes");
                bool safe = true;
                for (LONG y = 0; y < th; ++y)
                    for (LONG x = 0; x < tw; ++x) {
                        const auto under =
                            open.hit((x + tab.left - card.left) / s, (y + tab.top - card.top) / s);
                        safe = safe && shut.hit(x / s, y / s) == Action::fold &&
                               (under == Action::fold || under == Action::none);
                    }
                check(safe, "a button lies under the expand tab");

                const Box boxes[]{open.fold, open.finish, open.permission, open.share, open.quality};
                for (size_t i = 0; i < std::size(boxes); ++i) {
                    const auto& a = boxes[i];
                    check(a.w >= 24 && a.h >= 24 && a.x >= 0 && a.y >= 0 && a.right() <= cw / s + .01f &&
                              a.bottom() <= ch / s + .01f,
                          "button size or bounds");
                    for (size_t j = 0; j < i; ++j) {
                        const auto& b = boxes[j];
                        check(a.right() <= b.x || b.right() <= a.x || a.bottom() <= b.y ||
                                  b.bottom() <= a.y,
                              "buttons overlap");
                    }
                }
            }
        {
            // Work area smaller than the card: End and fold must still work.
            const RECT r = Window::strip_bounds({0, 0, 300, 180}, 192, false);
            const Layout open((r.right - r.left) / 2.f, (r.bottom - r.top) / 2.f, false);
            check(r.left >= 0 && r.top >= 0 &&
                      open.hit(open.finish.x + 2, open.finish.y + 2) == Action::finish &&
                      open.hit(open.arrow.x, open.arrow.y) == Action::fold,
                  "clamped card lost End or fold");
        }

        const auto dpi = GetDpiForWindow(app.window);
        int w{}, h{};
        HWND bar{};
        auto start = [&] {
            app.show_strip(false);
            bar = CreateWindowExW(WS_EX_NOACTIVATE, L"NestLink.Sharing", L"Offline", WS_POPUP, 0, 0, 1, 1,
                                  nullptr, nullptr, GetModuleHandleW(nullptr), &app);
            check(bar && !IsWindowVisible(bar) &&
                      SendMessageW(bar, WM_MOUSEACTIVATE, 0, 0) == MA_NOACTIVATE,
                  "hidden non-activating sharing card");
            app.strip = bar;
            app.runtime.call = CallState::hosting;
            app.runtime.peer = "Office-PC";
            app.runtime.controlling = true;
            app.strip_control = true;
            app.place_strip(bar, dpi);
        };
        auto layout = [&] {
            RECT r{};
            GetClientRect(bar, &r);
            return Layout(r.right * 96.f / dpi, r.bottom * 96.f / dpi, app.strip_folded);
        };
        auto at = [&](Box b) {
            return MAKELPARAM(int((b.x + b.w / 2) * dpi / 96), int((b.y + b.h / 2) * dpi / 96));
        };
        // Sent messages are not local input.
        auto tap = [&](LPARAM point) {
            SendMessageW(bar, WM_LBUTTONDOWN, MK_LBUTTON, point);
            SendMessageW(bar, WM_LBUTTONUP, 0, point);
        };
        auto local_click = [&](Box b) {
            const auto hit = layout().hit(b.x + b.w / 2, b.y + b.h / 2);
            app.strip_button(hit, WM_LBUTTONDOWN, true);
            app.strip_button(hit, WM_LBUTTONUP, true);
        };
        auto draw = [&](const char* name) {
            RECT r{};
            GetClientRect(bar, &r);
            w = r.right;
            h = r.bottom;
            auto dc = CreateCompatibleDC(nullptr);
            BITMAPINFO info{};
            info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            info.bmiHeader.biWidth = w;
            info.bmiHeader.biHeight = -h;
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            void* pixels{};
            auto dib = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
            auto previous = SelectObject(dc, dib);
            check(dc && dib && previous, "sharing surface");
            app.paint_strip(dc, r, dpi);
            GdiFlush();
            preview(name, info, pixels);
            const auto first = static_cast<const uint32_t*>(pixels);
            std::vector<uint32_t> image(first, first + size_t(w) * h);
            SelectObject(dc, previous);
            DeleteObject(dib);
            DeleteDC(dc);
            return image;
        };

        start();
        check(GetClassLongW(bar, GCL_STYLE) & CS_DBLCLKS, "card must distinguish double clicks");
        draw("sharing-open");

        app.runtime.peer = "会议室的 Windows 工作站 · DESKTOP-0123456789";
        app.runtime.controlling = false;
        draw("sharing-long");
        app.runtime.peer = "Office-PC";
        app.runtime.controlling = true;
        // Input that is not local cannot hide the card or change permission.
        tap(at(layout().fold));
        check(!app.strip_folded, "non-local input folded the card");
        SendMessageW(bar, WM_LBUTTONDOWN, MK_LBUTTON, at(layout().permission));
        check(app.strip_down == Action::none, "non-local input pressed permission");
        SendMessageW(bar, WM_LBUTTONUP, 0, at(layout().permission));
        SendMessageW(bar, WM_LBUTTONUP, 0, at(layout().finish));
        check(app.runtime.call == CallState::hosting, "unrelated release ended session");
        SendMessageW(bar, WM_LBUTTONDOWN, MK_LBUTTON, at(layout().finish));
        SendMessageW(bar, WM_LBUTTONUP, 0, MAKELPARAM(2, 2));
        check(app.runtime.call == CallState::hosting, "drag off ended session");

        const auto old = layout();
        app.strip_button(Action::fold, WM_LBUTTONDOWN, true);
        app.strip_button(Action::fold, WM_LBUTTONUP, false);
        check(!app.strip_folded, "mixed-origin release collapsed the card");
        app.strip_button(Action::fold, WM_LBUTTONDOWN, true);
        SendMessageW(bar, WM_CANCELMODE, 0, 0);
        app.strip_button(Action::fold, WM_LBUTTONUP, true);
        check(!app.strip_folded, "cancelled press collapsed the card");
        RECT card{};
        GetWindowRect(bar, &card);
        local_click(layout().fold);
        const auto image = draw("sharing-folded");
        check(app.strip_folded && w == MulDiv(Layout::rail, dpi, 96), "local click did not fold");

        const auto tray_end = [&] {
            auto menu = app.make_tray_menu();
            check(menu != nullptr, "tray menu");
            wchar_t label[32]{};
            GetMenuStringW(menu, 2, label, int(std::size(label)), MF_BYCOMMAND);
            const auto state = GetMenuState(menu, 2, MF_BYCOMMAND);
            DestroyMenu(menu);
            return wstring_view(label) == L"结束远控" && !(state & (MF_DISABLED | MF_GRAYED));
        };
        check(tray_end(), "no tray End while folded");
        app.runtime.call = CallState::recovering;
        app.runtime.controlling = false;
        check(tray_end(), "no tray End during recovery");
        check(draw("sharing-folded-recovery") == image, "folded pixels depend on status");
        app.runtime.call = CallState::hosting;
        app.runtime.controlling = true;
        // All pixels outside the arrow must be solid purple.
        bool only = true;
        const int pad = MulDiv(11, dpi, 96);
        for (int y = 0; y < h; ++y)
            for (int x = 0; x < w; ++x)
                if (std::abs(x - w / 2) > pad || std::abs(y - h / 2) > pad)
                    only = only && (image[size_t(y) * w + x] & 0xffffff) == palette::purple;
        check(only, "folded tab shows more than the arrow");
        auto stroke_x = [&](int y) {
            double sum = 0, count = 0;
            for (int x = MulDiv(4, dpi, 96); x < w - MulDiv(4, dpi, 96); ++x)
                if (int(image[size_t(y) * w + x] >> 16 & 255) > 0x6a + 40) {
                    sum += x;
                    ++count;
                }
            return count ? sum / count : -1.0;
        };
        const int step = MulDiv(5, dpi, 96);
        const double tip = stroke_x(h / 2);
        check(tip > 0 && stroke_x(h / 2 - step) > tip + 2 && stroke_x(h / 2 + step) > tip + 2,
              "expand arrow does not point left");

        // Hidden buttons: every tab area, the old screen positions, and direct calls.
        for (int y = 0; y < h; y += 3)
            for (int x = 0; x < w; x += 3)
                tap(MAKELPARAM(x, y));
        RECT tab{};
        GetWindowRect(bar, &tab);
        for (Box b : {old.finish, old.permission, old.share, old.quality})
            tap(MAKELPARAM(int((b.x + b.w / 2) * dpi / 96) + card.left - tab.left,
                           int((b.y + b.h / 2) * dpi / 96) + card.top - tab.top));
        for (auto action : {Action::finish, Action::permission, Action::share, Action::quality}) {
            app.strip_button(action, WM_LBUTTONDOWN, true);
            check(app.strip_down == Action::none, "hidden button accepted a press");
            app.strip_button(action, WM_LBUTTONUP, true);
        }
        check(app.runtime.call == CallState::hosting && app.runtime.controlling && app.strip_folded,
              "hidden hit box");

        SendMessageW(bar, WM_MOUSEMOVE, 0, at(layout().fold));
        check(app.strip_hover == Action::fold, "tab hover");
        SendMessageW(bar, WM_MOUSELEAVE, 0, 0);
        check(app.strip_hover == Action::none, "tab hover stuck");
        app.update_viewer();
        SendMessageW(bar, WM_SETTINGCHANGE, SPI_SETWORKAREA, 0);
        RECT same{};
        GetWindowRect(bar, &same);
        check(app.strip_folded && EqualRect(&tab, &same), "refresh moved or unfolded the tab");

        // Manual expansion: same point is fold again, and End works at once.
        POINT arrow{(tab.left + tab.right) / 2, (tab.top + tab.bottom) / 2};
        local_click(layout().fold);
        check(!app.strip_folded && ScreenToClient(bar, &arrow) &&
                  layout().hit(arrow.x * 96.f / dpi, arrow.y * 96.f / dpi) == Action::fold,
              "expansion put another target under the pointer");
        tap(at(layout().finish));
        check(app.runtime.call == CallState::idle && !tray_end(), "End delayed after manual expansion");

        // Automatic reveal accepts End right away, but cannot turn a click
        // already on its way into a grant of keyboard and mouse control.
        start();
        app.fold_strip(true);
        const auto before = Clock::now();
        app.runtime.controlling = false;
        app.update_viewer(true);
        check(!app.strip_folded && app.grant_ready > before, "permission change must reveal the card");
        app.grant_ready = Clock::now() + 1h;
        app.strip_button(Action::permission, WM_LBUTTONDOWN, true);
        check(app.strip_down == Action::none, "accidental grant during reveal");
        app.grant_ready = {};
        app.strip_button(Action::permission, WM_LBUTTONDOWN, false);
        check(app.strip_down == Action::none, "non-local grant after reveal");
        app.strip_button(Action::permission, WM_LBUTTONDOWN, true);
        check(app.strip_down == Action::permission, "local permission button stayed unavailable");
        app.strip_button(Action::none, WM_LBUTTONUP, true);
        app.grant_ready = Clock::now() + 1h;
        tap(at(layout().finish));
        check(app.runtime.call == CallState::idle, "End delayed after automatic reveal");

        // A dismissal queued on the card must not trigger a grant, hide
        // the card, or open a second menu. Local revoke and End still work.
        start();
        app.runtime.controlling = false;
        app.update_viewer();
        app.grant_ready = {};
        for (auto action : {Action::permission, Action::fold, Action::share, Action::quality}) {
            app.strip_menu_closed = DWORD(GetMessageTime());
            app.strip_button(action, WM_LBUTTONDOWN, true);
            check(app.strip_down == Action::none && !app.strip_menu_closed,
                  "dismissal clicked a card action");
            app.strip_button(action, WM_LBUTTONUP, true);
        }
        app.strip_menu_closed = DWORD(GetMessageTime()) - 1;
        app.strip_button(Action::permission, WM_LBUTTONDOWN, true);
        check(app.strip_down == Action::permission, "fresh click after popup was swallowed");
        app.strip_button(Action::none, WM_LBUTTONUP, true);
        app.runtime.controlling = true;
        app.update_viewer();
        app.strip_menu_closed = DWORD(GetMessageTime());
        app.strip_button(Action::permission, WM_LBUTTONDOWN, true);
        check(app.strip_down == Action::permission, "popup blocked local revoke");
        app.strip_button(Action::none, WM_LBUTTONUP, true);
        app.strip_menu_closed = DWORD(GetMessageTime());
        tap(at(layout().finish));
        check(app.runtime.call == CallState::idle, "popup blocked End");

        // A double-click press can revoke when the first click did
        // nothing. It cannot grant, fold or launch another menu.
        start();
        app.strip_button(Action::permission, WM_LBUTTONDBLCLK, false);
        check(app.strip_down == Action::none, "non-local double click armed revoke");
        app.strip_button(Action::permission, WM_LBUTTONDBLCLK, true);
        check(app.strip_down == Action::permission, "double click blocked revoke");
        app.strip_button(Action::none, WM_LBUTTONUP, true);
        app.runtime.controlling = false;
        app.update_viewer();
        app.grant_ready = {};
        for (auto target : {Action::permission, Action::fold, Action::quality, Action::share}) {
            app.strip_button(target, WM_LBUTTONDBLCLK, true);
            check(app.strip_down == Action::none, "double click armed a second action");
            app.strip_button(target, WM_LBUTTONUP, true);
        }
        // An actual first action is stable across the second press.
        // The isolated UI has no peer. Simulate its rights notification.
        for (bool granting : {true, false}) {
            app.grant_ready = {};
            check(app.strip_control != granting, "wrong permission before first click");
            local_click(layout().permission);
            app.runtime.controlling = granting;
            app.update_viewer();
            app.grant_ready = {};
            app.strip_button(Action::permission, WM_LBUTTONDBLCLK, true);
            check(app.strip_down == Action::none, "second press reversed first permission");
            app.strip_button(Action::permission, WM_LBUTTONUP, true);
            check(app.strip_control == granting, "double click changed permission twice");
        }
        local_click(layout().fold);
        app.strip_button(Action::fold, WM_LBUTTONDBLCLK, true);
        app.strip_button(Action::fold, WM_LBUTTONUP, true);
        check(app.strip_folded, "double click reopened the arrow");
        local_click(layout().fold);
        app.strip_button(Action::fold, WM_LBUTTONDBLCLK, true);
        app.strip_button(Action::fold, WM_LBUTTONUP, true);
        check(!app.strip_folded && app.runtime.call == CallState::hosting, "double click hid the card");

        // A fast second press can still end a session.
        start();
        SendMessageW(bar, WM_LBUTTONDBLCLK, MK_LBUTTON, at(layout().finish));
        SendMessageW(bar, WM_LBUTTONUP, 0, at(layout().finish));
        check(app.runtime.call == CallState::idle, "double click blocked End");

        // Every manual offer reveals the card, even in a burst of offers
        // and cancellations with no intervening poll.
        start();
        const auto offer = [&] { app.event({{"op", "transfer"}, {"status", "offer"}}); };
        for (int i = 0; i < 2; ++i) {
            app.fold_strip(true);
            app.event({{"op", "transfer"}, {"status", "cancel"}});
            check(app.strip_folded, "transfer status unfolded card");
            offer();
            check(!app.strip_folded, "new request did not reveal card");
        }
        app.strip_button(Action::permission, WM_LBUTTONDOWN, true);
        offer();
        check(app.strip_down == Action::permission, "transfer interrupted revoke");
        app.strip_button(Action::none, WM_LBUTTONUP, true);
        SendMessageW(bar, WM_LBUTTONDOWN, MK_LBUTTON, at(layout().finish));
        offer();
        SendMessageW(bar, WM_LBUTTONUP, 0, at(layout().finish));
        check(app.runtime.call == CallState::idle, "transfer interrupted End");

        // A refresh must not cancel a held End on the open card.
        start();
        SendMessageW(bar, WM_LBUTTONDOWN, MK_LBUTTON, at(layout().finish));
        app.runtime.controlling = false;
        app.update_viewer(true);
        SendMessageW(bar, WM_LBUTTONUP, 0, at(layout().finish));
        check(app.runtime.call == CallState::idle, "status refresh cancelled Stop");

        // The host may lose control before a failing transport can publish
        // rights. An old Revoke press must never turn into a grant.
        for (bool held : {false, true}) {
            start();
            if (held) {
                app.strip_button(Action::permission, WM_LBUTTONDOWN, true);
                check(app.strip_down == Action::permission, "revoke press was not held");
            }
            const auto changed = Clock::now();
            app.runtime.controlling = false; // no corresponding rights event
            if (held)
                app.strip_button(Action::permission, WM_LBUTTONUP, true);
            else
                app.strip_button(Action::permission, WM_LBUTTONDOWN, true);
            check(app.strip_down == Action::none && !app.strip_control && app.grant_ready > changed,
                  "stale card could reinterpret revoke as grant");
            app.strip_button(Action::none, WM_LBUTTONUP, true);
        }

        // A local input error must reveal the new view-only status even
        // when the transport was unable to publish the rights change.
        start();
        app.fold_strip(true);
        app.runtime.controlling = false;
        app.event({{"op", "error"}, {"code", "input"}});
        check(!app.strip_control && !app.strip_folded, "input error hid a revocation");
        // Keep the timestamp of a queued message while the UI thread stalls.
        MSG queued{};
        constexpr UINT marker = WM_APP + 99;
        check(PostMessageW(bar, marker, 0, 0) && PeekMessageW(&queued, bar, marker, marker, PM_REMOVE),
              "grant timestamp marker");
        Sleep(60);
        app.grant_ready = Clock::now() - 10ms;
        app.strip_button(Action::permission, WM_LBUTTONDOWN, true);
        check(app.strip_down == Action::none, "queued click armed a grant after a stall");

        // A change during a held arrow press always leaves the card open.
        for (bool folded : {false, true}) {
            start();
            app.fold_strip(folded);
            app.strip_button(Action::fold, WM_LBUTTONDOWN, true);
            app.runtime.controlling = false;
            app.update_viewer(true);
            app.strip_button(Action::fold, WM_LBUTTONUP, true);
            check(!app.strip_folded, "old press hid a control change");
        }

        app.fold_strip(true);
        app.show_strip(false);
        check(!app.strip_folded, "folding persisted into the next session");
    }

    void viewer_input() {
        auto& v = app.viewer;
        std::vector<Json> sent;
        v.input = [&](Json input) { sent.push_back(std::move(input)); };
        v.content = {0, 48, 800, 648};
        v.header = 48;
        v.picture.width = 800;
        v.pointer(1);
        check(v.shape == 1 && v.pointer_icon({300, 265}) == LoadCursorW(nullptr, IDC_IBEAM), "text cursor");
        v.pointer(INT_MAX);
        check(v.shape == 1, "unrecognized pointer shape");
        const auto start = Clock::now();
        for (int i = 0; i < 4000; ++i)
            v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(i % 800, 647), start);
        check(sent.size() == 1 && number(sent.front(), "x") == 0, "instant first motion");
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(400, 647), start + 8ms);
        check(sent.size() == 2 && number(sent.back(), "x") == MulDiv(400, 65535, 799),
              "continuous motion without timer");
        sent.clear();
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(799, 647), start + 9ms);
        check(sent.empty(), "coalesced mouse moves");
        v.handle(WM_TIMER, 1, 0);
        check(sent.size() == 1 && number(sent[0], "x") == 65535 && number(sent[0], "y") == 65535,
              "pointer scaling");
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(0, 48));
        v.handle(WM_KEYDOWN, 'X', 0);
        check(sent.size() == 3 && number(sent[1], "x") == 0 && str(sent[2], "kind") == "key",
              "input order");
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(250, 190));
        v.handle(WM_KILLFOCUS, 0, 0);
        v.flush_move();
        check(sent.size() == 4 && str(sent.back(), "kind") == "reset", "focus release");
        // SetKeyboardState only affects this test thread's input queue.
        // No key is posted or injected into another window.
        for (int key : {'V', char(VK_INSERT)}) {
            BYTE state[256]{};
            state[key == 'V' ? VK_CONTROL : VK_SHIFT] = 0x80;
            check(SetKeyboardState(state), "test thread modifiers");
            for (int i = 0; i <= 10; ++i)
                v.handle(WM_KEYDOWN, key, i ? (1L << 30) : 0);
            BYTE clear[256]{};
            check(SetKeyboardState(clear), "clear test modifiers");
            check(sent.size() == 15 && flag(sent[4], "paste") && !flag(sent[4], "repeat") &&
                      flag(sent.back(), "paste") && flag(sent.back(), "repeat"), "paste repeats missing");
            sent.resize(4);
        }
        bool ended = false;
        v.end = [&] { ended = true; };
        sent.clear();
        v.handle(WM_KEYDOWN, VK_F11, 0);
        v.handle(WM_KEYUP, VK_F11, 0);
        v.handle(WM_SYSKEYDOWN, VK_F4, 1L << 29);
        v.handle(WM_SYSKEYUP, VK_F4, 1L << 29);
        check(!ended && sent.size() == 4 && number(sent.front(), "key") == VK_F11 &&
                  number(sent.back(), "key") == VK_F4, "local action stole F11 or Alt+F4");
        v.sync(false, false, false, L"直连", 0, 1, L"传递");
        v.pointer(2);
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(300, 265));
        check(v.shape == 0 && sent.size() == 4, "view-only pointer does not control host");
        v.painted_cursor = true;
        check(!v.pointer_icon({300, 265}) && v.pointer_icon({30, 15}) && v.pointer_icon({810, 265}),
              "embedded cursor hidden only inside video, not on toolbar or margins");
        v.sync(true, false, false, L"直连", 0, 1, L"传递");
        check(!v.pointer_icon({300, 265}), "new grant must not duplicate pointer in previous picture");
        v.painted_cursor = false;
        check(v.pointer_icon({300, 265}) == LoadCursorW(nullptr, IDC_ARROW),
              "restore local pointer when host stops drawing");
        // Raw window messages also include auto-repeat for keys first held
        // on the clock, before the sign-in grant or the first trusted frame.
        sent.clear();
        v.sync(true, true, false, L"直连", 0, 1, L"传递", "lock_curtain");
        v.handle(WM_KEYDOWN, VK_SPACE, 0);
        v.sync(true, false, false, L"直连", 0, 1, L"传递", "console", "direct", 60, 14, true);
        v.handle(WM_KEYDOWN, 'A', 0);
        v.picture.width = 800;
        for (WPARAM code : {int(VK_SPACE), int('A')}) {
            v.handle(WM_KEYDOWN, code, 1L << 30);
            v.handle(WM_KEYUP, code, 1L << 30);
        }
        check(sent.empty(), "repeat crossed into sign-in");
        v.handle(WM_KEYDOWN, 'B', 0);
        v.handle(WM_KEYDOWN, 'B', 1L << 30);
        v.handle(WM_KEYUP, 'B', 1L << 30);
        check(sent.size() == 3 && flag(sent[0], "down") && flag(sent[1], "down") && !flag(sent[2], "down"),
              "fresh login press or repeat lost");
        v.handle(WM_KEYDOWN, 'C', 0);
        v.sync(true, false, false, L"直连", 0, 1, L"传递", "console", "direct", 60, 14, true);
        v.handle(WM_KEYDOWN, 'C', 1L << 30);
        v.handle(WM_KEYUP, 'C', 1L << 30);
        check(sent.size() == 4, "repeat crossed sign-in grants");
        auto login = [&](int screen, bool offline, bool grant) {
            v.sync(true, false, offline, L"直连", screen, 2, L"传递", "console", "direct", 60, 14, grant);
            if (!offline)
                v.picture.width = 800;
        };
        auto tail = [&](WPARAM code) {
            v.handle(WM_KEYDOWN, code, 1L << 30);
            v.handle(WM_KEYUP, code, 1L << 30);
        };
        sent.clear();
        v.handle(WM_KEYUP, 'D', 1L << 30);
        check(sent.empty(), "unmatched sign-in release forwarded");
        v.handle(WM_KEYDOWN, 'D', 0);
        v.handle(WM_KILLFOCUS, 0, 0);
        tail('D');
        check(sent.size() == 2 && str(sent.back(), "kind") == "reset", "repeat after focus loss");
        sent.clear();
        v.handle(WM_KEYDOWN, 'E', 0);
        v.local_menu(true);
        v.handle(WM_KEYDOWN, 'E', 1L << 30);
        v.local_menu(false);
        tail('E');
        check(sent.size() == 2 && str(sent.back(), "kind") == "reset", "repeat after menu");
        sent.clear();
        v.handle(WM_KEYDOWN, 'F', 0);
        login(1, false, false);
        tail('F');
        check(sent.size() == 2 && str(sent.back(), "kind") == "reset", "repeat after picture loss");
        sent.clear();
        v.handle(WM_KEYDOWN, 'G', 0);
        login(1, true, false);
        login(1, false, true);
        tail('G');
        check(sent.size() == 1, "repeat crossed a reconnection");
        sent.clear();
        v.handle(WM_KEYDOWN, 'H', 0);
        login(1, false, false);
        tail('H');
        check(sent.size() == 3, "status refresh lost a legitimate repeat");
        sent.clear();
        v.handle(WM_KEYDOWN, VK_CONTROL, 0);
        v.handle(WM_KEYUP, VK_CONTROL, (1L << 30) | (1L << 24));
        check(sent.size() == 1, "right Ctrl released left Ctrl");
        v.handle(WM_KEYUP, VK_CONTROL, 1L << 30);
        check(sent.size() == 2, "left Ctrl release lost");
        v.handle(WM_KEYDOWN, VK_F4, 0);
        v.handle(WM_SYSKEYUP, VK_F4, (1L << 30) | (1L << 29));
        check(sent.size() == 4 && !flag(sent.back(), "down") && !ended, "F4 release after Alt lost");
        v.input = {};
        v.close();
    }

    void shortcuts() {
        // Exercise the real translator and viewer without a hook, physical
        // input, clipboard access or a foreground window.
        Viewer v;
        ViewerKeys::Chord chord;
        std::vector<Json> sent;
        v.input = [&](Json event) { sent.push_back(std::move(event)); };
        v.picture.width = 800;
        auto stroke = [&](int vk, bool down, bool ext = false, bool already = false) {
            auto event = chord.key(vk, down, ext, already);
            if (event && event != ViewerKeys::leave)
                v.key(event);
            return event;
        };
        auto sequence = [&](std::initializer_list<int> keys) {
            sent.clear();
            for (int key : keys)
                stroke(abs(key), key > 0, abs(key) == VK_SNAPSHOT || abs(key) == VK_LWIN);
            check(sent.size() == keys.size(), "missing or repeated shortcut key");
            size_t n{};
            for (int key : keys) {
                const auto& event = sent[n++];
                check(number(event, "key") == abs(key) && flag(event, "down") == (key > 0),
                      "shortcut reordered");
            }
        };
        check(!stroke(VK_LWIN, true, true, true) && !stroke(VK_LWIN, false, true) &&
                  !stroke(VK_SNAPSHOT, false), "stole local key held on entry");
        sequence({VK_LWIN, VK_LSHIFT, 'S', -'S', -VK_LSHIFT, -VK_LWIN});
        sequence({VK_SNAPSHOT, -VK_SNAPSHOT});
        check(flag(sent.front(), "extended"), "missing Print Screen flag");
        sequence({VK_LMENU, VK_SNAPSHOT, -VK_SNAPSHOT, -VK_LMENU});
        sequence({VK_LMENU, VK_TAB, -VK_LMENU, -VK_TAB});
        sequence({VK_LWIN, 'V', -'V', -VK_LWIN});
        check(!flag(sent[1], "paste"), "Win+V is a shell command");
        sequence({VK_LCONTROL, VK_RCONTROL, -VK_LCONTROL, VK_LSHIFT, 'V', 'V', -'V', -VK_LSHIFT, -VK_RCONTROL});
        check(flag(sent[4], "paste") && !flag(sent[4], "repeat") && flag(sent[5], "paste") &&
                  flag(sent[5], "repeat"), "sided Ctrl+Shift+V repeats");
        sequence({VK_RSHIFT, VK_INSERT, -VK_INSERT, -VK_RSHIFT});
        check(flag(sent[1], "paste"), "sided Shift+Insert");
        sequence({VK_LCONTROL, VK_RMENU, 'V', -'V', VK_HOME, -VK_HOME, -VK_RMENU, -VK_LCONTROL});
        check(!flag(sent[2], "paste"), "AltGr mistaken for paste");
        stroke(VK_LCONTROL, true);
        stroke(VK_LMENU, true);
        check(stroke(VK_HOME, true) == ViewerKeys::leave, "return to local keyboard");
        v.local_menu(true);
        check(str(sent.back(), "kind") == "reset", "modifier left down entering local menu");
        sent.clear();
        v.key('X' | ViewerKeys::down);
        v.local_menu(false);
        v.sync(false, false, false, L"直连", 0, 1, L"传递");
        v.key('X' | ViewerKeys::down);
        v.sync(true, false, true, L"恢复中", 0, 1, L"传递");
        v.key('X' | ViewerKeys::down);
        v.sync(true, false, false, L"直连", 0, 1, L"传递", "", "direct", 60, 14, true);
        v.shortcut(0, 'X' | ViewerKeys::down);
        check(sent.empty() && !v.keys.active(), "local or stale key reached remote");
    }

    void render(const char* name, int w, int h) {
        auto window = app.window;
        bool popup = string_view(name) == "visitor";
        w = MulDiv(w, GetDpiForWindow(window), 96);
        h = MulDiv(h, GetDpiForWindow(window), 96);
        RECT outer{0, 0, w, h};
        AdjustWindowRectExForDpi(&outer, static_cast<DWORD>(GetWindowLongPtrW(window, GWL_STYLE)), FALSE,
                                 static_cast<DWORD>(GetWindowLongPtrW(window, GWL_EXSTYLE)),
                                 GetDpiForWindow(window));
        SetWindowPos(window, nullptr, 0, 0, outer.right - outer.left, outer.bottom - outer.top,
                     SWP_NOMOVE | SWP_NOACTIVATE | SWP_NOZORDER);
        RECT area{};
        GetClientRect(window, &area);
        if (popup) {
            w = 480;
            h = 305;
        } else {
            w = area.right;
            h = area.bottom;
        }
        auto dc = CreateCompatibleDC(nullptr);
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth = w;
        info.bmiHeader.biHeight = -h;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        void* pixels{};
        auto dib = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
        auto previous = SelectObject(dc, dib);
        if (popup) {
            Canvas canvas;
            canvas.begin(dc, RECT{0, 0, w, h}, 120);
            app.paint_visitor(canvas);
            canvas.end();
        } else
            app.paint(dc);
        for (int i = 0; !popup && i < 3; i++)
            if (app.visible[i]) {
                RECT position{};
                GetWindowRect(app.edits[i], &position);
                MapWindowPoints(nullptr, window, reinterpret_cast<POINT*>(&position), 2);
                int saved = SaveDC(dc);
                SetViewportOrgEx(dc, position.left, position.top, nullptr);
                SendMessageW(app.edits[i], WM_PRINT, reinterpret_cast<WPARAM>(dc),
                             PRF_CLIENT | PRF_ERASEBKGND);
                RestoreDC(dc, saved);
            }
        GdiFlush();
        bool inside = true;
        for (auto& hit : app.hits) {
            auto r = hit.box;
            if (r.x < 0 || r.y < 0 || r.right() > app.width + 1 || r.bottom() > app.height + 1 ||
                r.h <= 0) {
                inside = false;
                std::cerr << name << ": " << hit.key << " outside view\n";
            }
        }
        check(inside && !app.hits.empty(), "missing action");
        preview(name, info, pixels);
        if (string_view(name) == "remote") {
            example.width = w;
            example.height = h;
            auto bytes = static_cast<BYTE*>(pixels);
            example.bgra.assign(bytes, bytes + w * h * 4);
        }
        SelectObject(dc, previous);
        DeleteObject(dib);
        DeleteDC(dc);
    }

    void run() {
        viewer_input();
        shortcuts();
        auto window = app.create(GetModuleHandleW(nullptr), true);
        check(window != nullptr, "window");
        sharing_card();
        render("login", 1060, 664);
        check(GetWindowLongPtrW(app.edits[2], GWL_STYLE) & ES_PASSWORD, "password field");
        app.command("eye");
        check(!SendMessageW(app.edits[2], EM_GETPASSWORDCHAR, 0, 0), "reveal");
        app.command("eye");
        check(SendMessageW(app.edits[2], EM_GETPASSWORDCHAR, 0, 0) != 0, "mask");
        render("login-small", 772, 536);
        auto& runtime = app.runtime;
        runtime.status = Status::online;
        runtime.profile.user = "alex";
        runtime.profile.address = "https://home.example.com";
        runtime.profile.id = "pc1";
        runtime.profile.token = "test";
        runtime.state = Json::parse(R"json({
            "domain":"home.example.com",
            "devices":[
             {"id":"pc1","name":"书房电脑","online":true,"allow":true,"network":1,"ip":"100.96.1.2"},
             {"id":"pc2","name":"Office-PC","online":true,"allow":true,"network":1,"ip":"100.96.1.3"},
             {"id":"pc3","name":"客厅影音主机","online":true,"allow":false},
             {"id":"pc4","name":"Travel Laptop","online":true,"allow":true,"locked":true,"desktop":"locked","lockState":"ready"}],
            "networks":[{"id":1,"name":"家里的电脑","owned":true,"owner":"alex","members":[
             {"id":"pc1","name":"书房电脑","user":"alex","online":true,"ready":true,"ip":"100.96.1.2"},
             {"id":"pc2","name":"Office-PC","user":"alex","online":true,"ready":true,"ip":"100.96.1.3"},
             {"id":"pc3","name":"影音主机","user":"lin","online":false,"ready":false,"ip":"100.96.1.4"}],
             "services":[{"id":"demo","guest":"lin","device":"pc1","protocol":"tcp","port":8080}]},
             {"id":2,"name":"工作室","owner":"lin","owned":false,"members":[],"services":[]}],
            "tunnels":[{"device":"pc1","id":"1234567890abcdef","port":3000,"active":true,"protocol":"https","restricted":false,"health":"http","status":200,"label":"studio"},
             {"device":"pc2","id":"b","port":8080,"active":false,"protocol":"https","restricted":false,"paused":true,"label":"office"}]
        })json");
        runtime.profile.tunnels.push_back({{"id", "1234567890abcdef"},
                                           {"port", 3000},
                                           {"host", "192.168.1.25"},
                                           {"label", "studio"},
                                           {"protocol", "https"},
                                           {"revision", "1234567890abcd34"},
                                           {"originTls", false},
                                           {"source", ""},
                                           {"public", true}});
        app.reset_edits();
        runtime.temporary = true;
        runtime.peer = "Office-PC";
        runtime.peer_user = "alex";
        runtime.peer_key = "04" + string(128, '1');
        runtime.profile.identity.public_key = "04" + string(128, '2');
        runtime.sid = string(16, 'a');
        app.visitor_deadline = Clock::now() + 32s;
        render("visitor", 772, 536);
        runtime.temporary = false;
        runtime.sid.clear();
        runtime.peer.clear();
        runtime.peer_user.clear();
        runtime.peer_key.clear();
        render("remote-small", 772, 536);
        check(std::any_of(app.hits.begin(), app.hits.end(),
                          [](auto& hit) { return hit.key == "forget:pc2"; }),
              "remove device action");
        render("remote", 1060, 664);
        check(app.max_scroll == 0, "three rows should fit");
        viewer_layout();
        caption_window();
        runtime.call = CallState::viewing;
        runtime.peer_id = "pc2";
        render("remote-active", 772, 536);
        check(std::any_of(app.hits.begin(), app.hits.end(),
                          [](const auto& h) { return h.key == "return_viewer"; }),
              "active viewer shortcut");
        runtime.peer_id.clear();
        runtime.call = CallState::idle;
        app.command("assist");
        check(app.modal == Modal::assist, "assist button");
        render("assist", 772, 536);
        app.cancel();
        app.command("history");
        check(app.modal == Modal::history, "history button");
        app.history.push_back({{"viewer_user", "alex"},
                               {"viewer_name", "Office-PC"},
                               {"host_name", "书房电脑"},
                               {"accepted", 1730000010},
                               {"requested", 1730000000},
                               {"ended", 1730000335},
                               {"temporary", 0},
                               {"web", 0},
                               {"reason", "closed"},
                               {"control", 1}});
        render("history", 772, 536);
        app.cancel();
        app.event({{"op", "welcome"}});
        check(app.modal == Modal::none, "unexpected setup dialog after login");
        app.command("tunnels");
        render("tunnels", 1060, 664);
        render("tunnels-small", 772, 536);
        auto& tunnel = runtime.state["tunnels"][0];
        auto website = tunnel;
        tunnel.update(
            {{"protocol", "tcp"}, {"outside", 30005}, {"label", "tcp:30005"}, {"health", "local_timeout"}});
        for (auto state : {"waiting", "seen", "rejected", "none"}) {
            tunnel["ingress"] = state;
            render((string("tcp-") + state).c_str(), 772, 536);
        }
        tunnel = std::move(website);
        app.command("edit_route:1234567890abcdef");
        check(app.edit(1) == L"studio" && app.share_public && app.edit(0) == L"192.168.1.25:3000",
              "saved web target");
        render("edit-route", 772, 536);
        app.cancel();
        app.command("new_route");
        check(app.share_protocol == "https", "HTTPS by default");
        app.command("protocol:http");
        check(app.share_protocol == "https", "public HTTP must not be selectable");
        app.set_edit(0, L"invalid");
        app.set_edit(1, L"studio");
        app.primary();
        check(!app.validation.empty() && !runtime.publishing, "invalid target");
        app.set_edit(0, L"23062");
        render("publish", 1060, 664);
        check(app.edit(0) == L"23062" && app.edit(1) == L"studio", "route fields");
        check(!app.visible[2] && app.visible[0] && app.visible[1], "field visibility");
        check(std::none_of(app.hits.begin(), app.hits.end(),
                           [](auto& hit) {
                               return hit.key == "protocol:http" || hit.key == "rotate" ||
                                      hit.key == "copy_access";
                           }),
              "retired website options");
        app.command("protocol:udp");
        check(!app.share_public && app.edit(1).empty(), "UDP default requires source IP");
        app.set_edit(1, L"30006");
        app.set_edit(2, L"192.0.2.10");
        render("mapping", 772, 536);
        check(app.visible[2] && !SendMessageW(app.edits[2], EM_GETPASSWORDCHAR, 0, 0),
              "source address field");
        app.cancel();
        app.command("networks");
        runtime.network = 1;
        render("networks", 1060, 664);
        render("networks-small", 772, 536);
        app.command("services:1");
        app.set_edit(0, L"alex");
        app.primary();
        check(!app.validation.empty(), "self grant rejected");
        app.set_edit(0, L"lin");
        app.set_edit(1, L"8080");
        render("services", 772, 536);
        app.cancel();
        app.command("diagnose:pc2");
        app.set_edit(0, L"8080");
        render("diagnostics", 772, 536);
        app.command("diagnostic_protocol:udp");
        check(app.application_udp, "UDP observation");
        render("diagnostics-udp", 772, 536);
        app.cancel();
        app.command("settings");
        render("settings-small", 772, 536);
        const auto clickable = [&](const string& key) {
            return std::count_if(app.hits.begin(), app.hits.end(),
                                 [&](const auto& hit) { return hit.key == key; });
        };
        check(clickable("startup") == 1 && clickable("connection") == 1 && !clickable("lock_access"),
              "unexpected account settings controls");
        check(clickable("share_clipboard") == 1 && runtime.profile.share_clipboard,
              "default clipboard preference");
        app.command("share_clipboard");
        check(!runtime.profile.share_clipboard, "disable clipboard sharing");
        runtime.profile.allow = false;
        render("settings-paused", 772, 536);
        app.command("share_clipboard");
        check(runtime.profile.share_clipboard, "clipboard preference after pause");
        check(!clickable("lock_access"), "unexpected lock setting while paused");
        runtime.profile.allow = true;
        app.command("connection");
        app.cards = {{"w", "192.168.10.2", "wifi", "", L"WLAN", 24},
                     {"v", "198.18.0.1", "tun", "", L"TUN", 30}};
        check(app.modal == Modal::connection && app.ice_policy == "auto" && app.paired_connection,
              "automatic route by default");
        render("connection", 772, 536);
        check(!app.visible[0] && !app.advanced_routes, "advanced settings collapsed");
        app.command("advanced_routes");
        render("connection-enabled", 772, 536);
        check(app.visible[0], "STUN field in advanced settings");
        app.command("ice:system");
        app.command("paired_udp");
        check(!app.can_enhance() && app.paired_connection, "system route cannot run extra measurement");
        render("connection-system", 772, 536);
        app.command("ice:v");
        app.command("paired_udp");
        check(!app.can_enhance() && app.paired_connection,
              "virtual interface cannot initiate physical probes");
        app.command("ice:w");
        check(app.can_enhance(), "pinned wireless");
        app.command("paired_udp");
        check(!app.paired_connection && runtime.profile.paired_udp, "unsaved opt-out");
        render("connection-pinned", 772, 536);
        app.set_edit(0, L"stun.example.com:3478");
        app.command("restore_routes");
        check(app.paired_connection && app.edit(0).empty() && app.ice_policy == "auto", "restore defaults");
        app.set_edit(0, L"stun:wrong.test");
        app.command("advanced_routes");
        app.primary();
        check(!app.validation.empty() && app.advanced_routes && app.modal == Modal::connection,
              "invalid STUN expands advanced settings");
        render("connection-invalid", 772, 536);
        app.cancel();
        check(app.modal == Modal::settings && runtime.profile.ice_policy == "auto" &&
                  runtime.profile.paired_udp,
              "cancel routing changes");
        app.cancel();
        app.command("remote");
        runtime.call = CallState::viewing;
        app.command("quality");
        app.event({{"op", "quality"}});
        render("quality-native", 772, 536);
        app.command("details");
        render("quality-details", 772, 536);
        auto enhanced =
            quality_rows({{"enhanced", true}}, Json::object(), false, true, "direct", false, true);
        check(enhanced.at(6).second.starts_with(L"智能直连") &&
                  std::any_of(enhanced.begin(), enhanced.end(), [](const auto& row) {
                      return row.first == L"STUN 探测" && row.second.find(L"原端口") != wstring::npos;
                  }),
              "verified path is visible even without counters");
        check(app.modal == Modal::quality &&
                  std::any_of(app.hits.begin(), app.hits.end(),
                              [](auto& hit) { return hit.key == "copy_quality"; }),
              "quality controls");
        auto rows = quality_rows({{"interface", "wifi"},
                                  {"rtt", 46},
                                  {"paths", Json::array({{{"slot", 0},
                                                          {"added", 2},
                                                          {"received", 3},
                                                          {"global6", 1},
                                                          {"checks", 9},
                                                          {"sent", 8},
                                                          {"toMapped", 4},
                                                          {"socketMatch", 1},
                                                          {"checkFromStun", true},
                                                          {"afterPeer", 1},
                                                          {"firstMs", 120},
                                                          {"lastMs", 6153},
                                                          {"otherPort", "secret"},
                                                          {"sameExit", 1},
                                                          {"requests", 0},
                                                          {"responses", 0},
                                                          {"interface", "secret"},
                                                          {"candidate", "secret"},
                                                          {"succeeded", 65535}},
                                                         {{"added", 1}, {"received", 1}}})},
                                  {"loss", 14},
                                  {"local", {"host", "srflx", "secret"}},
                                  {"reason", "secret"},
                                  {"pairRemote", "secret"},
                                  {"dns", "fake"},
                                  {"stun", "mapped"}},
                                 {{"interface", "secret"},
                                  {"fps", 1000000},
                                  {"paths", Json::array({{{"added", 1}, {"received", 2}}})},
                                  {"kbps", 2147483647},
                                  {"hardware", true},
                                  {"local", {"secret"}}},
                                 true, true, "direct", true, true);
        wstring stats;
        for (auto& [name, value] : rows)
            stats += name + value;
        check(stats.find(L"secret") == wstring::npos && stats.find(L"1000000") == wstring::npos &&
                  stats.find(L"214748") == wstring::npos && stats.find(L"46 ms") != wstring::npos &&
                  stats.find(L"控制端 1/2") != wstring::npos &&
                  stats.find(L"被控端 3/4") != wstring::npos && stats.find(L"1.4%") != wstring::npos &&
                  stats.find(L"WLAN") != wstring::npos && stats.find(L"host / srflx") != wstring::npos &&
                  stats.find(L"H.265") != wstring::npos && stats.find(L"公网 IPv6") != wstring::npos &&
                  stats.find(L"本地端口一致") != wstring::npos && stats.find(L"8/4") != wstring::npos &&
                  stats.find(L"120–6153 ms") != wstring::npos &&
                  stats.find(L"来自 STUN 服务地址的回复，已忽略") != wstring::npos &&
                  stats.find(L"获悉对端检查映射后仍向映射发送") != wstring::npos &&
                  stats.find(L"映射地址相同") != wstring::npos && stats.find(L"9/0/0") != wstring::npos &&
                  stats.find(L"65535") == wstring::npos,
              "whitelisted quality export");
        // The viewer has entered recovery while the host's last report
        // still describes a winner and an earlier ordinary-path failure.
        Json stale = {{"stage", "direct"},
                      {"lastStage", "checking"},
                      {"reason", "ice"},
                      {"smart", "selected"},
                      {"rtt", 6},
                      {"frameMs", 26},
                      {"loss", 0},
                      {"hardware", true},
                      {"paths", Json::array({{{"slot", 0}, {"selected", true}, {"open", true}}})}};
        auto retry_rows = quality_rows(stale, {{"lastStage", "direct"}, {"reason", "heartbeat"}}, false,
                                       false, "retry", true, false);
        wstring retry_report;
        for (const auto& [name, value] : retry_rows)
            retry_report += name + value;
        check(retry_report.find(L"心跳超时") != wstring::npos &&
                  retry_report.find(L"心跳丢失率—") != wstring::npos &&
                  retry_report.find(L"ICE 未找到") == wstring::npos &&
                  retry_report.find(L"已选用") == wstring::npos &&
                  retry_report.find(L"曾选用") != wstring::npos &&
                  retry_report.find(L"26 ms") == wstring::npos &&
                  retry_report.find(L"6 ms") == wstring::npos,
              "stale host sample must not replace the local interruption");
        const auto record = [](const QualityRows& values, const wstring& name, const wstring& text) {
            return std::any_of(values.begin(), values.end(), [&](const auto& row) {
                return row.first == name && row.second.find(text) != wstring::npos;
            });
        };
        Json interrupted{{"interruption", "ack"}, {"wasEnhanced", true}};
        auto past = quality_rows(stale, interrupted, false, false, "retry", true, false);
        check(record(past, L"STUN 探测", L"上次增强路径已复核") &&
                  record(past, L"上次直连中断", L"视频帧回执超时"),
              "identify the previously verified path");
        interrupted = {{"interruption", "ack"}, {"lastStage", "checking"}, {"reason", "ice"}};
        past = quality_rows(stale, interrupted, false, false, "failed", true, false);
        check(record(past, L"上次直连中断", L"视频帧回执超时") &&
                  record(past, L"最近失败", L"ICE 未找到可用路径"),
              "a later failed negotiation cannot hide the interruption");
        auto recovered = quality_rows({}, {{"interruption", "ack"}}, false, true, "direct", false, false);
        check(record(recovered, L"上次直连中断", L"视频帧回执超时"), "direct interruption after recovery");
        Json failed_path = {{"round", 3},
                            {"stun", "mapped"},
                            {"reason", "ice"},
                            {"paths", Json::array({{{"toMapped", 5}, {"datagrams", 0}}})}};
        auto no_udp = [&](Json peer) {
            auto result = quality_rows(failed_path, peer, false, false, "failed", false, true);
            return std::any_of(result.begin(), result.end(), [](const auto& row) {
                return row.second.find(L"均未收到对端 UDP") != wstring::npos;
            });
        };
        check(no_udp(failed_path), "both native peers saw no datagrams");
        auto smart_report = [&](const string& code) {
            auto result = quality_rows({{"smart", code}, {"comparison", "varying"}},
                                       {{"smart", "secret"}, {"comparison", "secret"}}, false, false,
                                       "failed", true, true);
            check(result.at(18).second == L"—", "unknown smart status leaked");
            check(result.at(19).second.ends_with(L"两站端口不同"), "local mapping evidence missing");
            return result.at(19).second;
        };
        check(smart_report("pattern").starts_with(L"无法确认端口分配规律") &&
                  smart_report("live").starts_with(L"配对时端口复核未通过") &&
                  smart_report("unstable").starts_with(L"复测时公网地址或端口变化") &&
                  smart_report("both_vary").starts_with(L"两端映射都随目标变化") &&
                  smart_report("same_exit").starts_with(L"双方公网出口相同"),
              "specific mapping failure missing from redacted report");
        auto earlier = failed_path;
        earlier["round"] = 2;
        check(!no_udp(earlier), "ignore peer counters from another round");
        auto active = failed_path;
        active["paths"][0]["datagrams"] = 1;
        check(!no_udp(active), "do not report zero when one path saw traffic");
        app.event({{"op", "call_closed"}});
        check(app.modal == Modal::none, "close quality panel with session");
        runtime.call = CallState::idle;
        runtime.status = Status::offline;
        runtime.problem = "disconnect";
        render("reconnect", 772, 536);
        runtime.state = nullptr;
        runtime.status = Status::online;
        render("empty", 772, 536);
        DestroyWindow(window);
    }
};
} // namespace nl::win

int wmain(int argc, wchar_t** argv) {
    using namespace nl::win;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    try {
        // Let EDIT controls paint on a private desktop for screenshots, without
        // ever displaying the test window on the user's active desktop.
        std::unique_ptr<std::remove_pointer_t<HDESK>, decltype(&CloseDesktop)> desktop(nullptr,
                                                                                       CloseDesktop);
        if (argc == 2) {
            desktop.reset(CreateDesktopW((L"NestLinkTest" + random_name()).c_str(), nullptr, nullptr, 0,
                                         GENERIC_ALL, nullptr));
            check(desktop && SetThreadDesktop(desktop.get()), "preview desktop");
        }
        Com com(COINIT_APARTMENTTHREADED);
        INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES};
        InitCommonControlsEx(&controls);
        ScreenTest test;
        if (argc == 2) {
            test.out = argv[1];
            std::filesystem::create_directories(test.out);
        }
        test.run();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

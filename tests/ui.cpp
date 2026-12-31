#include "ui.hpp"
#include <shlobj.h>
#include <filesystem>
#include <fstream>
#include <iostream>

namespace nl::win {
// The real host dispatch posts the remote release to this same thread.
// Exercise native caption hit testing without touching the user's desktop.
bool find_hit(HWND w, LRESULT code, POINT& at) {
    RECT r{};
    GetWindowRect(w, &r);
    auto is = [&](LONG x, LONG y) {
        return SendMessageW(w, WM_NCHITTEST, 0, MAKELPARAM(x, y)) == code;
    };
    for (LONG y = r.top; y < r.top + 80; y += 4)
        for (LONG x = r.right; x > r.left; x -= 4)
            if (is(x, y) && is(x - 8, y + 8)) {
                at = {x - 8, y + 8};
                return true;
            }
    return false;
}

struct HostCaptionProbe {
    static constexpr UINT arrival = WM_APP + 0x3a1;
    LPARAM release{};
    WPARAM command{};
    unsigned commands{};
    bool arrived{};

    static LRESULT CALLBACK filter(HWND wnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR data) {
        auto& p = *reinterpret_cast<HostCaptionProbe*>(data);
        if (msg == arrival) {
            p.arrived = true;
            PostMessageW(wnd, WM_LBUTTONUP, 0, p.release);
            return 0;
        }
        if (msg == WM_SYSCOMMAND && (wp & 0xfff0) != SC_MOVE) {
            p.command = wp & 0xfff0;
            ++p.commands;
            return 0;
        }
        return DefSubclassProc(wnd, msg, wp, lp);
    }
};

struct ScreenTest {
    Window app;
    std::filesystem::path out;
    Picture example;
    bool isolated{};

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

    void file_manager() {
        // Only create visible native children on the private preview desktop.
        if (!isolated)
            return;
        FileWindow f;
        auto fixture = std::make_shared<FileSession>(
            false, "1122334411223344", L"", [](string_view) { return true; }, [] { return true; });
        check(f.open(app.window, fixture, L"Studio-PC", L"Office-PC", L"", false), "file window");
        auto send = [&](bool shortcut = false) { return f.add_files({LR"(C:\Demo\Report.pdf)"}, shortcut); };
        check(!send() && send(true), "only the opening shortcut can assume Downloads");
        auto local = std::make_shared<FileListing>();
        local->path = LR"(C:\Users\Demo\Downloads)";
        SYSTEMTIME time{2026, 12, 0, 29, 6, 30};
        FILETIME modified{};
        SystemTimeToFileTime(&time, &modified);
        auto ticks = uint64_t(modified.dwHighDateTime) << 32 | modified.dwLowDateTime;
        local->rows = {{L"项目资料", true, 0, ticks},
                       {L"年度汇总.xlsx", false, 83000, ticks},
                       {L"会议纪要.docx", false, 528000, ticks},
                       {L"示例图片.png", false, 2289000, ticks}};
        auto remote = std::make_shared<FileListing>();
        remote->rows = {{L"设计稿", true, 0, ticks},
                        {L"报价单.pdf", false, 218170, ticks},
                        {L"文档.zip", false, 1880000, ticks}};
        f.state.panes[0] = local;
        f.state.panes[1] = remote;
        f.state.drives[0] = 1u << 2;               // C:
        f.state.drives[1] = (1u << 3) | (1u << 4); // D: and E:
        f.state.jobs = {
            {"1", false, local->path, L"", L"示例图片.png", {}, 2289000, FileStatus::running, 63},
            {"2", true, L"", local->path, L"报价单.pdf", {}, 218170, FileStatus::done, 100}};
        f.update(true);
        auto left = f.panes[0].list, right = f.panes[1].list;
        auto local_path = f.panes[0].path, peer_path = f.panes[1].path;
        check(SendMessageW(local_path, CB_GETCOUNT, 0, 0) == 2 &&
                  SendMessageW(peer_path, CB_GETCOUNT, 0, 0) == 3 &&
                  SendMessageW(peer_path, CB_FINDSTRINGEXACT, WPARAM(-1), LPARAM(L"D:\\")) == 1 &&
                  SendMessageW(peer_path, CB_FINDSTRINGEXACT, WPARAM(-1), LPARAM(L"C:\\")) == CB_ERR,
              "drive choices must come from the correct side");
        check(ListView_GetItemCount(left) == 4 && ListView_GetItemCount(right) == 3 &&
                  ListView_GetItemCount(f.queue) == 2,
              "dual listings and queue");
        ListView_SetCheckState(left, 1, TRUE);
        ListView_SetCheckState(right, 2, TRUE);
        check(f.panes[0].checked == 1 && f.panes[1].checked == 1 &&
                  IsWindowEnabled(GetDlgItem(f.window, FileWindow::upload)) &&
                  IsWindowEnabled(GetDlgItem(f.window, FileWindow::download)),
              "file selection");
        std::vector<BYTE> pane_image;
        auto render_files = [&](const char* label, int w, int h, UINT dpi) {
            RECT bounds{0, 0, MulDiv(w, dpi, 96), MulDiv(h, dpi, 96)};
            AdjustWindowRectExForDpi(&bounds, WS_OVERLAPPEDWINDOW, FALSE, 0, GetDpiForWindow(f.window));
            SetWindowPos(f.window, nullptr, 0, 0, bounds.right - bounds.left, bounds.bottom - bounds.top,
                         SWP_NOZORDER | SWP_NOMOVE | SWP_NOACTIVATE);
            f.scale(dpi);
            GetClientRect(f.window, &bounds);
            check(f.panes[0].bounds.right() + 10 < f.panes[1].bounds.x &&
                      f.panes[1].bounds.bottom() < f.queue_top,
                  "pane layout");
            const auto dc = CreateCompatibleDC(nullptr);
            BITMAPINFO info{};
            info.bmiHeader = {sizeof(BITMAPINFOHEADER), bounds.right, -bounds.bottom, 1, 32, BI_RGB};
            void* pixels{};
            auto surface = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
            auto previous = SelectObject(dc, surface);
            RedrawWindow(f.window, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
            f.paint(dc);
            for (HWND child = GetWindow(f.window, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT)) {
                if (!IsWindowVisible(child))
                    continue;
                RECT r{};
                GetWindowRect(child, &r);
                MapWindowPoints(nullptr, f.window, reinterpret_cast<POINT*>(&r), 2);
                auto saved = SaveDC(dc);
                SetViewportOrgEx(dc, r.left, r.top, nullptr);
                IntersectClipRect(dc, 0, 0, r.right - r.left, r.bottom - r.top);
                SendMessageW(child, WM_PRINT, reinterpret_cast<WPARAM>(dc),
                             PRF_CLIENT | PRF_CHILDREN | PRF_ERASEBKGND);
                RestoreDC(dc, saved);
            }
            GdiFlush();
            preview(label, info, pixels);
            // Compare the actual list body, excluding the status line and
            // header, even when the snapshot has zero rows throughout.
            RECT body{};
            GetWindowRect(left, &body);
            MapWindowPoints(nullptr, f.window, reinterpret_cast<POINT*>(&body), 2);
            pane_image.clear();
            const auto src = static_cast<const BYTE*>(pixels);
            for (auto y = std::max(0L, body.top + f.px(40)); y < std::min(bounds.bottom, body.bottom - f.px(24)); ++y) {
                const auto row = src + 4 * y * bounds.right;
                pane_image.insert(pane_image.end(), row + 4 * std::max(0L, body.left),
                                  row + 4 * std::min(bounds.right, body.right));
            }
            SelectObject(dc, previous);
            DeleteObject(surface);
            DeleteDC(dc);
        };
        auto blank = [&](bool loading, bool error, const char* label) {
            auto listing = std::make_shared<FileListing>();
            listing->path = LR"(C:\Demo\Downloads)";
            listing->loading = loading;
            if (error)
                listing->error = L"无法读取";
            f.state.panes[0] = listing;
            f.update(true);
            render_files(label, 964, 620, GetDpiForWindow(f.window));
        };
        blank(true, false, "files-loading");
        const auto loading_image = pane_image;
        blank(false, false, "files-empty");
        check(!pane_image.empty() && pane_image != loading_image, "empty folder still says loading");
        const auto empty_image = pane_image;
        blank(false, true, "files-error");
        check(pane_image != empty_image && pane_image != loading_image, "stale folder error message");
        f.state.panes[0] = local;
        f.update(true);
        ListView_SetCheckState(left, 1, TRUE);
        ListView_SetCheckState(right, 2, TRUE);
        render_files("files", 964, 620, GetDpiForWindow(f.window));
        render_files("files-small", 820, 520, 96);
        render_files("files-large", 964, 620, 144);
        render_files("files-200", 820, 520, 192);
        int opened = 0;
        f.receive = [&](HWND owner) { opened += owner == f.window; };
        f.incoming(L"待接收");
        f.command(FileWindow::download);
        f.incoming(L"43%");
        f.command(FileWindow::download);
        wchar_t progress[64]{};
        GetDlgItemTextW(f.window, FileWindow::download, progress, 64);
        check(opened == 2 && wstring(progress) == L"接收中 43%", "manual receive and cancel affordance");
        f.incoming(L"");
        f.command(FileWindow::upload);
        check(!f.panes[0].checked && f.panes[1].checked == 1, "independent pane checks");
        remote->path = L"D:\\";
        f.update(true);
        wchar_t displayed[64]{};
        GetWindowTextW(peer_path, displayed, 64);
        check(wstring(displayed) == remote->path &&
                  !IsWindowEnabled(GetDlgItem(f.window, FileWindow::remote_base + FileWindow::up)),
              "drive root label and navigation");
        remote->error = L"目录不可用";
        check(!f.add_files({LR"(C:\Demo\Report.pdf)"}) && f.warning == L"请先打开可用的接收目录",
              "destination error");
        remote->error.clear();
        ListView_SetCheckState(left, 1, TRUE);
        auto can_upload = [&] { return IsWindowEnabled(GetDlgItem(f.window, FileWindow::upload)) != FALSE; };
        auto& peer = f.panes[1];
        check(send() && can_upload(), "listed folder accepts files");
        f.navigate(1, LR"(D:\Drafts)");
        auto drafts = peer.requested;
        check(peer.listing->loading && !can_upload() && !send() && !send(true), "stale folder rejected");
        f.transfer(0);
        check(f.panes[0].checked == 1, "blocked Ctrl+Enter preserves source");
        f.navigate(1, LR"(D:\Final)");
        check(peer.requested != drafts && !send(true), "second navigation supersedes first");
        auto publish = [&](uint64_t serial, const wchar_t* path, bool loading) {
            auto next = std::make_shared<FileListing>();
            next->path = path;
            next->loading = loading;
            f.state.navigation[1] = serial;
            f.state.panes[1] = next;
            f.update(true);
        };
        publish(0, L"D:\\", false);
        publish(drafts, LR"(D:\Drafts)", false);
        check(!send(true) && peer.listing->path == LR"(D:\Final)", "late folder cannot replace new address");
        publish(peer.requested, LR"(D:\Final)", true);
        check(!send() && !send(true), "pending listing refused");
        publish(peer.requested, LR"(D:\Final)", false);
        check(send() && !peer.editing, "current folder accepted");
        f.command(FileWindow::remote_base + FileWindow::make_folder);
        check(!send(), "unfinished folder name cannot target parent");
        MSG escape{peer.path, WM_KEYDOWN, VK_ESCAPE};
        check(f.translate(escape) && send(), "Escape restores the folder");
        SendMessageW(f.window, WM_COMMAND,
                     MAKEWPARAM(FileWindow::remote_base + FileWindow::address, CBN_SELENDOK),
                     LPARAM(peer.path));
        check(!send() && !send(true), "pending combo cannot use previous address");
        SetWindowTextW(peer.path, LR"(D:\Pending)");
        f.submit(1);
        check(!send() && peer.listing->path == LR"(D:\Pending)", "pending typed address");
        f.close();
        check(!f.window && fixture->alive(), "closing files kept queue");
        fixture->stop();
        auto manual = std::make_shared<FileSession>(
            false, "", L"", [](string_view) { return true; }, [] { return true; });
        check(f.open(app.window, manual, L"Studio-PC", L"Visitor", L"", false) && send(),
              "manual offers still let the recipient choose");
        f.close();
        manual->stop();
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
        auto protected_header = [&] {
            RECT surface{0, 0, w, h};
            RECT band{0, 0, w, v.header};
            check(v.header && v.bar_pixels == v.header, "missing toolbar composition");
            auto marker = CreateSolidBrush(RGB(255, 0, 255));
            FillRect(dc, &band, marker);
            DeleteObject(marker);
            v.backdrop(dc, surface);
            GdiFlush();
            auto data = static_cast<const DWORD*>(pixels);
            check(std::all_of(data, data + size_t(w) * v.header,
                              [](DWORD p) { return (p & 0xffffff) == 0xff00ff; }),
                  "software update overwrote toolbar before presentation");
            v.paint(dc);
        };
        protected_header();
        for (auto phase : {"checking", "retry", "checking", "direct", "failed"}) {
            v.sync(false, false, false, L"连接中", 0, 1, L"传递", "negotiating", phase);
            v.paint(dc);
            protected_header();
        }
        ValidateRect(v.window, nullptr);
        v.sync(false, false, false, L"新的路径诊断", 0, 1, L"传递", "negotiating", "failed");
        check(!GetUpdateRect(v.window, nullptr, FALSE), "redundant connection refresh");
        draw("viewer-waiting");
        v.sync(false, false, false, L"正在连接中转", 0, 1, L"", "negotiating", "relaying");
        draw("viewer-relay-wait");
        v.sync(true, false, false, L"服务器中转", 0, 1, L"", "", "relay");
        check(v.media_available() && v.status_text() == L"中转", "relay toolbar");
        draw("viewer-relay");
        v.sync(false, false, false, L"直连失败", 0, 1, L"传递", "negotiating", "failed");
        v.hovered = Viewer::Tool::stop;
        v.handle(WM_MOUSELEAVE, 0, 0);
        check(v.hovered == Viewer::Tool::stop, "late client leave");
        v.handle(WM_NCMOUSELEAVE, 0, 0);
        check(v.hovered == Viewer::Tool::none, "caption leave");
        v.paint(dc);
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
        check(v.tools.retry.x >= 12 && v.tools.retry.right() < v.tools.logs.x &&
                  v.tools.retry.y == v.tools.logs.y,
              "failed actions overlap");
        action.clear();
        click(v.tools.logs);
        check(action == "export_log" && !v.local_menus, "log export in viewer");
        v.phase = "direct";
        action.clear();
        click(v.tools.logs);
        check(action.empty(), "stale log button");
        v.phase = "failed";
        v.sync(true, false, false, L"直连 · 5 ms", 0, 2, L"传递");
        DisplayList inventory;
        inventory.revision = 3;
        inventory.monitors = {{L"DELL SE2417HG", {1920, 1080}, 125}, {L"LG Ultra HD", {3840, 2160}, 150}};
        inventory.modes = {{1920, 1080}, {1600, 900}, {1280, 720}};
        inventory.scales = {100, 125, 150};
        SessionSettings options;
        options.allowed = options.shade = options.mute = options.driver = true;
        v.configure(inventory, options, false);
        v.show(std::move(example));
        v.connected = Clock::now() - 70s;
        v.handle(WM_TIMER, 1, 0);
        draw("viewer-connected");
        protected_header();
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
        check(hit(v.tools.safety) == HTCLIENT, "shield hit region");
        click(v.tools.safety);
        draw("viewer-safety");
        check(v.panel == Viewer::Panel::safety && v.panel_enabled(0) && v.local_menus == 1,
              "safety panel unreachable");
        v.panel_key(VK_TAB);
        v.panel_key(VK_TAB);
        v.panel_key(VK_SPACE);
        check(action == "settings" && str(sent, "option") == "mute" && !flag(sent, "value") &&
                  v.options.mute, "mute changed without host confirmation");
        click({v.panel_box.x + 12, v.panel_box.y + 168, 260, 55});
        check(str(sent, "option") == "lock" && flag(sent, "value") && !v.options.lock,
              "lock and shade not independent");
        v.handle(WM_KEYDOWN, VK_ESCAPE, 0);
        check(v.panel == Viewer::Panel::none && !v.local_menus, "keyboard panel dismissal");
        click(v.tools.monitor);
        draw("viewer-displays");
        check(v.panel == Viewer::Panel::displays && v.panel_enabled(0) &&
                  v.screen_label(1, true).find(L"LG Ultra HD") != wstring::npos, "named display menu");
        v.panel_action(1);
        check(action == "settings" && str(sent, "option") == "super" && flag(sent, "value"),
              "virtual display toggle");
        v.configure(inventory, options, true);
        check(v.panel_enabled(0) && !v.panel_enabled(1) && !v.panel_enabled(2) && !v.panel_enabled(3),
              "assistance settings");
        v.configure(inventory, options, false);
        action.clear();
        click({550, 400, 20, 20});
        check(!v.local_menus && action.empty() && !v.drag, "outside dismissal forwarded");
        if (isolated) {
            // Run in the real TrackPopupMenu loop on the private desktop.
            // The hidden STATIC owner does not forward WM_ENTERMENULOOP,
            // so the picker itself must protect the input path.
            static thread_local Viewer* popup{};
            static thread_local bool refreshed{}, blocked{}, fallback{};
            popup = &v;
            action.clear();
            v.show_panel(Viewer::Panel::displays);
            v.paint(dc);
            auto timer = SetTimer(nullptr, 0, 60, [](HWND, UINT, UINT_PTR id, DWORD) {
                if (refreshed) {
                    fallback = true;
                    KillTimer(nullptr, id);
                    EndMenu();
                    return;
                }
                if (!popup || !popup->picker)
                    return;
                refreshed = true;
                popup->sync(true, false, false, L"直连", 0, 2, L"传递", "", "direct", 60, 14, true);
                blocked = !popup->may_type() && popup->local_menus;
                popup->handle(WM_KEYDOWN, VK_DOWN, 0);
                popup->handle(WM_KEYDOWN, VK_RETURN, 0);
            });
            check(timer != 0, "picker timer");
            v.panel_action(2);
            KillTimer(nullptr, timer);
            popup = nullptr;
            check(refreshed && blocked && !fallback && v.panel == Viewer::Panel::none && !v.picker &&
                      !v.local_menus && v.may_type() && action != "key" && action != "settings",
                  "grant changed while resolution menu held local input");
            v.menu_closed.reset();
        }
        auto warning = options;
        warning.error = "shade";
        warning.shade = false;
        v.configure(inventory, warning, false);
        check(v.setting_warning > Clock::now() && !v.local_menus, "unseen privacy error");
        draw("viewer-warning");
        warning = options;
        warning.cover = "unverified";
        v.configure(inventory, warning, false);
        check(v.setting_warning == Clock::time_point{} && !v.options.cover.empty(),
              "persistent privacy warning coupled to toast");
        draw("viewer-unverified");
        v.configure(inventory, options, false);
        check(v.setting_warning == Clock::time_point{}, "obsolete settings error");
        v.sync(false, false, false, L"直连", 0, 2, L"传递");
        click(v.tools.monitor);
        draw("viewer-displays-view-only");
        check(v.panel_enabled(0) && !v.panel_enabled(1), "read-only can switch, cannot configure");
        v.close_panel();
        v.sync(true, false, false, L"直连", 0, 2, L"传递");
        v.paint(dc);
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
        action.clear();
        int reads = 0;
        v.set_metrics([&] {
            ++reads;
            SignalView view;
            view.latency = L"15 ms";
            view.fps = L"4 FPS";
            view.delay = L"27 ms";
            view.loss = L"0%";
            view.throughput = L"16 Kbps";
            view.jitter = L"4 ms";
            view.route = L"智能直连 · 增强路径";
            view.viewer = L"192.0.2.1";
            view.host = L"192.0.2.2";
            view.encoder = L"H.265 硬件编码 / Media Foundation";
            view.capture = L"DXGI 桌面复制";
            view.resolution = L"2560 × 1440 · 原画 30M";
            return view;
        });
        click(v.tools.quality);
        check(v.metrics.is_open() && reads == 1 && action.empty(), "quality must stay inside viewer");
        check(GetWindow(v.metrics.window, GW_OWNER) == v.window &&
                  GetForegroundWindow() != v.metrics.window &&
                  SendMessageW(v.metrics.window, WM_MOUSEACTIVATE, 0, 0) == MA_NOACTIVATE,
              "signal popup stole input");
        SendMessageW(v.metrics.window, WM_TIMER, 1, 0);
        check(reads == 2, "signal popup refresh");
        v.metrics.paint(dc,
                        {0, 0, MulDiv(SignalPopup::width, dpi, 96), MulDiv(SignalPopup::height, dpi, 96)});
        GdiFlush();
        preview("viewer-metrics", info, pixels);
        v.key(VK_ESCAPE | ViewerKeys::down);
        v.key(VK_ESCAPE);
        check(!v.metrics.is_open() && action.empty(), "Esc reached peer");
        click(v.tools.quality);
        const auto outside = MAKELPARAM(w / 2, h / 2);
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, outside);
        v.mouse(WM_LBUTTONUP, 0, outside);
        check(!v.metrics.is_open() && action.empty(), "quality dismissal reached peer");
        click(v.tools.quality);
        click(v.tools.quality);
        check(!v.metrics.is_open(), "quality toggle");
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
        v.full = true;
        const auto start = Clock::now();
        v.ball.motion(false);
        draw("viewer-fullscreen");
        const auto area = v.content;
        check(hit(v.tools.peer) == HTCLIENT && !v.header && !v.tools.maximize.w && v.ball.visible(),
              "fullscreen must only show the ball");
        v.ball.tick(start + 4s);
        draw("viewer-ball-tucked");
        check(v.ball.compact(), "ball failed to tuck");
        for (int x : {1, w / 2, w - 2}) {
            v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(x, 0), start + 5s);
            v.ball.tick(start + 6s);
            v.paint(dc);
            check(!v.header && !v.tools.stop.w && v.ball.compact() && EqualRect(&v.content, &area),
                  "top edge revealed toolbar or changed coordinates");
        }
        const auto cap = MAKELPARAM(4, h / 2);
        v.mouse(WM_MOUSEMOVE, 0, cap, start + 7s);
        v.ball.tick(start + 7200ms);
        v.paint(dc);
        check(!v.ball.compact(), "cap hover did not expand");
        action.clear();
        const auto on_ball = MAKELPARAM(MulDiv(30, dpi, 96), h / 2);
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, on_ball);
        v.mouse(WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(w - 45, h / 3));
        v.mouse(WM_LBUTTONUP, 0, MAKELPARAM(w - 45, h / 3));
        check(action.empty() && v.ball.dock().side == BallSide::right && !v.ball.active() &&
                  !v.drag && GetCapture() != v.window, "ball drag leaked");
        draw("viewer-ball-right");
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(w / 2, h / 2));
        const auto right_ball = MAKELPARAM(w - MulDiv(30, dpi, 96), h / 3);
        v.mouse(WM_MOUSEMOVE, MK_LBUTTON, right_ball);
        v.mouse(WM_LBUTTONUP, 0, right_ball);
        check(action == "button" && !flag(sent, "down") && !v.drag, "lost drag when crossing ball");
        v.menu_choice(4000);
        draw("viewer-full-safety");
        check(v.panel == Viewer::Panel::safety && v.panel_box.right() < v.ball.anchor().x,
              "full-screen safety panel overlaps ball");
        v.close_panel();
        v.open_metrics();
        check(v.metrics.is_open(), "fullscreen metrics");
        v.close_metrics();
        v.sync(true, false, false, L"直连", 0, 2, L"待接收");
        v.handle(WM_TIMER, 1, 0);
        v.ball.tick(start + 12s);
        check(!v.ball.compact() && !v.header, "transfer notice did not stay on ball");
        check(v.handle(WM_SYSCHAR, VK_SPACE, 0) == 0, "system menu consumed Alt+Space");
        SetWindowPos(v.window, nullptr, 0, 0, MulDiv(548, dpi, 96), MulDiv(320, dpi, 96),
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        v.full = false;
        v.sync(false, false, false, L"直连 · 5 ms", 0, 2, L"传递", "", "direct", 144, 30);
        draw("viewer-narrow");
        auto check_status = [&] {
            check(v.tools.monitor.w && v.tools.quality.x > v.tools.monitor.right() &&
                      bool(v.tools.status.w) == !v.control && v.tools.status.right() <= v.tools.center.x &&
                      v.tools.center.right() <= v.tools.minimize.x,
                  "compact caption overlap");
        };
        check_status();
        v.sync(true, false, false, L"直连 · 5 ms", 0, 2, L"剪贴板开", "", "direct", 144, 30);
        draw("viewer-sharing");
        check(!v.tools.status.w && !v.tools.transfer.w && v.tools.quality.w == 90, "idle badges");
        auto saved = std::move(v.picture);
        v.actual_size = true;
        v.picture.width = 2560;
        v.picture.height = 1440;
        const RECT viewport{0, 38, 1280, 758};
        for (int i = 0; i < 100; ++i)
            v.pan({1279, 757}, viewport);
        check(v.offset.x == 1280 && v.offset.y == 720, "pan to far corner");
        v.full = true;
        RECT full_area{0, 0, 1280, 758};
        v.pan({1279, 757}, full_area);
        check(v.offset.y == 682 && !v.pan({1279, 757}, full_area), "fullscreen panned past bottom");
        v.full = false;
        const auto old_content = v.content;
        v.content = {-1280, -682, 1280, 758};
        auto drop_at = [&](POINT point) {
            check(ClientToScreen(v.window, &point), "drop to screen");
            return v.drop_position({point.x, point.y});
        };
        const auto at = drop_at({115, 118});
        check(at && at->x == MulDiv(1395, 65535, 2559) && at->y == MulDiv(800, 65535, 1439),
              "panned drop matches pointer");
        check(!drop_at({10, 2}) && !drop_at({-2, 120}), "toolbar or clipped point accepted");
        const auto saved_hooks = v.drop_hooks;
        v.set_drop({[] {return string("ticket");}, {}, {}});
        v.choose_position("ticket", {L"C:\\sample.txt"});
        check(!v.chosen_files.empty() && !v.may_type(), "choose target suspends keyboard forwarding");
        v.handle(WM_KEYDOWN, VK_ESCAPE, 0);
        check(v.chosen_files.empty() && v.chosen_ticket.empty(), "escape cancels placement");
        v.set_drop(saved_hooks);
        v.mouse(WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(115, 118));
        check(action == "button" && number(sent, "x") == MulDiv(1395, 65535, 2559) &&
                  number(sent, "y") == MulDiv(800, 65535, 1439),
              "panned click");
        v.mouse(WM_LBUTTONUP, 0, MAKELPARAM(115, 118));
        v.content = old_content;
        for (int i = 0; i < 100; ++i)
            v.pan({0, 38}, viewport);
        check(!v.offset.x && !v.offset.y, "pan to origin");
        v.actual_size = false;
        v.picture = std::move(saved);
        check_status();
        v.share = L"12%";
        v.settle_badge(start);
        v.share = L"剪贴板开";
        v.settle_badge(start + 50ms);
        check(!v.layout(800).transfer.w, "short copy flashed a badge");
        for (auto label : {L"可粘贴", L"未同步", L"未粘贴", L"100%", L"等待接收"}) {
            v.sync(true, false, false, L"直连", 0, 2, label);
            v.settle_badge(Clock::now() + 410ms);
            for (int width = 544; width <= 960; ++width) {
                auto bar = v.layout(float(width));
                check(bar.transfer.w && !bar.status.w && bar.transfer.x >= bar.quality.right() &&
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
        v.show(Picture{2, 2, std::vector<BYTE>(16)});
        check(!v.picture.width, "late picture shown over lock state");
        check(!v.may_type() && !v.media_available(), "clock prompt");
        v.key('A' | ViewerKeys::down);
        v.handle(WM_KEYDOWN, VK_SPACE, 1 << 30);
        v.handle(WM_KEYUP, VK_SPACE, 0);
        check(action.empty(), "typing while waiting activated sign-in");
        v.handle(WM_KEYDOWN, VK_SPACE, 0);
        v.handle(WM_KEYUP, VK_SPACE, 0);
        check(action == "showLogin", "clock prompt keyboard activation");
        action.clear();
        v.handle(WM_KEYDOWN, VK_SPACE, 0);
        v.sync(false, true, false, L"直连", 0, 1, L"传递", "lock_waiting", "direct", 60, 14, true);
        v.paint(dc);
        v.handle(WM_KEYUP, VK_SPACE, 0);
        check(action.empty(), "stale clock action after revocation");
        v.sync(true, false, false, L"直连", 0, 1, L"传递", "console");
        check(v.handoff_hint > Clock::now() && !v.picture.width && !v.may_type(), "login handoff");
        v.show(Picture{2, 2, std::vector<BYTE>(16)});
        check(v.handoff_hint == Clock::time_point{}, "login frame ends handoff");
        v.sync(true, false, false, L"直连", 0, 1, L"传递", "", "direct", 60, 14, true);
        check(v.returning && !v.picture.width && !v.may_type() && v.handoff_hint > Clock::now(),
              "return to desktop must clear sign-in pixels and input immediately");
        v.handoff_hint = Clock::now() - 1ms;
        draw("viewer-unlock");
        check(v.handoff_drawn, "return hint");
        v.sync(true, true, false, L"直连", 0, 1, L"传递", "lock_curtain");
        check(v.curtain() && v.handoff_hint == Clock::time_point{}, "clock action hidden");
        v.sync(true, true, false, L"直连", 0, 1, L"传递", "lock_waiting");
        v.sync(false, false, true, L"离线", 0, 1, L"传递", "negotiating", "retry");
        check(v.handoff_hint == Clock::time_point{} && v.recovering, "actual outage hidden");
        for (auto peer : {L"HL", L"张三的电脑", L"DESKTOP-OFFICE-LONG-LABEL", L"客户端开发工作站"}) {
            v.name = peer;
            for (auto state : {"", "console", "secure"}) {
                bool normal = string_view(state).empty();
                v.sync(true, string_view(state) == "secure", false, L"直连", 0, normal ? 16 : 1, L"传递",
                       state);
                for (int width = 544; width <= 2000; ++width) {
                    auto bar = v.layout(float(width));
                    check(bar.monitor.x >= bar.peer.right() && bar.quality.x >= bar.monitor.right() &&
                              bool(bar.status.w) != normal &&
                              (!bar.status.w || bar.status.x >= bar.quality.right()) &&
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

    void host_caption() {
        if (!isolated)
            return;
        auto wnd = app.window;
        const bool shown = IsWindowVisible(wnd) != FALSE;
        ShowWindow(wnd, SW_SHOWNOACTIVATE);
        HostCaptionProbe probe;
        check(SetWindowSubclass(wnd, HostCaptionProbe::filter, 88, DWORD_PTR(&probe)), "caption probe");
        struct Case {
            int hit;
            WPARAM command;
            bool inside;
        };
        bool timely = true, correct = true, free = true;
        for (auto item : {Case{HTMINBUTTON, SC_MINIMIZE, true},
                          Case{HTMAXBUTTON, SC_MAXIMIZE, true},
                          Case{HTCLOSE, SC_CLOSE, true},
                          Case{HTCLOSE, 0, false}}) {
            POINT at{};
            check(find_hit(wnd, item.hit, at), "caption button not found");
            POINT up = at;
            check(ScreenToClient(wnd, &up), "caption coordinate");
            if (!item.inside)
                up = {40, 40};
            probe.release = MAKELPARAM(up.x, up.y);
            probe.command = probe.commands = 0;
            probe.arrived = false;
            PostMessageW(wnd, WM_NCLBUTTONDOWN, item.hit, MAKELPARAM(at.x, at.y));
            PostMessageW(wnd, HostCaptionProbe::arrival, 0, 0);
            const auto until = Clock::now() + 3s;
            MSG msg{};
            while (Clock::now() < until) {
                if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
                    DispatchMessageW(&msg);
                else if (probe.arrived)
                    break;
                else
                    Sleep(2);
            }
            timely &= probe.arrived;
            correct &= probe.command == item.command && probe.commands == unsigned(item.inside);
            free &= GetCapture() != wnd;
        }
        RemoveWindowSubclass(wnd, HostCaptionProbe::filter, 88);
        if (!shown)
            ShowWindow(wnd, SW_HIDE);
        check(timely, "caption press starved posted work");
        check(correct, "caption release ran the wrong command");
        check(free, "caption press kept the mouse");
        std::cout << "PASS host caption commands, drag cancellation and posted releases\n";
    }

    void host_visibility() {
        if (!isolated)
            return;
        const auto wnd = app.window;
        const auto shown = IsWindowVisible(wnd);
        auto& runtime = app.runtime;
        auto start = [&] {
            runtime.as_host = true;
            runtime.call = CallState::hosting;
            app.testing = false; // allow the real sharing card on this private desktop
            app.event({{"op", "start"}});
            app.testing = true;
            check(app.strip && IsWindowVisible(app.strip), "sharing card missing");
        };
        auto end = [&] {
            runtime.end();
            check(!app.strip, "sharing card left open");
        };
        const auto hidden = [&] {
            for (WPARAM cmd : {SC_RESTORE, SC_MAXIMIZE, SC_MINIMIZE, SC_RESTORE | 2}) {
                SendMessageW(wnd, WM_SYSCOMMAND, cmd, 0);
                check(!IsWindowVisible(wnd), "system command exposed the desktop host");
            }
            for (UINT extra : {0, SWP_NOSENDCHANGING}) {
                check(SetWindowPos(wnd, nullptr, 0, 0, 0, 0,
                                   SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE |
                                       SWP_SHOWWINDOW | extra),
                      "show request failed");
                check(!IsWindowVisible(wnd), "position request exposed the desktop host");
            }
            for (int command : {SW_SHOWNOACTIVATE, SW_RESTORE}) {
                ShowWindow(wnd, command);
                check(!IsWindowVisible(wnd), "show request exposed the desktop host");
            }
        };
        ShowWindow(wnd, SW_SHOWNOACTIVATE);
        runtime.controlling = true;
        start();
        check(!IsWindowVisible(wnd) && app.desktop_shared, "the desktop host stayed visible");
        app.fold_strip(true);
        SendMessageW(wnd, bring_message, 0, 0);
        check(!app.strip_folded && !IsWindowVisible(wnd), "relaunch must show the sharing card only");
        app.fold_strip(true);
        SendMessageW(wnd, tray_message, 1, WM_LBUTTONUP);
        check(!app.strip_folded && !IsWindowVisible(wnd), "tray must show the sharing card only");
        SendMessageW(wnd, WM_CLOSE, 0, 0);
        check(IsWindow(wnd) && !IsWindowVisible(wnd), "tray activation or close disturbed host");
        hidden();
        runtime.call = CallState::recovering;
        app.event({{"op", "recovering"}});
        hidden();
        using Action = Window::StripAction;
        const auto click = [&](Action button) {
            app.strip_button(button, WM_LBUTTONDOWN, true);
            app.strip_button(button, WM_LBUTTONUP, true);
        };
        click(Action::quality);
        check(app.strip_metrics.is_open() && !IsWindowVisible(wnd), "sharing card metrics unavailable");
        click(Action::quality);
        check(!app.strip_metrics.is_open() && !IsWindowVisible(wnd), "sharing card metrics not dismissed");
        click(Action::permission);
        check(!runtime.controlling && !app.strip_control && app.desktop_shared,
              "local revoke unavailable during recovery");
        start();
        check(!IsWindowVisible(wnd) && !runtime.controlling, "resume lost view-only state");
        click(Action::finish);
        check(!app.strip && runtime.call == CallState::idle && IsWindowVisible(wnd),
              "End did not restore the previously visible host");
        ShowWindow(wnd, SW_HIDE);
        start();
        hidden();
        end();
        check(!IsWindowVisible(wnd), "tray-only host popped up");
        ShowWindow(wnd, SW_SHOWMINNOACTIVE);
        start();
        hidden();
        end();
        check(IsWindowVisible(wnd) && IsIconic(wnd), "minimized host was raised");
        ShowWindow(wnd, SW_SHOWMAXIMIZED);
        start();
        hidden();
        end();
        check(IsWindowVisible(wnd) && IsZoomed(wnd), "maximized host lost its placement");
        ShowWindow(wnd, SW_RESTORE);
        {
            // An anonymous station has no account token, but can still be
            // tray-only and must keep the login screen out of the capture.
            auto token = std::exchange(runtime.profile.token, {});
            runtime.profile.anonymous = runtime.profile.listening = runtime.temporary = true;
            app.set_modal(Modal::none);
            app.set_edit(2, L"Example9");
            app.command("eye");
            ShowWindow(wnd, SW_HIDE);
            start();
            check(app.edit(2).empty() && !app.show_password, "anonymous host retained the login password");
            app.fold_strip(true);
            SendMessageW(wnd, tray_message, 1, WM_LBUTTONUP);
            check(!app.strip_folded && !IsWindowVisible(wnd), "tray opened the anonymous login page");
            hidden();
            end();
            check(!IsWindowVisible(wnd), "anonymous station left the tray after sharing");
            runtime.profile.anonymous = runtime.profile.listening = false;
            runtime.profile.token = std::move(token);
            app.set_modal(Modal::none);
        }
        ShowWindow(wnd, SW_SHOWNOACTIVATE);
        runtime.files_only = true;
        start();
        check(IsWindowVisible(wnd) && !app.desktop_shared, "file-only transfer hid the host");
        end();
        runtime.files_only = false;
        if (!shown)
            ShowWindow(wnd, SW_HIDE);
        std::cout << "PASS host hidden through resume, tray and file-only states preserved\n";
    }

    void caption_window() {
        // Opening a real top-level viewer is restricted to the private
        // preview desktop. Never take focus on the user's own desktop.
        if (!isolated)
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
        // Authenticated controllers may use non-privileged card actions.
        const auto remote_tool = [&](Action action) {
            app.strip_button(action, WM_LBUTTONDOWN, false, true);
            app.strip_button(action, WM_LBUTTONUP, false, true);
        };
        remote_tool(Action::fold);
        check(app.strip_folded, "controller fold");
        remote_tool(Action::fold);
        check(!app.strip_folded, "controller expand");
        remote_tool(Action::permission);
        check(app.runtime.controlling && app.strip_down == Action::none, "controller changed local right");
        app.strip_button(Action::finish, WM_LBUTTONDOWN, true);
        remote_tool(Action::fold);
        check(app.strip_down == Action::finish && !app.strip_folded, "controller displaced local End");
        app.strip_button(Action::none, WM_LBUTTONUP, true);
        remote_tool(Action::fold);
        check(!app.strip_folded, "controller folded during local activity");
        app.strip_local_until = {};
        app.strip_notice = {};
        if (isolated) {
            remote_tool(Action::quality);
            check(app.strip_metrics.is_open(), "controller metrics");
            remote_tool(Action::fold);
            check(!app.strip_metrics.is_open() && app.strip_folded, "metrics survived fold");
            remote_tool(Action::fold);
        }
        // Unattributed window messages cannot hide the card or change permission.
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
        app.runtime.call = CallState::idle;
        check(!app.strip_folded, "folding persisted into the next session");
    }

    void viewer_input() {
        auto& v = app.viewer;
        std::vector<Json> sent;
        v.input = [&](Json input) { sent.push_back(std::move(input)); };
        v.content = {0, 48, 800, 648};
        v.header = 48;
        v.picture.width = 800;
        // A user's system scheme may replace all stock glyphs with blank
        // cursors. Exercise real application HCURSORs independently of that
        // theme and still check the stock shape indices in both directions.
        for (bool vertical : {false, true}) {
            PointerImage art{32, 32, 16, 15, 1, 96, 1920, std::vector<uint32_t>(32 * 32)};
            auto dot = [&](int x, int y) { art.bgra[vertical ? x * 32 + y : y * 32 + x] = 0xff102030; };
            for (int x = 2; x <= 29; ++x)
                dot(x, 15);
            for (int i = -5; i <= 5; ++i) {
                dot(2 + std::abs(i), 15 + i);
                dot(29 - std::abs(i), 15 + i);
            }
            auto source = make_cursor(art, {32, 32});
            const auto app_pointer = read_pointer(source.get(), 96, 1920);
            check(app_pointer.shape == pointer_custom && app_pointer.image == art, "custom resize source");
            v.pointer(pointer_message(app_pointer, 0));
            const auto shown = read_pointer(v.pointer_icon({300, 265}), 96, 1920);
            check(shown.shape == pointer_custom && shown.image == art, "custom cursor pixels and hotspot");
            v.pointer({{"shape", vertical ? 6 : 7}});
            check(v.pointer_icon({300, 265}) == LoadCursorW(nullptr, vertical ? IDC_SIZENS : IDC_SIZEWE),
                  "stock resize direction");
        }
        v.pointer({{"shape", 1}});
        check(v.remote_pointer.index() == 1 &&
                  v.pointer_icon({300, 265}) == LoadCursorW(nullptr, IDC_IBEAM),
              "text cursor");
        v.drag = true;
        check(v.pointer_icon({-1, 0}) == LoadCursorW(nullptr, IDC_IBEAM), "drag lost offscreen cursor");
        v.drag = false;
        v.pointer({{"shape", INT_MAX}});
        check(v.remote_pointer.index() == 1, "unrecognized pointer shape");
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
        v.pointer({{"shape", 2}});
        v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(300, 265));
        check(v.remote_pointer.index() == 0 && sent.size() == 4, "view-only pointer does not control host");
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
            if (event && event != ViewerKeys::leave && event != ViewerKeys::center)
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
        chord.key(VK_HOME, false, false, false);
        stroke(VK_LSHIFT, true);
        check(stroke(VK_HOME, true) == ViewerKeys::center, "control center shortcut");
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

    // Use the actual non-client margins. The preview window is hidden on a
    // private desktop, whose system track limits may be smaller than a 200%
    // render or larger than a 100% render. Suppress DefWindowProc's size
    // adjustment for this test resize only. Production resizing is untouched.
    RECT preview_client(const char* name, int w, int h, UINT dpi) {
        const auto window = app.window;
        RECT outer{}, client{};
        check(GetWindowRect(window, &outer) && GetClientRect(window, &client), "preview bounds");
        const int width = MulDiv(w, dpi, 96), height = MulDiv(h, dpi, 96);
        check(SetWindowPos(window, nullptr, 0, 0, width + outer.right - outer.left - client.right,
                           height + outer.bottom - outer.top - client.bottom,
                           SWP_NOMOVE | SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOSENDCHANGING) &&
                  GetClientRect(window, &client),
              "resize preview");
        if (client.right != width || client.bottom != height) {
            std::cerr << name << " at " << dpi << " DPI (host " << GetDpiForWindow(window) << "): expected "
                      << width << 'x' << height << ", got " << client.right << 'x' << client.bottom
                      << ", max track " << GetSystemMetrics(SM_CXMAXTRACK) << 'x'
                      << GetSystemMetrics(SM_CYMAXTRACK) << '\n';
            check(false, "preview client size");
        }
        return client;
    }

    // A server image may substitute a font without Han glyphs. A narrow
    // missing-glyph box must not make a clipped Chinese cue banner pass.
    static int hint_width(HDC dc, const wstring& text) {
        const auto count = static_cast<int>(text.size());
        SIZE full{};
        check(GetTextExtentPoint32W(dc, text.c_str(), count, &full), "measure cue banner");
        std::vector<WORD> glyphs(count);
        if (GetGlyphIndicesW(dc, text.c_str(), count, glyphs.data(), GGI_MARK_NONEXISTING_GLYPHS) ==
            GDI_ERROR)
            return full.cx;
        wstring present;
        for (int i = 0; i < count; ++i)
            if (glyphs[i] != 0xffff)
                present += text[i];
        const auto known = static_cast<int>(present.size());
        if (known == count)
            return full.cx;
        TEXTMETRICW metrics{};
        SIZE size{};
        check(GetTextMetricsW(dc, &metrics) &&
                  (!known || GetTextExtentPoint32W(dc, present.c_str(), known, &size)),
              "measure fallback font");
        return std::max(full.cx,
                        size.cx + (count - known) * (metrics.tmHeight - metrics.tmInternalLeading));
    }

    void render(const char* name, int logical_w, int logical_h, UINT preview_dpi = 0) {
        auto window = app.window;
        bool popup = string_view(name).starts_with("visitor");
        const auto dpi = preview_dpi ? preview_dpi : popup ? 120u : GetDpiForWindow(window);
        int w, h;
        if (popup) {
            w = MulDiv(384, dpi, 96);
            h = MulDiv(244, dpi, 96);
        } else {
            const auto area = preview_client(name, logical_w, logical_h, dpi);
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
            canvas.begin(dc, RECT{0, 0, w, h}, static_cast<float>(dpi));
            app.paint_visitor(canvas);
            canvas.end();
        } else
            app.paint(dc, dpi);
        for (int i = 0; !popup && i < 3; i++)
            if (app.visible[i]) {
                RECT position{};
                GetWindowRect(app.edits[i], &position);
                MapWindowPoints(nullptr, window, reinterpret_cast<POINT*>(&position), 2);
                int saved = SaveDC(dc);
                if (app.modal == Modal::assist) {
                    // Native EDIT cue banners clip instead of wrapping.
                    SelectObject(dc, app.font);
                    const int need = hint_width(dc, app.hints[i]), room = position.right - position.left;
                    if (need > room)
                        std::cerr << name << ": EDIT " << i << " cue needs " << need << " px, has " << room
                                  << " px at " << dpi << " DPI\n";
                    check(need <= room, "assistance placeholder is clipped");
                }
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
        if (preview_dpi && !popup &&
            (std::abs(app.scale - dpi / 96.f) >= 0.01f || std::abs(app.width - logical_w) > 0.5f ||
             std::abs(app.height - logical_h) > 0.5f)) {
            std::cerr << name << " at " << dpi << " DPI: " << w << 'x' << h << " pixels, scale "
                      << app.scale << ", layout " << app.width << 'x' << app.height << '\n';
            check(false, "preview DPI");
        }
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

    void dpi_renders(const char* name) {
        for (UINT dpi : {96u, 144u, 192u})
            render((string(name) + "-" + std::to_string(dpi)).c_str(), 772, 536, dpi);
    }

    void assist_frame(const char* name) {
        const auto dpi = GetDpiForWindow(app.window);
        const auto inner = preview_client(name, 772, 536, dpi);
        BITMAPINFO info{};
        info.bmiHeader = {sizeof(BITMAPINFOHEADER), inner.right, -inner.bottom, 1, 32, BI_RGB};
        void* pixels{};
        HDC dc = CreateCompatibleDC(nullptr);
        HBITMAP dib = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
        check(dc && dib, "assist bitmap");
        auto previous = SelectObject(dc, dib);
        app.paint(dc, dpi);
        GdiFlush();
        SelectObject(dc, previous);
        DeleteObject(dib);
        DeleteDC(dc);

        std::vector<Box> boxes;
        for (auto& hit : app.hits)
            boxes.push_back(hit.box);
        for (int i = 0; i < 3; ++i) {
            const bool shown = GetWindowLongPtrW(app.edits[i], GWL_STYLE) & WS_VISIBLE;
            check(shown == app.visible[i], "EDIT visibility");
            if (!shown)
                continue;
            RECT r{};
            GetWindowRect(app.edits[i], &r);
            MapWindowPoints(nullptr, app.window, reinterpret_cast<POINT*>(&r), 2);
            boxes.push_back({r.left / app.scale, r.top / app.scale, (r.right - r.left) / app.scale,
                             (r.bottom - r.top) / app.scale});
        }
        bool good = !app.hits.empty();
        for (size_t i = 0; i < boxes.size(); ++i) {
            const auto& a = boxes[i];
            good &= a.x >= 0 && a.y >= 0 && a.right() <= app.width + 1 && a.bottom() <= app.height + 1;
            for (size_t j = i + 1; j < boxes.size(); ++j) {
                const auto& b = boxes[j];
                good &= a.right() <= b.x + 1 || b.right() <= a.x + 1 || a.bottom() <= b.y + 1 ||
                        b.bottom() <= a.y + 1;
            }
        }
        if (!good)
            std::cerr << name << ": controls overlap or leave the window\n";
        check(good, "assist layout");
        if (!out.empty())
            render(name, 772, 536);
    }

    void assist() {
        auto& run = app.runtime;
        const Status status = run.status;
        const auto address = run.profile.address;
        const auto saved_state = run.assist;
        std::vector<guest::Target> asked;
        std::vector<std::pair<string, int>> saved;
        app.guest_port.listen = [&](bool on, const string&) {
            run.assist.link = on ? guest::Link::online : guest::Link::off;
            run.assist.code = "111222333";
            return true;
        };
        app.guest_port.password = [&](const string& p, int days) {
            saved.emplace_back(p, days);
            run.assist.password = true;
            run.assist.days = days;
            run.assist.until = guest::expiry(std::time(nullptr), days);
            return true;
        };
        app.guest_port.forget = [&] {
            run.assist.password = false;
            return true;
        };
        app.guest_port.connect = [&](const guest::Target& t) {
            asked.push_back(t);
            return true;
        };

        run.status = Status::signed_out;
        check(!run.signed_in(), "signed-out fixture");
        run.profile.address = "https://a.example";
        run.assist = {};
        app.set_modal(Modal::none);
        app.set_edit(0, L"draft.example");
        app.set_edit(1, L"someone");
        app.set_edit(2, L"loginSecret1");
        assist_frame("guest-login");
        dpi_renders("login-small");

        // Login text never reaches the dialog; only two EDITs show.
        app.command("assist_view");
        check(app.modal == Modal::assist, "viewer entry unavailable");
        assist_frame("viewer, same server");
        check(app.edit(0).empty() && app.edit(1).empty() && app.edit(2).empty(), "login text leaked");
        check(!app.visible[0] && app.visible[1] && app.visible[2], "viewer fields");
        check(SendMessageW(app.edits[2], EM_GETPASSWORDCHAR, 0, 0) != 0, "password masked");
        const auto has = [&](const string& key) {
            return std::any_of(app.hits.begin(), app.hits.end(), [&](auto& h) { return h.key == key; });
        };
        const auto stops = [&](const string& prefix) {
            return std::count_if(app.tab_order.begin(), app.tab_order.end(),
                                 [&](auto& key) { return key.starts_with(prefix); });
        };
        check(has("cancel") && has("confirm"), "viewer footer");
        for (auto& key : app.tab_order)
            check(std::count(app.tab_order.begin(), app.tab_order.end(), key) == 1,
                  "duplicate tab stop prevents reaching the primary action");
        check(stops("assist_route_") == 1 && has("assist_route_direct") && has("assist_route_relay"),
              "choice group tab stop");
        app.focused = "assist_route_auto";
        app.key(VK_RIGHT);
        check(app.assist_ui.route == "direct" && app.focused == "assist_route_direct", "arrow right");
        assist_frame("guest-direct");
        app.key(VK_LEFT);
        check(app.assist_ui.route == "auto" && app.focused == "assist_route_auto", "arrow left");
        app.focused = "assist_random";
        app.key(VK_RETURN);
        check(app.edit(2).empty() && asked.empty(), "stale focus acted");
        app.focused.clear();

        // No password: ask for confirmation.
        app.set_edit(1, L"482 615 930");
        check(app.assist_action() == L"请求连接", "approval label");
        SendMessageW(app.edits[1], WM_KEYDOWN, VK_RETURN, 1L << 30);
        check(asked.empty(), "held Enter must not start a second request");
        app.primary();
        check(asked.size() == 1 && asked[0].server == "https://a.example" &&
                  asked[0].code == "482615930" && asked[0].password.empty(),
              "confirmation request");
        check(app.modal == Modal::waiting, "waiting");
        assist_frame("waiting");
        app.primary();
        check(app.modal == Modal::waiting && app.assist_ui.pending, "Enter keeps the request visible");
        // Runtime clears the call before it delivers the reason.
        app.event({{"op", "call_closed"}});
        app.event({{"op", "error"}, {"code", "denied"}});
        check(app.modal == Modal::assist && app.edit(1) == L"482 615 930", "retry keeps code");
        check(!app.assist_ui.pending && !app.validation.empty(), "denied request is no longer pending");
        assist_frame("guest-denied");

        // Another server with a wrong password: fails, no silent fallback.
        app.set_edit(2, L"Example9");
        app.command("assist_host");
        app.command("assist_view");
        app.primary();
        check(asked.size() == 1 && app.assist_ui.needs_password,
              "discarded password became an approval request");
        app.set_edit(2, L"Example9");
        app.command("eye");
        app.command("assist_server");
        check(app.edit(2).empty() && !app.show_password && app.assist_ui.needs_password,
              "never carry a revealed password to another server");
        app.set_edit(0, L"b.example");
        app.set_edit(2, L"Abcd2345");
        check(app.assist_action() == L"用密码连接", "password label");
        assist_frame("viewer, other server");
        app.primary();
        check(asked.size() == 2 && asked[1].server.find("b.example") != string::npos &&
                  asked[1].password == "Abcd2345",
              "password request");
        assist_frame("guest-verifying");
        app.event({{"op", "call_closed"}});
        app.event({{"op", "error"}, {"code", "control_password"}});
        assist_frame("wrong password");
        dpi_renders("guest-error");
        check(asked.size() == 2 && app.edit(0) == L"b.example" && app.edit(2).empty() &&
                  !app.validation.empty() && !app.assist_ui.pending && !app.show_password &&
                  SendMessageW(app.edits[2], EM_GETPASSWORDCHAR, 0, 0),
              "wrong password must stop");
        check(has("assist_ask"), "explicit approval action");
        app.focused.clear();
        app.key(VK_RETURN);
        check(asked.size() == 2 && app.modal == Modal::assist && app.assist_ui.invalid == 2,
              "failed password became an approval request");
        app.set_edit(2, L"short");
        app.primary();
        check(asked.size() == 2, "invalid password was sent");
        app.set_edit(2, L"");
        if (isolated) {
            // Simulate returning to the password EDIT from a still-visible approval button.
            const auto sent = asked.size();
            SetFocus(app.window);
            app.focused = "assist_ask";
            SetFocus(app.edits[2]);
            check(GetFocus() == app.edits[2] && app.focused.empty(), "password EDIT focused");
            app.set_edit(2, L"DemoTest12");
            app.key(VK_RETURN);
            check(asked.size() == sent + 1 && asked.back().password == "DemoTest12",
                  "Enter in the password field became an approval request");
            run.call = CallState::waiting;
            app.event({{"op", "error"}, {"code", "busy"}});
            check(app.modal == Modal::waiting && app.assist_ui.pending, "unrelated error cancelled call");
            run.call = CallState::idle;
            app.event({{"op", "call_closed"}});
            app.event({{"op", "error"}, {"code", "control_password"}});
        }
        // Immediate failures already reported by guest_connect must keep their explanation.
        auto connect = app.guest_port.connect;
        app.guest_port.connect = [&](const guest::Target&) {
            app.event({{"op", "error"}, {"code", "relay_off"}});
            return false;
        };
        app.command("assist_route_relay");
        app.command("assist_ask");
        check(app.modal == Modal::assist && !app.assist_ui.pending &&
                  app.validation.find(L"中转") != wstring::npos,
              "synchronous rejection explains the unavailable relay");
        app.guest_port.connect = connect;
        app.command("assist_route_auto");
        check(app.validation.empty(), "choosing an alternative clears the relay warning");
        for (const char* reason : {"throttled", "timeout"}) {
            app.set_edit(2, L"DemoTest12");
            app.primary();
            const auto before = asked.size();
            check(app.modal == Modal::waiting && asked.back().password == "DemoTest12",
                  "retry still uses a password");
            app.assist_failed(reason);
            app.key(VK_RETURN);
            check(asked.size() == before && app.modal == Modal::assist && app.assist_ui.invalid == 2,
                  "failed password must not become approval");
        }
        const auto before = asked.size();
        app.command("assist_ask");
        check(asked.size() == before + 1 && asked.back().password.empty() && app.modal == Modal::waiting,
              "explicit approval request");
        app.event({{"op", "call_closed"}});
        check(app.modal == Modal::assist && !app.assist_ui.pending && app.edit(0) == L"b.example",
              "clean close does not leave an invisible pending request");

        // Signed-out hosting with a random password.
        app.command("assist_host");
        check(app.edit(2).empty(), "password crossed tabs");
        app.primary();
        check(run.assist.link == guest::Link::online, "enable without password");
        run.status = Status::online;
        run.profile.anonymous = true;
        run.profile.listening = true;
        check(!run.signed_in(), "a listening station is not a signed-in account");
        app.cancel();
        assist_frame("guest-listening");
        app.primary();
        check(!app.validation.empty() && run.assist.link == guest::Link::online,
              "an empty sign-in form must not stop hosting");
        app.command("assist_view");
        app.set_edit(1, L"482 615 930");
        app.primary();
        check(app.modal == Modal::waiting && app.assist_ui.pending, "station request pending");
        run.call = CallState::waiting;
        run.temporary = true;
        run.sid = string(16, 'a');
        run.remote_event({{"op", "ended"}, {"sid", run.sid}, {"reason", "denied"}});
        check(run.call == CallState::idle && run.assist.link == guest::Link::online &&
                  run.profile.anonymous && run.profile.listening && app.modal == Modal::assist &&
                  app.edit(1) == L"482 615 930" && !app.assist_ui.pending && !app.validation.empty(),
              "denial lost the listening station or request form");
        app.command("assist_host");
        assist_frame("guest-confirmation-only");
        app.command("assist_random");
        const auto made = app.edit(2);
        check(guest::password_ok(made) && app.show_password, "random password readable");
        app.command("assist_days_2");
        app.primary();
        check(saved.size() == 1 && saved[0] == std::pair{utf8(made), 7}, "password saved");
        check(run.assist.link == guest::Link::online, "hosting without login");
        app.set_edit(2, L"DemoPass7");
        assist_frame("guest-ready");
        dpi_renders("guest-ready");
        run.assist.saving = true;
        assist_frame("guest-saving");
        check(!has("assist_random") && !has("assist_forget") && !has("confirm") && !has("assist_listen") &&
                  !has("assist_view") && !has("assist_days_0"),
              "no dead buttons during save");
        check(bool(GetWindowLongPtrW(app.edits[2], GWL_STYLE) & ES_READONLY), "EDIT read-only");
        app.primary();
        check(saved.size() == 1, "saved twice");
        run.assist.saving = false;
        app.event({{"op", "password_saved"}, {"ok", false}});
        check(!app.validation.empty() && app.edit(2) == L"DemoPass7", "failed save keeps entry");
        app.event({{"op", "password_saved"}, {"ok", true}});
        check(app.validation.empty() && !app.assist_ui.done.empty(), "inline success");
        assist_frame("guest-password-saved");
        app.toast.clear();
        app.command("assist_forget");
        check(!run.assist.password && app.edit(2).empty() && !app.show_password &&
                  SendMessageW(app.edits[2], EM_GETPASSWORDCHAR, 0, 0),
              "disabling a revealed password masks subsequent edits");
        app.toast.clear();
        app.set_edit(2, L"NewPass1");
        app.command("assist_days_3");
        app.primary();
        check(saved.size() == 2 && saved.back().second == 0 && run.assist.until == 0, "permanent password");
        app.event({{"op", "password_saved"}, {"ok", true}});
        check(app.assist_action() == L"更新有效期" && app.edit(2).empty(), "duration-only label");
        app.toast.clear();
        assist_frame("guest-permanent");
        app.command("assist_days_2");
        run.assist.link = guest::Link::failed;
        run.assist.error = "disconnect";
        app.event({{"op", "offline"}, {"code", "disconnect"}});
        check(app.modal == Modal::assist, "station stays open for recovery");
        assist_frame("guest-reconnecting");
        app.primary();
        check(saved.size() == 2, "Enter respects disabled save during reconnect");
        run.assist.link = guest::Link::online;
        run.assist.error.clear();
        app.set_edit(2, L"NewPass1");
        app.command("eye");
        app.command("assist_view");
        check(app.edit(2).empty() && !app.show_password, "password kept after leaving");
        app.command("assist_host");

        // Nobody can change credentials during a session.
        app.desktop_shared = true;
        assist_frame("host, shared");
        app.command("assist_random");
        app.command("assist_days_3");
        app.command("assist_forget");
        check(!app.visible[2] && app.edit(2).empty() && app.assist_ui.days == 7 && run.assist.password,
              "credentials changed during a session");
        app.desktop_shared = false;

        for (auto link : {guest::Link::off, guest::Link::connecting, guest::Link::online,
                          guest::Link::failed})
            for (int kind = 0; kind < 4; ++kind) { // none, dated, permanent, expired
                run.assist.link = link;
                run.assist.error = "assist_offline";
                run.assist.password = kind > 0;
                run.assist.until = kind == 1 ? std::time(nullptr) + 9000 : kind == 3 ? 1 : 0;
                assist_frame("guest-host");
            }
        run.assist = {};
        run.profile.anonymous = run.profile.listening = false;
        run.status = Status::signed_out;
        run.profile.address.clear();
        assist_frame("host, no server yet");
        check(app.visible[0] && !app.visible[2], "server comes first");
        app.command("assist_view");
        assist_frame("guest-first-visit");
        dpi_renders("guest-first-visit");
        check(app.visible[0] && app.visible[1] && app.visible[2], "first visit needs all three fields");

        app.set_modal(Modal::none);
        check(app.edit(0) == L"draft.example" && app.edit(1) == L"someone" && app.edit(2).empty(),
              "login draft restored");

        app.guest_port = {};
        run.status = status;
        run.profile.address = address;
        run.assist = saved_state;
        app.set_modal(Modal::none);
    }

    void run() {
        viewer_input();
        shortcuts();
        auto window = app.create(GetModuleHandleW(nullptr), true);
        check(window != nullptr, "window");
        sharing_card();
        file_manager();
        assist();
        app.toast.clear();
        app.validation.clear();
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
        runtime.peer = "Office-PC-Long-Desktop-Computer-Name";
        runtime.peer_user = "account-name-with-many-letters";
        render("visitor-long", 772, 536);
        runtime.peer_user = "@guest";
        render("visitor-guest", 772, 536);
        runtime.web_peer = true;
        app.visitor_deadline = Clock::now() + 10s;
        dpi_renders("visitor-guest-web");
        runtime.web_peer = false;
        runtime.peer_key.clear();
        render("visitor-loading", 772, 536);
        runtime.temporary = false;
        runtime.sid.clear();
        runtime.peer.clear();
        runtime.peer_user.clear();
        runtime.peer_key.clear();
        runtime.call = CallState::idle;
        render("remote-small", 772, 536);
        const auto has_action = [&](const string& key) {
            return std::any_of(app.hits.begin(), app.hits.end(),
                               [&](const auto& h) { return h.key == key; });
        };
        check(has_action("export_log"), "main log export at minimum size");
        check(has_action("ask:pc2") && has_action("files:pc2") && !has_action("files:pc3") &&
                  has_action("ask:pc4") && !has_action("files:pc4"),
              "files and desktop permissions at minimum size");
        check(std::any_of(app.hits.begin(), app.hits.end(),
                          [](auto& hit) { return hit.key == "forget:pc2"; }),
              "remove device action");
        check(!has_action("note:pc2"), "old servers keep the original actions");
        auto& devices = runtime.state["devices"];
        for (auto& row : devices)
            row["note"] = "";
        devices[0]["note"] = "主力机";
        devices[1]["note"] = "办公室电脑";
        devices[2]["online"] = false;
        render("device-notes-small", 772, 536);
        dpi_renders("device-notes");
        check(std::any_of(app.tips.begin(), app.tips.end(),
                          [](const auto& t) { return t.text.find(L"办公室电脑") != wstring::npos; }),
              "full device name available");
        check(has_action("note:pc1") && has_action("note:pc2") && has_action("note:pc3") &&
                  !has_action("ask:pc3"), "notes for self, online and offline devices");
        app.command("note:pc2");
        render("device-note-editor", 772, 536);
        check(std::count(app.tab_order.begin(), app.tab_order.end(), "cancel") == 1,
              "note keyboard path reaches Save");
        check(app.modal == Modal::device_note && app.edit(0) == L"办公室电脑", "load note by ID");
        app.set_edit(0, L" 　");
        check(app.note_value().empty(), "only whitespace clears note");
        render("device-note-clear", 772, 536);
        app.set_edit(0, wstring(33, L'字'));
        app.primary();
        check(!app.validation.empty() && app.modal == Modal::device_note, "note length");
        render("device-note-invalid", 772, 536);
        devices[1]["note"] = "另一台电脑修改";
        app.set_edit(0, L"");
        app.primary();
        check(app.validation.find(L"重新打开") != wstring::npos, "reject stale edit");
        app.cancel();
        app.command("note:pc3");
        check(app.edit(0).empty(), "do not carry a note across devices");
        app.primary();
        check(app.modal == Modal::none, "unchanged note needs no connection");
        devices[1]["note"] = "办公室电脑";
        devices[2]["online"] = true;
        render("remote", 1060, 664);
        check(has_action("export_log"), "log export on full main page");
        check(app.max_scroll == 0, "three rows should fit");
        viewer_layout();
        caption_window();
        host_caption();
        host_visibility();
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
        app.command("assist_view");
        render("assist-current", 772, 536);
        check(!has_action("assist_route_relay") && has_action("assist_route_auto"),
              "same server respects the administrator's relay policy");
        runtime.receive({{"op", "relay_policy"}, {"enabled", true}});
        app.command("assist_route_relay");
        render("assist-relay", 772, 536);
        check(has_action("assist_route_relay") && app.assist_ui.route == "relay" &&
                  runtime.profile.route == "auto",
              "per-call relay choice leaves saved preference intact");
        runtime.receive({{"op", "relay_policy"}, {"enabled", false}});
        render("assist-relay-disabled", 772, 536);
        check(!has_action("assist_route_relay"), "revoked relay disappears from keyboard navigation");
        app.command("assist_route_auto");
        app.command("assist_server");
        render("assist-cross-server", 772, 536);
        check(has_action("assist_route_relay") && app.visible[0],
              "another server has independent relay support");
        app.command("assist_route_relay");
        app.command("assist_server");
        check(app.assist_ui.route == "auto" && runtime.profile.route == "auto",
              "returning to a server without relay keeps account preferences intact");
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
        check(!clickable("share_downloads") && clickable("export_log") == 1,
              "log replaces download setting");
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
        dpi_renders("connection");
        check(!app.visible[0] && !app.advanced_routes, "advanced settings collapsed");
        check(clickable("route:direct") && clickable("route:auto") && !clickable("route:relay"),
              "server enables forced relay");
        app.command("route:relay");
        check(app.route_draft == "auto", "unavailable relay cannot be selected");
        app.command("route:direct");
        render("connection-direct", 772, 536);
        check(app.route_draft == "direct" && runtime.profile.route == "auto", "route is still a draft");
        app.command("route:auto");
        runtime.receive({{"op", "relay_policy"}, {"enabled", true}});
        render("connection-relay-auto", 772, 536);
        check(clickable("route:relay") && app.connection_mode() == L"智能直连 · 自动中转",
              "server allows relay");
        app.command("route:relay");
        render("connection-relay-forced", 772, 536);
        check(app.route_draft == "relay" && app.ice_policy == "auto" && !app.relay_note().second,
              "forced relay keeps the direct preference");
        runtime.receive({{"op", "relay_policy"}, {"enabled", false}});
        render("connection-relay-disabled", 772, 536);
        check(!clickable("route:relay") && app.relay_note().second, "a disabled forced route is explained");
        app.primary();
        check(app.modal == Modal::connection && !app.validation.empty() && runtime.profile.route == "auto",
              "a revoked relay choice cannot be saved");
        app.command("route:auto");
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

        struct Ole {
            HRESULT hr{OleInitialize(nullptr)};

            ~Ole() {
                if (SUCCEEDED(hr))
                    OleUninitialize();
            }
        } ole;

        INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES};
        InitCommonControlsEx(&controls);
        {
            Runtime diagnostics;
            diagnostics.notify = [](const nl::Json&) {};
            diagnostics.error("offline");
            for (int i = 0; i < 300; ++i)
                diagnostics.error("private-name\r\n192.0.2.1");
            diagnostics.error("timeout");
            const auto log = diagnostics.diagnostics_log();
            check(log.starts_with("\xef\xbb\xbfNestLink ") && log.find("timeout") != std::string::npos &&
                      log.find("offline") == std::string::npos &&
                      log.find("private-name") == std::string::npos &&
                      log.find("192.0.2.1") == std::string::npos &&
                      std::count(log.begin(), log.end(), '+') == 256,
                  "redacted and bounded diagnostic export");
        }
        if (argc == 2 && wstring_view(argv[1]) == L"--native-copy") {
            ComPtr<IOperationsProgressDialog> dialog;
            hr(CoCreateInstance(CLSID_ProgressDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog)),
               "create copy dialog");
            hr(dialog->StartProgressDialog(nullptr, OPPROGDLG_DONTDISPLAYDESTPATH), "start dialog");
            hr(dialog->SetOperation(SPACTION_COPYING), "shell copying");
            hr(dialog->SetMode(PDM_INDETERMINATE), "preparing");
            hr(dialog->SetMode(PDM_RUN), "progress mode");
            ComPtr<IShellItem> folder;
            const auto root = std::filesystem::current_path().wstring();
            hr(SHCreateItemFromParsingName(root.c_str(), nullptr, IID_PPV_ARGS(&folder)), "folder");
            hr(dialog->UpdateLocations(folder.Get(), nullptr, folder.Get()), "remote copy location");
            hr(dialog->UpdateProgress(1, 3, 1, 2, 0, 1), "native progress");
            PDOPSTATUS status{};
            hr(dialog->GetOperationStatus(&status), "status");
            hr(dialog->StopProgressDialog(), "stop dialog");
            check(status == PDOPS_RUNNING, "native dialog not running");
            std::cout << "PASS native Windows Shell copy progress on private desktop\n";
            return 0;
        }
        ScreenTest test;
        test.isolated = bool(desktop);
        if (argc == 2 && wstring_view(argv[1]) != L"--isolated") {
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

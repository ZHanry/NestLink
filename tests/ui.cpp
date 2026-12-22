#include "ui.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>

namespace nl::win {
struct ScreenTest {
    Window app;
    std::filesystem::path out;

    void viewer_input() {
        auto& v = app.viewer;
        std::vector<Json> sent;
        v.input = [&](Json input) { sent.push_back(std::move(input)); };
        v.content = {0, 48, 800, 648};
        v.header = 48;
        v.picture.width = 800;
        for (int i = 0; i < 4000; ++i)
            v.mouse(WM_MOUSEMOVE, 0, MAKELPARAM(i % 800, 647));
        check(sent.empty(), "queued mouse moves");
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
        v.input = {};
        v.close();
    }

    void render(const char* name, int w, int h) {
        auto window = app.window;
        bool popup = string_view(name) == "visitor";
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
        if (!out.empty()) {
            BITMAPFILEHEADER file{};
            file.bfType = 0x4d42;
            file.bfOffBits = sizeof(file) + sizeof(BITMAPINFOHEADER);
            file.bfSize = file.bfOffBits + w * h * 4;
            std::ofstream image(out / (string(name) + ".bmp"), std::ios::binary);
            image.write(reinterpret_cast<char*>(&file), sizeof(file));
            image.write(reinterpret_cast<char*>(&info.bmiHeader), sizeof(BITMAPINFOHEADER));
            image.write(static_cast<char*>(pixels), w * h * 4);
            check(image.good(), "preview");
        }
        SelectObject(dc, previous);
        DeleteObject(dib);
        DeleteDC(dc);
    }

    void run() {
        viewer_input();
        auto window = app.create(GetModuleHandleW(nullptr), true);
        check(window != nullptr, "window");
        if (!out.empty()) {
            ShowWindow(window, SW_SHOWNOACTIVATE);
            UpdateWindow(window);
        }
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
        runtime.profile.remember = true;
        app.set_modal(Modal::lock_setup);
        render("lock-setup", 772, 536);
        runtime.profile.remember = false;
        check(!runtime.profile.lock_access, "first login must not silently enable lock access");
        app.cancel();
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
        app.command("connection");
        app.cards = {{"w", "192.168.10.2", "wifi", "", L"WLAN", 24},
                     {"v", "198.18.0.1", "tun", "", L"TUN", 30}};
        check(app.modal == Modal::connection && app.ice_policy == "auto", "automatic route by default");
        app.command("ice:auto");
        render("connection", 772, 536);
        app.set_edit(0, L"stun:wrong.test");
        app.primary();
        check(!app.validation.empty() && app.modal == Modal::connection, "reject invalid STUN address");
        app.cancel();
        check(app.modal == Modal::settings && runtime.profile.ice_policy == "auto",
              "cancel routing changes");
        app.cancel();
        app.command("remote");
        runtime.call = CallState::viewing;
        app.command("quality");
        app.event({{"op", "quality"}});
        render("quality-native", 772, 536);
        app.command("details");
        render("quality-details", 772, 536);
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
                                  {"software", false},
                                  {"local", {"secret"}}},
                                 true, true, "direct", true);
        wstring stats;
        for (auto& [name, value] : rows)
            stats += name + value;
        check(stats.find(L"secret") == wstring::npos && stats.find(L"1000000") == wstring::npos &&
                  stats.find(L"214748") == wstring::npos && stats.find(L"46 ms") != wstring::npos &&
                  stats.find(L"控制端 1/2") != wstring::npos &&
                  stats.find(L"被控端 3/4") != wstring::npos && stats.find(L"1.4%") != wstring::npos &&
                  stats.find(L"WLAN") != wstring::npos && stats.find(L"host / srflx") != wstring::npos &&
                  stats.find(L"H.264") != wstring::npos && stats.find(L"公网 IPv6") != wstring::npos &&
                  stats.find(L"本地端口一致") != wstring::npos && stats.find(L"8/4") != wstring::npos &&
                  stats.find(L"120–6153 ms") != wstring::npos &&
                  stats.find(L"来自 STUN 服务地址的回复，已忽略") != wstring::npos &&
                  stats.find(L"获悉对端检查映射后仍向映射发送") != wstring::npos &&
                  stats.find(L"映射地址相同") != wstring::npos && stats.find(L"9/0/0") != wstring::npos &&
                  stats.find(L"65535") == wstring::npos,
              "whitelisted quality export");
        Json failed_path = {{"round", 3},
                            {"stun", "mapped"},
                            {"reason", "ice"},
                            {"paths", Json::array({{{"toMapped", 5}, {"datagrams", 0}}})}};
        auto no_udp = [&](Json peer) {
            auto result = quality_rows(failed_path, peer, false, false, "failed");
            return std::any_of(result.begin(), result.end(), [](const auto& row) {
                return row.second.find(L"均未收到对端 UDP") != wstring::npos;
            });
        };
        check(no_udp(failed_path), "both native peers saw no datagrams");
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

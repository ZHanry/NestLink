#include "ui.hpp"
#include <ctime>

namespace nl::win {
using namespace palette;

namespace {
const Json& list(const Json& state, const char* name) {
    static const Json empty = Json::array();
    if (!state.contains(name) || !state[name].is_array())
        return empty;
    return state[name];
}

void switch_track(Canvas& canvas, Box box, bool on, bool enabled = true) {
    canvas.rect(box, enabled ? (on ? purple : 0xa3a6bc) : 0xd6d7e4, 12);
    canvas.circle(box.x + (on ? 30 : 12), box.y + 12, 9, white);
}
} // namespace

void Window::draw_remote(Box b) {
    auto x = b.x, y = b.y, w = b.w;
    bool compact = height < 615 || !runtime.online();
    float h = compact ? 96.f : 128.f;
    canvas.gradient({x, y, w, h}, 0xf0ebff, 0xe8eafe, 15);
    canvas.stroke({x, y, w, h}, 0xdedaf9, 15);
    float mid_y = y + h / 2;
    canvas.rect({x + 23, mid_y - 30, 60, 60}, white, 16, 0.93f);
    canvas.icon(Icon::monitor, x + 37, mid_y - 16, 32, purple);
    canvas.circle(x + 80, mid_y + 24, 8, white);
    canvas.circle(x + 80, mid_y + 24, 5, runtime.online() ? 0x19ad80 : 0xe3a74c);
    canvas.text({x + 100, mid_y - 30, w - 337, 22}, L"这台电脑", 12.5f, purple, true);
    auto device_name = machine_name();
    string local_note;
    bool can_edit = false;
    for (const auto& d : list(runtime.state, "devices"))
        if (str(d, "id") == runtime.profile.id) {
            device_name = str(d, "name");
            local_note = str(d, "note");
            can_edit = runtime.online() && d.contains("note");
        }
    if (can_edit)
        button({x + 182, mid_y - 34, 52, 28}, "note:" + runtime.profile.id, L"备注");
    canvas.text({x + 100, mid_y - 5, w - 348, 34}, wide(local_note.empty() ? device_name : local_note),
                19, ink, true);
    if (!local_note.empty())
        canvas.text({x + 100, mid_y + 24, w - 348, 21}, wide(device_name), 12, mid);
    tip({x + 100, mid_y - 5, w - 348, 50},
        wide(local_note.empty() ? device_name : local_note + "\n" + device_name));
    float tx = x + w - 219;
    auto allow = runtime.profile.allow;
    canvas.rect({tx - 18, mid_y - 26, 1, 52}, 0xd2ceef);
    canvas.text({tx + 2, mid_y - 27, 150, 25}, L"允许远程控制本机", 13.5f, ink, true);
    const auto access = !allow                              ? L"已暂停接收连接"
                        : !runtime.online()                 ? L"等待重新上线"
                        : runtime.console_ready()           ? L"同账号可连接，含锁屏"
                        : runtime.lock_state() == "service" ? L"同账号可用，锁屏未就绪"
                                                            : L"同账号可直接操作";
    canvas.text({tx + 2, mid_y + 3, 156, 22}, access, 12, mid);
    Box toggle{b.right() - 65, mid_y - 12, 42, 24};
    switch_track(canvas, toggle, allow);
    add(toggle.inset(-5), "toggle");
    focus(toggle, "toggle", 12);
    Json devices = Json::array();
    int count = 0;
    for (const auto& row : list(runtime.state, "devices")) {
        if (str(row, "id") == runtime.profile.id)
            continue;
        devices.push_back(row);
        if (flag(row, "online") && runtime.online())
            count++;
    }
    std::stable_sort(devices.begin(), devices.end(),
                     [](const Json& a, const Json& b) { return flag(a, "online") && !flag(b, "online"); });
    y += h + (compact ? 16 : 24);
    canvas.text({x, y, 112, 30}, L"我的其他设备", 16, ink, true);
    auto stats = (runtime.online() ? std::to_wstring(count) + L" 台在线" : L"在线状态未知") + L"  /  共 " +
                 std::to_wstring(devices.size()) + L" 台";
    canvas.text({x + 116, y, w - 248, 30}, stats, 13, muted);
    button({b.right() - 124, y, 124, 30}, "export_log", L"导出脱敏日志", Style::quiet);
    y += compact ? 36 : 42;
    Box body{x, y, w, b.bottom() - y};
    if (devices.empty()) {
        max_scroll = scroll = 0;
        empty(body, Icon::monitor, L"还没有其他设备",
              L"在另一台电脑上安装 NestLink，登录同一个账号即可在这里看到它。");
        return;
    }
    float step = compact ? 84.f : 88.f;
    start_list(body, static_cast<float>(devices.size()) * step - (step - 80));
    y += 1 - scroll;
    for (const auto& row : devices) {
        auto id = str(row, "id");
        bool online = runtime.online() && flag(row, "online");
        auto lock = str(row, "lockState");
        bool locked = flag(row, "locked"), unlock = str(row, "desktop") == "locked" && lock == "ready";
        bool enabled = online && flag(row, "allow") && !flag(row, "busy") && (!locked || unlock) &&
                       runtime.call == CallState::idle;
        wstring label = !runtime.online()                   ? L"状态未知"
                        : !online                           ? L"离线"
                        : !flag(row, "allow")               ? L"已暂停远控"
                        : flag(row, "busy")                 ? L"正在使用"
                        : str(row, "desktop") == "offline"  ? L"等待用户登录"
                        : str(row, "desktop") == "secure"   ? L"等待本机确认"
                        : str(row, "desktop") == "display"  ? L"正在恢复显示"
                        : locked && unlock                  ? (w < 580 ? L"已锁屏 · 可登录" : L"已锁屏 · 可登录 Windows")
                        : locked && lock == "service"       ? L"锁屏服务准备中"
                        : locked && lock == "authorization" ? L"当前会话未授权"
                        : locked && lock == "system"        ? L"等待本机确认"
                        : locked                            ? L"已锁屏，等待本机解锁"
                                                            : L"在线";
        const bool active = id == runtime.peer_id && !runtime.hosting() &&
                            (runtime.call == CallState::viewing || runtime.call == CallState::recovering);
        if (active)
            label = runtime.files_only ? L"文件传输 · " + runtime.route_label()
                    : runtime.connected() ? L"远控中 · " + runtime.route_label()
                                       : runtime.route_label();
        const Color state = active    ? (runtime.connected() ? green : amber)
                            : !online ? muted
                            : !flag(row, "allow") || flag(row, "busy") || (locked && !unlock) ? amber
                                                                                              : green;
        const auto name = wide(str(row, "name")), note = wide(str(row, "note"));
        const bool editable = runtime.online() && row.contains("note");
        const bool only = active && runtime.files_only, narrow = w < 620;
        const float right = b.right(), text_x = x + 64, files_w = narrow ? 60.f : 84.f;
        const float text_w = right - files_w - (editable ? 204.f : 146.f) - text_x;
        card({x, y, w, 76}, 12);
        canvas.rect({x + 14, y + 19, 38, 38}, online ? 0xf0edff : backdrop, 10);
        canvas.icon(Icon::monitor, x + 23, y + 28, 20, online ? purple : muted);
        canvas.text({text_x, y + 13, text_w, 24}, note.empty() ? name : note, 15, ink, true);
        const float status_w = std::min(label_width(label, 12.5f) + 6, text_w - 14);
        canvas.circle(text_x + 4, y + 51, 3.5f, state);
        canvas.text({text_x + 14, y + 40, status_w, 23}, label, 12.5f, state);
        const float rest = text_w - status_w - 22;
        if (!note.empty() && rest >= 48)
            canvas.text({text_x + status_w + 22, y + 40, rest, 23}, name, 12.5f, muted);
        tip({text_x, y + 10, text_w, 56},
            (note.empty() ? name : note + L"\n原名：" + name) + L"\n" + label);
        if (active)
            canvas.stroke({x, y, w, 76}, 0xbdb1f8, 12);
        if (editable)
            button({right - files_w - 196, y + 20, 50, 36}, "note:" + id, L"备注");
        const Box main{right - 130, y + 20, 76, 36};
        button(only ? main : Box{right - 138 - files_w, y + 20, files_w, 36}, "files:" + id,
               only     ? L"返回文件"
               : narrow ? L"文件"
                        : L"文件传输",
               only ? Style::primary : Style::quiet, {},
               active ? !runtime.file_ticket().empty() : enabled && !locked);
        if (active) {
            if (!only)
                button(main, "return_viewer", L"返回画面", Style::primary);
            action_icon({right - 46, y + 21, 34, 34}, "end_session:" + id, Icon::close, red);
        } else {
            button(main, "ask:" + id, L"连接", Style::primary, {}, enabled);
            if (runtime.online())
                action_icon({right - 46, y + 21, 34, 34}, "forget:" + id, Icon::trash, muted);
        }
        y += step;
    }
    end_list(body);
}

static wstring share_status(const string& health, int status = 0) {
    if (health == "checking")
        return L"正在检查…";
    if (health == "http")
        return (status >= 200 && status < 400 ? L"公网可达 · HTTP " : L"网站响应 · HTTP ") +
               std::to_wstring(status);
    if (health == "connected")
        return L"内网 TCP 可连接";
    if (health == "refused")
        return L"端口未监听，自动重试";
    if (health == "local_timeout")
        return L"内网连接超时";
    if (health == "unreachable")
        return L"请检查内网服务或防火墙";
    if (health == "udp")
        return L"需用 UDP 应用确认应答";
    if (health == "gateway")
        return L"请检查公网入口和网关";
    if (health == "certificate")
        return L"请检查 HTTPS 证书";
    if (health == "dns")
        return L"请检查公网域名解析";
    if (health == "timeout")
        return L"公网请求超时";
    return L"尚未检查";
}

// The local probe and an observed arrival are separate facts. Neither verifies the service end to end.
static std::pair<wstring, wstring> tcp_status(const Json& route) {
    auto health = str(route, "health"), ingress = str(route, "ingress");
    wstring local = health == "checking"                    ? L"正在检查内网"
                    : health == "connected"                 ? L"内网可连接"
                    : health == "refused"                   ? L"内网端口未监听"
                    : health == "local_timeout"             ? L"内网连接超时"
                    : health.empty() || health == "timeout" ? L"内网检查无响应"
                                                            : L"内网不可达";
    auto port = std::to_wstring(number(route, "outside"));
    if (ingress == "waiting")
        return {local + L" · 等待外部连接", L"15 秒内用其他网络连接 " + port};
    if (ingress == "seen")
        return {local + L" · 有外部连接", L"仅确认入站，服务请自行验证"};
    if (ingress == "rejected")
        return {local + L" · 来源均被拒", L"请核对允许的来源 IP"};
    return {local + L" · 无外部连接", L"检查 " + port + L" 端口防火墙和云安全组"};
}

void Window::draw_tunnels(Box b) {
    auto& routes = list(runtime.state, "tunnels");
    if (routes.empty()) {
        max_scroll = scroll = 0;
        empty(b, Icon::globe, L"分享内网服务", L"选择“新建隧道”，填写内网服务地址和公网入口。");
        return;
    }
    auto x = b.x, y = b.y, w = b.w;
    canvas.rect({x, y, w, 46}, 0xedeafa, 10);
    canvas.icon(Icon::shield, x + 15, y + 13, 19, purple);
    canvas.text({x + 46, y, w - 60, 46}, L"网站通过 HTTPS 公开访问。请使用应用自身的登录保护。", 13,
                purple_dark);
    y += 62;
    Box body{x, y, w, b.bottom() - y};
    start_list(body, float(routes.size()) * 157);
    y += 1 - scroll;
    for (const auto& route : routes) {
        auto id = str(route, "id"), device = str(route, "device"), protocol = str(route, "protocol");
        bool active = runtime.online() && flag(route, "active"), paused = flag(route, "paused");
        bool local = device == runtime.profile.id, web = website(protocol),
             restricted = flag(route, "restricted");
        bool online = local;
        wstring owner = local ? L"本机" : L"其他设备";
        if (!local)
            for (auto& d : list(runtime.state, "devices"))
                if (str(d, "id") == device) {
                    owner = wide(str(d, "name"));
                    online = flag(d, "online");
                }
        auto url = public_address(route, str(runtime.state, "domain"));
        auto target = runtime.profile.target(id);
        auto endpoint =
            target.empty()
                ? L"端口 " + std::to_wstring(number(route, "port"))
                : wide(Target{str(target, "host"), number(target, "port"), flag(target, "originTls")}
                           .display());
        if (web && !target.empty() && !flag(target, "originTls"))
            endpoint.insert(0, L"http://");
        auto type = web ? L"HTTPS" : protocol == "tcp" ? L"TCP" : L"UDP";
        auto scope = restricted ? L"指定 IP" : L"完全公开";
        auto r = b.right();
        card({x, y, w, 143}, 13);
        canvas.rect({x + 18, y + 19, 43, 43}, lavender, 13);
        canvas.icon(Icon::globe, x + 28, y + 29, 23, purple);
        canvas.text({x + 75, y + 12, w - 244, 30}, wide(web ? url.substr(8) : url), 15, ink, true);
        canvas.text({x + 75, y + 44, w - 98, 24},
                    owner + L"   ·   " + type + L" → " + endpoint + L"   ·   " + scope, 13,
                    restricted ? muted : amber);
        chip(r - 155, y + 16, 87,
             !runtime.online() ? L"状态未知"
             : paused          ? L"已暂停"
             : active          ? L"转发中"
             : online          ? L"等待服务"
                               : L"设备离线",
             active ? green : muted, active ? mint : backdrop);
        if (runtime.online())
            action_icon({r - 52, y + 14, 32, 32}, "stop_route:" + id, Icon::trash, red);
        canvas.rect({x + 18, y + 79, w - 36, 1}, palette::line);
        float at = x + 18;
        auto control = [&](string key, wstring_view text, float size, Style style = Style::normal,
                           bool enabled = true) {
            button({at, y + 94, size, 34}, key + ":" + id, text, style, {}, enabled);
            at += size + 8;
        };
        auto ingress = active ? str(route, "ingress") : "";
        control("copy_url", L"复制地址", 83, Style::quiet);
        if (runtime.online()) {
            control("pause_route", paused ? L"恢复" : L"暂停", 58);
            if (local)
                control("edit_route", L"编辑", 58);
            if (active)
                control("check_route", L"检查", 58, Style::normal,
                        ingress != "waiting" && str(route, "health") != "checking");
        }
        auto text = !runtime.online()         ? L"重连后刷新"
                    : active                  ? share_status(str(route, "health"), number(route, "status"))
                    : paused                  ? L"恢复后沿用原地址"
                    : local && target.empty() ? L"请编辑并确认目标"
                    : !online                 ? L"等待设备上线"
                    : runtime.route_health(id).empty() ? L"服务就绪后自动转发"
                                                       : share_status(runtime.route_health(id));
        if (ingress.empty())
            canvas.text({at, y + 94, r - 16 - at, 34}, text, 12.5f, mid, false, Align::right);
        else {
            // Two short lines fit beside the buttons, where one sentence would not.
            auto [fact, hint] = tcp_status(route);
            canvas.text({at, y + 92, r - 16 - at, 19}, fact, 12.5f, mid, false, Align::right);
            canvas.text({at, y + 111, r - 16 - at, 19}, hint, 12.5f,
                        ingress == "rejected" || ingress == "none" ? amber : mid, false, Align::right);
        }
        y += 157;
    }
    end_list(body);
}

void Window::draw_history(float x, float y, float w) {
    int count = static_cast<int>(history.size());
    if (history_offset >= count)
        canvas.text({x + 20, y + 140, w - 40, 60}, L"暂时没有更多记录", 14, muted, false, Align::center);
    for (int i = history_offset; i < std::min(count, history_offset + 4); ++i) {
        auto& entry = history[i];
        float top = y + 72 + (i - history_offset) * 74.f;
        auto reason = str(entry, "reason");
        auto status = reason == "pending"           ? L"等待确认"
                      : reason == "connected"       ? L"连接中"
                      : reason == "denied"          ? L"已拒绝"
                      : reason == "timeout"         ? L"已超时"
                      : reason == "revoked"         ? L"已撤销"
                      : reason == "disabled"        ? L"已暂停"
                      : reason == "restart"         ? L"服务重启"
                      : reason == "disconnect"      ? L"已断开"
                      : reason == "hevc_encoder"    ? L"H.265 编码不可用"
                      : reason == "hevc_decoder"    ? L"H.265 解码不可用"
                      : entry["accepted"].is_null() ? L"未接通"
                                                    : L"已结束";
        auto who = wide(str(entry, "viewer_user")) + L" · " + wide(str(entry, "viewer_name"));
        auto target = wide(str(entry, "host_name"));
        canvas.text({x + 30, top, w - 142, 26}, who + L"  →  " + target, 14, ink, true);
        canvas.text({x + w - 112, top, 82, 26}, status, 12.5f, muted, false, Align::right);
        std::time_t t = number(entry, "requested", 0);
        std::tm time{};
        localtime_s(&time, &t);
        wchar_t stamp[64]{};
        std::wcsftime(stamp, 64, L"%Y-%m-%d %H:%M:%S", &time);
        auto type = number(entry, "temporary", 0) ? L"临时协助"
                    : number(entry, "web", 0)     ? L"网页"
                                                  : L"Windows";
        auto mode = number(entry, "files_only", 0) ? L"  ·  文件传输"
                    : entry["accepted"].is_null()  ? L""
                    : number(entry, "control")     ? L"  ·  可操作"
                                                   : L"  ·  仅查看";
        auto detail = wstring(stamp) + L"  ·  " + type + mode;
        auto start = number(entry, "accepted"), finish = number(entry, "ended");
        if (start > 0 && finish >= start) {
            auto seconds = finish - start;
            detail += L"  ·  ";
            if (seconds >= 60)
                detail += std::to_wstring(seconds / 60) + L" 分 ";
            detail += std::to_wstring(seconds % 60) + L" 秒";
        }
        canvas.text({x + 30, top + 27, w - 60, 24}, detail, 12, mid);
        canvas.rect({x + 30, top + 61, w - 60, 1}, palette::line);
    }
    button({x + 30, y + 379, 101, 36}, "history_prev", L"上一页", Style::normal, {}, history_offset > 0);
    canvas.text({x + 139, y + 379, w - 278, 36}, L"第 " + std::to_wstring(history_offset / 4 + 1) + L" 页",
                13, mid, false, Align::center);
    button({x + w - 131, y + 379, 101, 36}, "history_next", L"下一页", Style::normal, {},
           history_offset + 4 < count || history_more);
}

void Window::draw_connection(float x, float y, float w) {
    const bool smart = ice_policy == "auto", system = ice_policy == "system";
    const bool pinned = !smart && !system;
    const bool available = can_enhance();
    const bool active = available && paired_connection;
    const float left = x + 30, span = w - 60;
    // Keep all three route choices visible. Extra probes are an independent
    // preference and never cause a pinned adapter or the system to be replaced.
    const auto slot = [&](int index, float top) { return Box{left + index * 154.f, y + top, 142, 46}; };
    // 指定网卡 opens a menu, so this row stays three separate tab stops.
    choice(slot(0, 73), "ice:auto", L"智能直连（推荐）", smart);
    choice(slot(1, 73), "ice:system", L"跟随系统路由", system);
    choice(slot(2, 73), "interface", L"指定网卡…", pinned, !cards.empty());
    if (pinned) {
        auto selected = std::find_if(cards.begin(), cards.end(),
                                     [&](const Interface& c) { return c.id == ice_policy; });
        const bool missing = selected == cards.end();
        canvas.text({left, y + 130, span, 22},
                    missing ? L"所选网卡已离线，请选择其他网卡。" : L"仅使用 " + selected->name, 13,
                    missing ? amber : ink, true);
        canvas.text({left, y + 152, span, 22}, L"不会自动切换网卡。直连可能绕过代理，对端可见本机地址。",
                    12.5f, mid);
    } else {
        auto note = system ? L"按 Windows 的路由和 VPN 设置连接，不额外绑定物理网卡，也不启用增强探测。"
                    : active
                        ? L"优先使用近期连通的线路。直连可能绕过代理，对端和探测服务可见本机 IP。"
                        : L"自动选择有线或 WLAN，仅尝试常规直连。可能绕过代理，对端和探测服务可见本机 IP。";
        canvas.text({left, y + 129, span, 47}, note, 13, mid, false, Align::left, true);
    }
    // Expanding the advanced section takes this slot, so the dialog still fits
    // a 536 px client area. The current choice stays in the summary below.
    if (!advanced_routes) {
        canvas.rect({left, y + 181, span, 1}, palette::line);
        canvas.text({left, y + 188, 140, 22}, L"服务器中转", 13.5f, ink, true);
        canvas.text({left + 140, y + 188, span - 140, 22},
                    L"本机发起的远控、文件传输与组网", 12.5f,
                    muted, false, Align::right);
        choices(
            {{slot(0, 214), "route:auto", L"自动（推荐）", route_draft == "auto"},
             {slot(1, 214), "route:direct", L"仅直连", route_draft == "direct"},
             {slot(2, 214), "route:relay", L"始终中转", route_draft == "relay", runtime.relay_allowed()}});
        const auto note = relay_note();
        canvas.text({left, y + 268, span, 40}, note.first, 13, note.second ? amber : mid, false,
                    Align::left, true);
    }
    Box more{left, y + 181 + (advanced_routes ? 0.f : relay_block), span, 34};
    if (hover == "advanced_routes")
        canvas.rect(more, backdrop, 7);
    canvas.text({left + 1, more.y, 120, more.h}, L"高级设置", 13.5f, ink, true);
    wstring extra =
        available ? active ? L"增强探测已开启" : L"增强探测已关闭" : L"当前线路不使用增强探测";
    if (advanced_routes)
        extra = (route_draft == "direct"    ? L"仅直连 · "
                 : route_draft == "auto" ? L"自动中转 · "
                                        : L"始终中转 · ") +
                extra;
    canvas.text({left + 123, more.y, span - 150, more.h}, extra, 12.5f, muted, false, Align::right);
    const float cx = more.right() - 10, cy = more.y + 17, d = advanced_routes ? -2.f : 2.f;
    canvas.poly({{cx - 5, cy - d}, {cx, cy + d}, {cx + 5, cy - d}}, mid, 1.7f);
    add(more, "advanced_routes");
    focus(more, "advanced_routes");
    if (!advanced_routes)
        return;
    Box panel{left, y + 223, span, 94};
    canvas.rect(panel, backdrop, 10);
    canvas.text({left + 14, panel.y + 8, 290, 26}, L"允许增强直连探测", 13.5f, ink, true);
    Box toggle{panel.right() - 56, panel.y + 10, 42, 24};
    switch_track(canvas, toggle, active, available);
    if (available) {
        add({left + 10, panel.y + 5, span - 20, 33}, "paired_udp");
        focus(toggle, "paired_udp", 12);
    }
    canvas.text({left + 14, panel.y + 36, span - 28, 52},
                L"使用 Stuntman STUN 复核映射，必要时用 Cloudflare DNS 解析。"
                L"服务可见公网 IP，不接收画面或文件。仅验证同一出口的一个推算端口。",
                12.5f, mid, false, Align::left, true);
    field(0, {left, y + 354, span, 38}, L"自定义 STUN 服务器（选填）", L"留空使用服务端设置");
    const bool changes_live = runtime.call != CallState::idle || runtime.network;
    const auto hint = runtime.fake_stun() && !restore_routes
                          ? L"当前地址疑似 Fake-IP，可填写可信服务器的真实 IPv4 和端口。"
                      : restore_routes ? L"保存后清除近期线路记录，保留访问授权和中转选择。"
                      : changes_live   ? L"开启探测从下次连接生效。更改网卡或服务器会重新协商。"
                                       : L"例如 stun.example.com:3478，仅在这台电脑上生效。";
    canvas.text({left, y + 394, span, 22}, hint, 12,
                runtime.fake_stun() && !restore_routes ? amber : muted);
}

wstring Window::connection_mode() const {
    const auto& profile = runtime.profile;
    if (profile.route == "relay")
        return runtime.relay_allowed() ? L"始终中转" : L"中转不可用";
    const wstring direct = profile.ice_policy == "system" ? L"系统路由"
                         : profile.ice_policy == "auto"   ? L"智能直连"
                                                          : L"指定网卡";
    return direct + (profile.route == "auto" && runtime.relay_allowed() ? L" · 自动中转" : L" · 仅直连");
}

std::pair<wstring, bool> Window::relay_note() const {
    if (!runtime.relay_allowed()) {
        if (route_draft == "relay")
            return {L"管理员已关闭中转，请改用自动或仅直连。", true};
        return {L"当前仅可直连。管理员在网页控制台开启中转后，所有用户都能使用。", false};
    }
    if (route_draft == "direct")
        return {L"只使用直连。若网络不通，连接会失败。被控时由控制端选择。", false};
    if (route_draft == "relay")
        return {L"跳过直连，按系统路由经服务器转发。内容端到端加密，延迟可能更高。", false};
    return {ice_policy == "auto" || ice_policy == "system"
                ? L"优先直连，连不上时自动通过服务器中转。内容端到端加密。"
                : L"直连使用所选网卡，连不上时按系统路由中转。内容端到端加密。", false};
}

void Window::draw_modal() {
    auto mh = modal == Modal::services     ? 486.f
              : modal == Modal::diagnose   ? 390.f
              : modal == Modal::assist     ? AssistLayout::card_h
              : modal == Modal::history    ? 442.f
              : modal == Modal::publish    ? 462.f
              : modal == Modal::create || modal == Modal::device_note ? 300.f
              : modal == Modal::quality    ? (show_diagnostics ? 516.f : 358.f)
              : modal == Modal::connection ? (advanced_routes ? 510.f : 312.f + relay_block)
              : modal == Modal::settings   ? 488.f
                                           : 254.f;
    float w = modal == Modal::assist ? AssistLayout::card_w
              : modal == Modal::quality ? 546.f
              : modal == Modal::publish || modal == Modal::services || modal == Modal::diagnose ||
                      modal == Modal::connection
                  ? 510.f
                  : 434.f,
          x = (width - w) / 2, y = (height - mh) / 2;
    canvas.rect({x - 4, y + 5, w + 8, mh + 5}, 0x111128, 20, 0.07f);
    canvas.rect({x, y, w, mh}, white, 17);
    bool critical = modal == Modal::decline || modal == Modal::remove_device ||
                    modal == Modal::remove_route || modal == Modal::remove_network ||
                    modal == Modal::logout;
    bool busy =
        (runtime.publishing && modal == Modal::publish) || (runtime.joining && modal == Modal::create);
    if (!busy)
        action_icon({x + w - 48, y + 15, 32, 32}, "dismiss", Icon::close);
    wstring title, body, accept = L"确认";
    Box controls{x + 30, y + mh - 68, w - 60, 40};
    switch (modal) {
        case Modal::quality: {
            title = L"连接质量";
            button({x + w - 208, y + 23, 134, 30}, "details", show_diagnostics ? L"收起诊断" : L"详细诊断",
                   Style::quiet);
            if (runtime.can_switch_path())
                button({x + w - 342, y + 23, 126, 30}, "switch_path",
                       runtime.relayed() ? L"尝试直连" : L"改走中转", Style::quiet);
            auto rows = runtime.quality();
            if (!show_diagnostics) {
                rows[0].first = L"网络延迟";
                rows[1].first = L"画面往返";
                rows[2].first = L"画面更新";
                rows[6].first = L"连接状态";
                rows[6].second = runtime.relayed()  ? L"已连接 · 服务器中转"
                                 : runtime.direct() ? L"已连接 · 点对点直连"
                                                    : runtime.route_label();
            }
            canvas.rect({x + 30, y + 68, w - 60, 108}, backdrop, 10);
            for (size_t i = 0; i < rows.size() && (show_diagnostics || i < 10); ++i) {
                const auto& [name, value] = rows[i];
                if (i < 6) {
                    float left = x + 30 + (i % 3) * 162.f, top = y + 73 + (i / 3) * 50.f;
                    canvas.text({left, top, 162, 20}, name, 12, mid, false, Align::center);
                    canvas.text({left, top + 20, 162, 25}, value, 16, ink, true, Align::center);
                } else {
                    float top = y + 181 + (i - 6) * (show_diagnostics ? 16.5f : 24.f) + 8.f * (i >= 10);
                    if (i == 10)
                        canvas.rect({x + 30, top - 5, w - 60, 1}, palette::line);
                    canvas.text({x + 32, top, 136, 22}, name, 13, mid);
                    canvas.text({x + 166, top, w - 198, 22}, value, 13, i == 6 ? purple_dark : ink, i == 6,
                                Align::right);
                }
            }
            if (runtime.can_retry_direct())
                button({x + 30, controls.y, 132, 40}, "retry_direct", L"重新连接", Style::primary,
                       Icon::refresh, Clock::now() >= retry_after);
            button({controls.right() - 166, controls.y, 166, 40}, "copy_quality", L"复制脱敏诊断",
                   Style::normal, Icon::copy);
            break;
        }
        case Modal::publish: {
            title = selection.empty() ? L"新建隧道" : L"编辑隧道";
            bool web = website(share_protocol);
            float left = x + 30;
            auto protocol_button = [&](string name, wstring_view caption) {
                button({left, y + 72, 142, 36}, "protocol:" + name, caption,
                       share_protocol == name ? Style::quiet : Style::normal, {}, !busy);
                left += 154;
            };
            protocol_button("https", L"HTTPS");
            protocol_button("tcp", L"TCP");
            protocol_button("udp", L"UDP");
            field(0, {x + 30, y + 150, 245, 40}, L"本机端口或内网地址", L"3000 或 192.168.1.25:3000");
            field(1, {x + 289, y + 150, 191, 40}, web ? L"网址前缀" : L"公网端口",
                  web ? L"小写字母、数字、短横线" : L"30000 – 30099");
            auto domain = wide(str(runtime.state, "domain"));
            auto preview = web ? L"https://" + (edit(1).empty() ? L"demo" : edit(1)) + L".tunnel." + domain
                               : domain + L":" + (edit(1).empty() ? L"30000" : edit(1));
            canvas.text({x + 30, y + 195, w - 60, 28}, preview, 12.5f, purple);
            if (web) {
                canvas.text({x + 30, y + 230, w - 60, 24}, L"公网 HTTPS · 自动申请证书", 14, ink, true);
                canvas.text({x + 30, y + 261, w - 60, 52},
                            L"填写端口即可发布普通 HTTP 网站。内网服务也使用 HTTPS 时，请填写完整的 "
                            L"https:// 地址。",
                            13, mid, false, Align::left, true);
                canvas.text(
                    {x + 30, y + 320, w - 60, 44},
                    L"任何人都能通过此网址访问。请确认服务有自己的登录保护，设备重新上线后将继续开放。", 13,
                    amber, false, Align::left, true);
            } else {
                canvas.text({x + 30, y + 232, w - 60, 24}, L"访问范围", 13, ink, true);
                button({x + 30, y + 261, 220, 36}, "visibility:source", L"指定来源 IP",
                       !share_public ? Style::quiet : Style::normal, {}, !busy);
                button({x + 260, y + 261, 220, 36}, "visibility:public", L"完全公开",
                       share_public ? Style::danger : Style::normal, {}, !busy);
                if (share_public)
                    canvas.text(
                        {x + 30, y + 307, w - 60, 57},
                        L"任何人都能访问此入口。请启用服务自身的身份验证。设备重新上线后将继续开放。", 13,
                        amber, false, Align::left, true);
                else
                    field(2, {x + 30, y + 333, w - 60, 35}, L"允许访问的来源 IPv4",
                          L"输入访客在服务器上显示的来源地址");
            }
            accept = busy                ? L"正在保存…"
                     : web               ? (selection.empty() ? L"创建并公开" : L"保存并公开")
                     : selection.empty() ? L"创建隧道"
                                         : L"保存修改";
            break;
        }
        case Modal::services:
            title = L"成员与服务授权";
            draw_services(x, y, w);
            break;
        case Modal::diagnose:
            title = L"检查设备互通";
            draw_diagnostics(x, y, w);
            break;
        case Modal::decline:
            title = L"退出受邀网络";
            body = L"此账号的所有设备都将退出该网络，服务授权和地址也会清除。再次加入需要对方重新邀请。";
            accept = L"退出网络";
            break;
        case Modal::device_note: {
            title = L"设备备注";
            const auto* row = selected_device();
            const auto original = row ? L"设备原名 · " + wide(str(*row, "name")) : wstring(L"设备已移除");
            canvas.text({x + 30, y + 62, w - 60, 24}, original, 13, mid);
            tip({x + 30, y + 62, w - 60, 24}, original);
            field(0, {x + 30, y + 125, w - 60, 42}, L"备注", L"例如  书房电脑");
            const auto typed = note_value();
            const auto count = std::count_if(typed.begin(), typed.end(),
                                             [](wchar_t c) { return c < 0xdc00 || c > 0xdfff; });
            canvas.text({x + 130, y + 99, w - 160, 21}, std::to_wstring(count) + L" / 32", 12.5f,
                        count > 32 ? red : muted, count > 32, Align::right);
            canvas.text({x + 30, y + 175, w - 60, 22}, L"同账号的设备都会看到。留空保存可清除备注。", 12.5f,
                        mid);
            accept = typed.empty() && !note_before.empty() ? L"清除备注" : L"保存";
            break;
        }
        case Modal::create:
            title = L"创建网络";
            canvas.text({x + 30, y + 62, w - 60, 24}, L"默认仅同账号互访。加入后可以按服务邀请其他账号。",
                        13, muted);
            field(0, {x + 30, y + 134, w - 60, 42}, L"网络名称", L"例如  家里的电脑");
            accept = busy ? L"正在创建…" : L"创建并加入";
            break;
        case Modal::settings: {
            title = runtime.administrator ? L"账号设置 · 管理员模式" : L"账号设置";
            auto user = wide(runtime.profile.user);
            canvas.text({x + 30, y + 70, w - 60, 25}, user, 16, ink, true);
            canvas.text({x + 30, y + 99, w - 60, 24}, wide(runtime.profile.address), 13, muted);
            button({x + 30, y + 126, w - 60, 40}, "console", L"打开网页控制台", Style::quiet, Icon::globe);
            auto row = [&](float offset, const string& key, Icon icon, wstring_view label) {
                Box area{x + 30, y + offset, w - 60, 44};
                const bool over = hover == key || pressed == key;
                if (over)
                    canvas.rect(area, backdrop, 8);
                canvas.icon(icon, area.x + 8, area.y + 13, 18, over ? purple : mid);
                canvas.text({area.x + 36, area.y, 174, area.h}, label, 13.5f, ink, true);
                add(area, key);
                focus(area, key);
                return area;
            };
            auto startup = !testing && starts_at_login();
            const auto boot = row(176, "startup", Icon::power, L"随 Windows 登录启动");
            switch_track(canvas, {boot.right() - 8 - 42, boot.y + 10, 42, 24}, startup);
            const auto mode = connection_mode();
            const auto link = row(222, "connection", Icon::network, L"连接设置");
            canvas.text({link.x + 140, link.y, link.w - 170, link.h}, mode, 13, purple, true, Align::right);
            canvas.icon(Icon::chevron, link.right() - 22, link.y + 14, 16, purple);
            const auto share = row(268, "share_clipboard", Icon::copy, L"共享剪贴板");
            switch_track(canvas, {share.right() - 50, share.y + 10, 42, 24}, runtime.profile.share_clipboard);
            const auto logs = row(314, "export_log", Icon::box, L"导出脱敏日志");
            canvas.text({logs.x + 145, logs.y, logs.w - 175, logs.h}, L"本次运行", 13, purple, true,
                        Align::right);
            canvas.icon(Icon::chevron, logs.right() - 22, logs.y + 14, 16, purple);
            canvas.text({x + 30, y + 356, w - 60, 43},
                        L"同账号已授权的 Windows "
                        L"设备可直接访问本地磁盘。\n临时协助可用密码或由你确认。退出后不再自动登录。",
                        12.5f, muted, false, Align::left, true);
            canvas.rect({x + 30, y + 401, w - 60, 1}, palette::line);
            canvas.text({x + 30, y + 418, 252, 40}, build_label(), 12.5f, muted);
            button({x + w - 148, y + 420, 118, 38}, "logout", L"退出登录", Style::normal, Icon::logout);
            break;
        }
        case Modal::connection:
            title = L"连接设置";
            draw_connection(x, y, w);
            if (advanced_routes)
                button({x + 30, controls.y, 112, 40}, "restore_routes", L"重置直连", Style::normal);
            accept = L"保存设置";
            break;
        case Modal::remove_device:
            title = L"移除设备";
            body = L"这台设备将退出登录，远控授权、分享配置和虚拟地址也会移除。再次使用时需要重新授权。";
            accept = L"移除设备";
            break;
        case Modal::remove_route:
            title = L"停止并删除隧道";
            body = L"公网链接会立即停止转发。再次发布服务需要重新创建隧道。";
            accept = L"删除隧道";
            break;
        case Modal::remove_network:
            title = L"删除网络";
            body = L"所有成员都会断开，已分配的虚拟 IP 也会释放。";
            accept = L"删除网络";
            break;
        case Modal::logout:
            title = L"退出登录";
            body = L"远控和组网将断开，登录令牌将被清除。本机分享暂时离线，重新登录后可恢复。";
            accept = L"退出登录";
            break;
        case Modal::history:
            title = L"远控访问记录";
            draw_history(x, y, w);
            break;
        case Modal::assist:
            title = L"临时协助";
            draw_assist(x, y);
            break;
        case Modal::waiting:
            if (assist_ui.pending) {
                title = assist_ui.secret ? L"正在验证控制密码" : L"正在等待对方确认";
                draw_assist_waiting(x, y, w);
                break;
            }
            title = runtime.files_only  ? L"正在连接文件传输"
                    : runtime.temporary ? L"正在等待对方确认"
                                        : L"正在连接";
            body = runtime.temporary ? L"请与对方核对安全码。\n\n" + wide(runtime.fingerprint())
                                     : L"正在与 " + wide(runtime.peer) + L" 建立安全连接…";
            break;
        case Modal::none:
            return;
    }
    canvas.text({x + 30, y + 20, w - 100, 39}, title, 21, ink, true);
    if (!body.empty())
        canvas.text({x + 30, y + 65, w - 60, mh - 154}, body, 14, mid, false, Align::left, true);
    if (modal == Modal::services || modal == Modal::diagnose || modal == Modal::quality || modal == Modal::assist)
        return;
    if (!validation.empty())
        canvas.text({x + 30, controls.y - 25, w - 60, 23}, validation, 12.5f, red);
    if (modal == Modal::settings || modal == Modal::history)
        return;
    if (modal == Modal::waiting) {
        button({controls.right() - 108, controls.y, 108, 40}, "cancel", L"取消请求");
        return;
    }
    button({controls.right() - 228, controls.y, 94, 40}, "cancel", L"取消", Style::normal, {}, !busy);
    button({controls.right() - 122, controls.y, 122, 40}, "confirm", accept,
           critical ? Style::danger : Style::primary, {}, !busy);
}
} // namespace nl::win

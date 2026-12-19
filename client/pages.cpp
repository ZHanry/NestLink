#include "ui.hpp"

namespace nl::win {
using namespace palette;

namespace {
const Json& list(const Json& state, const char* name) {
    static const Json empty = Json::array();
    if (!state.contains(name) || !state[name].is_array())
        return empty;
    return state[name];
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
    for (const auto& d : list(runtime.state, "devices"))
        if (str(d, "id") == runtime.profile.id)
            device_name = str(d, "name");
    canvas.text({x + 100, mid_y - 4, w - 327, 36}, wide(device_name), 19, ink, true);
    float tx = x + w - 219;
    auto allow = runtime.profile.allow;
    canvas.rect({tx - 18, mid_y - 26, 1, 52}, 0xd2ceef);
    canvas.text({tx + 2, mid_y - 27, 150, 25}, L"允许远程控制本机", 13.5f, ink, true);
    canvas.text({tx + 2, mid_y + 3, 156, 22}, allow ? L"每次都需要你确认" : L"已暂停接收连接", 12, mid);
    Box toggle{b.right() - 65, mid_y - 12, 42, 24};
    canvas.rect(toggle, allow ? purple : 0xaaaec2, 12);
    canvas.circle(toggle.x + (allow ? 30 : 12), mid_y, 9, white);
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
    canvas.text({x, y, 168, 30}, L"我的其他设备", 16, ink, true);
    auto stats = std::to_wstring(count) + L" 台在线  /  共 " + std::to_wstring(devices.size()) + L" 台";
    canvas.text({b.right() - 190, y, 190, 30}, stats, 13, muted, false, Align::right);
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
        bool enabled =
            online && flag(row, "allow") && !flag(row, "busy") && runtime.call == CallState::idle;
        auto label = !online               ? L"离线"
                     : !flag(row, "allow") ? L"已暂停远控"
                     : flag(row, "busy")   ? L"正在使用"
                                           : L"在线";
        card({x, y, w, 76}, 12);
        canvas.rect({x + 18, y + 17, 42, 42}, online ? 0xf0edff : backdrop, 11);
        canvas.icon(Icon::monitor, x + 28, y + 27, 22, online ? purple : muted);
        canvas.text({x + 76, y + 13, w - 250, 24}, wide(str(row, "name")), 15, ink, true);
        canvas.circle(x + 80, y + 51, 3.3f, online ? 0x18ae7e : 0xb1b4c8);
        canvas.text({x + 91, y + 39, w - 270, 23}, label, 12.5f, online ? green : muted);
        button({b.right() - 148, y + 20, 86, 36}, "ask:" + id, L"连接", Style::primary, {}, enabled);
        if (runtime.online())
            action_icon({b.right() - 48, y + 21, 34, 34}, "forget:" + id, Icon::trash, muted);
        y += step;
    }
    end_list(body);
}

void Window::draw_tunnels(Box b) {
    auto& routes = list(runtime.state, "tunnels");
    if (routes.empty()) {
        max_scroll = scroll = 0;
        empty(b, Icon::globe, L"分享内网网站", L"点击“新建隧道”，填写服务地址和自定义网址。");
        return;
    }
    auto x = b.x, y = b.y, w = b.w;
    canvas.rect({x, y, w, 46}, 0xedeafa, 10);
    canvas.icon(Icon::shield, x + 15, y + 13, 19, purple);
    canvas.text({x + 46, y, w - 60, 46}, L"持有公网链接的任何人都能访问。请为网站设置登录保护。", 13,
                purple_dark);
    y += 64;
    Box body{x, y, w, b.bottom() - y};
    start_list(body, float(routes.size()) * 120);
    y += 1 - scroll;
    for (const auto& route : routes) {
        auto id = str(route, "id"), device = str(route, "device");
        bool active = runtime.online() && flag(route, "active");
        wstring owner = device == runtime.profile.id ? L"本机" : L"其他设备";
        if (device != runtime.profile.id)
            for (auto& d : list(runtime.state, "devices"))
                if (str(d, "id") == device)
                    owner = wide(str(d, "name"));
        auto url = wide(str(route, "label") + ".tunnel." + str(runtime.state, "domain"));
        card({x, y, w, 106}, 13);
        canvas.rect({x + 18, y + 30, 46, 46}, lavender, 13);
        canvas.icon(Icon::globe, x + 29, y + 41, 24, purple);
        canvas.text({x + 80, y + 16, w - 259, 32}, url, 15, ink, true);
        auto target = runtime.profile.target(id);
        auto endpoint = target.empty()
                            ? L"端口 " + std::to_wstring(number(route, "port"))
                            : wide(str(target, "host")) + L":" + std::to_wstring(number(target, "port"));
        canvas.text({x + 80, y + 55, w - 105, 25}, owner + L"   ·   " + endpoint, 13, muted);
        chip(b.right() - 166, y + 20, 68, active ? L"运行中" : L"未运行", active ? green : muted,
             active ? mint : backdrop);
        action_icon({b.right() - 94, y + 16, 32, 32}, "copy_url:" + id, Icon::copy);
        if (runtime.online())
            action_icon({b.right() - 52, y + 16, 32, 32}, "stop_route:" + id, Icon::trash, red);
        y += 120;
    }
    end_list(body);
}

void Window::draw_networks(Box b) {
    auto& networks = list(runtime.state, "networks");
    auto& devices = list(runtime.state, "devices");
    if (networks.empty()) {
        max_scroll = scroll = 0;
        empty(b, Icon::network, L"建立你的第一个网络",
              L"创建后，用另一台电脑登录同一账号并加入。系统会自动分配虚拟 IP。");
        return;
    }
    auto total = 0.f;
    for (auto& group : networks) {
        total += 106;
        for (auto& d : devices)
            if (number(d, "network") == number(group, "id"))
                total += 50;
    }
    auto x = b.x, w = b.w, y = b.y;
    start_list(b, total);
    y += 1 - scroll;
    for (auto& group : networks) {
        int net = number(group, "id");
        auto id = std::to_string(net);
        auto on = runtime.online() && runtime.network == net;
        bool joining = runtime.joining == net;
        int count = 0;
        for (auto& d : devices)
            if (number(d, "network") == net)
                ++count;
        auto h = 92.f + count * 50.f;
        card({x, y, w, h}, 13);
        canvas.rect({x + 18, y + 22, 46, 46}, on ? mint : lavender, 12);
        canvas.icon(Icon::network, x + 29, y + 33, 24, on ? green : purple);
        canvas.text({x + 80, y + 18, w - 286, 26}, wide(str(group, "name")), 16, ink, true);
        auto info = on ? L"本机已连接" : joining ? L"正在准备网卡…" : L"本机未连接";
        canvas.text({x + 80, y + 46, w - 252, 24},
                    wstring(info) + L"   ·   " + std::to_wstring(runtime.online() ? count : 0) + L" 台在线",
                    13, on ? green : muted);
        if (on || joining)
            button({b.right() - 166, y + 27, 104, 36}, "leave", joining ? L"取消" : L"断开连接");
        else
            button({b.right() - 166, y + 27, 104, 36}, "join:" + id, L"加入网络", Style::primary, {},
                   runtime.online() && !runtime.joining && !runtime.network);
        if (runtime.online())
            action_icon({b.right() - 51, y + 29, 32, 32}, "delete_net:" + id, Icon::trash, muted);
        auto dy = y + 81;
        for (auto& d : devices) {
            if (number(d, "network") != net)
                continue;
            canvas.rect({x + 21, dy, w - 42, 1}, palette::line);
            auto local = str(d, "id") == runtime.profile.id;
            canvas.icon(Icon::monitor, x + 24, dy + 16, 18, muted);
            canvas.text({x + 55, dy + 1, w - 273, 48}, wide(str(d, "name")) + (local ? L"  (本机)" : L""),
                        13, mid, local);
            canvas.text({b.right() - 208, dy + 1, 148, 48}, wide(str(d, "ip")), 13, ink, true,
                        Align::right);
            action_icon({b.right() - 51, dy + 9, 32, 32}, "ip:" + str(d, "ip"), Icon::copy);
            dy += 50;
        }
        y += h + 14;
    }
    end_list(b);
}

void Window::draw_modal() {
    auto mh = modal == Modal::publish    ? 418.f
              : modal == Modal::create   ? 300.f
              : modal == Modal::settings ? 324.f
                                         : 254.f;
    float w = 434, x = (width - w) / 2, y = (height - mh) / 2;
    canvas.rect({x - 4, y + 5, w + 8, mh + 5}, 0x111128, 20, 0.07f);
    canvas.rect({x, y, w, mh}, white, 17);
    bool critical = modal == Modal::remove_device || modal == Modal::remove_route ||
                    modal == Modal::remove_network || modal == Modal::logout;
    bool busy =
        (runtime.publishing && modal == Modal::publish) || (runtime.joining && modal == Modal::create);
    if (!busy)
        action_icon({x + w - 48, y + 15, 32, 32}, "cancel", Icon::close);
    wstring title, body, accept = L"确认", back = L"取消";
    Box controls{x + 30, y + mh - 68, w - 60, 40};
    switch (modal) {
        case Modal::publish:
            title = L"新建隧道";
            canvas.text({x + 30, y + 62, w - 60, 24}, L"通过 HTTPS 公开本机或局域网内的 HTTP 服务。", 13,
                        muted);
            field(0, {x + 30, y + 130, w - 60, 40}, L"本机端口或内网地址",
                  L"例如  3000 或 192.168.1.25:3000");
            field(1, {x + 30, y + 214, w - 60, 40}, L"网址前缀", L"小写字母、数字或短横线");
            canvas.text({x + 30, y + 260, w - 60, 23},
                        L"https://" + (edit(1).empty() ? L"demo" : edit(1)) + L".tunnel." +
                            wide(str(runtime.state, "domain")),
                        12, purple);
            canvas.text({x + 30, y + 287, w - 60, 44},
                        L"任何人都能访问。保持登录时，网络恢复后将继续公开，直到你删除隧道。", 12.5f, amber,
                        false, Align::left, true);
            accept = busy ? L"正在检查…" : L"确认公开";
            break;
        case Modal::create:
            title = L"创建网络";
            canvas.text({x + 30, y + 62, w - 60, 24}, L"仅同一账号的设备可加入，连接时需要 Windows 授权。",
                        13, muted);
            field(0, {x + 30, y + 134, w - 60, 42}, L"网络名称", L"例如  家里的电脑");
            accept = busy ? L"正在创建…" : L"创建并加入";
            break;
        case Modal::settings: {
            title = L"账号设置";
            auto user = wide(runtime.profile.user);
            canvas.text({x + 30, y + 70, w - 60, 25}, user, 16, ink, true);
            canvas.text({x + 30, y + 99, w - 60, 24}, wide(runtime.profile.address), 13, muted);
            button({x + 30, y + 144, w - 60, 42}, "console", L"打开网页控制台", Style::quiet, Icon::globe);
            canvas.text({x + 30, y + 189, w - 60, 26}, L"在控制台修改密码、管理设备和登录权限。", 12.5f,
                        muted);
            canvas.rect({x + 30, y + 231, w - 60, 1}, palette::line);
            canvas.text({x + 30, y + 249, 168, 40}, L"NestLink  " + wide(version), 13, muted);
            button({x + w - 148, y + 251, 118, 38}, "logout", L"退出登录", Style::normal, Icon::logout);
            break;
        }
        case Modal::remove_device:
            title = L"移除设备";
            body = L"这台设备将退出登录，相关隧道也会删除。需要重新登录才能再次连接。";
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
            body = L"本机远控和组网会断开，本机的隧道会删除，保存的登录信息将被清除。";
            accept = L"退出登录";
            break;
        case Modal::invite:
            title = L"收到远控请求";
            body = wide(runtime.peer) + (runtime.web_peer ? L"（网页）" : L"") +
                   L" 请求查看并操作这台电脑。允许后，对方能看到主屏幕并使用鼠标和键盘。";
            accept = L"允许本次";
            back = L"拒绝";
            break;
        case Modal::waiting:
            title = L"正在等待对方确认";
            body = L"已经向 " + wide(runtime.peer) + L" 发送请求。对方同意后将打开远控窗口。";
            break;
        case Modal::none:
            return;
    }
    canvas.text({x + 30, y + 20, w - 100, 39}, title, 21, ink, true);
    if (!body.empty())
        canvas.text({x + 30, y + 65, w - 60, 92}, body, 14, mid, false, Align::left, true);
    if (!validation.empty())
        canvas.text({x + 30, controls.y - 25, w - 60, 23}, validation, 12.5f, red);
    if (modal == Modal::settings)
        return;
    if (modal == Modal::waiting) {
        button({controls.right() - 108, controls.y, 108, 40}, "cancel", L"取消请求");
        return;
    }
    button({controls.right() - 228, controls.y, 94, 40}, "cancel", back, Style::normal, {}, !busy);
    button({controls.right() - 122, controls.y, 122, 40}, "confirm", accept,
           critical ? Style::danger : Style::primary, {}, !busy);
}
} // namespace nl::win

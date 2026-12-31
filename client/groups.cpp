#include "ui.hpp"

namespace nl::win {
using namespace palette;

namespace {
const Json& array(const Json& object, const char* key) {
    static const Json empty = Json::array();
    return object.contains(key) && object[key].is_array() ? object[key] : empty;
}

const Json& find_group(const Runtime& runtime, int network) {
    static const Json none;
    for (const auto& group : array(runtime.state, "networks"))
        if (number(group, "id") == network)
            return group;
    return none;
}

const Json& member(const Json& group, const string& id) {
    static const Json none;
    for (const auto& item : array(group, "members"))
        if (str(item, "id") == id)
            return item;
    return none;
}

bool authorized(const Json& group, const string& local, const Json& other) {
    bool owner = flag(group, "owned");
    if (owner && str(other, "user") == str(group, "owner"))
        return true;
    for (const auto& service : array(group, "services")) {
        if (owner && str(service, "device") == local && str(service, "guest") == str(other, "user"))
            return true;
        if (!owner && str(service, "device") == str(other, "id"))
            return true;
    }
    return false;
}

wstring link_label(Connectivity status) {
    if (status.conflict)
        return L"连接方式冲突";
    if (status.relay_off)
        return L"中转未开启";
    if (status.relay_failed)
        return L"中转连接失败";
    if (!status.checked)
        return L"正在检查…";
    if (!status.reachable)
        return L"两端暂不通";
    return wstring(status.relayed ? L"中转 · " : L"直连 · ") + std::to_wstring(status.latency) + L" ms";
}
} // namespace

void Window::draw_networks(Box b) {
    auto& networks = array(runtime.state, "networks");
    if (networks.empty()) {
        max_scroll = scroll = 0;
        empty(b, Icon::network, L"建立你的第一个网络",
              L"创建网络连接自己的电脑，或让对方在服务授权中邀请你的账号。");
        return;
    }
    auto total = 0.f;
    for (const auto& group : networks)
        total += 108.f + float(array(group, "members").size()) * 59;
    auto x = b.x, w = b.w, y = b.y, r = b.right();
    start_list(b, total);
    y += 1 - scroll;
    for (auto& group : networks) {
        auto& members = array(group, "members");
        auto net = number(group, "id");
        auto id = std::to_string(net);
        bool online = runtime.online(), on = online && runtime.network == net;
        bool owner = flag(group, "owned"), joining = runtime.joining == net;
        auto h = 94.f + float(members.size()) * 59;
        card({x, y, w, h}, 13);
        canvas.rect({x + 18, y + 22, 44, 44}, on ? mint : lavender, 12);
        canvas.icon(Icon::network, x + 28, y + 32, 24, on ? green : purple);
        canvas.text({x + 76, y + 15, w - 331, 29}, wide(str(group, "name")), 16, ink, true);
        wstring info = on ? L"本机已连接" : joining ? L"正在准备网卡…" : L"本机未连接";
        if (!owner)
            info += L" · 来自 " + wide(str(group, "owner"));
        else
            info += L" · " + std::to_wstring(array(group, "services").size()) + L" 项服务授权";
        canvas.text({x + 76, y + 45, w - 325, 25}, info, 12.5f, on ? green : mid);
        button({r - 246, y + 26, 83, 36}, "services:" + id, owner ? L"服务授权" : L"获准服务", Style::quiet,
               {}, online);
        if (on || joining)
            button({r - 153, y + 26, 94, 36}, "leave", joining ? L"取消" : L"断开连接");
        else
            button({r - 153, y + 26, 94, 36}, "join:" + id, L"加入网络", Style::primary, {},
                   online && !runtime.joining && !runtime.network);
        if (online)
            action_icon({r - 51, y + 28, 32, 32}, (owner ? "delete_net:" : "decline:") + id,
                        owner ? Icon::trash : Icon::logout, muted);
        float top = y + 80;
        for (auto& d : members) {
            auto device = str(d, "id");
            bool local = device == runtime.profile.id;
            bool ready = online && flag(d, "ready");
            bool allowed = authorized(group, runtime.profile.id, d);
            bool test = ready && on && !local && allowed;
            auto state = runtime.connectivity(device);
            wstring status = !online              ? L"状态未知"
                             : !flag(d, "online") ? L"离线"
                             : !ready             ? L"未连接网络"
                             : local              ? L"网卡就绪"
                             : !on                ? L"已加入"
                             : !allowed           ? L"无互访权限"
                                                  : link_label(state);
            canvas.rect({x + 20, top, w - 40, 1}, palette::line);
            canvas.icon(Icon::monitor, x + 20, top + 19, 19, muted);
            auto name = wide(str(d, "name")) + (local ? L"  (本机)" : L"");
            canvas.text({x + 50, top + 6, w - 401, 24}, name, 13.5f, ink, true);
            canvas.text({x + 50, top + 30, w - 401, 21}, wide(str(d, "user")), 12, muted);
            canvas.text({r - 348, top + 2, 129, 55}, status, 12.5f,
                        test && state.checked ? (state.reachable ? green : amber) : mid);
            if (test)
                button({r - 218, top + 13, 58, 32}, "diagnose:" + device, L"检查");
            canvas.text({r - 157, top + 1, 108, 56}, wide(str(d, "ip")), 13, ink, true, Align::right);
            action_icon({r - 47, top + 13, 32, 32}, "ip:" + str(d, "ip"), Icon::copy);
            top += 59;
        }
        y += h + 14;
    }
    end_list(b);
}

void Window::draw_services(float x, float y, float w) {
    int net = decimal(selection);
    auto& group = find_group(runtime, net);
    bool owner = flag(group, "owned"), enabled = owner && runtime.online() && runtime.network == net;
    auto& rules = array(group, "services");
    int count = static_cast<int>(rules.size());
    grant_offset = std::min(grant_offset, std::max(0, count - 1) / 3 * 3);
    auto info = group.empty() ? L"网络已移除。"
                : !owner      ? L"你只能访问下列设备上的指定服务。"
                : enabled     ? L"邀请同一服务器上的账号，仅开放本机指定端口。"
                              : L"请先在提供服务的电脑上加入网络，再邀请其他账号。";
    canvas.text({x + 30, y + 62, w - 60, 24}, info, 13, mid);
    if (enabled) {
        field(0, {x + 30, y + 121, 206, 37}, L"受邀账号", L"例如  lin");
        field(1, {x + 246, y + 121, 97, 37}, L"本机端口", L"8080");
        button({x + 353, y + 121, 60, 37}, "transport:tcp", L"TCP",
               grant_protocol == "tcp" ? Style::quiet : Style::normal);
        button({x + 420, y + 121, 60, 37}, "transport:udp", L"UDP",
               grant_protocol == "udp" ? Style::quiet : Style::normal);
        button({x + 361, y + 172, 119, 35}, "confirm", L"邀请并授权", Style::primary);
        canvas.text({x + 30, y + 168, w - 190, 44},
                    validation.empty() ? L"对方在「虚拟组网」中选择加入。" : validation, 12.5f,
                    validation.empty() ? mid : red, false, Align::left, true);
    }
    float top = y + (enabled ? 224 : 103);
    if (!count)
        canvas.text({x + 30, top + 30, w - 60, 55}, L"还没有服务授权", 14, muted, false, Align::center);
    for (int i = grant_offset; i < std::min(count, grant_offset + 3); ++i) {
        auto& rule = rules[i];
        auto& host = member(group, str(rule, "device"));
        auto name = wide(str(host, "name"));
        if (str(host, "id") == runtime.profile.id)
            name += L" (本机)";
        auto endpoint = wide(str(host, "ip")) + L"   ·   " +
                        (str(rule, "protocol") == "tcp" ? L"TCP " : L"UDP ") +
                        std::to_wstring(number(rule, "port"));
        canvas.rect({x + 30, top, w - 60, 1}, palette::line);
        canvas.text({x + 30, top + 5, w - 145, 25}, wide(str(rule, "guest")) + L"   →   " + name, 13.5f,
                    ink, true);
        canvas.text({x + 30, top + 29, w - 145, 23}, endpoint, 12.5f, mid);
        if (owner)
            button({x + w - 102, top + 12, 72, 33}, "revoke_service:" + str(rule, "id"), L"撤销",
                   Style::normal);
        top += 59;
    }
    button({x + 30, y + 425, 90, 34}, "services_prev", L"上一页", Style::normal, {}, grant_offset > 0);
    canvas.text({x + 120, y + 425, w - 240, 34},
                L"第 " + std::to_wstring(grant_offset / 3 + 1) + L" 页 · 共 " + std::to_wstring(count) +
                    L" 项",
                13, mid, false, Align::center);
    button({x + w - 120, y + 425, 90, 34}, "services_next", L"下一页", Style::normal, {},
           grant_offset + 3 < count);
}

void Window::draw_diagnostics(float x, float y, float w) {
    auto& group = find_group(runtime, runtime.network);
    auto& remote = member(group, selection);
    auto health = runtime.connectivity(selection);
    bool allowed = authorized(group, runtime.profile.id, remote);
    bool live = runtime.online() && flag(remote, "ready") && allowed;
    auto status = !runtime.online()         ? L"本机已离线，正在重连。"
                  : !allowed                ? L"服务授权已撤销。"
                  : !flag(remote, "online") ? L"对方设备已离线。"
                  : !live                   ? L"对方未连接此网络。"
                  : health.conflict         ? L"连接方式冲突，请将一端改为自动。"
                  : health.relay_off        ? L"管理员未开启中转，请改用自动或仅直连。"
                  : health.relay_failed     ? L"中转连接失败，请重新检查。"
                  : !health.checked         ? L"正在验证加密连接…"
                  : health.reachable        ? L"两端互通  ·  " + link_label(health)
                                            : L"两端暂不通，请检查网络。";
    canvas.text({x + 30, y + 64, w - 60, 28},
                wide(str(remote, "name")) + L"   ·   " + wide(str(remote, "ip")), 14, ink, true);
    canvas.rect({x + 30, y + 103, w - 60, 57}, health.reachable && live ? mint : backdrop, 10);
    canvas.text({x + 45, y + 103, w - 200, 57}, status, 13, health.reachable && live ? green : mid, true);
    button({x + w - 141, y + 114, 94, 35}, "probe", L"重新检查", Style::normal, {}, live);
    bool tcp = flag(group, "owned") && str(remote, "user") == runtime.profile.user;
    bool udp = tcp;
    for (auto& rule : array(group, "services"))
        if (str(rule, "device") == selection) {
            tcp |= str(rule, "protocol") == "tcp";
            udp |= str(rule, "protocol") == "udp";
        }
    if (!tcp && !udp) {
        canvas.text({x + 30, y + 186, w - 60, 70}, L"本机没有访问对方应用的授权。", 14, mid, false,
                    Align::left, true);
        return;
    }
    field(0, {x + 30, y + 213, 150, 40}, L"对方应用的端口", L"例如  8080");
    button({x + 190, y + 213, 60, 40}, "diagnostic_protocol:tcp", L"TCP",
           !application_udp ? Style::quiet : Style::normal, {}, tcp && !application_pending);
    button({x + 258, y + 213, 60, 40}, "diagnostic_protocol:udp", L"UDP",
           application_udp ? Style::quiet : Style::normal, {}, udp && !application_pending);
    auto caption = application_pending ? L"正在检查…" : application_udp ? L"检测收发" : L"检查端口";
    button({x + 330, y + 213, 150, 40}, "confirm", caption, Style::primary, {},
           live && !application_pending && (application_udp ? udp : tcp));
    auto result = validation;
    if (result.empty() && live && observed_port && observed_port == decimal(utf8(edit(0)))) {
        if (!application_udp)
            result = application_result;
        else if (observed_port == health.udp_port) {
            switch (health.udp) {
                case UdpCheck::waiting:
                    result = L"正在等待本机应用发送数据。请在 15 秒内用应用访问对方的这个 UDP 端口。";
                    break;
                case UdpCheck::sent:
                    result = L"检测到本机发出的请求，正在等待对应端口回复。";
                    break;
                case UdpCheck::received:
                    result = L"已收到对方 UDP 端口的回包。请在应用中确认内容。";
                    break;
                case UdpCheck::no_request:
                    result = L"没有检测到发送。请核对应用使用的虚拟 IP、协议和端口。";
                    break;
                case UdpCheck::no_reply:
                    result = L"已发出请求，未收到对应回包。请检查对方应用、防火墙和回复端口。";
                    break;
                default:
                    break;
            }
        }
    }
    if (result.empty() && live)
        result = application_udp
                     ? L"检测 15 秒内应用的实际收发。请同时使用对应的 UDP 应用，不会自动发送测试数据。"
                     : L"通过虚拟 IP 尝试建立一次 TCP 连接。端口可连接后，请打开应用确认。";
    canvas.text({x + 30, y + 270, w - 60, 86}, result, 13.5f, validation.empty() ? mid : red, false,
                Align::left, true);
}
} // namespace nl::win

#include "ui.hpp"

namespace nl::win {
wstring explain(const string& code) {
    static const std::map<string, wstring> messages = {
        {"address", L"请输入服务器域名，不需要填写页面路径。"},
        {"https", L"请使用 HTTPS 地址。"},
        {"credentials", L"账号或密码不正确，请检查后重试。"},
        {"version", L"版本不一致，请安装与服务端相同的客户端。"},
        {"unauthorized", L"登录已失效，请重新登录。"},
        {"server", L"服务端响应异常，请检查服务器地址和版本。"},
        {"certificate", L"无法验证服务器证书，请检查域名和系统时间。"},
        {"dns", L"找不到服务器，请检查域名或网络。"},
        {"connect", L"暂时连不上服务器，请检查地址和网络。"},
        {"websocket", L"长连接失败，请检查服务端网关。"},
        {"disconnect", L"网络中断，正在自动重连。"},
        {"limit", L"尝试次数较多，请稍后再试。"},
        {"save", L"无法保存登录信息，下次需要重新登录。"},
        {"disabled", L"对方已暂停远程控制。"},
        {"busy", L"设备已有远控会话，请稍后重试。"},
        {"denied", L"请求被拒绝或已取消。"},
        {"timeout", L"等待响应超时，请重试。"},
        {"locked", L"桌面已锁定或无法访问，远控已结束。"},
        {"input", L"Windows 已阻止远程输入，远控已结束。"},
        {"capture", L"无法读取桌面，请检查显示器及桌面状态。"},
        {"codec", L"无法处理画面，请检查 Windows 图像组件。"},
        {"frame", L"收到的画面无效，已中断远控。"},
        {"offline", L"设备不在线，请稍后重试。"},
        {"missing", L"项目已被移除。"},
        {"install", L"请通过默认安装程序安装后再使用虚拟组网。"},
        {"driver", L"网卡组件缺失或已损坏，请重新安装 NestLink。"},
        {"adapter", L"网卡未能启动，请确认系统授权并重试。"},
        {"route", L"无法分配虚拟地址，请检查本机已有的 VPN 或路由。"},
        {"conflict", L"名称已被使用，请换一个。"},
        {"target", L"请检查目标地址和网址前缀，前缀最长 32 位。"},
        {"unreachable", L"无法连接，请检查服务地址、端口和防火墙。"},
        {"network_limit", L"网络数量已达上限，请移除不用的网络。"},
        {"network_full", L"网络已满，请新建网络。"},
        {"tunnel_limit", L"隧道数量已达上限，请先删除不用的隧道。"},
        {"device_limit", L"设备数量已达上限，请在控制台移除旧设备。"},
        {"invalid", L"填写的信息有误，请检查后重试。"}};
    auto it = messages.find(code);
    return it == messages.end() ? L"操作未完成，请稍后重试。" : it->second;
}

void Window::notice(wstring msg, bool error) {
    toast = std::move(msg);
    failed = error;
    toast_until = Clock::now() + (error ? 5s : 3s);
    invalidate();
}

void Window::copy(const wstring& text) {
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!memory)
        return;
    auto p = GlobalLock(memory);
    if (!p) {
        GlobalFree(memory);
        return;
    }
    memcpy(p, text.c_str(), bytes);
    GlobalUnlock(memory);
    if (OpenClipboard(window)) {
        EmptyClipboard();
        if (SetClipboardData(CF_UNICODETEXT, memory)) {
            memory = nullptr;
            notice(L"已复制到剪贴板");
        }
        CloseClipboard();
    }
    if (memory) {
        GlobalFree(memory);
        notice(L"剪贴板暂不可用", true);
    }
}

void Window::set_modal(Modal which, string id) {
    SetFocus(window);
    selection = std::move(id);
    modal = which;
    focused.clear();
    hover.clear();
    pressed.clear();
    validation.clear();
    toast.clear();
    reset_edits();
    invalidate();
    UpdateWindow(window);
    if (which == Modal::publish || which == Modal::create)
        SetFocus(edits[0]);
}

void Window::event(const Json& j) {
    auto op = str(j, "op");
    if (op == "error") {
        auto msg = explain(str(j, "code"));
        if (!runtime.signed_in() || modal == Modal::publish || modal == Modal::create)
            validation = msg;
        else
            notice(msg, true);
    } else if (op == "signed_out") {
        page = Page::remote;
        remember = show_password = false;
        set_modal(Modal::none);
        reset_edits();
        show();
    } else if (op == "signed_in") {
        validation.clear();
        set_edit(2, L"");
        SetFocus(window);
    } else if (op == "invite" || op == "waiting") {
        if (op == "invite") {
            show();
            FlashWindow(window, TRUE);
        }
        set_modal(op == "invite" ? Modal::invite : Modal::waiting);
    } else if (op == "start") {
        set_modal(Modal::none);
        if (runtime.call == CallState::hosting)
            show_strip(true);
        else
            viewer.open(
                wide(runtime.peer), [this](Json input) { runtime.input(std::move(input)); },
                [this] { runtime.end(); });
    } else if (op == "call_closed") {
        show_strip(false);
        viewer.close();
        if (modal == Modal::invite || modal == Modal::waiting)
            set_modal(Modal::none);
    } else if (op == "published") {
        set_modal(Modal::none);
        notice(L"已创建隧道，可复制公网地址");
    } else if (op == "assigned" && modal == Modal::create) {
        set_modal(Modal::none);
    } else if (op == "joined") {
        notice(L"已加入网络  ·  " + wide(runtime.address));
    } else if (op == "offline") {
        if (modal != Modal::none && modal != Modal::settings && modal != Modal::logout)
            set_modal(Modal::none);
    }
    invalidate();
}

void Window::cancel() {
    if (modal == Modal::invite)
        runtime.answer(false);
    else if (modal == Modal::waiting)
        runtime.end();
    else if (modal == Modal::publish && runtime.publishing)
        return;
    else if (modal == Modal::create && runtime.joining)
        return;
    else if (modal == Modal::none) {
        runtime.cancel_login();
        invalidate();
        return;
    }
    set_modal(Modal::none);
}

void Window::primary() {
    validation.clear();
    if (modal == Modal::none) {
        if (!runtime.signed_in() && runtime.status == Status::signed_out) {
            auto user = utf8(edit(1));
            std::transform(user.begin(), user.end(), user.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            runtime.sign_in(utf8(edit(0)), user, utf8(edit(2)), remember);
            invalidate();
        }
        return;
    }
    switch (modal) {
        case Modal::publish: {
            string name = utf8(edit(1));
            auto target = Target::from(utf8(edit(0)));
            if (!label(name) || !target)
                validation = explain("target");
            else
                runtime.publish(name, *target);
            invalidate();
            return;
        }
        case Modal::create: {
            auto name = utf8(edit(0));
            if (!display_name(name)) {
                validation = L"请填写有效的网络名称，最长 64 字节。";
                invalidate();
                return;
            }
            runtime.join(0, name);
            invalidate();
            return;
        }
        case Modal::remove_device:
            runtime.tell({{"op", "revoke"}, {"id", selection}});
            break;
        case Modal::remove_route:
            runtime.unpublish(selection);
            break;
        case Modal::remove_network:
            runtime.tell({{"op", "delete_network"}, {"network", decimal(selection)}});
            break;
        case Modal::invite:
            runtime.answer(true);
            break;
        case Modal::logout:
            runtime.sign_out();
            return;
        default:
            return;
    }
    set_modal(Modal::none);
}

void Window::command(const string& key) {
    auto split = key.find(':');
    auto action = key.substr(0, split);
    auto id = split == string::npos ? "" : key.substr(split + 1);
    if (action == "remote" || action == "networks" || action == "tunnels") {
        page = action == "remote" ? Page::remote : action == "tunnels" ? Page::tunnels : Page::networks;
        scroll = 0;
    } else if (action == "login" || action == "confirm")
        primary();
    else if (action == "cancel")
        cancel();
    else if (action == "remember")
        remember = !remember;
    else if (action == "eye") {
        show_password = !show_password;
        SendMessageW(edits[2], EM_SETPASSWORDCHAR, show_password ? 0 : L'\x25cf', 0);
        InvalidateRect(edits[2], nullptr, TRUE);
    } else if (action == "retry")
        runtime.reconnect();
    else if (action == "toggle")
        runtime.allow(!runtime.profile.allow);
    else if (action == "settings")
        set_modal(Modal::settings);
    else if (action == "logout")
        set_modal(Modal::logout);
    else if (action == "console") {
        try {
            auto ep = Endpoint::from(runtime.profile.address);
            ShellExecuteW(window, L"open", wide(ep.url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } catch (...) {
            notice(explain("address"), true);
        }
    } else if (action == "ask")
        runtime.ask(id);
    else if (action == "forget")
        set_modal(Modal::remove_device, id);
    else if (action == "new_route")
        set_modal(Modal::publish);
    else if (action == "copy_url") {
        if (!runtime.state.contains("tunnels"))
            return;
        for (const auto& route : runtime.state["tunnels"])
            if (str(route, "id") == id)
                copy(wide("https://" + str(route, "label") + ".tunnel." + str(runtime.state, "domain")));
    } else if (action == "stop_route")
        set_modal(Modal::remove_route, id);
    else if (action == "new_network")
        set_modal(Modal::create);
    else if (action == "join")
        runtime.join(decimal(id));
    else if (action == "leave")
        runtime.leave();
    else if (action == "ip")
        copy(wide(id));
    else if (action == "delete_net")
        set_modal(Modal::remove_network, id);
    invalidate();
}

string Window::hit(POINT p) const {
    for (auto it = hits.rbegin(); it != hits.rend(); ++it)
        if (it->box.contains(p.x / scale, p.y / scale))
            return it->key;
    return {};
}

void Window::key(WPARAM code) {
    if (code == VK_ESCAPE) {
        cancel();
        return;
    }
    if (code == VK_TAB && !tab_order.empty()) {
        auto current = focused;
        for (int i = 0; i < 3; i++)
            if (GetFocus() == edits[i])
                current = "edit" + std::to_string(i);
        int count = static_cast<int>(tab_order.size());
        auto it = std::find(tab_order.begin(), tab_order.end(), current);
        int pos = static_cast<int>(it - tab_order.begin());
        bool reverse = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
        if (pos == count && !reverse)
            pos = -1;
        auto next = tab_order[(count + pos + (reverse ? -1 : 1)) % count];
        focused.clear();
        if (next.starts_with("edit"))
            SetFocus(edits[next.back() - '0']);
        else {
            focused = next;
            SetFocus(window);
        }
        invalidate();
    } else if (code == VK_RETURN || code == VK_SPACE) {
        if (!focused.empty())
            command(string(focused));
        else if (code == VK_RETURN && modal != Modal::invite && modal != Modal::logout &&
                 modal != Modal::remove_network && modal != Modal::remove_device &&
                 modal != Modal::remove_route)
            primary();
    }
}
} // namespace nl::win

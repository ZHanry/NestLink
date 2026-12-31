#include "ui.hpp"
#include <commdlg.h>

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
        {"transfer", L"文件无法打开。请选择本地文件，最大 128 MB，并使用新文件名保存。"},
        {"clipboard", L"请先复制文字，最多 64 KB。"},
        {"console", L"本机的锁屏连接服务不可用，请在当前 Windows 用户桌面检查安装或稍后重试。"},
        {"identity", L"本机设备密钥不可用。请检查 Windows 用户配置。"},
        {"crypto", L"无法建立端到端加密连接，请检查两端版本。"},
        {"save", L"无法保存登录信息，下次需要重新登录。"},
        {"save_access", L"远控设置仅本次生效，重新启动后请检查「允许远程控制本机」。"},
        {"disabled", L"对方已暂停远程控制。"},
        {"busy", L"设备已有远控会话，请稍后重试。"},
        {"denied", L"请求被拒绝或已取消。"},
        {"timeout", L"等待响应超时，请重试。"},
        {"locked", L"请先解锁被控电脑，再传输文件或发起临时协助。"},
        {"direct", L"无法建立直连。可在账号设置中导出脱敏日志。"},
        {"lock_off", L"被控电脑暂时无法在锁屏时连接，请先在本机解锁。"},
        {"lock_service", L"被控电脑的锁屏服务尚未就绪，正在自动重试。"},
        {"lock_system", L"Windows 要求在被控电脑上确认，完成后可继续。"},
        {"lock_authorization", L"当前 Windows 会话未授权，请在被控电脑解锁并等待服务就绪。"},
        {"assist", L"设备码无效或对方暂时无法接入，请核对地址、设备码和协助状态。"},
        {"control_password", L"控制密码错误、未设置或已失效。清空密码可改为请求本机确认。"},
        {"throttled", L"尝试次数过多，请稍后再试。"},
        {"password_storage", L"本次已停用密码，但保存失败。请停止接入并检查本机存储。"},
        {"station_changed", L"服务端重新分配了设备码，原控制密码已停用。"},
        {"revoked", L"对方已撤销访问授权。"},
        {"expired_call", L"上一次远控已经结束。如需继续，请重新连接。"},
        {"input", L"Windows 已阻止远程输入，已切换为仅查看。"},
        {"relay_off", L"管理员未开启中转，请在连接设置中改用自动或仅直连。"},
        {"relay_failed", L"中转连接失败，请检查网络或重试。"},
        {"settings_restore", L"远控结束后部分设置未恢复，请检查本机显示和声音设置。"},
        {"settings_lock", L"Windows 未能自动锁屏，请手动锁定电脑。"},
        {"capture", L"无法读取桌面，请检查显示器及桌面状态。"},
        {"hevc_encoder", L"被控电脑无法编码 H.265。请在被控电脑安装 HEVC 视频扩展或更新显卡驱动。"},
        {"hevc_decoder", L"控制端无法解码 H.265。请安装 HEVC 视频扩展或更新显卡驱动，再重新连接。"},
        {"frame", L"收到的画面无效，已中断远控。"},
        {"offline", L"设备不在线，请稍后重试。"},
        {"missing", L"项目已被移除。"},
        {"install", L"请通过默认安装程序安装后再使用虚拟组网。"},
        {"driver", L"网卡组件缺失或已损坏，请重新安装 NestLink。"},
        {"adapter", L"网卡未能启动，请确认系统授权并重试。"},
        {"route", L"无法分配虚拟地址，请检查本机已有的 VPN 或路由。"},
        {"conflict", L"名称已被使用，请换一个。"},
        {"protection", L"请确认公开 HTTPS 网站，或为端口指定允许的来源地址。"},
        {"bind", L"公网端口被占用，已暂停。请编辑隧道，更换端口。"},
        {"target", L"请检查目标地址和网址前缀，前缀最长 32 位。"},
        {"policy", L"当前设备不在授权范围内。"},
        {"service", L"此端口未授权或设备已断开，请检查服务授权。"},
        {"guest", L"找不到这个账号，请确认对方已在同一服务器注册。"},
        {"service_limit", L"每个网络最多授权 32 项服务。"},
        {"forbidden", L"没有执行此操作的权限。"},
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
    auto ok = write_clipboard(window, text);
    notice(ok ? L"已复制到剪贴板" : L"剪贴板暂不可用", !ok);
}

const Json* Window::selected_device() const {
    if (auto devices = runtime.state.find("devices"); devices != runtime.state.end())
        for (const auto& row : *devices)
            if (str(row, "id") == selection)
                return &row;
    return nullptr;
}

wstring Window::note_value() const {
    const auto value = edit(0);
    constexpr auto spaces = L" \t\r\n\u3000";
    const auto start = value.find_first_not_of(spaces);
    return start == wstring::npos ? L"" : value.substr(start, value.find_last_not_of(spaces) - start + 1);
}

void Window::set_modal(Modal which, string id) {
    const bool login = !runtime.signed_in();
    if (login && modal == Modal::none && which != Modal::none)
        login_draft.emplace(std::array<wstring, 2>{edit(0), edit(1)});
    assist_leave(which);
    SetFocus(window);
    selection = std::move(id);
    modal = which;
    focused.clear();
    hover.clear();
    pressed.clear();
    validation.clear();
    toast.clear();
    reset_edits();
    if (which == Modal::none) {
        if (login && login_draft)
            for (int i = 0; i < 2; ++i)
                if (!(*login_draft)[i].empty())
                    set_edit(i, (*login_draft)[i]);
        login_draft.reset();
    } else if (which == Modal::assist)
        assist_open();
    note_before.clear();
    if (which == Modal::device_note) {
        auto row = selected_device();
        if (runtime.online() && row && row->contains("note")) {
            note_before = str(*row, "note");
            set_edit(0, wide(note_before));
        } else {
            modal = Modal::none;
            notice(L"设备已移除或服务器不支持备注。", true);
            return;
        }
    }
    if (which == Modal::quality)
        show_diagnostics = false;
    if (which == Modal::connection) {
        advanced_routes = restore_routes = false;
        ice_policy = runtime.profile.ice_policy;
        paired_connection = runtime.profile.paired_udp;
        route_draft = runtime.profile.route;
        cards = testing ? std::vector<Interface>{} : network_interfaces();
        set_edit(0, wide(runtime.profile.stun_server));
    } else if (which == Modal::services) {
        grant_offset = 0;
        grant_protocol = "tcp";
    } else if (which == Modal::diagnose) {
        application_pending = application_udp = false;
        observed_port = 0;
        application_result.clear();
        runtime.probe(selection);
        for (auto& group : runtime.state["networks"]) {
            if (number(group, "id") != runtime.network || !group.contains("services"))
                continue;
            for (auto& rule : group["services"])
                if (str(rule, "device") == selection) {
                    application_udp = str(rule, "protocol") == "udp";
                    set_edit(0, std::to_wstring(number(rule, "port")));
                    if (!application_udp)
                        break;
                }
        }
    }
    if (which == Modal::publish) {
        share_protocol = "https";
        share_public = false;
        SendMessageW(edits[2], EM_SETPASSWORDCHAR, 0, 0);
        if (!selection.empty()) {
            auto local = runtime.profile.target(selection);
            for (const auto& route : runtime.state["tunnels"]) {
                if (str(route, "id") != selection)
                    continue;
                share_protocol = str(route, "protocol");
                share_public = !flag(route, "restricted");
                bool web = website(share_protocol);
                set_edit(1, web ? wide(str(route, "label")) : std::to_wstring(number(route, "outside")));
                if (!local.empty()) {
                    set_edit(
                        0, wide(Target{str(local, "host"), number(local, "port"), flag(local, "originTls")}
                                    .display()));
                    if (!web)
                        set_edit(2, wide(str(local, "source")));
                }
            }
        }
    }
    invalidate();
    UpdateWindow(window);
    if (which == Modal::assist)
        assist_focus();
    if (which == Modal::publish || which == Modal::create || which == Modal::device_note ||
        ((which == Modal::services || which == Modal::diagnose) && visible[0]))
        SetFocus(edits[0]);
}

void Window::event(const Json& j) {
    auto op = str(j, "op");
    if (op == "password_saved") {
        const bool ok = flag(j, "ok");
        const bool here = modal == Modal::assist && assist_ui.tab == guest::Tab::host;
        const bool readable = here && show_password;
        if (ok && here && !readable)
            set_edit(2, L"");
        const wstring text = !ok        ? L"未能保存控制密码，请在连接结束后重试。"
                             : readable ? L"控制密码已保存。请现在记下，关闭窗口后不再显示。"
                                        : L"控制密码已保存，本机不保留密码原文。";
        if (!here) {
            notice(text, !ok);
        } else {
            validation = ok ? wstring{} : text;
            assist_ui.invalid = ok ? -1 : 2;
            assist_ui.done = ok ? text : wstring{};
        }
    } else if (op == "error") {
        if ((assist_ui.pending || assist_ui.closed) && runtime.call == CallState::idle) {
            assist_failed(str(j, "code"));
            return;
        }
        // Input failure can revoke control even if the rights reply failed.
        if (strip && strip_control != runtime.controlling)
            update_viewer();
        auto msg = explain(str(j, "code"));
        if (!runtime.signed_in() || modal == Modal::publish || modal == Modal::create ||
            modal == Modal::assist || modal == Modal::services || modal == Modal::diagnose)
            validation = msg;
        else
            notice(msg, true);
        if (modal == Modal::diagnose)
            application_pending = false;
    } else if (op == "granted" && modal == Modal::services) {
        set_edit(0, L"");
        set_edit(1, L"");
        grant_offset = 0;
        notice(L"已邀请对方，授权已生效");
    } else if (op == "left") {
        if (modal == Modal::services || modal == Modal::diagnose)
            set_modal(Modal::none);
        notice(str(j, "reason") == "revoked" ? L"网络授权已结束" : L"网络已删除");
    } else if (op == "application" && modal == Modal::diagnose && selection == str(j, "id")) {
        auto result = str(j, "result");
        application_pending = false;
        auto caption = L"TCP " + std::to_wstring(number(j, "port")) + L"  ·  ";
        application_result =
            caption + (result == "available" ? L"已连接，目标端口正在接受请求。"
                       : result == "refused" ? L"连接被拒绝。请检查应用是否启动，并监听虚拟地址。"
                       : result == "timeout" ? L"目标未响应。请核对端口、应用和对方的防火墙规则。"
                       : result == "service" ? L"端口未授权或授权已撤销。"
                                             : L"虚拟网络未就绪。请重新检查两端连接。");
    } else if (op == "signed_out") {
        page = Page::remote;
        show_password = false;
        set_modal(Modal::none);
        reset_edits();
        show();
    } else if (op == "signed_in") {
        validation.clear();
        set_edit(2, L"");
        SetFocus(window);
    } else if (op == "invite") {
        show_visitor(true);
    } else if (op == "waiting") {
        set_modal(Modal::waiting);
    } else if (op == "history" && modal == Modal::history && j.contains("entries") &&
               j["entries"].is_array()) {
        history_more = j["entries"].size() == 40;
        for (auto& row : j["entries"])
            history.push_back(row);
    } else if (op == "start") {
        show_visitor(false);
        if (modal == Modal::assist || (modal == Modal::waiting && !runtime.files_only))
            set_modal(Modal::none);
        if (runtime.call == CallState::hosting) {
            if (!runtime.files_only)
                share_desktop(true);
            if (!strip)
                show_strip(true);
        } else if (!runtime.files_only && !flag(j, "resumed")) {
            viewer.open(
                wide(runtime.peer),
                [this](Json input) {
                    auto kind = str(input, "kind");
                    if (kind == "retry_direct")
                        command("retry_direct");
                    else if (kind == "export_log") {
                        if (!testing)
                            export_log(viewer.owner());
                    } else if (kind == "showLogin")
                        runtime.show_login();
                    else if (kind == "files")
                        open_files();
                    else if (kind == "place_files") {
                        auto ticket = runtime.drop_ticket();
                        if (!ticket.empty() && !testing)
                            viewer.choose_position(ticket, select_local_files(viewer.owner()));
                    } else if (kind == "share")
                        share(viewer.owner());
                    else if (kind == "video")
                        runtime.set_video(number(input, "fps"), number(input, "mbps"));
                    else if (kind == "settings")
                        runtime.change_settings(input);
                    else if (kind == "select")
                        runtime.select_screen(number(input, "screen"));
                    else
                        runtime.input(std::move(input));
                },
                [this] { runtime.end(); });
        }
        update_viewer();
    } else if (op == "open_files") {
        if (modal == Modal::waiting)
            set_modal(Modal::none);
        if (!open_files() && runtime.files_only) {
            runtime.end();
            notice(L"无法打开文件窗口，连接已结束。", true);
        }
    } else if (op == "clipboard") {
        update_viewer();
    } else if (op == "transfer") {
        auto status = str(j, "status");
        if (runtime.files_only && !runtime.hosting())
            file_window.incoming(runtime.incoming_file_label());
        update_viewer();
        if (status == "offer") {
            if (strip)
                reveal_strip();
            notice(L"对方请求传递文件或文字，请点击“待接收”");
        } else if (status == "done")
            notice(L"传递完成");
        else if (status == "timeout")
            notice(L"传递超时，已取消", true);
        else if (status == "cancel")
            notice(L"传递已取消");
        else if (status == "failed")
            notice(explain("transfer"), true);
    } else if (op == "pointer") {
        viewer.pointer(j);
        return;
    } else if (op == "topology") {
        if (strip)
            InvalidateRect(strip, nullptr, FALSE);
    } else if (op == "quality") {
        viewer.link(runtime.weak_link());
        if (viewer.path() != runtime.route_label())
            update_viewer();
        if (modal != Modal::quality && page != Page::remote)
            return;
    } else if (op == "rights" || op == "recovering" || op == "display" || op == "path") {
        if (op == "recovering" && modal == Modal::quality)
            set_modal(Modal::none);
        update_viewer(op == "rights");
    } else if (op == "call_closed") {
        show_visitor(false);
        show_strip(false);
        file_window.close();
        copy_progress.detach();
        viewer.close();
        // A reason may immediately follow. A clean close has no error event,
        // so restore the form now and don't leave an invisible pending request.
        if (assist_ui.pending)
            assist_failed("closed");
        else if (modal == Modal::waiting || modal == Modal::quality)
            set_modal(Modal::none);
        share_desktop(false);
    } else if (op == "published") {
        set_modal(Modal::none);
        notice(L"已保存隧道，服务就绪后自动转发");
    } else if (op == "assigned" && modal == Modal::create) {
        set_modal(Modal::none);
    } else if (op == "joined") {
        notice(L"已加入网络  ·  " + wide(runtime.address));
    } else if (op == "offline") {
        if (modal != Modal::none && modal != Modal::settings && modal != Modal::logout &&
            modal != Modal::assist && !(modal == Modal::waiting && runtime.guest_call()))
            set_modal(Modal::none);
    }
    invalidate();
}

void Window::share(HWND owner) {
    const auto ticket = runtime.file_ticket();
    wstring path;
    runtime.share_menu(owner, &path);
    if (path.empty())
        return;
    const bool queued =
        ticket == runtime.file_ticket() && runtime.sends_directly() &&
        (runtime.files_only ? file_window.add_files({std::move(path)}, true) : open_files({std::move(path)}));
    if (!queued)
        notice(L"未能开始发送，请在文件窗口重试。", true);
}

bool Window::open_files(std::vector<wstring> paths) {
    auto current = runtime.open_files();
    file_window.finish = nullptr;
    if (runtime.files_only)
        file_window.finish = [this, sid = runtime.sid] {
            if (runtime.files_only && runtime.sid == sid)
                runtime.end();
        };
    file_window.receive = [this](HWND owner) { share(owner); };
    if (!current ||
        !file_window.open(runtime.files_only ? window : viewer.owner(), current, wide(machine_name()),
                          wide(runtime.peer), runtime.file_hint(), paths.empty()))
        return false;
    file_window.incoming(runtime.incoming_file_label());
    return paths.empty() || file_window.add_files(std::move(paths), true);
}

// Use the same range-checked, formatted diagnostics as the full report.
SignalView Window::signal() const {
    SignalView result;
    if (!runtime.connected()) {
        result.route = runtime.route_label();
        return result;
    }
    const auto rows = runtime.quality();
    auto field = [&](wstring_view label) {
        for (const auto& [key, value] : rows)
            if (key == label)
                return value;
        return wstring(L"—");
    };
    result.latency = field(L"网络往返");
    result.fps = field(L"帧率");
    result.delay = field(L"帧往返");
    result.throughput = field(L"接收带宽");
    result.loss = field(L"心跳丢失率");
    result.jitter = field(L"抖动");
    auto route = field(L"连接方式");
    result.route = route.substr(0, route.find(L"  ·  "));
    result.viewer = field(L"控制端 IP");
    result.host = field(L"被控端 IP");
    result.encoder = field(L"编码 / 解码");
    result.capture = field(L"屏幕采集");
    auto format = field(L"传输画面");
    result.resolution = format.substr(0, format.find(L" · 上限"));
    return result;
}

void Window::update_viewer(bool new_grant) {
    if (strip) {
        if (new_grant || runtime.call == CallState::recovering) {
            strip_metrics.close();
            if (strip_controller && strip_down != StripAction::none) {
                strip_down = StripAction::none;
                if (GetCapture() == strip)
                    ReleaseCapture();
            }
        }
        if (strip_control != runtime.controlling)
            reveal_strip();
        strip_control = runtime.controlling;
        InvalidateRect(strip, nullptr, FALSE);
    }
    viewer.configure(runtime.displays, runtime.session_settings, runtime.temporary, runtime.waiting_display);
    viewer.sync(runtime.controlling && runtime.connected(), runtime.locked,
                runtime.call == CallState::recovering, runtime.route_label(), runtime.screen,
                runtime.screen_count, runtime.transfer_label(),
                !runtime.connected() ? "negotiating"
                : runtime.locked && runtime.desktop == "locked" && !runtime.lock_reason.empty()
                    ? "lock_" + runtime.lock_reason
                    : runtime.desktop,
                runtime.route_phase(), runtime.video_fps(), runtime.video_mbps(), new_grant);
    viewer.link(runtime.weak_link());
}

void Window::cancel() {
    if (modal == Modal::quality && viewer.owner())
        SetForegroundWindow(viewer.owner());
    if (modal == Modal::connection) {
        set_modal(Modal::settings);
        return;
    }
    if (modal == Modal::waiting) {
        assist_ui.pending = false;
        runtime.end();
    }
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
    if (modal == Modal::waiting || (modal == Modal::assist && assist_locked()))
        return;
    validation.clear();
    if (modal == Modal::none) {
        if (runtime.signed_in() || assist_locked())
            return;
        auto user = utf8(edit(1));
        std::transform(user.begin(), user.end(), user.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        // Incomplete login details must not shut down an active guest station.
        if (runtime.profile.anonymous) {
            try {
                Endpoint::from(utf8(edit(0)));
                if (!username(user) || !GetWindowTextLengthW(edits[2]))
                    validation = L"请填写有效的账号和密码，免登录协助仍在运行。";
                else if (!guest_port.listen || !guest_port.listen(false, {}))
                    validation = L"暂时无法停止免登录协助，请稍后再试。";
            } catch (const std::exception& e) {
                validation = explain(e.what());
            }
        }
        if (validation.empty() && runtime.status == Status::signed_out)
            runtime.sign_in(utf8(edit(0)), user, utf8(edit(2)));
        invalidate();
        return;
    }
    switch (modal) {
        case Modal::connection: {
            if (route_draft == "relay" && !runtime.relay_allowed() && runtime.profile.route != "relay") {
                advanced_routes = false;
                validation = L"管理员已关闭中转，请选择自动或仅直连。";
                invalidate();
                return;
            }
            auto server = utf8(edit(0));
            std::transform(server.begin(), server.end(), server.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (!server.empty() && !stun_endpoint(server)) {
                advanced_routes = true;
                validation = L"请填写域名或 IPv4 和端口，例如 stun.example.com:3478。";
                invalidate();
                return;
            }
            if (testing)
                runtime.profile.route = route_draft;
            else if (!runtime.set_ice(ice_policy, server, paired_connection, route_draft)) {
                validation = explain("save");
                invalidate();
                return;
            }
            if (!testing && restore_routes) {
                auto& recent = *runtime.profile.recent;
                recent.entries = Json::array();
                recent.calibration.reset();
                runtime.profile.save_routes();
            }
            set_modal(Modal::settings);
            notice(L"已保存连接设置");
            return;
        }
        case Modal::publish: {
            string name = utf8(edit(1));
            std::transform(name.begin(), name.end(), name.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            auto target = Target::from(utf8(edit(0)), share_protocol);
            if (runtime.publishing)
                return;
            bool web = website(share_protocol);
            auto source = utf8(edit(2));
            if (!target)
                validation = L"请输入端口、localhost:端口或内网地址。网址仅支持 HTTP/HTTPS 根路径。";
            else if (web && !label(name))
                validation = L"请填写 1–32 位字母、数字或短横线组成的网址前缀。";
            else if (!web && !mapping_port(decimal(name)))
                validation = L"公网端口可选 30000 到 30099。";
            else if (!web && !share_public && !source_address(source))
                validation = L"请填写获准访问的来源 IPv4 地址。";
            else if (web || !share_public ||
                     (!testing &&
                      MessageBoxW(window,
                                  L"任何人都能访问此入口，网络恢复后会继续开放。请确认服务有独立的访问保护"
                                  L"，且你有权公开它。",
                                  L"确认完全公开？", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES))
                runtime.publish(name, *target, share_protocol, web || share_public, web ? "" : source,
                                selection);
            invalidate();
            return;
        }
        case Modal::services: {
            if (runtime.network != decimal(selection) || !runtime.online())
                return;
            auto user = utf8(edit(0));
            int p = decimal(utf8(edit(1)));
            if (!username(user) || user == runtime.profile.user)
                validation = L"请填写同一服务器上的另一账号。";
            else if (!port(p))
                validation = L"端口范围为 1 到 65535。";
            else if (!runtime.tell({{"op", "grant_service"},
                                    {"network", runtime.network},
                                    {"protocol", grant_protocol},
                                    {"port", p},
                                    {"guest", user}}))
                validation = explain("offline");
            invalidate();
            return;
        }
        case Modal::diagnose: {
            if (application_pending)
                return;
            int p = decimal(utf8(edit(0)));
            if (!port(p))
                validation = L"端口范围为 1 到 65535。";
            else {
                application_pending = !application_udp;
                observed_port = p;
                application_result.clear();
                runtime.check_application(selection, p, application_udp);
            }
            invalidate();
            return;
        }
        case Modal::decline:
            runtime.tell({{"op", "decline_network"}, {"network", decimal(selection)}});
            break;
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
        case Modal::device_note: {
            const auto* row = selected_device();
            auto value = note_value();
            auto note = utf8(value);
            if (!row || !row->contains("note"))
                validation = L"设备已移除，无法保存备注。";
            else if (str(*row, "note") != note_before)
                validation = L"备注已在其他设备修改，请重新打开。";
            else if ((!value.empty() && note.empty()) || !device_note(note))
                validation = L"请填写不超过 32 个字符的单行备注。";
            else if (note != note_before &&
                     !runtime.tell({{"op", "device_note"}, {"id", selection}, {"note", note}}))
                validation = L"服务器连接已断开，请稍后重试。";
            if (!validation.empty()) {
                invalidate();
                return;
            }
            break;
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
        case Modal::assist:
            assist_submit();
            return;
        case Modal::logout:
            runtime.sign_out();
            return;
        default:
            return;
    }
    set_modal(Modal::none);
}

void Window::export_log(HWND owner) {
    if (exporting)
        return;
    exporting = true;

    struct Reset {
        bool& busy;

        ~Reset() { busy = false; }
    } guard{exporting};

    if (!owner)
        owner = window;
    wchar_t name[MAX_PATH]{L"NestLink-diagnostics.txt"};
    OPENFILENAMEW save{sizeof(save)};
    save.hwndOwner = owner;
    save.lpstrTitle = L"导出本次运行的脱敏日志";
    save.lpstrFilter = L"文本文件 (*.txt)\0*.txt\0";
    save.lpstrFile = name;
    save.nMaxFile = MAX_PATH;
    save.lpstrDefExt = L"txt";
    save.Flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_DONTADDTORECENT;
    if (!GetSaveFileNameW(&save))
        return;
    auto content = runtime.diagnostics_log();
    Handle file(
        CreateFileW(name, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    DWORD written{};
    const bool ok = file &&
                    WriteFile(file.value, content.data(), DWORD(content.size()), &written, nullptr) &&
                    written == content.size();
    if (!ok && owner != window && IsWindow(owner))
        MessageBoxW(owner, L"日志保存失败，请换个位置。", L"NestLink", MB_OK | MB_ICONWARNING);
    else if (owner == window)
        notice(ok ? L"已导出脱敏日志" : L"日志保存失败，请换个位置。", !ok);
}

void Window::command(const string& key) {
    if (key.starts_with("assist_") || (key == "eye" && modal == Modal::assist)) {
        assist_command(key);
        return;
    }
    auto split = key.find(':');
    auto action = key.substr(0, split);
    auto id = split == string::npos ? "" : key.substr(split + 1);
    if (action == "remote" || action == "networks" || action == "tunnels") {
        page = action == "remote" ? Page::remote : action == "tunnels" ? Page::tunnels : Page::networks;
        scroll = 0;
    } else if (action == "quality") {
        if (runtime.call != CallState::viewing && runtime.call != CallState::hosting)
            return;
        show();
        if (modal == Modal::none || modal == Modal::settings)
            set_modal(Modal::quality);
        else if (modal != Modal::quality)
            notice(L"请先完成当前操作，再查看连接质量。");
    } else if (action == "details" && modal == Modal::quality) {
        show_diagnostics = !show_diagnostics;
    } else if (action == "copy_quality" && modal == Modal::quality) {
        wstring summary = build_label() + L" · 连接质量";
        for (const auto& [name, value] : runtime.quality(true))
            summary += L"\r\n" + name + L"　" + value;
        copy(summary);
    } else if (action == "retry_direct" && runtime.can_retry_direct() && Clock::now() >= retry_after) {
        retry_after = Clock::now() + 1s;
        runtime.retry_direct();
        update_viewer();
    } else if (action == "login" || action == "confirm")
        primary();
    else if (action == "cancel" || action == "dismiss")
        cancel();
    else if (action == "eye") {
        mask_secret(show_password);
    } else if (action == "retry")
        runtime.reconnect();
    else if (action == "toggle")
        runtime.allow(!runtime.profile.allow);
    else if (action == "startup") {
        if (!testing && !set_start_at_login(!starts_at_login()))
            notice(L"无法更新开机启动，请检查 Windows 启动应用设置。", true);
        else
            validation.clear();
    } else if (action == "export_log") {
        if (!testing)
            export_log();
    } else if (action == "share_clipboard" && modal == Modal::settings) {
        if (testing)
            runtime.profile.share_clipboard = !runtime.profile.share_clipboard;
        else
            runtime.set_clipboard(!runtime.profile.share_clipboard);
    } else if (action == "connection")
        set_modal(Modal::connection);
    else if (action == "interface")
        pick_interface();
    else if (action == "advanced_routes" && modal == Modal::connection) {
        advanced_routes = !advanced_routes;
        if (!advanced_routes)
            SetFocus(window);
        validation.clear();
    } else if (action == "restore_routes" && modal == Modal::connection) {
        ice_policy = "auto";
        paired_connection = true;
        restore_routes = true;
        validation.clear();
        set_edit(0, L"");
    } else if (action == "ice")
        ice_policy = id;
    else if (action == "route" && modal == Modal::connection && route_choice(id) &&
             (id != "relay" || runtime.relay_allowed())) {
        route_draft = id;
        validation.clear();
    } else if (action == "switch_path" && modal == Modal::quality)
        runtime.switch_path(!runtime.relayed());
    else if (action == "paired_udp" && modal == Modal::connection && can_enhance())
        paired_connection = !paired_connection;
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
    } else if (action == "assist")
        assist_tab(guest::Tab::host);
    else if (action == "history") {
        history_offset = 0;
        history_more = false;
        history = Json::array();
        set_modal(Modal::history);
        runtime.tell({{"op", "history"}});
    } else if (action == "history_prev")
        history_offset = std::max(0, history_offset - 4);
    else if (action == "history_next") {
        if (history_offset + 4 >= static_cast<int>(history.size()) && history_more && !history.empty()) {
            history_more = false;
            runtime.tell({{"op", "history"}, {"before", number(history.back(), "cursor")}});
        }
        if (history_offset + 4 <= static_cast<int>(history.size()))
            history_offset += 4;
    } else if (action == "return_viewer" && viewer.owner()) {
        if (IsIconic(viewer.owner()))
            ShowWindow(viewer.owner(), SW_RESTORE);
        SetForegroundWindow(viewer.owner());
    } else if (action == "end_session" && runtime.peer_id == id)
        runtime.end();
    else if (action == "files") {
        if (runtime.call == CallState::idle)
            runtime.ask(id, {}, true);
        else if (runtime.peer_id == id && !runtime.hosting() && !open_files())
            notice(L"文件传输暂不可用，请等待连接完成。");
    } else if (action == "ask")
        runtime.ask(id);
    else if (action == "note")
        set_modal(Modal::device_note, id);
    else if (action == "forget")
        set_modal(Modal::remove_device, id);
    else if (action == "new_route" || action == "edit_route")
        set_modal(Modal::publish, id);
    else if (action == "protocol" && !runtime.publishing && (website(id) || id == "tcp" || id == "udp")) {
        if (website(share_protocol) != website(id))
            set_edit(1, L"");
        share_protocol = id;
        share_public = false;
        validation.clear();
    } else if (action == "visibility" && !runtime.publishing && !website(share_protocol)) {
        share_public = id == "public";
        validation.clear();
    } else if (action == "copy_url" || action == "pause_route" || action == "check_route") {
        if (!runtime.state.contains("tunnels"))
            return;
        for (const auto& route : runtime.state["tunnels"]) {
            if (str(route, "id") != id)
                continue;
            if (action == "copy_url")
                copy(wide(public_address(route, str(runtime.state, "domain"))));
            else if (action == "pause_route")
                runtime.pause_route(route);
            else
                runtime.tell({{"op", "check_route"}, {"id", id}});
            break;
        }
    } else if (action == "stop_route")
        set_modal(Modal::remove_route, id);
    else if (action == "services")
        set_modal(Modal::services, id);
    else if (action == "services_prev")
        grant_offset = std::max(0, grant_offset - 3);
    else if (action == "services_next")
        grant_offset += 3;
    else if (action == "transport")
        grant_protocol = id;
    else if (action == "revoke_service")
        runtime.tell({{"op", "revoke_service"}, {"network", decimal(selection)}, {"id", id}});
    else if (action == "diagnose")
        set_modal(Modal::diagnose, id);
    else if (action == "diagnostic_protocol" && !application_pending) {
        application_udp = id == "udp";
        application_result.clear();
        validation.clear();
        observed_port = 0;
        if (runtime.state.contains("networks")) {
            for (const auto& group : runtime.state["networks"])
                if (number(group, "id") == runtime.network)
                    for (const auto& service : group["services"])
                        if (str(service, "device") == selection && str(service, "protocol") == id) {
                            set_edit(0, std::to_wstring(number(service, "port")));
                            break;
                        }
        }
    } else if (action == "probe")
        runtime.probe(selection);
    else if (action == "decline")
        set_modal(Modal::decline, id);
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

bool Window::can_enhance() const {
    return ice_policy == "auto" || std::any_of(cards.begin(), cards.end(), [&](const auto& card) {
               return card.id == ice_policy && card.physical();
           });
}

void Window::pick_interface() {
    if (cards.empty() || testing)
        return;
    HMENU list = CreatePopupMenu();
    if (!list)
        return;
    for (size_t i = 0; i < cards.size(); ++i) {
        const auto& card = cards[i];
        auto title = interface_label(card.kind) + L"    " + card.name;
        std::replace(title.begin(), title.end(), L'&', L'＆');
        AppendMenuW(list, MF_STRING | (ice_policy == card.id ? MF_CHECKED : 0), i + 1, title.c_str());
    }
    POINT location{};
    GetCursorPos(&location);
    int choice =
        TrackPopupMenu(list, TPM_RETURNCMD | TPM_NONOTIFY, location.x, location.y, 0, window, nullptr);
    DestroyMenu(list);
    if (choice > 0 && choice <= int(cards.size()) && modal == Modal::connection)
        ice_policy = cards[choice - 1].id;
}

string Window::hit(POINT p) const {
    for (auto it = hits.rbegin(); it != hits.rend(); ++it)
        if (it->box.contains(p.x / scale, p.y / scale))
            return it->key;
    return {};
}

void Window::key(WPARAM code) {
    if (runtime.hosting() && !local_input())
        return;
    if (code == VK_ESCAPE) {
        cancel();
        return;
    }
    if (code == VK_TAB && modal == Modal::assist && (GetKeyState(VK_CONTROL) & 0x8000)) {
        command(assist_ui.tab == guest::Tab::host ? "assist_view" : "assist_host");
        return;
    }
    if (code == VK_LEFT || code == VK_RIGHT || code == VK_UP || code == VK_DOWN) {
        for (const auto& keys : groups) {
            const auto at = std::find(keys.begin(), keys.end(), focused);
            if (at == keys.end())
                continue;
            const size_t step = code == VK_LEFT || code == VK_UP ? keys.size() - 1 : 1;
            const string next = keys[(static_cast<size_t>(at - keys.begin()) + step) % keys.size()];
            command(next); // may repaint and rebuild groups
            focused = next;
            SetFocus(window);
            invalidate();
            return;
        }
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
        if (next.size() == 5 && next.starts_with("edit") && next.back() >= '0' && next.back() <= '2')
            SetFocus(edits[next.back() - '0']);
        else {
            focused = next;
            SetFocus(window);
        }
        invalidate();
    } else if (code == VK_RETURN || code == VK_SPACE) {
        if (!focused.empty()) {
            // A control that vanished or was disabled must not act, nor fall through to primary().
            if (std::find(tab_order.begin(), tab_order.end(), focused) != tab_order.end())
                command(string(focused));
        } else if (code == VK_RETURN && modal != Modal::logout && modal != Modal::remove_network &&
                   modal != Modal::remove_device && modal != Modal::remove_route) {
            primary();
        }
    }
}
} // namespace nl::win

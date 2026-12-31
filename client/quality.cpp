#include "runtime.hpp"

namespace nl::win {
namespace {
using Labels = std::map<string, wstring>;

wstring label(const Labels& labels, const string& key, const wchar_t* fallback = L"—") {
    auto it = labels.find(key);
    return it == labels.end() ? fallback : it->second;
}

wstring metric(int n, wstring_view unit, int limit = 1000000, bool tenths = false) {
    if (n < 0 || n > limit)
        return L"—";
    auto value = std::to_wstring(tenths ? n / 10 : n);
    if (tenths && n % 10)
        value += L"." + std::to_wstring(n % 10);
    return value + wstring(unit);
}

wstring candidates(const Json& stats, const char* key) {
    auto it = stats.find(key);
    wstring result;
    for (auto type : {"host", "srflx", "prflx"}) {
        if (it == stats.end() ||
            !(it->is_array() ? std::find(it->begin(), it->end(), type) != it->end() : *it == type))
            continue;
        if (!result.empty())
            result += L" / ";
        result += wide(type);
    }
    return result.empty() ? L"—" : result;
}
} // namespace

// No addresses here. The peer may supply arbitrary JSON, including candidate
// lines, ICE credentials and device identifiers.
QualityRows quality_rows(const Json& host, const Json& viewer, bool web, bool direct, const string& phase,
                         bool copy, bool as_host) {
    // The peer report can still describe the direct link when our own
    // channel has just gone into retry. Use our transition, not its cause.
    const auto& state = as_host ? host : viewer;
    static const Labels stages{{"waiting", L"等待对方"},       {"gathering", L"收集候选"},
                               {"signaling", L"交换连接描述"}, {"checking", L"ICE 连通性检查"},
                               {"channel", L"建立数据通道"},   {"heartbeat", L"验证双向心跳"},
                               {"direct", L"双向心跳正常"},    {"retry", L"等待重试"},
                               {"relay", L"已连接"}, {"relaying", L"验证通道"}, {"relay_failed", L"中转失败"},
                               {"relay_off", L"管理员未开启中转"}, {"disabled", L"直连不可用"},    {"failed", L"自动重试已停止"}};
    static const Labels reasons{{"ice", L"ICE 未找到可用路径"},     {"sdp", L"连接描述无效"},
                                {"candidate", L"候选不可用"},       {"channel", L"数据通道中断"},
                                {"heartbeat", L"心跳超时"},         {"quality", L"持续高延时"},
                                {"stalled", L"直连数据传输中断"},   {"queue", L"直连发送队列已满"},
                                {"send", L"直连数据发送失败"},      {"ack", L"视频帧回执超时"},
                                {"network", L"网络或策略变更"},     {"policy", L"对端未启用直连"},
                                {"unsupported", L"对方不支持直连"}, {"pair", L"未确认选中候选对"},
                                {"interface", L"所选网卡不可用"},   {"timeout", L"协商超时"},
                                {"relay", L"服务器中转不可用"}, {"signaling", L"等待应答超时"},     {"family", L"两端没有共用的地址类型"}};
    static const Labels networks{{"system", L"系统路由"},   {"wifi", L"WLAN"},
                                 {"ethernet", L"有线"},     {"virtual", L"虚拟网卡"},
                                 {"tun", L"TUN"},           {"vpn", L"VPN"},
                                 {"cellular", L"蜂窝网络"}, {"relay", L"服务器中转"}, {"browser", L"浏览器未提供"}};
    static const Labels stun{{"off", L"未探测"},
                             {"pending", L"探测中"},
                             {"mapped", L"已获映射"},
                             {"none", L"未见映射"},
                             {"error", L"探测异常"}};
    static const Labels capture{
        {"dxgi", L"GDI · DXGI 变化检测"}, {"gdi", L"GDI"}, {"duplication", L"DXGI 桌面复制"}};
    const bool relayed = phase == "relay";
    const bool connected = direct || relayed;
    const bool enhanced = direct && (flag(host, "enhanced") || flag(viewer, "enhanced"));
    const bool was_enhanced = !direct && flag(state, "wasEnhanced");
    auto route = relayed             ? L"服务器中转"
                 : phase == "relaying" ? L"正在连接中转"
                 : phase == "relay_off" ? L"中转未开启"
                 : phase == "relay_failed" ? L"中转失败"
                 : enhanced            ? L"智能直连 · 增强路径"
                 : direct            ? flag(host, "lan") ? L"局域网直连" : L"UDP P2P 直连"
                 : phase == "failed" ? L"直连失败"
                                     : L"尚未直连";
    auto transport = wstring(route) + L"  ·  " + label(stages, phase);
    if (auto round = number(state, "attempt", number(state, "round")); round > 0 && round <= 1000000)
        transport += L"  ·  第 " + std::to_wstring(round) + L" 轮";
    auto kbps = connected ? number(viewer, "kbps") : -1;
    const auto width = number(viewer, "width"), height = number(viewer, "height");
    const auto limit = number(viewer, "targetFps");
    wstring format = connected && width > 0 && height > 0 && width <= int(max_video_edge) &&
                             height <= int(max_video_edge) && width * height <= int(max_video_pixels)
                         ? std::to_wstring(width) + L" × " + std::to_wstring(height)
                         : L"—";
    const auto mbps = number(viewer, "mbps");
    if (video_bitrate(mbps))
        format += L" · " + video_tier(mbps) + L" " + std::to_wstring(mbps) + L"M";
    if (video_rate(limit))
        format += L" · 上限 " + std::to_wstring(limit) + L" FPS";
    wstring codec = L"—";
    if (connected && viewer.contains("hardware") && viewer["hardware"].is_boolean()) {
        codec = L"H.265";
        codec += flag(viewer, "hardware") ? L" 硬件编码" : L" 软件编码";
        codec += web ? L" / WebCodecs" : L" / Media Foundation";
    }
    auto endpoints = [&](const Labels& values, const char* key) {
        return label(values, str(viewer, key)) + L" / " + label(values, str(host, key));
    };
    auto pair =
        direct ? candidates(host, "pairRemote") + L" ↔ " + candidates(host, "pairLocal") : L"未选中";
    if (auto family = number(host, "family"); direct && (family == 4 || family == 6))
        pair += family == 4 ? L" · IPv4" : L" · IPv6";
    static const Labels dns{{"fake", L"疑似 Fake-IP"},   {"resolved", L"未发现常见 Fake-IP"},
                            {"failed", L"域名解析失败"}, {"literal", L"指定 IPv4"},
                            {"pending", L"解析中"},      {"off", L"未探测"}};
    auto counts = [](const Json& side) -> wstring {
        auto routes = side.find("paths");
        if (routes == side.end() || !routes->is_array() || routes->empty() || routes->size() > 3)
            return L"—";
        int added = 0, received = 0;
        for (const auto& path : *routes) {
            int a = number(path, "added"), r = number(path, "received");
            if (a < 0 || a > r || r > 48)
                return L"—";
            added += a;
            received += r;
        }
        return std::to_wstring(added) + L"/" + std::to_wstring(received);
    };
    wstring mapping;
    if (auto paths = host.find("paths"); paths != host.end() && paths->is_array() && paths->size() <= 3) {
        for (const auto& path : *paths) {
            if (number(path, "family") == 6)
                continue; // This direct path doesn't query an IPv4 STUN server.
            if (!mapping.empty())
                mapping += L" / ";
            auto ms = number(path, "mapping");
            mapping += label(networks, str(path, "interface"));
            if (flag(path, "bound"))
                mapping += L" 已绑定";
            if (flag(path, "numeric"))
                mapping += L" 数字 STUN";
            mapping += L" ";
            mapping += !flag(path, "stun")                               ? L"未探测"
                       : ms >= 0                                         ? metric(ms, L" ms", 60000)
                       : flag(path, "gathered")                          ? L"未映射"
                       : direct || phase == "retry" || phase == "failed" ? L"未完成"
                                                                         : L"探测中";
        }
    }
    const auto interruption = label(reasons, str(state, "interruption"), L"");
    auto failure = label(reasons, str(state, "reason"), L"无");
    auto last = label(stages, str(state, "lastStage"), L"");
    if (!last.empty() && phase != "disabled" && failure != L"无")
        failure = last + L" → " + failure;
    auto no_reply = [](const Json& side) {
        auto paths = side.find("paths");
        if (str(side, "stun") != "mapped" || paths == side.end() || !paths->is_array() || paths->size() > 3)
            return false;
        bool sent = false;
        for (const auto& path : *paths) {
            if (flag(path, "nominated") || number(path, "datagrams") != 0)
                return false;
            sent |= number(path, "toMapped") > 0;
        }
        return sent;
    };
    if (phase == "failed" && !direct && !web && number(host, "round") > 0 &&
        number(host, "round") == number(viewer, "round") && no_reply(host) && no_reply(viewer))
        failure = L"双方已获映射，均未收到对端 UDP 数据";
    auto has_v6 = [](const Json& side) {
        auto paths = side.find("paths");
        return paths != side.end() && paths->is_array() && paths->size() <= 3 &&
               std::any_of(paths->begin(), paths->end(), [](const Json& path) {
                   return number(path, "global6") > 0 && number(path, "global6") <= 48;
               });
    };
    auto viewer_candidates =
        candidates(viewer.contains("local") ? viewer : host, viewer.contains("local") ? "local" : "remote");
    auto host_candidates = candidates(host, "local");
    if (has_v6(viewer))
        viewer_candidates += L" · 公网 IPv6";
    if (has_v6(host))
        host_candidates += L" · 公网 IPv6";
    QualityRows rows{
        {L"网络往返", connected ? metric(number(host, "rtt"), L" ms") : L"—"},
        {L"帧往返", connected ? metric(number(host, "frameMs"), L" ms") : L"—"},
        {L"帧率", connected ? metric(number(viewer, "fps"), L" FPS", 240) : L"—"},
        {L"接收带宽", kbps < 1000 ? metric(kbps, L" Kbps") : metric(kbps / 100, L" Mbps", 10000, true)},
        {L"心跳丢失率", connected ? metric(number(host, "loss"), L"%", 1000, true) : L"—"},
        {L"抖动", connected ? metric(number(host, "jitter"), L" ms") : L"—"},
        {L"连接方式", transport},
        {L"控制端 / 被控端", endpoints(networks, "interface")},
        {L"STUN 探测", enhanced       ? L"已复核，沿用原端口"
                       : was_enhanced ? L"上次增强路径已复核"
                                      : endpoints(stun, "stun")},
        {L"被控端 DNS", label(dns, str(host, "dns"))},
        {L"被控端映射耗时", enhanced || was_enhanced || mapping.empty() ? L"—" : mapping},
        {L"候选添加成功 / 收到", L"控制端 " + counts(viewer) + L"  ·  被控端 " + counts(host)},
        {L"控制端候选", viewer_candidates},
        {L"被控端候选", host_candidates},
        {L"选中候选对", pair},
        {direct && !interruption.empty() ? L"上次直连中断" : L"最近失败",
         direct && !interruption.empty() ? interruption : failure},
        {L"编码 / 解码", codec},
        {L"屏幕采集", connected ? label(capture, str(host, "capture")) : L"—"}};
    if (!copy) {
        rows.emplace(rows.begin() + 7, L"传输画面", format);
        return rows;
    }
    if (!direct && !interruption.empty())
        rows.emplace_back(L"上次直连中断", interruption);
    static const Labels smart{{"off", L"额外探测已关闭或不适用"},
                              {"waiting", L"等待协商"},
                              {"available", L"可用"},
                              {"measuring", L"正在复核映射"},
                              {"verified", L"互证通过，正在建立通道"},
                              {"selected", L"增强路径已选用"},
                              {"previous", L"上次使用增强路径"},
                              {"ordinary", L"常规路径先接通，已停止额外探测"},
                              {"peer", L"对端未启用或不支持"},
                              {"busy", L"其他连接正在探测"},
                              {"unavailable", L"当前网卡或探测服务不可用"},
                              {"network", L"网络已变更"},
                              {"signaling", L"协商中断"},
                              {"recovering", L"正在复核原路径"},
                              {"mapping", L"映射变化，回退常规直连"},
                              {"pattern", L"无法确认端口分配规律，回退常规直连"},
                              {"live", L"配对时端口复核未通过，回退常规直连"},
                              {"unstable", L"复测时公网地址或端口变化，回退常规直连"},
                              {"same_exit", L"双方公网出口相同，使用常规直连"},
                              {"both_vary", L"两端映射都随目标变化，实测端口未互通"},
                              {"stun", L"映射复核未通过，回退常规直连"},
                              {"proof", L"端点互证未通过，回退常规直连"},
                              {"timeout", L"复核超时，回退常规直连"},
                              {"interface", L"网卡绑定不可用"},
                              {"ice", L"增强路径未接通，回退常规直连"}};
    static const Labels comparisons{{"stable", L"两站端口相同"},
                                    {"varying", L"两站端口不同"},
                                    {"incomplete", L"两站回复不全"},
                                    {"unavailable", L"第二站不可用"}};
    auto strategy = [&](const Json& side) {
        const auto code = str(side, "smart");
        auto status = label(smart, !direct && code == "selected" ? "previous" : code);
        auto comparison = label(comparisons, str(side, "comparison"), L"");
        if (!comparison.empty())
            status += L" · " + comparison;
        if (flag(side, "preferred"))
            status += L" · 优先尝试近期成功路径";
        return status;
    };
    rows.emplace_back(L"控制端智能直连", strategy(viewer));
    rows.emplace_back(L"被控端智能直连", strategy(host));
    rows.emplace_back(L"传输画面", format);
    auto describe = [&](const Json& side, const wchar_t* role) {
        auto paths = side.find("paths");
        if (paths == side.end() || !paths->is_array() || paths->size() > 3)
            return;
        for (const auto& path : *paths) {
            int slot = number(path, "slot");
            if (slot < 0 || slot >= 3)
                continue;
            auto count = [&](const char* key, int limit = 48) {
                return metric(number(path, key), L"", limit);
            };
            int family = number(path, "family");
            auto kind = family == 4 ? L"IPv4" : family == 6 ? L"IPv6" : L"自动";
            const bool history = !direct && (phase == "retry" || phase == "failed");
            wstring title = wstring(role) + (history ? L"上次路径 " : L"路径 ") + std::to_wstring(slot + 1);
            wstring line = label(networks, str(path, "interface"), L"") + L" " + kind;
            line += L" · 本端 IPv4/IPv6 " + count("local4") + L"/" + count("local6") + L" · 公网 IPv6 " +
                    count("global6") + L" · 对端 " + count("remote4") + L"/" + count("remote6") +
                    L" · 跳过 " + count("skipped");
            line += L" · 检查尝试/收到请求/收到响应 " + count("checks", 4096) + L"/" +
                    count("requests", 4096) + L"/" + count("responses", 4096);
            line += L" · 通过 " + count("succeeded", 4096);
            if (flag(path, "aligned"))
                line += L" · 已协调发起检查";
            if (number(path, "sent") >= 0) {
                if (flag(path, "pinned"))
                    line += L" · 已指定出口";
                if (number(path, "socketMatch") == 1)
                    line += L" · 本地端口一致";
                else if (number(path, "socketMatch") == 0)
                    line += L" · 本地端口不符";
                line += L" · 系统接受/发往映射 " + count("sent", 4096) + L"/" + count("toMapped", 4096);
                line += L" · 不可达/拒绝 " + count("unreachable", 4096) + L"/" + count("denied", 4096);
                line += L" · 收包/异端口/未知来源/校验失败 " + count("datagrams", 4096) + L"/" +
                        count("otherPort", 4096) + L"/" + count("unknown", 4096) + L"/" +
                        count("rejected", 4096);
                if (number(path, "checks") > 0)
                    line +=
                        L" · 首末检查 " + count("firstMs", 60000) + L"–" + count("lastMs", 60000) + L" ms";
                if (flag(path, "checkFromStun"))
                    line += L" · 对端检查收到来自 STUN 服务地址的回复，已忽略";
                if (number(path, "afterPeer") == 1)
                    line += L" · 获悉对端检查映射后仍向映射发送";
                if (number(path, "sameExit") == 1)
                    line += L" · 映射地址相同";
                if (flag(path, "nearby"))
                    line += L" · 存在相同网段，未确认局域网互通";
            }
            line += flag(path, "nominated") ? L" · 已提名" : L" · 未提名";
            line += flag(path, "open") ? L" · 已打开" : L" · 未打开";
            if (direct && flag(path, "selected"))
                line += L" · 已选用";
            else if (flag(path, "wasSelected") || flag(path, "selected"))
                line += L" · 曾选用";
            rows.emplace_back(std::move(title), std::move(line));
        }
    };
    describe(viewer, L"控制端");
    describe(host, L"被控端");
    return rows;
}

QualityRows Runtime::quality(bool copy) const {
    auto channel = remote.load();
    auto local = channel ? channel->diagnostics() : Json{};
    const auto& other = channel ? channel->peer_info() : Json{};
    // Phase changes are recorded before the media workers switch rounds.
    // Use the same transport snapshot for both the phase and its selection.
    auto rows =
        quality_rows(as_host ? local : other, as_host ? other : local, web_peer, flag(local, "direct"),
                     channel ? str(local, "stage") : "waiting", copy, as_host);
    if (!copy) {
        // The address the peer sees can differ from our local candidate behind NAT.
        // Only render this echo for the current direct path, never for a previous call.
        const bool live = channel && verified && direct() && channel->direct();
        auto [mine, peer_ip] = live ? channel->selected_ips() : std::pair<string,string>{};
        const auto local_ip = live && !observed_ip.empty() ? wide(observed_ip)
                             : !mine.empty() ? wide(mine) + L"（本地候选）" : L"—";
        const auto other_ip = peer_ip.empty() ? L"—" : wide(peer_ip);
        rows.emplace(rows.begin() + 8, L"控制端 IP", as_host ? other_ip : local_ip);
        rows.emplace(rows.begin() + 9, L"被控端 IP", as_host ? local_ip : other_ip);
    }
    if (files_only) {
        std::erase_if(rows, [](const auto& row) {
            const auto& key = row.first;
            return key == L"帧往返" || key == L"帧率" || key == L"接收带宽" || key == L"传输画面" ||
                   key == L"编码 / 解码" || key == L"屏幕采集";
        });
    }
    return rows;
}

void Runtime::record(wstring text) {
    const auto at = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - log_start).count();
    auto line = L"+" + std::to_wstring(at) + L" ms  " + text.substr(0, 8192) + L"\r\n";
    log_size += line.size();
    timeline.push_back(std::move(line));
    while (timeline.size() > 256 || log_size > 96 * 1024) {
        log_size -= timeline.front().size();
        timeline.pop_front();
    }
}

void Runtime::record_error(const string& code) {
    static const std::set<string> known{"address",
                                        "credentials",
                                        "version",
                                        "unauthorized",
                                        "server",
                                        "certificate",
                                        "dns",
                                        "connect",
                                        "websocket",
                                        "disconnect",
                                        "limit",
                                        "transfer",
                                        "identity",
                                        "crypto",
                                        "disabled",
                                        "busy",
                                        "denied",
                                        "timeout",
                                        "locked",
                                        "lock_off",
                                        "lock_service",
                                        "lock_system",
                                        "lock_authorization",
                                        "revoked",
                                        "expired_call",
                                        "input",
                                        "settings_restore",
                                        "settings_lock",
                                        "capture",
                                        "hevc_encoder",
                                        "hevc_decoder",
                                        "frame",
                                        "offline",
                                        "permission",
                                        "direct",
                                        "conflict",
                                        "signaling",
                                        "forbidden",
                                        "save",
                                        "save_access"};
    record(L"错误  " + (known.contains(code) ? wide(code) : wstring(L"其他")));
}

void Runtime::record_path() {
    static const Labels phases{
        {"waiting", L"等待对端"},     {"gathering", L"收集候选"}, {"checking", L"检查连通性"},
        {"channel", L"建立数据通道"}, {"heartbeat", L"验证心跳"}, {"direct", L"直连已建立"},
        {"relay", L"中转已建立"}, {"relaying", L"正在连接中转"}, {"relay_off", L"中转未开启"},
        {"relay_failed", L"中转失败"},
        {"retry", L"准备重试"},       {"failed", L"直连失败"},    {"disabled", L"网卡不可用"}};
    const auto channel = remote.load();
    if (!channel)
        return;
    auto info = channel->diagnostics();
    auto line =
        L"协商轮次 " + std::to_wstring(number(info, "round", 0)) + L"  " + label(phases, channel->phase());
    if (channel->phase() == "direct" || channel->phase() == "relay" || channel->phase() == "retry" || channel->phase() == "failed")
        for (const auto& [key, value] : quality(true))
            line += L"\r\n    " + key + L"  " + value;
    record(std::move(line));
}

string Runtime::diagnostics_log() const {
    SYSTEMTIME utc{};
    GetSystemTime(&utc);
    wchar_t stamp[32]{};
    swprintf_s(stamp, L"%04d-%02d-%02dT%02d:%02d:%02dZ", utc.wYear, utc.wMonth, utc.wDay, utc.wHour,
               utc.wMinute, utc.wSecond);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - log_start);
    wstring output = L"NestLink " + wide(string(version)) + L"  Windows  " + stamp +
                     L"\r\n脱敏日志 · 仅本次运行，时间相对程序启动 · 导出时已运行 " +
                     std::to_wstring(elapsed.count()) + L" ms\r\n";
    for (const auto& line : timeline)
        output += line;
    if (remote.load()) {
        output += L"\r\n当前连接\r\n";
        for (const auto& [key, value] : quality(true))
            output += key + L"  " + value + L"\r\n";
    }
    return "\xef\xbb\xbf" + utf8(output);
}

string Runtime::route_phase() const {
    if (call == CallState::recovering)
        return "recovering";
    if (connected())
        return relayed() ? "relay" : "direct";
    if (auto channel = remote.load())
        return channel->pairing() ? "measuring" : channel->phase();
    return "waiting";
}

wstring Runtime::route_label() const {
    const auto phase = route_phase();
    if (phase == "direct" || phase == "relay") {
        auto channel = remote.load();
        const int rtt = !channel  ? -1
                        : as_host ? channel->transport_rtt()
                                  : number(channel->peer_info(), "rtt");
        const wstring name = phase == "relay" ? L"中转" : L"直连";
        return rtt < 0 || rtt > 9999 ? name : name + L" · " + std::to_wstring(rtt) + L" ms";
    }
    if (phase == "relaying")
        return L"正在连接中转";
    if (phase == "relay_failed")
        return L"中转失败";
    if (phase == "relay_off")
        return L"中转未开启";
    if (phase == "disabled")
        return L"网卡不可用";
    if (phase == "failed")
        return L"直连失败";
    if (phase == "recovering" || phase == "retry")
        return L"正在重连";
    return L"正在连接";
}

bool Runtime::can_switch_path() const {
    return !as_host && !files_only && call == CallState::viewing && verified && call_relay_allowed() &&
           (connected() || route_phase() == "failed" || route_phase() == "relay_failed" ||
            route_phase() == "disabled");
}

void Runtime::switch_path(bool relay) {
    if (auto channel = remote.load(); channel && can_switch_path()) {
        admission.mode = relay ? "relay" : "auto";
        if (visit)
            visit->route = admission.mode;
        channel->set_route(admission.mode, true);
        if (channel->phase() == "relay_failed" ||
            (!relay && (channel->relayed() || channel->phase() == "failed" || channel->phase() == "disabled")))
            channel->retry_route();
        if (wake)
            wake();
    }
}

bool Runtime::can_retry_direct() const {
    auto channel = remote.load();
    return channel && verified && !channel->connected() && channel->phase() != "disabled" &&
           channel->phase() != "relay_off" && channel->phase() != "relaying";
}

void Runtime::retry_direct() {
    if (can_retry_direct()) {
        // A system proxy or DNS change may leave adapter addresses unchanged.
        ice.refresh_local();
        update_ice(IceChange::discovery);
        auto channel = remote.load();
        if (channel->phase() == "relay_failed") {
            channel->retry_route();
            return;
        }
        // Recheck the adapter on a manual retry, without discarding a
        // measurement still running on that very same physical binding.
        channel->configure(call_options(), channel->pairing() ? IceChange::network : IceChange::restart);
    }
}
} // namespace nl::win

#include "ui.hpp"
#include <bcrypt.h>
#include <ctime>

namespace nl::win {
namespace {
template <class Text> void wipe(Text& text) {
    if (!text.empty())
        SecureZeroMemory(text.data(), text.size() * sizeof(text[0]));
    text.clear();
}

wstring until_text(std::int64_t until) {
    const std::time_t value = until;
    std::tm t{};
    localtime_s(&t, &value);
    wchar_t text[48]{};
    swprintf_s(text, L"%d月%d日 %02d:%02d", t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min);
    return text;
}

wstring assist_error(const string& code) {
    if (code == "control_password")
        return L"控制密码不正确或已过期，本次未连接。\n请重新输入，或点“改为请求确认”。";
    if (code == "throttled")
        return L"尝试次数过多，请稍后再试。";
    if (code == "assist")
        return L"找不到这台设备，请核对编码，并确认对方已开启协助。";
    if (code == "relay_off")
        return L"这台服务器未开放中转，请改用自动或仅直连。";
    if (code == "denied")
        return L"对方拒绝了这次请求。";
    if (code == "timeout")
        return L"等待对方响应超时，可以再试一次。";
    if (code == "closed")
        return L"本次连接已结束，可以重新发起请求。";
    if (code == "save")
        return L"无法保存协助设置，请检查本机存储后重试。";
    if (code == "assist_offline")
        return L"服务器暂时无法连接，请检查地址和网络。";
    return explain(code);
}

std::optional<string> server_url(const wstring& text) {
    if (text.empty())
        return {};
    try {
        return Endpoint::from(utf8(text)).url;
    } catch (...) {
        return {};
    }
}
} // namespace

Window::AssistLayout::AssistLayout(float x, float y) {
    const float l = x + 30, full = card_w - 60, r = l + full, half = (full - 8) / 2;
    tabs[0] = {l, y + 64, half, 36};
    tabs[1] = {r - half, y + 64, half, 36};
    feedback = {l, y + 350, full, 50};
    forget = {l, y + 412, 118, 40};
    close = {r - 228, y + 412, 94, 40};
    primary = {r - 122, y + 412, 122, 40};

    device = {l, y + 110, full, 92};
    code = {l + 16, y + 135, 220, 38};
    side = {r - 218, y + 136, 92, 36}; // stop, or change server while off
    copy = {r - 118, y + 136, 104, 36};
    state = {l + 30, y + 174, full - 46, 20};
    secret = {l, y + 238, full - 116, 42};
    random = {r - 108, y + 238, 108, 42};
    secret_note = {l, y + 283, full, 20};
    days_label = {l, y + 308, 84, 34};
    for (size_t i = 0; i < days.size(); ++i)
        days[i] = {l + 88 + static_cast<float>(i) * 95, y + 308, 87, 34};
    steps = {l, y + 212, full, 188};
    steps_small = {l, y + 312, full, 88};

    server = {l, y + 138, full, 42};
    server_back = {r - 118, y + 107, 118, 27};
    server_card = {l, y + 110, full, 60};
    server_switch = {r - 130, y + 122, 118, 36};
    peer = {l, y + 218, 188, 42};
    pass = {l + 200, y + 218, 260, 42};
    route_label = {l, y + 276, 84, 34};
    for (size_t i = 0; i < routes.size(); ++i)
        routes[i] = {l + 88 + static_cast<float>(i) * 127, y + 276, 118, 34};
    route_note = {l + 88, y + 313, full - 88, 20};
}

// Selection is fill, border, weight and a check mark, not colour alone.
void Window::choice(Box box, const string& key, wstring_view text, bool on, bool enabled) {
    const bool over = enabled && (hover == key || pressed == key);
    const Color back = !enabled ? 0xf0f1f6 : on ? palette::lavender : over ? 0xf8f6ff : palette::white;
    const Color edge = !enabled ? (on ? 0xa4a9bb : 0xe0e2eb)
                       : on     ? palette::purple
                       : over   ? 0xa994f0
                                : 0xbfc3d2;
    const Color tint = !enabled ? 0x7d8296
                       : on     ? palette::purple_dark
                       : over   ? palette::purple
                                : palette::ink;
    canvas.rect(box, back, 8);
    canvas.stroke(box, edge, 8, on ? 1.6f : 1.f);
    if (enabled) {
        add(box, key);
        focus(box, key);
    }
    if (!on) {
        canvas.text(box, text, 13.5f, tint, false, Align::center);
        return;
    }
    const float left = box.x + std::max(4.f, (box.w - label_width(text, 13.5f) - 21) / 2);
    canvas.icon(Icon::check, left, box.y + (box.h - 15) / 2, 15, tint, 2.2f);
    canvas.text({left + 21, box.y, box.right() - left - 21, box.h}, text, 13.5f, tint, true);
}

// One tab stop per group. Arrow keys move inside it.
void Window::choices(std::initializer_list<Option> options) {
    const auto start = tab_order.size();
    std::vector<string> keys;
    const Option* stop = nullptr;
    for (const auto& o : options) {
        choice(o.box, o.key, o.text, o.on, o.enabled);
        if (!o.enabled)
            continue;
        keys.push_back(o.key);
        if (!stop || o.key == focused || (o.on && stop->key != focused))
            stop = &o;
    }
    tab_order.resize(start);
    if (stop) {
        tab_order.push_back(stop->key);
        groups.push_back(std::move(keys));
    }
}

void Window::feedback(Box b, wstring_view text, Tone tone) {
    using namespace palette;
    const bool bad = tone == Tone::bad, warn = tone == Tone::warn, good = tone == Tone::good;
    const Color back = bad ? rose : warn ? 0xfff5e4 : good ? mint : backdrop;
    const Color edge = bad ? 0xf2c3cd : warn ? 0xf0dbb8 : good ? 0xbfe6d8 : palette::line;
    const Color mark = bad ? red : warn ? amber : good ? green : purple;
    canvas.rect(b, back, 10);
    canvas.stroke(b, edge, 10);
    canvas.icon(good          ? Icon::check
                : bad || warn ? Icon::alert
                              : Icon::shield,
                b.x + 14, b.y + (b.h - 18) / 2, 18, mark);
    canvas.text({b.x + 42, b.y + 5, b.w - 56, b.h - 10}, text, 13, ink, false, Align::left, true);
}

bool Window::assist_locked() const {
    return desktop_shared || runtime.call != CallState::idle || runtime.assist.saving ||
           runtime.status == Status::signing_in;
}

// The button names what will really happen. Only the length is read here.
wstring Window::assist_action() const {
    const bool typed = GetWindowTextLengthW(edits[2]) > 0;
    if (assist_ui.tab == guest::Tab::view)
        return typed || assist_ui.needs_password ? L"用密码连接" : L"请求连接";
    const auto& me = runtime.assist;
    if (me.saving)
        return L"正在保存…";
    if (me.link == guest::Link::off)
        return L"开启协助";
    const bool live = me.password && !guest::expired(me, std::time(nullptr));
    return live && !typed ? L"更新有效期" : L"保存密码";
}

bool Window::assist_server_shown() const {
    const bool open =
        runtime.profile.address.empty() || assist_ui.other[static_cast<size_t>(assist_ui.tab)];
    return open && (assist_ui.tab == guest::Tab::view || !runtime.signed_in());
}

// Another server's relay policy is unknown until it answers.
bool Window::assist_relay() const {
    return assist_server_shown() || !runtime.online() || runtime.relay_allowed();
}

void Window::draw_assist(float x, float y) {
    const AssistLayout at(x, y);
    const bool host = assist_ui.tab == guest::Tab::host, open = !assist_locked();
    choices({{at.tabs[0], "assist_host", L"让别人控制本机", host, open},
             {at.tabs[1], "assist_view", L"控制别人的电脑", !host, open}});
    if (host)
        draw_assist_host(at);
    else
        draw_assist_view(at);
}

void Window::assist_steps(Box b) {
    using namespace palette;

    struct Step {
        const wchar_t *title, *detail;
    };

    constexpr std::array<Step, 3> steps{{
        {L"开启协助，复制设备编码", L"这台电脑的 9 位编码固定不变。"},
        {L"把服务器地址和编码发给对方", L"对方在“控制别人的电脑”里填写地址和编码。"},
        {L"在本机确认，或设置控制密码", L"密码正确时，对方可直接操作本机。"},
    }};
    canvas.rect(b, backdrop, 12);
    const float row = (b.h - 16) / 3;
    const bool roomy = row >= 48;
    for (size_t i = 0; i < steps.size(); ++i) {
        const float middle = b.y + 8 + (static_cast<float>(i) + 0.5f) * row;
        canvas.circle(b.x + 28, middle, 11, lavender);
        canvas.text({b.x + 17, middle - 11, 22, 22}, std::to_wstring(i + 1), 12.5f, purple_dark, true,
                    Align::center);
        canvas.text({b.x + 52, roomy ? middle - 22 : middle - 11, b.w - 68, 22}, steps[i].title, 13.5f, ink,
                    true);
        if (roomy)
            canvas.text({b.x + 52, middle + 1, b.w - 68, 20}, steps[i].detail, 12.5f, mid);
    }
}

void Window::draw_assist_host(const AssistLayout& at) {
    using namespace palette;
    const auto& me = runtime.assist;
    const bool on = me.link != guest::Link::off, online = me.link == guest::Link::online;
    const bool server = assist_server_shown(), locked = assist_locked();
    const bool blocked = runtime.signed_in() && !runtime.profile.allow;
    const bool setup = !server && on && !me.code.empty();
    const bool dead = guest::expired(me, std::time(nullptr));
    const float full = AssistLayout::card_w - 60;

    canvas.rect(at.device, backdrop, 12);
    canvas.stroke(at.device, online ? 0xc9bff5 : palette::line, 12);
    canvas.text({at.code.x, at.device.y + 7, 300, 20}, L"本机设备编码 · 固定不变，永不过期", 12.5f, mid);
    if (me.code.empty() || server)
        canvas.text(at.code, on ? L"连接后显示" : L"开启后显示", 18, mid, true);
    else
        canvas.text(at.code, wide(guest::grouped(me.code)), 30, purple, true);
    if (on)
        button(at.side, "assist_listen", L"停止接受", Style::normal, {}, !locked);
    else if (!runtime.signed_in() && !runtime.profile.address.empty())
        button(at.side, "assist_server", server ? L"取消更换" : L"更换服务器", Style::normal, {}, !locked);
    button(at.copy, "assist_copy", L"复制编码", Style::normal, Icon::copy,
           !server && assistance_code(me.code) && !locked);

    wstring state;
    Color tint = mid;
    if (me.link == guest::Link::off) {
        state = L"未开启协助";
        if (!server)
            state += L" · " + wide(runtime.profile.address);
    } else if (me.link == guest::Link::connecting) {
        state = L"正在连接服务器…";
        tint = amber;
    } else if (online) {
        state = L"已开启 · " + wide(runtime.profile.address);
        tint = green;
    } else {
        state = assist_error(me.error);
        tint = red;
    }
    canvas.circle(at.state.x - 9, at.state.y + 10, 3.5f, tint);
    canvas.text(at.state, state, 12.5f, tint);
    tip(at.state, state);

    wstring text;
    Tone tone = Tone::warn;
    if (!validation.empty()) {
        text = validation;
        tone = Tone::bad;
    } else if (blocked) {
        text = L"请先在“远程控制”页打开“允许远程控制本机”。";
    } else if (!assist_ui.done.empty()) {
        text = assist_ui.done;
        tone = Tone::good;
    } else if (setup && !desktop_shared) {
        if (!online) {
            text = L"连接服务器后才能保存控制密码。";
        } else if (!assist_ui.days) {
            text = L"保存后，知道密码的人可直接操作本机。\n永久密码不会过期，不用时请停用。";
        } else {
            tone = Tone::info;
            text = dead ? L"原密码已过期，用它连接会被拒绝。\n对方不填密码时，你仍可在本机确认。"
                   : me.password
                       ? L"密码正确时，对方可以直接操作本机。\n对方不填密码时，每次都需要你在本机确认。"
                       : L"未设置密码时，每次连接都需要你在本机确认。\n保存后，输入正确密码的人可直接操作本"
                         L"机。";
        }
    }

    if (server) {
        field(0, {at.secret.x, at.secret.y, full, at.secret.h}, L"服务器地址",
              L"例如  console.example.com");
        canvas.text(at.secret_note, L"本机只在这台服务器登记设备编码，无需账号。", 12.5f, mid);
        if (text.empty())
            assist_steps(at.steps_small);
    } else if (!setup) {
        Box area = at.steps;
        if (!text.empty())
            area.h = at.feedback.y - 10 - area.y;
        assist_steps(area);
    } else {
        wstring status = L"未设置，每次都需你确认";
        if (dead)
            status = L"已过期，请设置新密码";
        else if (me.password)
            status = me.until ? L"有效至 " + until_text(me.until) : wstring(L"永久有效");
        canvas.text({at.secret.x + 110, at.secret.y - 26, full - 110, 21}, status, 12.5f,
                    dead           ? red
                    : !me.password ? mid
                    : me.until     ? green
                                   : amber,
                    false, Align::right);
        if (desktop_shared) {
            canvas.text({at.secret.x, at.secret.y - 26, 110, 21}, L"控制密码", 13, ink, true);
            feedback({at.secret.x, at.secret.y, full, 62},
                     L"远控进行中，控制密码和有效期已锁定。\n结束本次协助后才能修改。", Tone::warn);
        } else {
            field(2, at.secret, L"控制密码",
                  me.password && !dead ? L"已设置，输入新密码可更换" : L"自定义密码或随机生成", true);
            button(at.random, "assist_random", L"随机生成", Style::normal, {}, !locked);
            canvas.text(at.secret_note, L"8–32 位，需含英文字母和数字，区分大小写。本机只存校验值。", 12.5f,
                        mid);
            canvas.text(at.days_label, L"密码有效期", 13, ink, true);
            const int days = assist_ui.days;
            choices({{at.days[0], "assist_days_0", L"1 天", days == guest::lifetimes[0], !locked},
                     {at.days[1], "assist_days_1", L"3 天", days == guest::lifetimes[1], !locked},
                     {at.days[2], "assist_days_2", L"7 天", days == guest::lifetimes[2], !locked},
                     {at.days[3], "assist_days_3", L"永久", days == guest::lifetimes[3], !locked}});
            if (me.password)
                button(at.forget, "assist_forget", L"停用密码", Style::quiet, {}, !locked);
        }
    }
    if (!text.empty())
        feedback(at.feedback, text, tone);
    button(at.close, "cancel", L"关闭");
    button(at.primary, "confirm", assist_action(), Style::primary, {},
           !locked && !blocked && (!on || online));
}

void Window::draw_assist_view(const AssistLayout& at) {
    using namespace palette;
    const bool open = !assist_locked(), other = assist_server_shown(), relay = assist_relay();
    const bool typed = GetWindowTextLengthW(edits[2]) > 0;
    if (other) {
        field(0, at.server, L"对方使用的服务器", L"例如  console.example.com");
        if (!runtime.profile.address.empty())
            button(at.server_back, "assist_server", L"使用当前服务器", Style::quiet, {}, open);
    } else {
        const auto& b = at.server_card;
        const auto address = wide(runtime.profile.address);
        canvas.rect(b, backdrop, 12);
        canvas.stroke(b, palette::line, 12);
        canvas.text({b.x + 16, b.y + 8, b.w - 162, 20}, L"通过当前服务器连接", 12.5f, mid);
        canvas.text({b.x + 16, b.y + 28, b.w - 162, 24}, address, 14.5f, ink, true);
        tip({b.x + 16, b.y + 8, b.w - 162, 44}, address);
        button(at.server_switch, "assist_server", L"使用其他服务器", Style::normal, {}, open);
    }
    field(1, at.peer, L"对方的设备编码（9 位数字）", L"例如 482 615 930");
    field(2, at.pass, assist_ui.needs_password ? L"控制密码" : L"控制密码（可不填）",
          assist_ui.needs_password ? L"请重新输入控制密码" : L"不填则由对方确认", true);

    const auto& route = assist_ui.route;
    canvas.text(at.route_label, L"连接方式", 13, ink, true);
    choices({{at.routes[0], "assist_route_auto", L"自动", route == "auto", open},
             {at.routes[1], "assist_route_direct", L"仅直连", route == "direct", open},
             {at.routes[2], "assist_route_relay", L"始终中转", route == "relay", open && relay}});
    const bool known = !other && runtime.online();
    const wchar_t* note = L"只使用直连，网络不通时连接会失败。";
    if (route == "relay")
        note = !relay  ? L"此服务器未开放中转，请改选自动或仅直连。"
               : known ? L"跳过直连，经服务器转发，延迟可能更高。"
                       : L"只走服务器中转，服务器未开放时会连接失败。";
    else if (route == "auto")
        note = !relay  ? L"此服务器未开放中转，目前只会尝试直连。"
               : known ? L"优先直连，连不上时自动经服务器中转。"
                       : L"优先直连，连不上且服务器允许时改用中转。";
    canvas.text(at.route_note, note, 12.5f, route == "relay" && !relay ? amber : mid);

    if (!validation.empty())
        feedback(at.feedback, validation, Tone::bad);
    else if (typed)
        feedback(at.feedback,
                 L"将验证控制密码，通过后直接连接。\n密码错误或过期时会停止，不会改为请求确认。",
                 Tone::info);
    else if (assist_ui.needs_password)
        feedback(at.feedback, L"上次的密码已清除，请重新输入。\n如果没有密码，请点“改为请求确认”。",
                 Tone::warn);
    else
        feedback(at.feedback, L"未填密码，将请求对方在电脑前确认。\n对方可以选择仅查看或允许操作。",
                 Tone::info);
    if (assist_ui.needs_password)
        button(at.forget, "assist_ask", L"改为请求确认", Style::normal, {}, open);
    button(at.close, "cancel", L"关闭");
    button(at.primary, "confirm", assist_action(), Style::primary, {}, open);
}

void Window::draw_assist_waiting(float x, float y, float w) {
    using namespace palette;
    const Box b{x + 30, y + 68, w - 60, 88};
    const auto code = guest::device_code(assist_ui.code);
    const auto print = runtime.fingerprint();
    canvas.rect(b, backdrop, 12);
    canvas.stroke(b, palette::line, 12);
    canvas.text({b.x + 16, b.y + 10, 72, 30}, L"设备编码", 13, mid);
    canvas.text({b.x + 92, b.y + 10, b.w - 108, 30}, code ? wide(guest::grouped(*code)) : assist_ui.code,
                18, ink, true);
    canvas.text({b.x + 16, b.y + 48, 72, 30}, L"安全码", 13, mid);
    canvas.text({b.x + 92, b.y + 48, b.w - 108, 30}, print.empty() ? wstring(L"正在获取…") : wide(print),
                15, print.empty() ? muted : purple, true);
    canvas.text({x + 30, y + 162, w - 60, 22},
                assist_ui.secret ? L"密码验证成功后直接连接，失败则停止。"
                                 : L"请与对方核对安全码，等待对方在电脑前确认。",
                12.5f, mid);
}

void Window::mask_secret(bool masked) {
    show_password = !masked;
    SendMessageW(edits[2], EM_SETPASSWORDCHAR, masked ? L'\x25cf' : 0, 0);
    InvalidateRect(edits[2], nullptr, TRUE);
}

void Window::assist_open() {
    auto last = std::exchange(assist_ui, AssistUi{});
    assist_ui.tab = last.tab;
    assist_ui.days = runtime.assist.days;
    assist_ui.route = runtime.profile.route;
    if (!last.retry && runtime.profile.address.empty() && login_draft)
        set_edit(0, (*login_draft)[0]);
    if (last.retry) {
        assist_ui.other = last.other;
        assist_ui.route = last.route;
        set_edit(0, last.server[1]);
        set_edit(1, last.code);
    }
    if (assist_ui.route == "relay" && !assist_relay())
        assist_ui.route = "auto";
    mask_secret(true);
}

void Window::assist_leave(Modal next) {
    assist_ui.closed = false;
    if (modal == Modal::assist && show_password)
        mask_secret(true);
    if (next != Modal::waiting)
        assist_ui.pending = false;
}

// Paint first: an EDIT can only take focus once it is visible.
void Window::assist_focus(int index) {
    focused.clear();
    SetFocus(window);
    invalidate();
    UpdateWindow(window);
    if (index < 0)
        index = assist_server_shown() ? 0 : assist_ui.tab == guest::Tab::view ? 1 : -1;
    if (index >= 0 && visible[index]) {
        SetFocus(edits[index]);
        SendMessageW(edits[index], EM_SETSEL, 0, -1);
    }
}

void Window::assist_tab(guest::Tab tab) {
    if (modal != Modal::assist) {
        assist_ui.tab = tab;
        set_modal(Modal::assist);
        return;
    }
    if (tab == assist_ui.tab)
        return;
    if (assist_ui.tab == guest::Tab::view && GetWindowTextLengthW(edits[2]))
        assist_ui.needs_password = true;
    assist_ui.server[static_cast<size_t>(assist_ui.tab)] = edit(0);
    set_edit(2, L""); // this EDIT means a different computer on each tab
    assist_ui.tab = tab;
    set_edit(0, assist_ui.server[static_cast<size_t>(tab)]);
    mask_secret(true);
    validation.clear();
    assist_ui.done.clear();
    assist_focus();
}

void Window::assist_command(const string& key) {
    if (assist_locked())
        return;
    if (key == "assist_host" || key == "assist_view") {
        assist_tab(key == "assist_host" ? guest::Tab::host : guest::Tab::view);
        return;
    }
    if (modal != Modal::assist)
        return;
    const bool host = assist_ui.tab == guest::Tab::host;
    if (key == "eye") {
        mask_secret(show_password);
    } else if (key == "assist_copy" && host && !assist_server_shown()) {
        if (assistance_code(runtime.assist.code))
            copy(wide(runtime.assist.code));
    } else if (key == "assist_server" && (!host || runtime.assist.link == guest::Link::off)) {
        if (!host && GetWindowTextLengthW(edits[2]))
            assist_ui.needs_password = true;
        auto& open = assist_ui.other[static_cast<size_t>(assist_ui.tab)];
        open = !open;
        validation.clear();
        if (!open)
            set_edit(0, L"");
        set_edit(2, L"");
        mask_secret(true);
        if (assist_ui.route == "relay" && !assist_relay())
            assist_ui.route = "auto";
        assist_focus();
    } else if (key == "assist_ask" && !host && assist_ui.needs_password) {
        set_edit(2, L"");
        mask_secret(true);
        assist_ui.needs_password = false;
        assist_submit();
        return;
    } else if (!host && key.starts_with("assist_route_")) {
        const auto route = key.substr(13);
        if (route_choice(route) && (route != "relay" || assist_relay())) {
            assist_ui.route = route;
            if (assist_ui.invalid < 0)
                validation.clear();
        }
    } else if (host && key == "assist_listen" && runtime.assist.link != guest::Link::off) {
        if (!guest_port.listen || !guest_port.listen(false, ""))
            validation = assist_error("save");
        else {
            set_edit(2, L"");
            mask_secret(true);
            assist_focus();
        }
    } else if (host && !assist_server_shown() && runtime.assist.link != guest::Link::off) {
        if (key.starts_with("assist_days_") && key.size() == 13 && key[12] >= '0' && key[12] <= '3') {
            assist_ui.days = guest::lifetimes[static_cast<size_t>(key[12] - '0')];
            assist_ui.done.clear();
        } else if (key == "assist_random") {
            auto made = guest::random_password([](unsigned char* data, size_t size) {
                return BCryptGenRandom(nullptr, data, static_cast<ULONG>(size),
                                       BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
            });
            if (made.empty()) {
                notice(L"暂时无法生成密码，请自行输入", true);
            } else {
                set_edit(2, wide(made));
                mask_secret(false);
                validation.clear();
                wipe(made);
            }
        } else if (key == "assist_forget" && runtime.assist.password) {
            if (guest_port.forget && guest_port.forget()) {
                set_edit(2, L"");
                mask_secret(true);
                assist_ui.done = L"已停用控制密码，之后每次连接都需你确认。";
            } else {
                if (validation.empty())
                    validation = assist_error("save");
            }
        }
    }
    invalidate();
}

void Window::assist_submit() {
    if (assist_locked())
        return;
    auto fail = [this](int index, wstring text) {
        validation = std::move(text);
        assist_ui.invalid = index;
        assist_focus(index);
    };
    validation.clear();
    assist_ui.invalid = -1;
    assist_ui.done.clear();
    const bool other = assist_server_shown();
    string server;
    if (other) {
        auto url = server_url(edit(0));
        if (!url)
            return fail(0, L"请输入服务器地址，例如 console.example.com。");
        server = *url;
    }
    auto secret = assist_ui.tab == guest::Tab::host && other ? wstring{} : edit(2);

    struct Clean {
        wstring& text;

        ~Clean() { wipe(text); }
    } clean{secret}; // every return path

    if (assist_ui.tab == guest::Tab::view) {
        const auto code = guest::device_code(edit(1));
        if (!code)
            return fail(1, L"请输入对方的 9 位设备编码。");
        if ((!other || server == runtime.profile.address) && *code == runtime.assist.code)
            return fail(1, L"这是本机的设备编码，请输入对方的。");
        if (secret.empty() && assist_ui.needs_password)
            return fail(2, L"请重新输入控制密码。\n如果没有密码，请点“改为请求确认”。");
        if (!secret.empty() && !guest::password_ok(secret))
            return fail(2, L"控制密码为 8–32 位，需同时包含字母和数字。");
        if (assist_ui.route == "relay" && !assist_relay())
            return fail(-1, assist_error("relay_off"));
        const bool used = !secret.empty();
        guest::Target target{other ? server : runtime.profile.address, *code, utf8(secret),
                             assist_ui.route};
        assist_ui.other[1] = other;
        assist_ui.server[1] = edit(0);
        assist_ui.code = edit(1);
        assist_ui.secret = used;
        assist_ui.pending = true; // before connect(): it may fail synchronously
        set_edit(2, L"");
        mask_secret(true);
        const bool sent = guest_port.connect && guest_port.connect(target);
        wipe(target.password);
        if (!assist_ui.pending)
            return; // a synchronous failure already restored the form with its own reason
        if (!sent) {
            assist_failed("offline");
            return;
        }
        if (modal != Modal::waiting)
            set_modal(Modal::waiting);
        return;
    }

    const auto& me = runtime.assist;
    const bool on = me.link != guest::Link::off;
    if ((runtime.signed_in() && !runtime.profile.allow) || (on && me.link != guest::Link::online))
        return; // the button is disabled and the feedback slot says why
    if (!on) {
        if (!guest_port.listen || !guest_port.listen(true, server))
            return fail(-1, L"开启协助失败，请检查服务器地址。");
        assist_ui.other[0] = false;
        set_edit(0, L"");
        set_edit(2, L"");
        mask_secret(true);
        assist_ui.days = me.days;
    } else {
        if (secret.empty() && (!me.password || guest::expired(me, std::time(nullptr))))
            return fail(2, L"请输入密码，或点“随机生成”。");
        if (!secret.empty() && !guest::password_ok(secret))
            return fail(2, L"密码需为 8–32 位，同时包含数字和字母，不含空格。");
        auto plain = utf8(secret);
        const bool saved = guest_port.password && guest_port.password(plain, assist_ui.days);
        wipe(plain);
        if (!saved)
            return fail(2, assist_error("save"));
    }
    invalidate();
}

// Keeps server and code, drops the password, never retries by itself and never
// lets an empty field turn a failed password attempt into an approval request.
void Window::assist_failed(const string& code) {
    if (!assist_ui.pending && !assist_ui.closed)
        return;
    if (assist_ui.pending) {
        const bool used = assist_ui.secret;
        assist_ui.retry = true;
        assist_ui.tab = guest::Tab::view;
        set_modal(Modal::assist);
        assist_ui.needs_password = used;
    }
    assist_ui.closed = code == "closed";
    assist_ui.invalid = code == "control_password" ? 2 : code == "assist" ? 1 : -1;
    validation = code == "disconnect" ? L"连接已中断，请检查网络后重试。" : assist_error(code);
    if (assist_ui.needs_password && (code == "timeout" || code == "throttled" || code == "closed"))
        validation += L"\n密码已清除，请重新输入，或改为请求确认。";
    assist_focus(assist_ui.needs_password && code != "assist" ? 2 : 1);
}

// Never leave the password field open on a shared desktop.
void Window::assist_shared() {
    if (modal == Modal::assist)
        set_modal(Modal::none);
    if (!runtime.signed_in()) {
        set_edit(2, L"");
        mask_secret(true);
    }
}
} // namespace nl::win

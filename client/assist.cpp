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
        return L"控制密码不正确或已过期。清空密码可改为请求对方确认。";
    if (code == "throttled")
        return L"尝试次数过多，请稍后再试。";
    if (code == "assist")
        return L"找不到这台设备，请核对编码，并确认对方已开启协助。";
    if (code == "relay_off")
        return L"这台服务器未开放中转，请改用自动或仅直连。";
    if (code == "denied")
        return L"对方拒绝了这次请求。";
    if (code == "timeout")
        return L"对方没有及时确认，可以再试一次。";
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
    code = {l, y + 130, 250, 42};
    listen = {r - 200, y + 132, 96, 38};
    copy = {r - 96, y + 132, 96, 38};
    state = {l, y + 176, full - 112, 22};
    change = {r - 104, y + 174, 104, 26};
    secret = {l, y + 242, full - 116, 42};
    random = {r - 108, y + 242, 108, 42};
    secret_note = {l, y + 288, full, 20};
    days_label = {l, y + 314, 84, 34};
    for (size_t i = 0; i < days.size(); ++i)
        days[i] = {l + 88 + static_cast<float>(i) * 94, y + 314, 88, 34};
    explain = {l, y + 354, full, 40};
    server_back = {r - 124, y + 108, 124, 26};
    server = {l, y + 138, full, 42};
    server_card = {l, y + 116, full, 58};
    server_switch = {r - 118, y + 126, 108, 38};
    peer = {l, y + 212, full, 42};
    pass = {l, y + 286, full, 42};
    pass_note = {l, y + 331, full, 20};
    route_label = {l, y + 360, 84, 34};
    for (size_t i = 0; i < routes.size(); ++i)
        routes[i] = {l + 88 + static_cast<float>(i) * 126, y + 360, 120, 34};
    forget = {l, y + 412, 108, 40};
    close = {r - 228, y + 412, 94, 40};
    primary = {r - 122, y + 412, 122, 40};
}

// Selection is a check mark and a ring, not colour alone.
void Window::choice(Box box, const string& key, wstring_view text, bool on, bool enabled) {
    button(box, key, text, Style::normal, on ? std::optional<Icon>{Icon::check} : std::optional<Icon>{},
           enabled);
    if (on)
        canvas.stroke(box, palette::purple, 9, 1.8f);
}

bool Window::assist_server_shown() const {
    const bool open =
        runtime.profile.address.empty() || assist_ui.other[static_cast<size_t>(assist_ui.tab)];
    return open && (assist_ui.tab == guest::Tab::view || !runtime.signed_in());
}

// Another server's relay policy is unknown until it answers.
bool Window::assist_relay() {
    return assist_server_shown() || !runtime.signed_in() || runtime.relay_allowed();
}

void Window::draw_assist(float x, float y) {
    const AssistLayout at(x, y);
    const bool host = assist_ui.tab == guest::Tab::host;
    choice(at.tabs[0], "assist_host", L"让别人控制本机", host);
    choice(at.tabs[1], "assist_view", L"控制别人的电脑", !host);
    if (host)
        draw_assist_host(at);
    else
        draw_assist_view(at);
}

void Window::draw_assist_host(const AssistLayout& at) {
    using namespace palette;
    const auto& me = runtime.assist;
    const bool on = me.link != guest::Link::off, server = assist_server_shown();
    const bool blocked = runtime.signed_in() && !runtime.profile.allow;
    const float full = AssistLayout::card_w - 60;

    canvas.text({at.code.x, at.code.y - 20, full, 20}, L"本机设备编码 · 固定不变，永不过期", 12.5f, muted);
    if (me.code.empty())
        canvas.text(at.code, L"开启后显示", 18, muted, true);
    else
        canvas.text(at.code, wide(guest::grouped(me.code)), 28, purple, true);
    if (on)
        button(at.listen, "assist_listen", L"停止接受");
    button(at.copy, "assist_copy", L"复制编码", Style::normal, {},
           !me.code.empty());

    wstring state;
    Color tint = muted;
    if (blocked) {
        state = L"请先在“远程控制”页允许控制本机。";
        tint = amber;
    } else if (me.link == guest::Link::off) {
        state = L"未开启，别人无法连接本机。";
    } else if (me.link == guest::Link::connecting) {
        state = L"正在连接服务器…";
        tint = amber;
    } else if (me.link == guest::Link::online) {
        state = L"已开启 · " + wide(runtime.profile.address);
        tint = 0x128265;
    } else {
        state = assist_error(me.error);
        tint = red;
    }
    const bool change = !on && !server && !runtime.signed_in();
    canvas.text({at.state.x, at.state.y, change ? at.state.w : full, at.state.h}, state, 12.5f, tint);
    if (change)
        button(at.change, "assist_server", L"更换服务器", Style::quiet);
    canvas.rect({at.secret.x, at.secret.y - 36, full, 1}, palette::line);

    if (server) {
        field(0, {at.secret.x, at.secret.y, full, at.secret.h}, L"服务器地址",
              L"例如  console.example.com");
        canvas.text(at.secret_note,
                    validation.empty() ? wstring(L"本机只在这台服务器登记设备编码，无需账号。") : validation,
                    12.5f, validation.empty() ? muted : red);
    } else if (!on || me.code.empty()) {
        canvas.text({at.secret.x, at.secret.y - 10, full, 64},
                    L"开启后可用固定的 9 位设备码邀请协助。\n可以设置控制密码，也可以每次在本机确认。",
                    13, mid, false, Align::left, true);
        if (!validation.empty())
            canvas.text({at.secret.x, at.secret.y + 60, full, 36}, validation, 12.5f, red);
    } else if (desktop_shared) {
        canvas.text({at.secret.x, at.secret.y, full, 42}, L"远控进行中，结束后才能修改控制密码。", 14,
                    amber);
    } else {
        const bool dead = guest::expired(me, std::time(nullptr));
        wstring status = L"未设置，每次都需你确认";
        if (dead)
            status = L"已过期，请设置新密码";
        else if (me.password)
            status = me.until ? L"有效至 " + until_text(me.until) : wstring(L"永久有效");
        canvas.text({at.secret.x + 110, at.secret.y - 26, full - 110, 21}, status, 12.5f,
                    dead ? red : muted, false, Align::right);
        field(2, at.secret, L"控制密码",
              me.password && !dead ? L"已设置，输入新密码可更换" : L"可不填，8–32 位数字和字母", true);
        button(at.random, "assist_random", L"随机生成", Style::normal, {}, !me.saving);
        canvas.text(at.secret_note,
                    validation.empty() ? wstring(L"需同时包含数字和字母，区分大小写。密码只保存在本机。")
                                       : validation,
                    12.5f, validation.empty() ? muted : red);
        canvas.text(at.days_label, L"密码有效期", 13, ink, true);
        constexpr std::array<const wchar_t*, 4> names{L"1 天", L"3 天", L"7 天", L"永久"};
        for (size_t i = 0; i < names.size(); ++i)
            choice(at.days[i], "assist_days_" + std::to_string(i), names[i],
                   assist_ui.days == guest::lifetimes[i]);
        canvas.text(at.explain,
                    assist_ui.days ? L"密码正确的人可直接操作本机，不再询问你。\n不填密码的人，每次都需你在本机点允许。"
                                   : L"密码正确的人可直接操作本机，不再询问你。\n永久密码不会自动失效，不用时请停用。",
                    12.5f, assist_ui.days ? mid : amber, false, Align::left, true);
        if (me.password)
            button(at.forget, "assist_forget", L"停用密码", Style::quiet);
    }
    button(at.close, "cancel", L"关闭");
    button(at.primary, "confirm", me.saving ? L"正在保存…" : on ? L"保存密码" : L"开启协助",
           Style::primary, {}, !desktop_shared && !me.saving && !blocked &&
           (!on || me.link == guest::Link::online));
}

void Window::draw_assist_view(const AssistLayout& at) {
    using namespace palette;
    if (assist_server_shown()) {
        field(0, at.server, L"对方的服务器", L"例如  console.example.com");
        if (!runtime.profile.address.empty())
            button(at.server_back, "assist_server", L"使用当前服务器", Style::quiet);
    } else {
        const auto& b = at.server_card;
        canvas.rect(b, 0xf6f7fb, 10);
        canvas.text({b.x + 14, b.y + 7, b.w - 144, 20}, L"当前服务器", 12.5f, muted);
        canvas.text({b.x + 14, b.y + 27, b.w - 144, 24}, wide(runtime.profile.address), 14, ink, true);
        button(at.server_switch, "assist_server", L"跨网协助");
    }
    field(1, at.peer, L"对方的设备编码", L"9 位数字，例如 482 615 930");
    field(2, at.pass, L"控制密码（可不填）", L"不填则由对方确认", true);
    canvas.text(at.pass_note,
                validation.empty() ? wstring(L"密码正确时可直接操作。不填则需对方在电脑前确认。")
                                   : validation,
                12.5f, validation.empty() ? muted : red);
    canvas.text(at.route_label, L"连接方式", 13, ink, true);
    choice(at.routes[0], "assist_route_auto", L"自动", assist_ui.route == "auto");
    choice(at.routes[1], "assist_route_direct", L"仅直连", assist_ui.route == "direct");
    choice(at.routes[2], "assist_route_relay", L"中转", assist_ui.route == "relay", assist_relay());
    button(at.close, "cancel", L"关闭");
    button(at.primary, "confirm", L"连接", Style::primary);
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
    if (next != Modal::waiting)
        assist_ui.pending = false;
}

// Paint first: an EDIT can only take focus once it is visible.
void Window::assist_focus(int index) {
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
    assist_ui.server[static_cast<size_t>(assist_ui.tab)] = edit(0);
    assist_ui.tab = tab;
    set_edit(0, assist_ui.server[static_cast<size_t>(tab)]);
    set_edit(2, L""); // this EDIT means a different computer on each tab
    mask_secret(true);
    validation.clear();
    assist_focus();
}

void Window::assist_command(const string& key) {
    if (runtime.hosting() || runtime.call != CallState::idle || runtime.assist.saving)
        return;
    if (key == "assist_host" || key == "assist_view") {
        assist_tab(key == "assist_host" ? guest::Tab::host : guest::Tab::view);
        return;
    }
    if (modal != Modal::assist)
        return;
    if (key == "eye") {
        mask_secret(show_password);
    } else if (key == "assist_copy") {
        if (assistance_code(runtime.assist.code))
            copy(wide(runtime.assist.code));
    } else if (key == "assist_server") {
        auto& open = assist_ui.other[static_cast<size_t>(assist_ui.tab)];
        open = !open;
        validation.clear();
        if (!open)
            set_edit(0, L"");
        if (assist_ui.tab == guest::Tab::host)
            set_edit(2, L"");
        if (assist_ui.route == "relay" && !assist_relay())
            assist_ui.route = "auto";
        assist_focus();
    } else if (key.starts_with("assist_route_")) {
        const auto route = key.substr(13);
        if (route_choice(route) && (route != "relay" || assist_relay()))
            assist_ui.route = route;
    } else if (key == "assist_listen") {
        if (!guest_port.listen || !guest_port.listen(false, ""))
            notice(explain("save"), true);
    } else if (!desktop_shared && !runtime.assist.saving && !runtime.hosting()) {
        if (key.starts_with("assist_days_") && key.size() == 13 && key[12] >= '0' && key[12] <= '3') {
            assist_ui.days = guest::lifetimes[static_cast<size_t>(key[12] - '0')];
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
        } else if (key == "assist_forget") {
            if (guest_port.forget && guest_port.forget()) {
                            set_edit(2, L"");
                notice(L"控制密码已停用，之后每次都需你确认");
            } else {
                notice(explain("save"), true);
            }
        }
    }
    invalidate();
}

void Window::assist_submit() {
    auto fail = [this](int index, wstring text) {
        validation = std::move(text);
        assist_focus(index);
    };
    validation.clear();
    const bool other = assist_server_shown();
    string server;
    if (other) {
        auto url = server_url(edit(0));
        if (!url)
            return fail(0, L"请输入服务器地址，例如 console.example.com。");
        server = *url;
    }
    auto secret = assist_ui.tab == guest::Tab::host && other ? wstring{} : edit(2);

    if (assist_ui.tab == guest::Tab::view) {
        const auto code = guest::device_code(edit(1));
        if (!code)
            return fail(1, L"请输入对方的 9 位设备编码。");
        if (!other && *code == runtime.assist.code)
            return fail(1, L"这是本机的设备编码，请输入对方的。");
        if (!secret.empty() && !guest::password_ok(secret))
            return fail(2, L"密码需含字母和数字，长度为 8–32 位。留空则请求确认。");
        guest::Target target{other ? server : runtime.profile.address, *code, utf8(secret),
                             assist_ui.route};
        assist_ui.server[1] = edit(0);
        assist_ui.code = edit(1);
        assist_ui.secret = !secret.empty();
        assist_ui.pending = true; // before connect(): it may fail synchronously
        set_edit(2, L"");
        const bool sent = guest_port.connect && guest_port.connect(target);
        wipe(target.password);
        wipe(secret);
        if (!sent) {
            assist_ui.pending = false;
            return fail(-1, explain("offline"));
        }
        if (assist_ui.pending && modal != Modal::waiting)
            set_modal(Modal::waiting);
        return;
    }

    const auto& me = runtime.assist;
    const bool on = me.link != guest::Link::off;
    if (desktop_shared || runtime.assist.saving || runtime.call != CallState::idle ||
        (!on && runtime.signed_in() && !runtime.profile.allow))
        return;
    if (!on) {
        if (!guest_port.listen || !guest_port.listen(true, server))
            return fail(-1, L"开启协助失败，请检查服务器地址。");
        assist_ui.other[0] = false;
        set_edit(0, L"");
        set_edit(2, L"");
    } else {
        if (secret.empty() && (!me.password || guest::expired(me, std::time(nullptr))))
            return fail(2, L"请输入密码，或点“随机生成”。");
        if (!secret.empty() && !guest::password_ok(secret))
            return fail(2, L"密码需为 8–32 位，同时包含数字和字母，不含空格。");
        auto plain = utf8(secret);
        const bool saved = guest_port.password && guest_port.password(plain, assist_ui.days);
        wipe(plain);
        if (!saved)
            return fail(2, explain("save"));
    }
    wipe(secret);
    invalidate();
}

// Keeps server and code, drops the password, and never retries by itself.
void Window::assist_failed(const string& code) {
    if (!assist_ui.pending)
        return;
    assist_ui.retry = true;
    assist_ui.tab = guest::Tab::view;
    set_modal(Modal::assist);
    validation = assist_error(code);
    assist_focus(code == "control_password" || code == "throttled" ? 2 : 1);
}

// Never leave the password field open on a shared desktop.
void Window::assist_shared() {
    if (modal == Modal::assist)
        set_modal(Modal::none);
    if (!runtime.signed_in())
        set_edit(2, L"");
}
} // namespace nl::win

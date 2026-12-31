#include "ui.hpp"
#include <cmath>

namespace nl::win {
using namespace palette;

void Window::add(Box area, const string& key) {
    if (clipped) {
        float bottom = std::min(area.bottom(), clip_end);
        area.y = std::max(area.y, clip_start);
        area.h = bottom - area.y;
        if (area.h < 2)
            return;
    }
    hits.push_back({area, key});
    tab_order.push_back(key);
}

void Window::focus(Box b, const string& key, float radius) {
    if (focused == key)
        canvas.stroke(b.inset(-3), purple, radius + 2, 2);
}

void Window::button(Box b, const string& key, wstring_view text, Style style, std::optional<Icon> icon,
                    bool enabled) {
    bool over = enabled && (hover == key || pressed == key);
    auto back = over ? 0xf2effe : white;
    auto color = over ? purple : mid;
    if (style == Style::primary) {
        back = over ? purple_dark : purple;
        color = white;
    }
    if (style == Style::danger) {
        back = over ? 0xaf2a45 : red;
        color = white;
    }
    if (style == Style::quiet) {
        back = over ? lavender : 0xf4f3fa;
        color = purple;
    }
    if (!enabled) {
        back = 0xf0f1f6;
        color = 0x7d8296;
    }
    canvas.rect(b, back, 8);
    if (style == Style::normal && enabled)
        canvas.stroke(b, over ? 0xc8baf7 : 0xdcdde8, 8);
    if (enabled) {
        add(b, key);
        focus(b, key);
    }
    if (icon) {
        float ix = b.x + (b.w - static_cast<float>(text.size()) * 14 - 23) / 2;
        canvas.icon(*icon, ix, b.y + (b.h - 17) / 2, 17, color, 2);
        b.x += 22;
        b.w -= 22;
    }
    canvas.text(b, text, 13.5f, color, true, Align::center);
}

void Window::action_icon(Box area, const string& key, Icon icon, Color color) {
    add(area, key);
    bool over = hover == key;
    if (over)
        canvas.rect(area, color == red ? rose : lavender, 8);
    canvas.icon(icon, area.x + (area.w - 18) / 2, area.y + (area.h - 18) / 2, 18,
                over && color != red ? purple : color);
    focus(area, key);
}

void Window::card(Box b, float radius) {
    canvas.rect({b.x, b.y + 3, b.w, b.h}, 0x343659, radius, 0.026f);
    canvas.rect(b, white, radius);
    canvas.stroke(b, palette::line, radius);
}

void Window::chip(float x, float y, float w, wstring_view caption, Color c, Color bg) {
    canvas.rect({x, y, w, 26}, bg, 13);
    canvas.text({x, y, w, 26}, caption, 12, c, true, Align::center);
}

void Window::empty(Box b, Icon icon, wstring_view headline, wstring_view description) {
    auto cx = b.x + b.w / 2, cy = b.y + b.h / 2;
    card(b);
    if (b.h > 174) {
        canvas.circle(cx, cy - 38, 29, 0xf1eeff);
        canvas.icon(icon, cx - 14, cy - 52, 28, purple);
        cy += 20;
    }
    canvas.text({b.x + 18, cy - 23, b.w - 36, 28}, headline, 16, ink, true, Align::center);
    canvas.text({b.x + 28, cy + 6, b.w - 56, 42}, description, 13, muted, false, Align::center, true);
}

void Window::start_list(Box b, float total) {
    max_scroll = std::max(0.f, total - b.h);
    scroll = std::clamp(scroll, 0.f, max_scroll);
    clip_start = b.y;
    clip_end = b.bottom();
    clipped = true;
    canvas.push({b.x - 3, b.y, b.w + 6, b.h});
}

void Window::end_list(Box b) {
    canvas.pop();
    clipped = false;
    if (max_scroll > 0) {
        auto size = std::max(36.f, b.h * b.h / (b.h + max_scroll));
        auto top = b.y + scroll * (b.h - size) / max_scroll;
        canvas.rect({b.right() + 10, top, 4, size}, 0xcacbdd, 2);
    }
}

void Window::tip(Box area, wstring text) {
    if (dialog_backdrop || text.empty())
        return;
    if (clipped) {
        const float end = std::min(area.bottom(), clip_end);
        area.y = std::max(area.y, clip_start);
        area.h = end - area.y;
        if (area.h < 2)
            return;
    }
    tips.push_back({{std::lround(area.x * scale), std::lround(area.y * scale),
                     std::lround(area.right() * scale), std::lround(area.bottom() * scale)},
                    std::move(text)});
}

// Native tooltips expose the full value of names that may be shortened.
void Window::sync_tips() {
    const auto same = [](const Tip& a, const Tip& b) {
        return EqualRect(&a.area, &b.area) && a.text == b.text;
    };
    if (std::equal(tips.begin(), tips.end(), shown_tips.begin(), shown_tips.end(), same))
        return;
    if (!tooltip)
        tooltip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
                                  WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX, CW_USEDEFAULT, CW_USEDEFAULT,
                                  CW_USEDEFAULT, CW_USEDEFAULT, window, nullptr, nullptr, nullptr);
    if (!tooltip)
        return;
    TTTOOLINFOW tool{};
    tool.cbSize = TTTOOLINFOW_V2_SIZE;
    tool.hwnd = window;
    for (size_t i = 0; i < shown_tips.size(); ++i) {
        tool.uId = i + 1;
        SendMessageW(tooltip, TTM_DELTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    }
    SendMessageW(tooltip, TTM_SETMAXTIPWIDTH, 0, std::lround(360 * scale));
    shown_tips = tips;
    tool.uFlags = TTF_SUBCLASS;
    for (size_t i = 0; i < shown_tips.size(); ++i) {
        tool.uId = i + 1;
        tool.rect = shown_tips[i].area;
        tool.lpszText = shown_tips[i].text.data();
        SendMessageW(tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    }
}

void Window::field(int index, Box b, wstring_view caption, wstring_view hint, bool eye) {
    auto e = edits[index];
    const bool selected = GetFocus() == e;
    const bool frozen =
        runtime.status == Status::signing_in || (modal == Modal::assist && assist_locked()) ||
        (modal == Modal::publish && runtime.publishing) || (modal == Modal::create && runtime.joining);
    const bool bad = modal == Modal::assist && assist_ui.invalid == index && !validation.empty();
    canvas.text({b.x, b.y - 26, b.w, 21}, caption, 13, ink, true);
    canvas.rect(b, frozen ? backdrop : white, 9);
    if (dialog_backdrop) {
        canvas.stroke(b, 0xd9dbe7, 9, 1.f);
        return;
    }
    visible[index] = true;
    if (selected && !frozen)
        canvas.stroke(b.inset(-2), bad ? 0xffdfe5 : 0xeae4ff, 11, 3);
    canvas.stroke(b, bad ? red : selected && !frozen ? purple : 0xbfc3d2, 9, bad || selected ? 1.6f : 1.f);
    auto text = Box{b.x + 13, b.y + (b.h - 24) / 2, b.w - (eye ? 58 : 26), 24};
    RECT before{};
    GetWindowRect(e, &before);
    MapWindowPoints(nullptr, window, reinterpret_cast<POINT*>(&before), 2);
    int x = std::lround(text.x * scale), y = std::lround((text.y + 2) * scale);
    int w = std::lround(text.w * scale), h = std::lround(text.h * scale);
    if (before.left != x || before.top != y || before.right - before.left != w ||
        before.bottom - before.top != h)
        SetWindowPos(e, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
    if (hints[index] != hint) {
        hints[index] = hint;
        SendMessageW(e, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(hints[index].c_str()));
    }
    if (bool(GetWindowLongPtrW(e, GWL_STYLE) & ES_READONLY) != frozen) {
        SendMessageW(e, EM_SETREADONLY, frozen, 0);
        InvalidateRect(e, nullptr, TRUE);
    }
    if (!frozen)
        tab_order.push_back("edit" + std::to_string(index));
    if (!eye)
        return;
    const Box reveal{b.right() - 39, b.y + (b.h - 32) / 2, 32, 32};
    const auto glyph = show_password ? Icon::eye_off : Icon::eye;
    if (frozen)
        canvas.icon(glyph, reveal.x + 7, reveal.y + 7, 18, 0xa4a9bb);
    else
        action_icon(reveal, "eye", glyph);
}

void Window::draw_login() {
    auto left = std::min(width * 0.51f, width - 396.f);
    auto center = left / 2;
    canvas.gradient({0, 0, left, height}, 0xf6f5ff, 0xe9e5fc);
    canvas.brand(34, 32, 35);
    canvas.text({80, 28, left - 88, 42}, L"NestLink", 23, ink, true);
    auto art_scale = std::min({1.15f, (left - 50) / 345, (height - 212) / 316});
    canvas.illustration(center, height * 0.44f, art_scale);
    canvas.text({12, height * 0.76f, left - 24, 42}, L"你的设备，就在身边", left < 400 ? 24.f : 28.f, ink,
                true, Align::center);
    canvas.text({14, height * 0.76f + 46, left - 28, 26}, L"远程控制   ·   内网穿透   ·   虚拟组网", 14,
                mid, false, Align::center);
    float w = std::min(354.f, width - left - 72);
    float x = left + (width - left - w) / 2;
    float y = (height - 476) / 2;
    canvas.text({x, y, w - 92, 36}, L"登录 NestLink", 26, ink, true);
    canvas.text({x, y + 37, w, 22}, L"使用你的服务端账号连接设备", 14, mid);
    field(0, {x, y + 90, w, 42}, L"服务器地址", L"例如  console.example.com");
    field(1, {x, y + 162, w, 42}, L"账号", L"输入账号");
    field(2, {x, y + 234, w, 42}, L"密码", L"输入密码", true);
    // A dialog shows its own error; never repeat it on the dimmed page.
    if (validation.empty() || dialog_backdrop) {
        canvas.text({x, y + 284, w, 24}, L"登录状态会保留，公用电脑用完请退出登录。", 12.5f, mid);
    } else {
        canvas.icon(Icon::alert, x, y + 289, 17, red);
        canvas.text({x + 24, y + 279, w - 24, 38}, validation, 12.5f, red, false, Align::left, true);
    }
    const bool anonymous = runtime.profile.anonymous;
    const bool busy = assist_locked();
    button({x, y + 322, w, 42}, "login",
           runtime.status == Status::signing_in ? L"正在登录…"
           : anonymous                          ? L"停止免登录接入并登录"
                                                : L"登录",
           Style::primary, {}, !busy);

    const Box guest_area{x, y + 380, w, 96};
    canvas.rect(guest_area, 0xf6f5ff, 12);
    canvas.stroke(guest_area, 0xdedaf9, 12);
    const auto link = runtime.assist.link;
    const auto color = link == guest::Link::online ? green : link == guest::Link::failed ? red : amber;
    if (anonymous)
        canvas.circle(x + 19, y + 400, 4, color);
    canvas.text({x + (anonymous ? 30.f : 14.f), y + 389, w - 44, 22},
                !anonymous                        ? L"免登录远程协助"
                : link == guest::Link::online     ? L"免登录协助已开启"
                : link == guest::Link::connecting ? L"免登录协助正在连接…"
                : link == guest::Link::failed     ? L"免登录协助未连接，点下方查看"
                                                  : L"免登录协助已暂停",
                13.5f, anonymous ? color : ink, true);
    const float half = (w - 32) / 2;
    button({x + 12, y + 420, half, 44}, "assist_host", L"让别人控制本机", Style::normal, Icon::monitor,
           !busy);
    button({x + 20 + half, y + 420, half, 44}, "assist_view", L"控制别人的电脑", Style::normal, Icon::link,
           !busy);
    button({x + w - 84, y + 3, 84, 30}, "export_log", L"导出日志", Style::quiet); // last in tab order
}

void Window::draw_sidebar() {
    sidebar = width < 920 ? 178.f : 206.f;
    canvas.rect({0, 0, sidebar, height}, white);
    canvas.rect({sidebar - 1, 0, 1, height}, palette::line);
    canvas.brand(24, 29, 33);
    canvas.text({67, 25, sidebar - 72, 40}, L"NestLink", 21, ink, true);
    canvas.text({26, 96, 120, 22}, L"工作区", 12, muted, true);

    struct Entry {
        const char* key;
        const wchar_t* name;
        Icon icon;
        Page page;
    };

    int i = 0;
    for (const auto& entry : {Entry{"remote", L"远程控制", Icon::monitor, Page::remote},
                              Entry{"tunnels", L"内网穿透", Icon::globe, Page::tunnels},
                              Entry{"networks", L"虚拟组网", Icon::network, Page::networks}}) {
        Box b{15, 130.f + 54 * i++, sidebar - 30, 46};
        bool active = page == entry.page;
        if (active || hover == entry.key)
            canvas.rect(b, active ? lavender : backdrop, 10);
        canvas.icon(entry.icon, b.x + 14, b.y + 12, 22, active ? purple : mid);
        canvas.text({b.x + 49, b.y, b.w - 54, b.h}, entry.name, 15, active ? purple : mid, true);
        add(b, entry.key);
        focus(b, entry.key);
    }
    bool on = runtime.online();
    auto dot = on ? green : amber;
    canvas.circle(32, height - 115, 7, on ? mint : 0xfff1d8);
    canvas.circle(32, height - 115, 3.5f, dot);
    canvas.text({47, height - 128, sidebar - 65, 26}, on ? L"已连接" : L"正在重连", 13, dot, true);
    canvas.rect({20, height - 86, sidebar - 40, 1}, palette::line);
    Box b{12, height - 74, sidebar - 24, 58};
    add(b, "settings");
    if (hover == "settings")
        canvas.rect(b, backdrop, 9);
    focus(b, "settings");
    auto user = wide(runtime.profile.user);
    canvas.circle(40, height - 45, 18, 0xede9ff);
    auto first = user.empty() ? L"N" : user.substr(0, 1);
    CharUpperBuffW(first.data(), 1);
    canvas.text({22, height - 64, 36, 37}, first, 16, purple, true, Align::center);
    canvas.text({69, height - 65, sidebar - 125, 23}, user, 14, ink, true);
    canvas.text({69, height - 43, sidebar - 118, 19}, L"账号设置", 11.5f, muted);
    canvas.icon(Icon::gear, sidebar - 43, height - 54, 18, muted);
}

void Window::draw_page() {
    canvas.rect({0, 0, width, height}, backdrop);
    draw_sidebar();
    auto margin = width < 920 ? 24.f : 36.f;
    float x = sidebar + margin, w = width - x - margin, y = height < 610 ? 21.f : 32.f;
    float action_width = page == Page::remote ? 0.f : 136.f;
    auto name = page == Page::remote ? L"远程控制" : page == Page::tunnels ? L"内网穿透" : L"虚拟组网";
    auto description = page == Page::remote    ? L"同账号直接连接，临时协助可用密码或由对方确认。"
                       : page == Page::tunnels ? L"分享内网服务，随时调整访问范围或暂停转发。"
                                               : L"加入同一网络的电脑可以通过虚拟 IP 互访。";
    canvas.text({x, y, w - action_width, 40}, name, 26, ink, true);
    canvas.text({x, y + 42, w - action_width, 26}, description, 13.5f, muted);
    if (page == Page::remote) {
        button({x + w - 228, y + 6, 102, 36}, "history", L"访问记录", Style::normal, {}, runtime.online());
        button({x + w - 115, y + 6, 115, 36}, "assist", L"临时协助", Style::quiet, Icon::link,
               runtime.online() && runtime.call == CallState::idle);
    } else
        button({x + w - 126, y + 12, 126, 40}, page == Page::tunnels ? "new_route" : "new_network",
               page == Page::tunnels ? L"新建隧道" : L"创建网络", Style::primary, Icon::add,
               runtime.online() &&
                   (page == Page::tunnels ? !runtime.publishing : !runtime.network && !runtime.joining));
    y += height < 610 ? 82 : 94;
    if (!runtime.online()) {
        canvas.rect({x, y, w, 54}, 0xfff5e4, 11);
        canvas.icon(Icon::alert, x + 15, y + 17, 20, amber);
        canvas.text({x + 45, y + 5, w - 177, 44},
                    runtime.problem.empty() ? L"正在连接服务器…" : explain(runtime.problem), 13, amber,
                    false, Align::left, true);
        button({x + w - 104, y + 10, 92, 34}, "retry", L"立即重试", Style::normal, {},
               runtime.status == Status::offline);
        y += 68;
    }
    Box space{x, y, w, height - y - 24};
    if (page == Page::remote)
        draw_remote(space);
    else if (page == Page::tunnels)
        draw_tunnels(space);
    else
        draw_networks(space);
}

void Window::paint(HDC dc, UINT dpi) {
    RECT area{};
    GetClientRect(window, &area);
    if (area.right <= 0 || area.bottom <= 0)
        return;
    scale = std::max(0.5f, std::min({dpi / 96.f, area.right / 760.f, area.bottom / 530.f}));
    width = area.right / scale;
    height = area.bottom / scale;
    layout_edits();
    visible.fill(false);
    hits.clear();
    tab_order.clear();
    groups.clear();
    tips.clear();
    canvas.begin(dc, area, 96 * scale);
    dialog_backdrop = modal != Modal::none;
    if (!runtime.signed_in())
        draw_login();
    else
        draw_page();
    dialog_backdrop = false;
    if (modal != Modal::none) {
        hits.clear();
        tab_order.clear();
        groups.clear();
        tips.clear();
        canvas.rect({0, 0, width, height}, 0x1e1d36, 0, 0.32f);
        draw_modal();
    }
    if (!toast.empty() && Clock::now() < toast_until) {
        auto w = std::min(width - 36, std::clamp(float(toast.size()) * 14 + 72, 176.f, 628.f));
        Box b{(width - w) / 2, 16, w, 44};
        canvas.rect(b, failed ? 0x94334c : 0x26283d, 10);
        canvas.icon(failed ? Icon::alert : Icon::check, b.x + 14, b.y + 13, 18, white);
        canvas.text({b.x + 43, b.y, w - 53, b.h}, toast, 13, white, true);
    }
    canvas.end();
    sync_tips();
    for (int i = 0; i < 3; i++) {
        if (bool(GetWindowLongPtrW(edits[i], GWL_STYLE) & WS_VISIBLE) != visible[i])
            ShowWindow(edits[i], visible[i] ? SW_SHOWNA : SW_HIDE);
    }
}
} // namespace nl::win

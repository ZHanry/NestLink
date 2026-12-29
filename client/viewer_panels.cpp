#include "viewer.hpp"

namespace nl::win {
using namespace palette;

namespace {
constexpr float title_h = 46, note_h = 38;
constexpr Color sand = 0xfff3e0, brown = 0x8a5312;

wstring size_label(Resolution size) {
    return std::to_wstring(size.width) + L" × " + std::to_wstring(size.height);
}

wstring setting_error(string_view why) {
    if (why == "exposed")
        return L"部分屏幕未遮挡，旁人可能看到桌面";
    if (why == "unverified")
        return L"防窥效果待验证，旁人可能看到桌面";
    if (why == "shade")
        return L"防窥未生效，被控端仍能看到桌面";
    if (why == "mute")
        return L"无法静音，请检查被控端的音频输出";
    if (why == "unmuted")
        return L"静音已停止，请检查被控端声音";
    if (why == "lock")
        return L"被控端的系统策略不允许锁屏";
    if (why == "super")
        return L"虚拟屏无法独占显示，请检查驱动或占用";
    if (why == "hotkey")
        return L"被控端的紧急退出快捷键已被占用";
    if (why == "restore")
        return L"设置未完全还原，请在被控端检查";
    if (why == "changed")
        return L"显示器已变化，请重新选择";
    if (why == "noFrame")
        return L"画面没有恢复，已还原显示设置";
    if (why == "slow")
        return L"被控端设置仍未完成，请检查防窥和显示状态";
    if (why == "timeout")
        return L"未收到设置确认，请检查连接";
    if (why == "busy")
        return L"上一次操作还在处理，请稍后重试";
    if (why == "guard")
        return L"无法启动设置助手，请在被控端检查";
    return L"被控端未能应用设置，请重试";
}
} // namespace

void Viewer::configure(const DisplayList& list, const SessionSettings& state, bool temporary,
                       bool waiting) {
    if (inventory == list && options == state && assistance == temporary)
        return;
    if (inventory.revision != list.revision) {
        if (waiting) {
            keys.stop();
            picture = {};
        }
        offset = {};
        pending_move = false;
        remote_buttons.reset();
        if (std::exchange(drag, false) && window && GetCapture() == window)
            ReleaseCapture();
        remote_pointer.reset();
        forwarded_keys.reset();
        last_x = last_y = -1;
        panel_pressed = -1;
    }
    if (state.error != options.error)
        setting_warning = state.error.empty() ? Clock::time_point{} : Clock::now() + 6s;
    inventory = list;
    options = state;
    assistance = temporary;
    if (window)
        InvalidateRect(window, nullptr, FALSE);
}

void Viewer::draw_warning(float width, float height) {
    const auto w = std::min(346.f, width - 18);
    Box box{(width - w) * .5f, height - 62, w, 40};
    canvas.rect(box, ink, 10);
    canvas.icon(Icon::shield, box.x + 12, box.y + 11, 18, white);
    canvas.text({box.x + 37, box.y, w - 48, box.h},
                setting_error(options.cover.empty() ? options.error : options.cover), 13, white);
}

wstring Viewer::screen_label(int index, bool details) const {
    if (options.super && index == monitor)
        return L"超级屏";
    auto title = L"显示屏 " + std::to_wstring(index + 1);
    if (index >= 0 && index < int(inventory.monitors.size())) {
        const auto& item = inventory.monitors[index];
        if (!item.name.empty())
            title += L"（" + item.name + L"）";
        if (details) {
            title += L"  " + size_label(item.size);
            if (item.scale)
                title += L" · " + std::to_wstring(item.scale) + L"%";
        }
    }
    return title;
}

void Viewer::show_panel(Panel next) {
    if (!window || !media_available() || drag)
        return;
    if (next == panel) {
        close_panel();
        return;
    }
    if (panel == Panel::none)
        local_menu(true);
    panel = next;
    panel_hover = panel_pressed = panel_focus = -1;
    InvalidateRect(window, nullptr, FALSE);
}

void Viewer::close_panel() {
    if (panel == Panel::none)
        return;
    if (picker)
        EndMenu();
    panel = Panel::none;
    panel_box = {};
    panel_pressed = panel_hover = panel_focus = -1;
    local_menu(false);
    if (window)
        InvalidateRect(window, nullptr, FALSE);
}

bool Viewer::panel_enabled(int row) const {
    if (!media_available() || !picture.width || options.busy || row < 0 || panel == Panel::none)
        return false;
    if (panel == Panel::displays && row == 0)
        return displays > 1 && int(inventory.monitors.size()) == displays && !options.super;
    if (!control || assistance || !options.allowed || !inventory.revision)
        return false;
    if (panel == Panel::safety)
        return row < 3;
    if (row == 1)
        return options.super || options.driver;
    if (row == 2)
        return inventory.modes.size() > 1;
    if (row == 3)
        return inventory.scales.size() > 1;
    return row == 4 && (options.modified || options.super);
}

int Viewer::panel_row(float x, float y) const {
    const auto& b = panel_box;
    if (!b.contains(x, y))
        return -1;
    if (y < b.y + title_h)
        return panel == Panel::displays && x > b.right() - 90 ? 4 : -1;
    if (y >= b.bottom() - note_h)
        return -1;
    const int count = panel == Panel::safety ? 3 : 4;
    return int((y - b.y - title_h) * count / (b.h - title_h - note_h));
}

void Viewer::draw_panel(float width, float height) {
    const bool safety = panel == Panel::safety;
    const auto anchor = ball.anchor();
    const float w = std::min(safety ? 320.f : 360.f, width - 12);
    const float top = full ? 6.f : caption_height + 5.f;
    const float h = std::min(safety ? 264.f : 284.f, height - top - 6);
    if (h < title_h + note_h + 64 || w < 232)
        return;
    const float x = full ? (ball.dock().side == BallSide::left ? anchor.right() + 10 : anchor.x - w - 10)
                    : safety ? tools.safety.x - 65
                             : tools.monitor.x;
    const float y = full ? anchor.y + anchor.h / 2 - h / 2 : top;
    const Box b{std::clamp(x, 6.f, width - w - 6), std::clamp(y, top, height - h - 6), w, h};
    panel_box = b;
    const auto right = b.right() - 16;
    for (float spread : {5.f, 3.f, 1.f})
        canvas.rect({b.x - spread, b.y - spread + 2, b.w + 2 * spread, b.h + 2 * spread}, ink, 12 + spread,
                    .065f);
    canvas.rect(b, white, 12);
    canvas.stroke(b.inset(.5f), palette::line, 12);
    canvas.text({b.x + 16, b.y, 180, title_h}, safety ? L"安全状态" : L"显示设置", 15, ink, true);
    const bool editable = control && !assistance && options.allowed && media_available();
    const bool protected_now = options.shade && options.mute && options.lock;
    const bool failed = options.safety_error() || (!safety && !options.error.empty());
    if (safety) {
        const bool waiting = options.busy && options.error != "slow";
        const bool grey = !editable || waiting;
        auto status = !editable       ? L"不可更改"
                      : waiting       ? L"正在应用"
                      : failed        ? L"保护异常"
                      : protected_now ? L"已保护"
                                      : L"需关注";
        const Box badge_box{right - 78, b.y + 11, 78, 24};
        const auto color = grey ? mid : failed ? red : protected_now ? green : brown;
        canvas.rect(badge_box, grey ? palette::backdrop : failed ? rose : protected_now ? mint : sand, 12);
        canvas.icon(Icon::shield, badge_box.x + 7, badge_box.y + 5, 14, color);
        canvas.text({badge_box.x + 23, badge_box.y, 50, 24}, status, 12, color, false, Align::center);
    } else {
        const Box undo{right - 69, b.y + 9, 72, 28};
        if (panel_enabled(4) && (panel_hover == 4 || panel_focus == 4))
            canvas.rect(undo, lavender, 6);
        canvas.text(undo, L"还原显示", 12.5f, panel_enabled(4) ? purple : muted, false, Align::center);
    }
    const int count = safety ? 3 : 4;
    const float row_h = (h - title_h - note_h) / count;
    for (int i = 0; i < count; ++i) {
        const float row_y = b.y + title_h + i * row_h;
        const float cy = row_y + row_h / 2;
        const bool enabled = panel_enabled(i);
        canvas.line(b.x + 16, row_y, right, row_y, palette::line);
        const Box row{b.x + 5, row_y + 2, w - 10, row_h - 4};
        if (enabled && panel_hover == i)
            canvas.rect(row, palette::backdrop, 7);
        if (panel_focus == i)
            canvas.stroke(row, purple, 7, 1.3f);
        auto primary = enabled ? ink : mid;
        auto toggle = [&](bool checked) {
            const Box track{right - 38, cy - 10, 38, 20};
            canvas.text({track.x - 30, cy - 12, 24, 24}, checked ? L"开" : L"关", 13, primary);
            canvas.rect(track,
                        !enabled  ? (checked ? 0xb1a1e2 : 0xdadce5)
                        : checked ? purple
                                  : 0x9297a7,
                        10);
            canvas.circle(track.x + (checked ? 28 : 10), cy, 7.5f, white);
        };
        auto choice = [&](const wstring& text, float length) {
            const Box box{right - length, cy - 15, length, 30};
            canvas.rect(box, enabled ? white : palette::backdrop, 6);
            canvas.stroke(box, enabled && panel_hover == i ? purple : 0xd9dbe6, 6);
            canvas.text({box.x + 10, box.y, box.w - 31, box.h}, text, 12.5f, primary);
            if (enabled)
                canvas.poly({{right - 17, cy - 2}, {right - 13, cy + 2}, {right - 9, cy - 2}}, mid, 1.5f);
        };
        const auto title = [&](Icon icon, const wstring& text, const wstring& sub = {}) {
            const bool two = !sub.empty() && row_h >= 42;
            canvas.icon(icon, b.x + 16, cy - (two ? 18 : 10), 20, primary);
            canvas.text({b.x + 46, cy - (two ? 21 : 12), 113, 24}, text, 13.5f, primary, true);
            if (two)
                canvas.text({b.x + 46, cy + 1, w - (i == 0 ? 178 : 136), 20}, sub, 12, mid);
        };
        if (safety) {
            if (i == 0) {
                title(Icon::eye_off, L"防窥模式",
                      !options.cover.empty() ? L"请检查或重新验证"
                      : options.shade        ? L"被控端屏幕已遮挡"
                                             : L"遮挡被控端屏幕");
                choice(!options.cover.empty() ? L"待验证" : options.shade ? L"隐私屏保" : L"关闭", 108);
            } else if (i == 1) {
                title(Icon::mute, L"被控静音", options.mute ? L"已静音" : L"关闭被控端播放声音");
                toggle(options.mute);
            } else {
                title(Icon::lock, L"自动锁屏", options.lock ? L"断开后锁定电脑" : L"断开后不锁屏");
                toggle(options.lock);
            }
        } else if (i == 0) {
            title(Icon::monitor, L"显示屏");
            choice(screen_label(monitor, false), w - 134);
        } else if (i == 1) {
            title(Icon::add, L"超级屏",
                  options.super    ? L"仅虚拟屏显示"
                  : options.driver ? L"只在虚拟屏显示桌面"
                                   : L"需在被控端安装可选驱动");
            toggle(options.super);
        } else {
            const MonitorInfo info = monitor >= 0 && monitor < int(inventory.monitors.size())
                                         ? inventory.monitors[monitor]
                                         : MonitorInfo{};
            if (i == 2) {
                title(Icon::full, L"分辨率");
                choice(info.size.valid() ? size_label(info.size) : L"等待显示器信息", 153);
            } else {
                title(Icon::gear, L"系统缩放");
                choice(info.scale ? std::to_wstring(info.scale) + L"%" + (enabled ? L"" : L"（只读）")
                                  : L"此屏不支持",
                       153);
            }
        }
    }
    canvas.line(b.x + 16, b.bottom() - note_h, right, b.bottom() - note_h, palette::line);
    const wstring note =
        !control     ? L"仅查看时不能更改被控电脑的设置"
        : assistance ? L"临时协助不能更改被控电脑的设置"
        : !editable  ? L"等待被控端授权"
        : options.busy && options.error != "slow" && options.cover.empty() ? L"正在应用，请稍候…"
        : failed ? setting_error(options.cover.empty() ? options.error : options.cover)
        : safety && options.shade && !options.lock ? L"未开启自动锁屏，断开后桌面将直接可见"
        : safety                                   ? L"本次连接有效，结束时恢复画面与声音"
                                                   : L"仅在远控期间生效，断开后自动还原";
    canvas.text({b.x + 16, b.bottom() - note_h, w - 32, note_h}, note, 12,
                failed && editable                         ? red
                : safety && options.shade && !options.lock ? brown
                                                           : mid);
}

void Viewer::pick(int row, const std::vector<wstring>& labels, int current) {
    auto menu = CreatePopupMenu();
    if (!menu)
        return;
    for (int i = 0; i < int(labels.size()); ++i)
        AppendMenuW(menu, MF_STRING | (i == current ? MF_CHECKED : 0), i + 1, labels[i].c_str());
    const auto owner = window;
    const auto stage = panel;
    const auto revision = inventory.revision;
    const int dpi = GetDpiForWindow(owner);
    const auto row_h = (panel_box.h - note_h - title_h) / (stage == Panel::safety ? 3 : 4);
    POINT where{MulDiv(int(panel_box.right() - 16), dpi, 96),
                MulDiv(int(panel_box.y + title_h + (row + 1) * row_h - 5), dpi, 96)};
    ClientToScreen(owner, &where);
    // TrackPopupMenu runs a nested loop. A grant or DPI change may close
    // the panel before the popup returns. Retain a separate input guard.
    local_menu(true);
    picker = true;
    const int selected = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTALIGN | TPM_NONOTIFY, where.x,
                                        where.y, 0, owner, nullptr) -
                         1;
    DestroyMenu(menu);
    picker = false;
    if (owner != window)
        return;
    local_menu(false);
    menu_closed = GetTickCount();
    if (stage != panel || !panel_enabled(row) || revision != inventory.revision || !input || selected < 0 ||
        selected >= int(labels.size()) || current == selected)
        return;
    if (panel == Panel::safety)
        input({{"kind", "settings"}, {"option", "shade"}, {"value", selected == 1}});
    else if (row == 0)
        input({{"kind", "select"}, {"screen", selected}});
    else if (row == 2) {
        const auto size = inventory.modes.at(selected);
        input({{"kind", "settings"}, {"option", "mode"}, {"width", size.width}, {"height", size.height}});
    } else if (row == 3)
        input({{"kind", "settings"}, {"option", "scale"}, {"scale", inventory.scales.at(selected)}});
}

void Viewer::panel_action(int row) {
    if (!input || !panel_enabled(row))
        return;
    if (panel == Panel::safety) {
        if (row == 0)
            pick(row, {L"关闭", options.cover.empty() ? L"隐私屏保" : L"重新验证"},
                 !options.cover.empty() ? -1
                 : options.shade        ? 1
                                        : 0);
        else
            input({{"kind", "settings"},
                   {"option", row == 1 ? "mute" : "lock"},
                   {"value", !(row == 1 ? options.mute : options.lock)}});
    } else if (row == 4)
        input({{"kind", "settings"}, {"option", "restore"}});
    else if (row == 1)
        input({{"kind", "settings"}, {"option", "super"}, {"value", !options.super}});
    else if (monitor >= 0 && monitor < int(inventory.monitors.size())) {
        std::vector<wstring> labels;
        const auto& info = inventory.monitors[monitor];
        int current = -1;
        if (row == 0) {
            current = monitor;
            for (int i = 0; i < displays; ++i)
                labels.push_back(screen_label(i, true));
        } else if (row == 2) {
            for (auto size : inventory.modes) {
                if (size == info.size)
                    current = int(labels.size());
                labels.push_back(size_label(size));
            }
        } else {
            for (int percent : inventory.scales) {
                if (info.scale == percent)
                    current = int(labels.size());
                labels.push_back(std::to_wstring(percent) + L"%");
            }
        }
        pick(row, labels, current);
    }
}

void Viewer::panel_mouse(UINT msg, float x, float y) {
    const int row = panel_row(x, y);
    const bool down = msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN;
    if (down && !panel_box.contains(x, y)) {
        const auto next = tools.at(x, y);
        const auto previous = panel;
        close_panel();
        if ((next == Tool::safety && previous != Panel::safety) ||
            (next == Tool::monitor && previous != Panel::displays)) {
            show_panel(next == Tool::safety ? Panel::safety : Panel::displays);
        } else if (msg == WM_LBUTTONDOWN) {
            // Consume the release of the outside click even over a remote button.
            tool_down = true;
            pressed = Tool::none;
            SetCapture(window);
        }
        return;
    }
    if (msg == WM_MOUSEMOVE && row != panel_hover) {
        panel_hover = row;
        InvalidateRect(window, nullptr, FALSE);
    } else if (msg == WM_LBUTTONDOWN && panel_enabled(row)) {
        panel_pressed = row;
        panel_focus = -1;
        SetCapture(window);
    } else if (msg == WM_LBUTTONUP) {
        const auto down_row = std::exchange(panel_pressed, -1);
        if (GetCapture() == window)
            ReleaseCapture();
        if (down_row >= 0 && down_row == row)
            panel_action(row);
    }
}

void Viewer::panel_key(WPARAM vk) {
    if (vk == VK_ESCAPE) {
        close_panel();
        return;
    }
    if (vk == VK_SPACE || vk == VK_RETURN || (vk == VK_DOWN && GetKeyState(VK_MENU) < 0)) {
        panel_action(panel_focus);
        return;
    }
    if (vk == VK_TAB || vk == VK_UP || vk == VK_DOWN) {
        const int count = panel == Panel::safety ? 3 : 5;
        const bool previous = vk == VK_UP || (vk == VK_TAB && GetKeyState(VK_SHIFT) < 0);
        int at = panel_focus < 0 && previous ? 0 : panel_focus;
        for (int n = 0; n < count; ++n) {
            at = (at + (previous ? -1 : 1) + count) % count;
            if (panel_enabled(at)) {
                panel_focus = at;
                InvalidateRect(window, nullptr, FALSE);
                break;
            }
        }
    }
}
} // namespace nl::win

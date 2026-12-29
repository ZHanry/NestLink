#include "virtual_display.hpp"
#include "pipe.hpp"
#include <set>

namespace nl::win {
namespace {
Handle open_adapter(const VirtualAdapter& adapter) {
    return Handle(CreateFileW(adapter.path.c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                              FILE_FLAG_OVERLAPPED, nullptr));
}
} // namespace

std::optional<bool> SuperScreen::command(bool attach) {
    // The driver accepts only add-one / remove-one. It has no "ours" bit.
    // Never iterate remove and never remove a monitor on an ambiguous adapter.
    if (!device)
        return false;
    IO io;
    DWORD input = attach ? 0x10 : 0, bytes{};
    if (DeviceIoControl(device.value, 0x23340c, &input, sizeof(input), nullptr, 0, &bytes, &io.ov))
        return true;
    if (GetLastError() != ERROR_IO_PENDING)
        return false;
    if (!io.wait(device.value, nullptr, 2500))
        return {}; // An interrupted IOCTL may already have reached the driver.
    return GetOverlappedResult(device.value, &io.ov, &bytes, FALSE) != FALSE;
}

std::optional<std::vector<display::Target>> SuperScreen::connected() {
    display::Config all;
    if (!adapter || ccd.query(display::query_all, all))
        return {};
    std::vector<display::Target> targets;
    std::set<std::tuple<LONG, DWORD, UINT32>> seen;
    for (const auto& p : all.paths) {
        const auto& t = p.targetInfo;
        if (!t.targetAvailable || !seen.emplace(t.adapterId.HighPart, t.adapterId.LowPart, t.id).second)
            continue;
        const auto match = matches_adapter(t.adapterId, adapter.instance);
        if (!match)
            return {};
        if (*match)
            targets.push_back({t.adapterId, t.id});
    }
    return targets;
}

Ownership SuperScreen::owner() {
    const bool present = monitor_arrival(mark.path) != 0;
    auto now = connected();
    if (!now)
        return Ownership::unknown;
    if (!mark.arrival) {
        // Only the live creator can reach this case, between ADD and
        // positive identification. Never adopt an unmarked target.
        if (!added || now->size() > 1)
            return Ownership::unknown;
        return now->empty() && removing ? Ownership::gone : Ownership::ours;
    }
    std::vector<VirtualMark> seen;
    for (const auto& t : *now) {
        auto path = ccd.monitor(t);
        const auto arrival = monitor_arrival(path);
        seen.push_back({std::move(path), arrival});
    }
    return owner_of(seen, mark, present);
}

bool SuperScreen::exclusive() {
    display::Config now;
    return active() && !ccd.query(display::query_active, now) && now.paths.size() == 1 &&
           display::is(now.paths.front(), target) && ccd.monitor(target) == mark.path &&
           monitor_arrival(mark.path) == mark.arrival;
}

bool SuperScreen::start(const std::function<bool()>& cancelled,
                        const std::function<bool(const VirtualMark&)>& journal,
                        const std::function<void()>& cover) {
    if (pending())
        return exclusive();
    adapter = virtual_adapter();
    auto count = connected();
    if (!count || !count->empty())
        return false;
    // Independent check for an active source if a driver did not expose
    // a usable CCD adapter interface name.
    DISPLAY_DEVICEW item{};
    item.cb = sizeof(item);
    for (DWORD i = 0; EnumDisplayDevicesW(nullptr, i, &item, 0); ++i)
        if ((item.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) &&
            !_wcsicmp(item.DeviceString, L"USB Mobile Monitor Virtual Display"))
            return false;
    device = open_adapter(adapter);
    display::Config before;
    if (!device || ccd.query(display::query_active, before) || before.paths.empty() ||
        !display::resolved(before) || cancelled())
        return false;
    const auto attached = command(true);
    if (attached == false)
        return false;
    added = true;
    removing = false;
    mark = {};
    const auto deadline = Clock::now() + 8s;
    while (Clock::now() < deadline && !cancelled()) {
        auto now = connected();
        if (now && now->size() > 1)
            break;
        if (now && now->size() == 1) {
            target = now->front();
            auto path = ccd.monitor(target);
            if (auto arrival = monitor_arrival(path)) {
                const VirtualMark current{path, arrival};
                if (!mark.empty() && mark != current)
                    break;
                if (mark.empty()) {
                    mark = current;
                    if (!journal(mark) || !attached)
                        break;
                    Sleep(200); // Let PnP publish the new display source.
                }
                if (cancelled() || owner() != Ownership::ours)
                    break;
                const auto result = layout.activate(before, target, path, {1920, 1080});
                if (result.error == display::Error::none) {
                    if (exclusive() && !cancelled())
                        return true;
                    break;
                }
                if (layout.armed() || result.error == display::Error::verify ||
                    result.undo != display::Undo::idle)
                    break;
            }
        }
        Sleep(125);
    }
    stop(cover);
    return false;
}

bool SuperScreen::remove() {
    if (!added)
        return true;
    for (int i = 0; i < 26; ++i) {
        const auto state = owner();
        if (state == Ownership::gone || state == Ownership::foreign) {
            added = removing = false;
            mark = {};
            device.reset();
            return true;
        }
        if (!removing && state == Ownership::ours) {
            if (command(false) == false)
                return false;
            removing = true; // Never issue two REMOVEs on a slow unplug.
        }
        if (state == Ownership::shared)
            return false;
        Sleep(80);
    }
    return false;
}

bool SuperScreen::stop(const std::function<void()>& cover) {
    auto result = layout.undo();
    if (cover && result != display::Undo::idle)
        cover();
    const bool removed = remove();
    if (result == display::Undo::failed && removed) {
        result = layout.undo();
        if (cover)
            cover();
    }
    return removed && result != display::Undo::failed;
}

Ownership SuperScreen::adopt(const VirtualMark& saved) {
    if (pending() || !saved.arrival || saved.empty())
        return Ownership::unknown;
    adapter = virtual_adapter();
    mark = saved;
    const auto state = owner();
    if (state == Ownership::ours) {
        device = open_adapter(adapter);
        if (!device)
            return Ownership::unknown;
        added = true;
    }
    return state;
}
} // namespace nl::win

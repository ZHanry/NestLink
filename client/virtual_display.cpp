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

bool SuperScreen::command(bool attach) {
    // The driver accepts only add-one / remove-one. It has no "ours" bit.
    // Never iterate remove and never remove a monitor on an ambiguous adapter.
    if (!device)
        return false;
    IO io;
    DWORD input = attach ? 0x10 : 0, bytes{};
    if (DeviceIoControl(device.value, 0x23340c, &input, sizeof(input), nullptr, 0, &bytes, &io.ov))
        return true;
    return GetLastError() == ERROR_IO_PENDING && io.wait(device.value, nullptr, 2500) &&
           GetOverlappedResult(device.value, &io.ov, &bytes, FALSE);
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
        if (matches_adapter(t.adapterId, adapter.instance))
            targets.push_back({t.adapterId, t.id});
    }
    return targets;
}

bool SuperScreen::sole_target(const display::Target& id) const {
    return id.adapter.LowPart == target.adapter.LowPart && id.adapter.HighPart == target.adapter.HighPart &&
           id.id == target.id;
}

bool SuperScreen::exclusive() {
    display::Config now;
    return active() && !ccd.query(display::query_active, now) && now.paths.size() == 1 &&
           display::is(now.paths.front(), target) && ccd.monitor(target) == path;
}

bool SuperScreen::start(const std::function<bool()>& cancelled,
                        const std::function<bool(const wstring&)>& journal) {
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
    if (!device || ccd.query(display::query_active, before) || before.paths.empty() || cancelled() ||
        !command(true))
        return false;
    added = true;
    path.clear();
    const auto deadline = Clock::now() + 8s;
    while (Clock::now() < deadline && !cancelled()) {
        auto now = connected();
        if (now && now->size() > 1)
            break;
        if (now && now->size() == 1) {
            target = now->front();
            path = ccd.monitor(target);
            if (!path.empty()) {
                if (!journal(path))
                    break;
                // Allow PnP to publish the new source before validation.
                Sleep(200);
                if (cancelled())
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
    stop();
    return false;
}

bool SuperScreen::remove() {
    if (!added)
        return true;
    auto now = connected();
    if (now && now->size() > 1)
        return false;
    if (!path.empty()) {
        if (!now)
            return false;
        if (now->empty()) {
            added = false;
            return true;
        }
        if (!sole_target(now->front()) || ccd.monitor(target) != path)
            return false;
    }
    // If ADD was acknowledged but the monitor never became enumerable,
    // immediately undo the single creation while still owning its handle.
    if (!command(false))
        return false;
    for (int i = 0; i < 25; ++i) {
        Sleep(80);
        auto remaining = connected();
        if (remaining && remaining->empty()) {
            added = false;
            device.reset();
            return true;
        }
    }
    return false;
}

bool SuperScreen::stop() {
    auto result = layout.undo();
    const bool removed = remove();
    if (result == display::Undo::failed && removed)
        result = layout.undo();
    return removed && result != display::Undo::failed;
}

bool SuperScreen::recover(wstring_view identity) {
    if (identity.empty())
        return true;
    adapter = virtual_adapter();
    if (!adapter)
        return true;
    auto now = connected();
    if (!now || now->size() > 1)
        return false;
    if (now->empty() || ccd.monitor(now->front()) != identity)
        return true;
    target = now->front();
    path = identity;
    device = open_adapter(adapter);
    added = true;
    return remove();
}
} // namespace nl::win

#include "display.hpp"
#include "display_topology.hpp"
#include "inventory.hpp"
#include <shellscalingapi.h>

namespace nl::win {
namespace {
wstring clean_label(wstring name) {
    std::erase_if(name, [](wchar_t ch) {
        return ch < 32 || ch == 127 || ch == L'&' || (ch >= 0x202a && ch <= 0x202e) ||
               (ch >= 0x2066 && ch <= 0x2069);
    });
    if (name.size() > 64)
        name.resize(64);
    if (!name.empty() && IS_HIGH_SURROGATE(name.back()))
        name.pop_back();
    return name;
}

void identify(Output& entry, const display::Config& topology) {
    for (const auto& path : topology.paths) {
        DISPLAYCONFIG_SOURCE_DEVICE_NAME source{};
        source.header = {DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, sizeof(source),
                         path.sourceInfo.adapterId, path.sourceInfo.id};
        if (DisplayConfigGetDeviceInfo(&source.header) || entry.device != source.viewGdiDeviceName)
            continue;
        entry.adapter = path.sourceInfo.adapterId;
        entry.source = path.sourceInfo.id;
        DISPLAYCONFIG_TARGET_DEVICE_NAME target{};
        target.header = {DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME, sizeof(target),
                         path.targetInfo.adapterId, path.targetInfo.id};
        if (DisplayConfigGetDeviceInfo(&target.header))
            continue;
        // Cloned panels share one capturable source and one input rectangle.
        if (*target.monitorDevicePath)
            entry.identity += wstring(target.monitorDevicePath) + L'\n';
        auto name = clean_label(target.monitorFriendlyDeviceName);
        if (name.empty() &&
            (target.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL ||
             target.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED ||
             target.outputTechnology == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_LVDS))
            name = L"内置显示屏";
        if (!name.empty()) {
            if (!entry.info.name.empty())
                entry.info.name += L" + ";
            entry.info.name += name;
        }
    }
    entry.info.name = clean_label(entry.info.name);
}

void choices(Output& entry, bool details) {
    DEVMODEW current{};
    current.dmSize = sizeof(current);
    const bool known = EnumDisplaySettingsExW(entry.device.c_str(), ENUM_CURRENT_SETTINGS, &current, 0);
    if (known && current.dmDisplayFrequency > 1 && current.dmDisplayFrequency <= 10000)
        entry.hz = int(current.dmDisplayFrequency);
    if (!details)
        return;
    if (known) {
        for (DWORD i = 0; i < 4096; ++i) {
            DEVMODEW mode{};
            mode.dmSize = sizeof(mode);
            if (!EnumDisplaySettingsExW(entry.device.c_str(), i, &mode, 0))
                break;
            Resolution size{int(mode.dmPelsWidth), int(mode.dmPelsHeight)};
            if (mode.dmBitsPerPel == current.dmBitsPerPel &&
                mode.dmDisplayOrientation == current.dmDisplayOrientation &&
                !(mode.dmDisplayFlags & DM_INTERLACED) && size.valid() && size.width >= 800 &&
                size.height >= 600)
                entry.modes.push_back(size);
        }
        std::sort(entry.modes.begin(), entry.modes.end(), std::greater<>{});
        auto& all = entry.modes;
        all.erase(std::unique(all.begin(), all.end()), all.end());
        if (all.size() > 96)
            all.resize(96);
    }
    if (auto range = scale_range(entry); range && entry.info.scale == range->percent()) {
        for (int step : scale_steps)
            if (range->relative(step))
                entry.scales.push_back(step);
    }
}
} // namespace

std::vector<Output> scan_geometry() {
    // Use the same primary-first order for capture, display selection and input.
    std::vector<Output> result;
    result.reserve(16);
    EnumDisplayMonitors(
        nullptr, nullptr,
        [](HMONITOR mon, HDC, LPRECT, LPARAM param) -> BOOL {
            auto& list = *reinterpret_cast<std::vector<Output>*>(param);
            MONITORINFOEXW info{};
            info.cbSize = sizeof(info);
            if (!GetMonitorInfoW(mon, &info) || IsRectEmpty(&info.rcMonitor))
                return TRUE;
            const RECT r = info.rcMonitor;
            Output item;
            item.area = r;
            item.device = info.szDevice;
            item.info.size = {int(r.right - r.left), int(r.bottom - r.top)};
            UINT x{}, y{};
            if (SUCCEEDED(GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &x, &y)))
                item.info.scale = MulDiv(x, 100, 96);
            if (info.dwFlags & MONITORINFOF_PRIMARY)
                list.insert(list.begin(), std::move(item));
            else
                list.push_back(std::move(item));
            return list.size() < 16;
        },
        reinterpret_cast<LPARAM>(&result));
    return result;
}

std::vector<Output> scan_outputs(bool details, std::span<const Output> previous) {
    auto result = scan_geometry();
    display::SystemCcd ccd;
    display::Config topology;
    if (!ccd.query(display::query_active, topology))
        for (auto& entry : result) {
            identify(entry, topology);
            if (entry.identity.empty())
                continue;
            // Only periodic polls can reuse modes. Explicit display events,
            // switch requests and the guard's final check always ask Windows.
            const auto found = std::find_if(previous.begin(), previous.end(),
                                            [&](const Output& old) { return entry.same_source(old); });
            if (details && found != previous.end()) {
                entry.hz = found->hz;
                entry.modes = found->modes;
                entry.scales = found->scales;
            } else
                choices(entry, details);
        }
    return result;
}

// Windows exposes relative per-source DPI through DisplayConfig device
// information packets, but the packet types are not public SDK contracts.
// Verify both the bounds and current effective DPI. Custom scaling and
// systems without these packets still support monitor switching and modes.
std::optional<ScaleRange> scale_range(const Output& output) {
    struct Packet {
        DISPLAYCONFIG_DEVICE_INFO_HEADER header;
        ScaleRange range;
    } packet{};

    packet.header = {static_cast<DISPLAYCONFIG_DEVICE_INFO_TYPE>(-3), sizeof(packet), output.adapter,
                     output.source};
    if (output.identity.empty() || DisplayConfigGetDeviceInfo(&packet.header) || !packet.range.valid())
        return {};
    return packet.range;
}

bool set_scale(const Output& output, int percent) {
    auto range = scale_range(output);
    if (!range || output.info.scale != range->percent())
        return false;
    auto relative = range->relative(percent);
    if (!relative || *relative == range->current)
        return relative.has_value();

    struct Packet {
        DISPLAYCONFIG_DEVICE_INFO_HEADER header;
        int step;
    } packet{};

    packet.header = {static_cast<DISPLAYCONFIG_DEVICE_INFO_TYPE>(-4), sizeof(packet), output.adapter,
                     output.source};
    packet.step = *relative;
    return DisplayConfigSetDeviceInfo(&packet.header) == ERROR_SUCCESS;
}

bool set_resolution(const Output& output, Resolution size, int preferred_hz) {
    if (output.identity.empty() || !size.valid())
        return false;
    const auto try_mode = [&](int hz) {
        DEVMODEW mode{};
        mode.dmSize = sizeof(mode);
        mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
        mode.dmPelsWidth = size.width;
        mode.dmPelsHeight = size.height;
        if (hz > 1) {
            mode.dmDisplayFrequency = hz;
            mode.dmFields |= DM_DISPLAYFREQUENCY;
        }
        const auto status =
            ChangeDisplaySettingsExW(output.device.c_str(), &mode, nullptr, CDS_TEST, nullptr);
        if (status != DISP_CHANGE_SUCCESSFUL)
            return status;
        return ChangeDisplaySettingsExW(output.device.c_str(), &mode, nullptr, CDS_FULLSCREEN, nullptr);
    };
    const auto status = try_mode(preferred_hz);
    if (status == DISP_CHANGE_SUCCESSFUL)
        return true;
    if (preferred_hz <= 1 || (status != DISP_CHANGE_BADMODE && status != DISP_CHANGE_FAILED))
        return false;
    // Some drivers accept a rate in CDS_TEST but reject it when applied.
    // Let Windows pick only if the original target and mode are still here.
    for (const auto& current : scan_outputs(false))
        if (current.same_source(output) && current.hz == output.hz)
            return try_mode(0) == DISP_CHANGE_SUCCESSFUL;
    return false;
}

int follow_output(const std::vector<Output>& before, int previous, const std::vector<Output>& after) {
    if (previous >= 0 && previous < int(before.size())) {
        const auto& old = before[previous];
        for (int i = 0; i < int(after.size()); ++i)
            if (!old.identity.empty() && old.identity == after[i].identity)
                return i;
        // A temporarily unavailable CCD name may still have a stable GDI
        // source. Never override a positive identity mismatch this way.
        for (int i = 0; i < int(after.size()); ++i)
            if ((old.identity.empty() || after[i].identity.empty()) && !old.device.empty() &&
                old.device == after[i].device)
                return i;
    }
    return 0;
}

Json display_list(const std::vector<Output>& outputs, int selected, int revision, int first) {
    const auto& active = outputs.at(selected);
    Json monitors = Json::array(), modes = Json::array();
    for (const auto& item : outputs)
        monitors.push_back({{"name", utf8(item.info.name)},
                            {"width", item.info.size.width},
                            {"height", item.info.size.height},
                            {"scale", item.info.scale}});
    for (auto size : active.modes)
        modes.push_back({{"width", size.width}, {"height", size.height}});
    return {{"kind", "display"},         {"screen", selected},
            {"count", outputs.size()},   {"first", first},
            {"revision", revision},      {"monitors", std::move(monitors)},
            {"modes", std::move(modes)}, {"scales", active.scales}};
}

std::optional<DisplayList> DisplayList::parse(const Json& msg) {
    const int count = number(msg, "count"), selected = number(msg, "screen");
    DisplayList result;
    result.revision = number(msg, "revision");
    if (count < 1 || count > 16 || selected < 0 || selected >= count || result.revision < 1 ||
        !msg.contains("monitors") || !msg["monitors"].is_array() ||
        msg["monitors"].size() != size_t(count) || !msg.contains("modes") || !msg["modes"].is_array() ||
        msg["modes"].size() > 96 || !msg.contains("scales") || !msg["scales"].is_array() ||
        msg["scales"].size() > scale_steps.size())
        return {};
    for (const auto& item : msg["monitors"]) {
        Resolution size{number(item, "width"), number(item, "height")};
        int scale = number(item, "scale");
        if (!size.valid() || scale < 0 || scale > 1000 || str(item, "name").size() > 256)
            return {};
        result.monitors.push_back({clean_label(wide(str(item, "name"))), size, scale});
    }
    for (const auto& option : msg["modes"]) {
        Resolution size{number(option, "width"), number(option, "height")};
        if (!size.valid())
            return {};
        result.modes.push_back(size);
    }
    for (const auto& value : msg["scales"]) {
        if (!value.is_number_integer() || value < 100 || value > 500 ||
            std::find(scale_steps.begin(), scale_steps.end(), value.get<int>()) == scale_steps.end())
            return {};
        result.scales.push_back(value.get<int>());
    }
    return result;
}

Json SessionSettings::message() const {
    return {{"kind", "settingsState"},
            {"allowed", allowed},
            {"shade", shade},
            {"mute", mute},
            {"lock", lock},
            {"super", super},
            {"driver", driver},
            {"modified", modified},
            {"busy", busy},
            {"cover", cover},
            {"error", error}};
}

SessionSettings SessionSettings::read(const Json& msg) {
    return {flag(msg, "allowed"),
            flag(msg, "shade"),
            flag(msg, "mute"),
            flag(msg, "lock"),
            flag(msg, "super"),
            flag(msg, "driver"),
            flag(msg, "modified"),
            flag(msg, "busy"),
            str(msg, "error").substr(0, 40),
            str(msg, "cover").substr(0, 20)};
}

std::optional<Json> setting_request(const Json& msg, const std::vector<Resolution>& modes,
                                    const std::vector<int>& scales) {
    const auto option = str(msg, "option");
    Json command{{"kind", "settings"}, {"option", option}};
    if (option == "mode") {
        Resolution size{number(msg, "width"), number(msg, "height")};
        if (std::find(modes.begin(), modes.end(), size) == modes.end())
            return {};
        command["width"] = size.width;
        command["height"] = size.height;
    } else if (option == "scale") {
        const int percent = number(msg, "scale");
        if (std::find(scales.begin(), scales.end(), percent) == scales.end())
            return {};
        command["scale"] = percent;
    } else if (option == "super" || option == "shade" || option == "mute" || option == "lock") {
        if (!msg.contains("value") || !msg["value"].is_boolean())
            return {};
        command["value"] = flag(msg, "value");
    } else if (option != "restore")
        return {};
    return command;
}
} // namespace nl::win

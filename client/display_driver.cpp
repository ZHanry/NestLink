#include "virtual_display.hpp"
#include "network.hpp"
#include "settings.hpp"
#include "secure.hpp"
#include <setupapi.h>
#include <newdev.h>
#include <initguid.h>
#include <devguid.h>
#include <cfgmgr32.h>
#include <devpkey.h>

namespace nl::win {
namespace {
// Amyuni USB Mobile Monitor IDD v2. Setup is opt-in and is the only
// elevated code. The session process can only open an existing interface.
constexpr GUID idd_interface{0xb5ffd75f, 0xda40, 0x4353, {0x8f, 0xf8, 0xb6, 0xda, 0xf6, 0xf1, 0xd8, 0xca}};
constexpr wchar_t hardware[] = L"usbmmIdd";
constexpr wchar_t instance_id[] = LR"(ROOT\NESTLINKSUPER\0000)";
constexpr wchar_t owner_key[] = LR"(SOFTWARE\NestLink\SuperScreen)";

struct Devices {
    HDEVINFO set;

    ~Devices() {
        if (set != INVALID_HANDLE_VALUE)
            SetupDiDestroyDeviceInfoList(set);
    }

    explicit operator bool() const { return set != INVALID_HANDLE_VALUE; }
};

bool is_idd(HDEVINFO set, SP_DEVINFO_DATA& info) {
    wchar_t names[1024]{};
    DWORD type{};
    if (!SetupDiGetDeviceRegistryPropertyW(set, &info, SPDRP_HARDWAREID, &type,
                                           reinterpret_cast<BYTE*>(names),
                                           sizeof(names) - 2 * sizeof(wchar_t), nullptr) ||
        type != REG_MULTI_SZ)
        return false;
    for (auto* at = names; *at; at += wcslen(at) + 1)
        if (!_wcsicmp(at, hardware))
            return true;
    return false;
}

bool pinned(const wstring& name, string_view digest) {
    Handle source(CreateFileW(name.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!source)
        return false;
    auto size = GetFileSize(source.value, nullptr);
    if (!size || size > 1024 * 1024)
        return false;
    string bytes(size, '\0');
    DWORD got{};
    return ReadFile(source.value, bytes.data(), size, &got, nullptr) && got == size &&
           sha256(bytes) == digest;
}

bool owned() {
    DWORD value{}, size = sizeof(value);
    return RegGetValueW(HKEY_LOCAL_MACHINE, owner_key, L"OwnDevice", RRF_RT_REG_DWORD, nullptr, &value,
                        &size) == ERROR_SUCCESS &&
           value == 1;
}

bool remove_instance() {
    if (!owned())
        return true;
    Devices set{SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_DISPLAY, nullptr)};
    SP_DEVINFO_DATA node{sizeof(node)};
    if (!set)
        return false;
    if (!SetupDiOpenDeviceInfoW(set.set, instance_id, nullptr, 0, &node))
        return GetLastError() == ERROR_NO_SUCH_DEVINST;
    if (!is_idd(set.set, node))
        return false;
    BOOL reboot{};
    return DiUninstallDevice(nullptr, set.set, &node, 0, &reboot) != FALSE;
}

bool stage(const wstring& inf) {
    wchar_t dest[MAX_PATH]{};
    PWSTR filename{};
    if (!SetupCopyOEMInfW(inf.c_str(), nullptr, SPOST_PATH, SP_COPY_NOOVERWRITE, dest, MAX_PATH, nullptr,
                          &filename))
        return GetLastError() == ERROR_FILE_EXISTS;
    // A previously staged or externally owned package never gets this marker.
    if (filename && *filename)
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, owner_key, L"Package", REG_SZ, filename,
                        DWORD((wcslen(filename) + 1) * sizeof(wchar_t)));
    return true;
}

bool existing_device() {
    Devices set{SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, nullptr, nullptr, 0)};
    if (!set)
        throw Failure("setup");
    SP_DEVINFO_DATA info{sizeof(info)};
    for (DWORD i = 0; SetupDiEnumDeviceInfo(set.set, i, &info); ++i)
        if (is_idd(set.set, info))
            return true;
    check(GetLastError() == ERROR_NO_MORE_ITEMS, "setup");
    return false;
}

bool uninstall() {
    if (!remove_instance())
        return false;
    wchar_t package[MAX_PATH]{};
    DWORD size = sizeof(package);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, owner_key, L"Package", RRF_RT_REG_SZ, nullptr, package, &size) ==
            ERROR_SUCCESS &&
        !existing_device()) {
        const wstring name(package);
        // Never force removal of an in-use driver or delete by hardware ID.
        if (name.starts_with(L"oem") && name.ends_with(L".inf") && name.size() > 7 &&
            name.find_first_not_of(L"0123456789", 3) == name.size() - 4) {
            wchar_t dir[MAX_PATH]{};
            if (GetWindowsDirectoryW(dir, MAX_PATH) &&
                pinned(wstring(dir) + L"\\INF\\" + name,
                       "a8750ca15a86742f3012886c9932bb974158cd2d9779cf891c730d976a47726a"))
                SetupUninstallOEMInfW(package, 0, nullptr);
        }
    }
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, owner_key);
    return true;
}

bool install() {
    if (existing_device())
        return virtual_driver_present();
    const auto exe = executable();
    const auto base = exe.substr(0, exe.find_last_of(L'\\')) + L"\\display\\";
    const auto inf = base + L"usbmmIdd.inf";
    if (!pinned(inf, "a8750ca15a86742f3012886c9932bb974158cd2d9779cf891c730d976a47726a") ||
        !pinned(base + L"usbmmidd.cat",
                "470149c4cf9970ba59070aa7c9409c9f63a15727de99bab53e7e51f55310779f") ||
        !pinned(base + L"x64\\usbmmIdd.dll",
                "dc135d675127113915a7e5aa9fe57c84edad6be41d0890b265ef124ab26ea9e3"))
        return false;
    Devices set{SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_DISPLAY, nullptr)};
    SP_DEVINFO_DATA node{sizeof(node)};
    constexpr wchar_t ids[] = L"usbmmIdd\0";
    if (!set ||
        !SetupDiCreateDeviceInfoW(set.set, instance_id, &GUID_DEVCLASS_DISPLAY, L"NestLink Super Screen",
                                  nullptr, 0, &node) ||
        !SetupDiSetDeviceRegistryPropertyW(set.set, &node, SPDRP_HARDWAREID,
                                           reinterpret_cast<const BYTE*>(ids), sizeof(ids)) ||
        !stage(inf))
        return false;
    if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set.set, &node)) {
        uninstall();
        return false;
    }
    const DWORD one = 1;
    if (RegSetKeyValueW(HKEY_LOCAL_MACHINE, owner_key, L"OwnDevice", REG_DWORD, &one, sizeof(one)) !=
        ERROR_SUCCESS) {
        BOOL reboot{};
        DiUninstallDevice(nullptr, set.set, &node, 0, &reboot);
        return false;
    }
    BOOL restart{};
    if (!UpdateDriverForPlugAndPlayDevicesW(nullptr, hardware, inf.c_str(), INSTALLFLAG_NONINTERACTIVE,
                                            &restart)) {
        uninstall();
        return false;
    }
    return true;
}
} // namespace

int driver_setup(bool enable) {
    try {
        return installed() && elevated() && (enable ? install() : uninstall()) ? 0 : 1;
    } catch (const std::exception&) {
        return 1;
    }
}

VirtualAdapter virtual_adapter() {
    Devices set{
        SetupDiGetClassDevsW(&idd_interface, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)};
    if (!set)
        return {};
    VirtualAdapter result;
    SP_DEVICE_INTERFACE_DATA iface{sizeof(iface)};
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set.set, nullptr, &idd_interface, i, &iface); ++i) {
        alignas(SP_DEVICE_INTERFACE_DETAIL_DATA_W) BYTE buffer[4096]{};
        auto detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(buffer);
        detail->cbSize = sizeof(*detail);
        SP_DEVINFO_DATA node{sizeof(node)};
        wchar_t id[MAX_DEVICE_ID_LEN]{};
        if (!SetupDiGetDeviceInterfaceDetailW(set.set, &iface, detail, sizeof(buffer), nullptr, &node) ||
            !is_idd(set.set, node) ||
            !SetupDiGetDeviceInstanceIdW(set.set, &node, id, MAX_DEVICE_ID_LEN, nullptr) || result)
            return {};
        result = {id, detail->DevicePath};
    }
    return result;
}

bool virtual_driver_present() {
    return bool(virtual_adapter());
}

std::optional<bool> matches_adapter(const LUID& adapter, const wstring& instance) {
    DISPLAYCONFIG_ADAPTER_NAME name{};
    name.header = {DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME, sizeof(name), adapter, 0};
    if (DisplayConfigGetDeviceInfo(&name.header))
        return {};
    wchar_t id[MAX_DEVICE_ID_LEN]{};
    ULONG bytes = sizeof(id);
    DEVPROPTYPE type{};
    if (CM_Get_Device_Interface_PropertyW(name.adapterDevicePath, &DEVPKEY_Device_InstanceId, &type,
                                          reinterpret_cast<BYTE*>(id), &bytes, 0) != CR_SUCCESS ||
        type != DEVPROP_TYPE_STRING)
        return {};
    return !_wcsicmp(id, instance.c_str());
}

uint64_t monitor_arrival(const wstring& path) {
    wchar_t id[MAX_DEVICE_ID_LEN]{};
    ULONG bytes = sizeof(id);
    DEVPROPTYPE type{};
    DEVINST node{};
    if (path.empty() ||
        CM_Get_Device_Interface_PropertyW(path.c_str(), &DEVPKEY_Device_InstanceId, &type,
                                          reinterpret_cast<BYTE*>(id), &bytes, 0) != CR_SUCCESS ||
        type != DEVPROP_TYPE_STRING ||
        CM_Locate_DevNodeW(&node, id, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS)
        return 0;
    FILETIME at{};
    bytes = sizeof(at);
    if (CM_Get_DevNode_PropertyW(node, &DEVPKEY_Device_LastArrivalDate, &type, reinterpret_cast<BYTE*>(&at),
                                 &bytes, 0) != CR_SUCCESS ||
        type != DEVPROP_TYPE_FILETIME || bytes != sizeof(at))
        return 0;
    return uint64_t(at.dwHighDateTime) << 32 | at.dwLowDateTime;
}
} // namespace nl::win

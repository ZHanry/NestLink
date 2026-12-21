#include "runtime.hpp"
#include <wbemidl.h>
#include <VersionHelpers.h>
#include <wincrypt.h>

namespace nl::win {
namespace {
constexpr auto settings = LR"(SYSTEM\CurrentControlSet\Control\Terminal Server)";
constexpr auto tcp = LR"(SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp)";
constexpr auto policies = LR"(SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services)";

DWORD policy(const wchar_t* path, const wchar_t* name) {
    DWORD result{}, size = sizeof(result);
    return RegGetValueW(HKEY_LOCAL_MACHINE, path, name, RRF_RT_REG_DWORD, nullptr, &result, &size) ==
                   ERROR_SUCCESS
               ? result
               : MAXDWORD;
}

struct Text {
    BSTR value;

    explicit Text(const wchar_t* s)
        : value(SysAllocString(s)) {
        check(value != nullptr, "rdp");
    }

    ~Text() { SysFreeString(value); }

    Text(const Text&) = delete;

    operator BSTR() const { return value; }
};

using Object = ComPtr<IWbemClassObject>;

struct Property : VARIANT {
    Property(const Object& object, const wchar_t* name) {
        VariantInit(this);
        check(SUCCEEDED(object->Get(name, 0, this, nullptr, nullptr)), "rdp");
    }

    ~Property() { VariantClear(this); }

    Property(const Property&) = delete;
};

// Use the Windows Terminal Services provider so local policy is enforced.
// Only connect to the local namespace, with packet privacy and impersonation.
class TerminalSettings {
    ComPtr<IWbemServices> service;

public:
    TerminalSettings() {
        ComPtr<IWbemLocator> locator;
        check(SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                         IID_PPV_ARGS(&locator))) &&
                  SUCCEEDED(locator->ConnectServer(Text(LR"(ROOT\CIMV2\TerminalServices)"), nullptr,
                                                   nullptr, nullptr, WBEM_FLAG_CONNECT_USE_MAX_WAIT,
                                                   nullptr, nullptr, &service)) &&
                  SUCCEEDED(CoSetProxyBlanket(service.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                                              RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
                                              nullptr, EOAC_NONE)),
              "rdp");
    }

    Object query(bool listener) {
        ComPtr<IEnumWbemClassObject> rows;
        Text query(listener ? L"SELECT * FROM Win32_TSGeneralSetting WHERE TerminalName='RDP-Tcp'"
                            : L"SELECT * FROM Win32_TerminalServiceSetting");
        check(SUCCEEDED(service->ExecQuery(Text(L"WQL"), query,
                                           WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_ENSURE_LOCATABLE, nullptr,
                                           &rows)),
              "rdp");
        Object row;
        ULONG count{};
        check(rows->Next(5000, 1, &row, &count) == S_OK && count == 1, "rdp");
        return row;
    }

    bool set(bool listener, bool enabled) {
        auto row = query(listener);
        Property path(row, L"__PATH"), type(row, L"__CLASS");
        Text method(listener ? L"SetUserAuthenticationRequired" : L"SetAllowTSConnections");
        Object definition, signature, args, out;
        if (type.vt != VT_BSTR || path.vt != VT_BSTR ||
            FAILED(service->GetObject(type.bstrVal, 0, nullptr, &definition, nullptr)) ||
            FAILED(definition->GetMethod(method, 0, &signature, nullptr)) ||
            FAILED(signature->SpawnInstance(0, &args)))
            return false;
        VARIANT value{};
        value.vt = VT_I4;
        value.lVal = enabled ? 1 : 0;
        if (FAILED(
                args->Put(listener ? L"UserAuthenticationRequired" : L"AllowTSConnections", 0, &value, 0)))
            return false;
        // ModifyFirewallException=0 preserves every existing firewall rule.
        value.lVal = 0;
        if (!listener && FAILED(args->Put(L"ModifyFirewallException", 0, &value, 0)))
            return false;
        if (FAILED(service->ExecMethod(path.bstrVal, method, 0, nullptr, args.Get(), &out, nullptr)) ||
            !out)
            return false;
        Property result(out, L"ReturnValue");
        return result.vt == VT_I4 && result.lVal == 0;
    }
};

bool request_rdp() {
    if (!installed())
        return false;
    if (elevated())
        return enable_rdp();
    auto path = executable();
    SHELLEXECUTEINFOW launch{sizeof(launch)};
    launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    launch.lpVerb = L"runas";
    launch.lpFile = path.c_str();
    launch.lpParameters = L"--enable-logon";
    launch.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&launch))
        return false;
    Handle process(launch.hProcess);
    DWORD result{};
    return process && WaitForSingleObject(process.value, 90000) == WAIT_OBJECT_0 &&
           GetExitCodeProcess(process.value, &result) && result == 0;
}
} // namespace

bool rdp_supported() {
    DWORD sku{};
    if (IsWindowsServer())
        return true;
    if (!GetProductInfo(10, 0, 0, 0, &sku))
        return false;
    switch (sku) {
        case PRODUCT_PROFESSIONAL:
        case PRODUCT_PROFESSIONAL_N:
        case PRODUCT_PRO_WORKSTATION:
        case PRODUCT_PRO_WORKSTATION_N:
        case PRODUCT_PRO_FOR_EDUCATION:
        case PRODUCT_PRO_FOR_EDUCATION_N:
        case PRODUCT_EDUCATION:
        case PRODUCT_EDUCATION_N:
        case PRODUCT_ENTERPRISE:
        case PRODUCT_ENTERPRISE_N:
        case PRODUCT_ENTERPRISE_S:
        case PRODUCT_ENTERPRISE_S_N:
        case PRODUCT_IOTENTERPRISE:
        case PRODUCT_IOTENTERPRISES:
            return true;
        default:
            return false;
    }
}

bool rdp_enabled() {
    return rdp_supported() && policy(settings, L"fDenyTSConnections") == 0 &&
           policy(policies, L"fDenyTSConnections") != 1 && policy(tcp, L"PortNumber") == 3389 &&
           policy(tcp, L"UserAuthentication") == 1 && policy(policies, L"UserAuthentication") != 0;
}

bool enable_rdp() {
    if (!elevated() || !rdp_supported() || policy(tcp, L"PortNumber") != 3389 ||
        policy(policies, L"fDenyTSConnections") == 1 || policy(policies, L"UserAuthentication") == 0)
        return false;
    try {
        TerminalSettings system;
        if (policy(tcp, L"UserAuthentication") != 1 && !system.set(true, true))
            return false;
        if (policy(tcp, L"UserAuthentication") != 1)
            return false;
        auto denied = policy(settings, L"fDenyTSConnections");
        if (denied == 0)
            return rdp_enabled();
        if (denied != 1 || !system.set(false, true))
            return false;
        if (rdp_enabled())
            return true;
        system.set(false, false);
    } catch (const std::exception&) {
    }
    return false;
}

void Runtime::prepare_logon() {
    if (preparing_logon || call != CallState::idle || !signed_in() || !accessible_desktop())
        return;
    preparing_logon = true;
    notify({{"op", "rights"}});
    tasks.start([this, device = profile.id] {
        Com com;
        bool ready = rdp_enabled() || request_rdp();
        post([this, device, ready] {
            preparing_logon = false;
            if (device != profile.id || !signed_in())
                return;
            if (!ready || !rdp_enabled() || call != CallState::idle || !accessible_desktop())
                error("rdp_setup");
            else
                set_lock_access(true);
        });
    });
}

// WMI identifies the configured listener certificate by its Windows store
// thumbprint. Pin the complete DER certificate with SHA-256 inside the call.
// When the provider has no explicit binding, accept only a unique, current
// Windows-generated certificate from the machine Remote Desktop store.
string rdp_certificate() {
    Com com;
    wstring binding;
    try {
        TerminalSettings system;
        Property thumb(system.query(true), L"SSLCertificateSHA1Hash");
        if (thumb.vt == VT_BSTR && thumb.bstrVal)
            binding = thumb.bstrVal;
    } catch (const std::exception&) {
    }
    BYTE hash[20]{};
    DWORD size = sizeof(hash);
    if (!binding.empty() &&
        (!CryptStringToBinaryW(binding.c_str(), 0, CRYPT_STRING_HEX, hash, &size, nullptr, nullptr) ||
         size != sizeof(hash)))
        return {};
    for (auto name : {L"Remote Desktop", L"MY"}) {
        if (binding.empty() && wcscmp(name, L"MY") == 0)
            break;
        auto store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                   CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG |
                                       CERT_STORE_OPEN_EXISTING_FLAG,
                                   name);
        if (!store)
            continue;
        string result;
        PCCERT_CONTEXT cert{};
        while ((cert = CertEnumCertificatesInStore(store, cert))) {
            BYTE id[20]{};
            DWORD length = sizeof(id);
            if (CertVerifyTimeValidity(nullptr, cert->pCertInfo) != 0 ||
                (!binding.empty() &&
                 (!CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, id, &length) ||
                  length != sizeof(id) || memcmp(hash, id, length))))
                continue;
            if (!result.empty()) {
                CertFreeCertificateContext(cert);
                result.clear();
                break;
            }
            result = sha256(
                string_view(reinterpret_cast<const char*>(cert->pbCertEncoded), cert->cbCertEncoded));
        }
        CertCloseStore(store, 0);
        if (!result.empty())
            return result;
    }
    return {};
}
} // namespace nl::win

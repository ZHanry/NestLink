#include "account.hpp"
#include <dpapi.h>
#include <cctype>

namespace nl::win {
Endpoint Endpoint::from(string text) {
    auto begin = text.find_first_not_of(" \r\n\t");
    check(begin != string::npos, "address");
    text = text.substr(begin, text.find_last_not_of(" \r\n\t") - begin + 1);
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (text.ends_with('/'))
        text.pop_back();
    bool tls = !text.starts_with("http://");
    if (text.starts_with("https://"))
        text.erase(0, 8);
    else if (!tls)
        text.erase(0, 7);
    auto colon = text.find(':');
    int p = colon == string::npos ? (tls ? 443 : 80) : decimal(string_view(text).substr(colon + 1));
    string host = text.substr(0, colon);
    check(nl::port(p) && !host.empty() && host.size() <= 253 && !host.ends_with('.'), "address");
    for (size_t i = 0; i < host.size();) {
        auto end = host.find('.', i);
        auto part = string_view(host).substr(i, end - i);
        check(!part.empty() && part.size() <= 63 && alnum(part.front()) && alnum(part.back()) &&
                  std::all_of(part.begin(), part.end(), [](char c) { return alnum(c) || c == '-'; }),
              "address");
        if (end == string::npos)
            break;
        i = end + 1;
    }
    check(tls || host == "127.0.0.1", "https");
    if (p == (tls ? 443 : 80))
        text = host;
    return {string(tls ? "https://" : "http://") + text, wide(host), static_cast<INTERNET_PORT>(p), tls};
}

std::optional<Target> Target::from(string_view input) {
    auto colon = input.find(':');
    int p = decimal(colon == string_view::npos ? input : input.substr(colon + 1));
    if (!nl::port(p))
        return {};
    if (colon == string_view::npos)
        return Target{"127.0.0.1", p};
    auto host = string(input.substr(0, colon));
    if (host.empty() || host.size() > 15 || host.find('\0') != string::npos)
        return {};
    IN_ADDR addr{};
    if (InetPtonA(AF_INET, host.c_str(), &addr) != 1)
        return {};
    char canonical[INET_ADDRSTRLEN]{};
    if (!InetNtopA(AF_INET, &addr, canonical, sizeof(canonical)) || host != canonical)
        return {};
    const auto& a = addr.S_un.S_un_b;
    if (host != "127.0.0.1" && !(a.s_b1 == 10 || (a.s_b1 == 172 && a.s_b2 >= 16 && a.s_b2 <= 31) ||
                                 (a.s_b1 == 192 && a.s_b2 == 168)))
        return {};
    return Target{host, p};
}

string machine_name() {
    wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD length = MAX_COMPUTERNAME_LENGTH + 1;
    return GetComputerNameW(name, &length) ? utf8(wstring_view(name, length)) : "Windows";
}

namespace {
constexpr wchar_t startup[] = LR"(Software\Microsoft\Windows\CurrentVersion\Run)";

wstring startup_command() {
    return L"\"" + executable() + L"\" --tray";
}
} // namespace

bool starts_at_login() {
    wchar_t command[1024]{};
    DWORD bytes = sizeof(command);
    return RegGetValueW(HKEY_CURRENT_USER, startup, L"NestLink", RRF_RT_REG_SZ, nullptr, command, &bytes) ==
               ERROR_SUCCESS &&
           startup_command() == command;
}

bool set_start_at_login(bool enabled) {
    if (!enabled) {
        auto result = RegDeleteKeyValueW(HKEY_CURRENT_USER, startup, L"NestLink");
        return result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND;
    }
    auto cmd = startup_command();
    return cmd.size() < 260 &&
           RegSetKeyValueW(HKEY_CURRENT_USER, startup, L"NestLink", REG_SZ, cmd.c_str(),
                           static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

namespace {
constexpr wchar_t key[] = LR"(Software\NestLink\Desktop\2)";
constexpr wchar_t value[] = L"Profile";

struct Blob {
    DATA_BLOB data{};

    ~Blob() {
        if (data.pbData) {
            SecureZeroMemory(data.pbData, data.cbData);
            LocalFree(data.pbData);
        }
    }
};

Json protected_read(const wchar_t* field) {
    DWORD bytes{};
    if (RegGetValueW(HKEY_CURRENT_USER, key, field, RRF_RT_REG_BINARY, nullptr, nullptr, &bytes) !=
            ERROR_SUCCESS ||
        !bytes || bytes > 128 * 1024)
        return nullptr;
    std::vector<BYTE> buffer(bytes);
    if (RegGetValueW(HKEY_CURRENT_USER, key, field, RRF_RT_REG_BINARY, nullptr, buffer.data(), &bytes) !=
        ERROR_SUCCESS)
        return nullptr;
    DATA_BLOB input{bytes, buffer.data()};
    Blob clear;
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                            &clear.data))
        return nullptr;
    return parse({reinterpret_cast<const char*>(clear.data.pbData), clear.data.cbData});
}

bool protected_write(const wchar_t* field, const Json& j) {
    auto payload = j.dump();
    DATA_BLOB input{static_cast<DWORD>(payload.size()), reinterpret_cast<BYTE*>(payload.data())};
    Blob result;
    auto success =
        payload.size() <= max_text && CryptProtectData(&input, L"NestLink", nullptr, nullptr, nullptr,
                                                       CRYPTPROTECT_UI_FORBIDDEN, &result.data);
    SecureZeroMemory(payload.data(), payload.size());
    return success && RegSetKeyValueW(HKEY_CURRENT_USER, key, field, REG_BINARY, result.data.pbData,
                                      result.data.cbData) == ERROR_SUCCESS;
}

wstring device_value(const string& address, const string& user) {
    return L"Device-" + wide(sha256(address + "/" + user));
}
} // namespace

Profile Profile::device(const string& url, const string& account) {
    Profile profile;
    profile.address = Endpoint::from(url).url;
    profile.user = account;
    auto record = protected_read(device_value(profile.address, account).c_str());
    if (str(record, "address") != profile.address || str(record, "user") != account ||
        !hex_id(str(record, "proof"), 64)) {
        profile.device_key = utf8(random_name() + random_name());
        profile.identity = Identity::create();
        return profile;
    }
    profile.identity = Identity::restore(str(record, "secret"));
    profile.device_key = str(record, "proof");
    profile.id = str(record, "id");
    profile.allow = flag(record, "allow");
    profile.lock_access = flag(record, "lockAccess");
    if (record.contains("icePolicy"))
        profile.ice_policy = str(record, "icePolicy");
    profile.stun_server = str(record, "stunServer");
    if (record["trusted"].is_object())
        profile.trusted = record["trusted"];
    if (record["tunnels"].is_array())
        profile.tunnels = record["tunnels"];
    return profile;
}

void Profile::bind(const string& new_id) {
    if (new_id != id) {
        // A removed/re-enrolled device can never inherit an unattended access grant.
        trusted = Json::object();
        lock_access = false;
        tunnels = Json::array();
        network = 0;
        ice_policy = "system";
        stun_server.clear();
    }
    id = new_id;
}

std::optional<bool> Profile::saved_control(const string& peer, const string& peer_key,
                                           bool administrator) const {
    auto grant = trusted.find(peer);
    if (grant == trusted.end() || peer_key.empty() || str(*grant, "key") != peer_key ||
        !grant->contains("control") || !grant->at("control").is_boolean())
        return {};
    bool control = flag(*grant, "control");
    // A remembered ordinary grant must never expand to administrator control.
    if (administrator && control && !flag(*grant, "administrator"))
        return {};
    return control;
}

Profile Profile::load() {
    auto j = protected_read(value);
    Profile profile;
    profile.address = str(j, "address");
    profile.user = str(j, "user");
    if (!hex_id(str(j, "token"), 64) || !hex_id(str(j, "id")) || !username(profile.user))
        return profile;
    try {
        auto local = device(profile.address, profile.user);
        if (local.id != str(j, "id"))
            return profile;
        local.token = str(j, "token");
        local.remember = true;
        local.network = std::max(0, number(j, "network"));
        return local;
    } catch (const Failure&) {
        return profile;
    }
}

bool Profile::save() const {
    Json session = {{"address", address}, {"user", user}};
    if (!id.empty()) {
        if (!hex_id(device_key, 64) || identity.secret.empty() ||
            !protected_write(device_value(address, user).c_str(), {{"address", address},
                                                                   {"user", user},
                                                                   {"id", id},
                                                                   {"proof", device_key},
                                                                   {"secret", identity.secret},
                                                                   {"allow", allow},
                                                                   {"lockAccess", lock_access},
                                                                   {"icePolicy", ice_policy},
                                                                   {"stunServer", stun_server},
                                                                   {"trusted", trusted},
                                                                   {"tunnels", tunnels}}))
            return false;
        if (remember)
            session.update({{"id", id}, {"token", token}, {"network", network}});
    }
    return protected_write(value, session);
}

void Profile::forget() {
    RegDeleteKeyValueW(HKEY_CURRENT_USER, key, value);
    if (!token.empty())
        SecureZeroMemory(token.data(), token.size());
    auto url = address, account = user;
    *this = Profile{};
    address = url;
    user = account;
    save();
}

Json Profile::target(const string& route) const {
    if (hex_id(route))
        for (const auto& j : tunnels)
            if (str(j, "id") == route && port(number(j, "port")) && hex_id(str(j, "revision")) &&
                (website(str(j, "protocol"))
                     ? label(str(j, "label"))
                     : ((str(j, "protocol") == "tcp" || str(j, "protocol") == "udp") &&
                        mapping_port(number(j, "outside")))) &&
                Target::from(str(j, "host") + ":" + std::to_string(number(j, "port"))))
                return j;
    return nullptr;
}
} // namespace nl::win

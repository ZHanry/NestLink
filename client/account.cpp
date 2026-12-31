#include "account.hpp"
#include "ice.hpp"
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

std::optional<Target> Target::from(string_view input, string_view protocol) {
    if (!website(protocol) && protocol != "tcp" && protocol != "udp")
        return {};
    auto first = input.find_first_not_of(" \r\n\t");
    if (first == string_view::npos || input.size() > 256 || input.find('\0') != string_view::npos)
        return {};
    auto value = string(input.substr(first, input.find_last_not_of(" \r\n\t") - first + 1));
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    input = value;
    auto scheme = input.find("://");
    int default_port = 0;
    bool tls = false;
    if (scheme != string_view::npos) {
        string site(input.substr(0, scheme));
        if (!website(protocol) || (site != "http" && site != "https"))
            return {};
        tls = site == "https";
        default_port = tls ? 443 : 80;
        input.remove_prefix(scheme + 3);
        if (input.ends_with('/'))
            input.remove_suffix(1);
    }
    if (input.empty() || input.find_first_of("/?#@\\") != string_view::npos)
        return {};
    if (!default_port && nl::port(decimal(input)))
        return Target{"localhost", decimal(input)};
    auto colon = input.rfind(':');
    if (input == "[::1]")
        colon = string_view::npos;
    int p = colon == string_view::npos ? default_port : decimal(input.substr(colon + 1));
    if (!nl::port(p))
        return {};
    auto host = string(input.substr(0, colon));
    if (host == "localhost" || host == "[::1]")
        return Target{host == "localhost" ? host : "::1", p, tls};
    if (host.empty() || host.size() > 15)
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
    return Target{host, p, tls};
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
// A fresh installation must not inherit another release's credentials or grants.
constexpr wchar_t key[] = LR"(Software\NestLink\Desktop\Direct\1.8)";
constexpr wchar_t value[] = L"Profile";
constexpr wchar_t stations[] = LR"(Software\NestLink\Stations)";

struct Blob {
    DATA_BLOB data{};

    ~Blob() {
        if (data.pbData) {
            SecureZeroMemory(data.pbData, data.cbData);
            LocalFree(data.pbData);
        }
    }
};

Json protected_read(const wchar_t* field, const wchar_t* path = key) {
    DWORD bytes{};
    if (RegGetValueW(HKEY_CURRENT_USER, path, field, RRF_RT_REG_BINARY, nullptr, nullptr, &bytes) !=
            ERROR_SUCCESS ||
        !bytes || bytes > 128 * 1024)
        return nullptr;
    std::vector<BYTE> buffer(bytes);
    if (RegGetValueW(HKEY_CURRENT_USER, path, field, RRF_RT_REG_BINARY, nullptr, buffer.data(), &bytes) !=
        ERROR_SUCCESS)
        return nullptr;
    DATA_BLOB input{bytes, buffer.data()};
    Blob clear;
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                            &clear.data))
        return nullptr;
    return parse({reinterpret_cast<const char*>(clear.data.pbData), clear.data.cbData});
}

bool protected_write(const wchar_t* field, const Json& j, const wchar_t* path = key) {
    auto payload = j.dump();
    DATA_BLOB input{static_cast<DWORD>(payload.size()), reinterpret_cast<BYTE*>(payload.data())};
    Blob result;
    auto success =
        payload.size() <= max_text && CryptProtectData(&input, L"NestLink", nullptr, nullptr, nullptr,
                                                       CRYPTPROTECT_UI_FORBIDDEN, &result.data);
    SecureZeroMemory(payload.data(), payload.size());
    return success && RegSetKeyValueW(HKEY_CURRENT_USER, path, field, REG_BINARY, result.data.pbData,
                                      result.data.cbData) == ERROR_SUCCESS;
}

wstring device_value(const string& address, const string& user) {
    return L"Device-" + wide(sha256(address + "/" + user));
}
} // namespace

bool AssistanceStation::load(const string& url, bool create) {
    if (url.empty())
        return false;
    const auto name = wide(sha256(url));
    const auto stored = protected_read(name.c_str(), stations);
    AssistanceStation next;
    next.address = url;
    if (stored.is_null()) {
        DWORD size{};
        const auto result = RegGetValueW(HKEY_CURRENT_USER, stations, name.c_str(), RRF_RT_REG_BINARY,
                                         nullptr, nullptr, &size);
        if (!create || (result != ERROR_FILE_NOT_FOUND && result != ERROR_PATH_NOT_FOUND))
            return false;
        next.secret = utf8(random_name() + random_name());
        if (!next.save())
            return false;
    } else {
        next.secret = str(stored, "secret");
        if (str(stored, "address") != url || !hex_id(next.secret, 64))
            return false;
        next.code = str(stored, "code");
        if (!next.code.empty() && !assistance_code(next.code))
            return false;
        next.salt = str(stored, "salt");
        next.password_key = str(stored, "key");
        next.days = number(stored, "days", 1);
        if (!next.password_key.empty()) {
            if (!hex_id(next.salt, 32) || !hex_id(next.password_key, 64) ||
                !stored.contains("issued") || !stored.at("issued").is_number_integer() ||
                !stored.contains("expires") || !stored.at("expires").is_number_integer())
                return false;
            next.issued = stored.at("issued").get<int64_t>();
            next.expires = stored.at("expires").get<int64_t>();
        }
    }
    *this = std::move(next);
    return true;
}

bool AssistanceStation::save() const {
    if (address.empty() || !hex_id(secret, 64))
        return false;
    return protected_write(wide(sha256(address)).c_str(),
                           {{"address", address}, {"secret", secret}, {"code", code},
                            {"salt", salt}, {"key", password_key}, {"days", days},
                            {"issued", issued}, {"expires", expires}}, stations);
}

Json pending_settings() {
    return protected_read(L"SessionRestore");
}

bool persist_settings(const Json& state) {
    if (!state.is_null())
        return protected_write(L"SessionRestore", state);
    auto result = RegDeleteKeyValueW(HKEY_CURRENT_USER, key, L"SessionRestore");
    return result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND;
}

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
    profile.listening = flag(record, "listening");
    profile.id = str(record, "id");
    profile.allow = flag(record, "allow");
    profile.share_clipboard = !record.contains("shareClipboard") || flag(record, "shareClipboard");
    profile.load_routes(record);
    const auto routes = protected_read((device_value(profile.address, account) + L"-Routes").c_str());
    if (str(routes, "id") == profile.id && routes.contains("entries"))
        profile.recent->load(routes.at("entries"));
    if (record["tunnels"].is_array())
        profile.tunnels = record["tunnels"];
    return profile;
}

void Profile::load_routes(const Json& record) {
    if (auto policy = str(record, "icePolicy"); !policy.empty())
        ice_policy = policy;
    const auto mode = str(record, "route");
    route = route_choice(mode) ? mode : "auto";
    stun_server = str(record, "stunServer");
    auto smart = record.find("smartDirect");
    paired_udp = smart == record.end() || !smart->is_boolean() || smart->get<bool>();
}

void Profile::bind(const string& new_id) {
    if (new_id != id) {
        // Never inherit another device's published services or network.
        listening = false;
        tunnels = Json::array();
        network = 0;
        // Local routing preferences survive re-enrolment, unlike grants
        // or the routes learned by the previous device identity.
        recent = std::make_shared<RouteHistory>();
    }
    id = new_id;
}

Profile Profile::load() {
    auto j = protected_read(value);
    Profile profile;
    profile.address = str(j, "address");
    profile.user = str(j, "user");
    if (flag(j, "anonymous") && !profile.address.empty()) {
        try {
            profile.address = Endpoint::from(profile.address).url;
            profile.user.clear();
            profile.load_routes(j);
            profile.allow = !j.contains("allow") || flag(j, "allow");
            if (profile.allow && flag(j, "listening")) {
                profile.identity = Identity::create();
                profile.anonymous = profile.listening = true;
            }
        } catch (const Failure&) {
            return {};
        }
        return profile;
    }
    if (!hex_id(str(j, "token"), 64) || !hex_id(str(j, "id")) || !username(profile.user))
        return profile;
    try {
        auto local = device(profile.address, profile.user);
        if (local.id != str(j, "id"))
            return profile;
        local.token = str(j, "token");
        local.network = std::max(0, number(j, "network"));
        return local;
    } catch (const Failure&) {
        return profile;
    }
}

bool Profile::save() const {
    Json session = {{"address", address}, {"user", user}};
    if (anonymous) {
        // A saved pause must never be interpreted as a fresh opt-in.
        // Keep the local network choices but no token or account identity.
        session = {{"address", address}, {"anonymous", true}, {"allow", allow}, {"listening", listening},
                   {"icePolicy", ice_policy}, {"route", route}, {"stunServer", stun_server},
                   {"smartDirect", paired_udp}};
        return protected_write(value, session);
    }
    if (!id.empty()) {
        if (!hex_id(device_key, 64) || identity.secret.empty() ||
            !protected_write(device_value(address, user).c_str(), {{"address", address},
                                                                   {"user", user},
                                                                   {"id", id},
                                                                   {"proof", device_key},
                                                                   {"secret", identity.secret},
                                                                   {"allow", allow},
                                                                   {"listening", listening},
                                                                   {"icePolicy", ice_policy},
                                                                   {"route", route},
                                                                   {"stunServer", stun_server},
                                                                   {"smartDirect", paired_udp},
                                                                   {"shareClipboard", share_clipboard},
                                                                   {"tunnels", tunnels}}))
            return false;
        if (hex_id(token, 64))
            session.update({{"id", id}, {"token", token}, {"network", network}});
    }
    return protected_write(value, session);
}

void Profile::save_routes() const {
    if (!id.empty())
        protected_write((device_value(address, user) + L"-Routes").c_str(),
                        {{"id", id}, {"entries", recent->entries}});
}

bool Profile::forget() {
    const auto erased = RegDeleteKeyValueW(HKEY_CURRENT_USER, key, value);
    if (!token.empty())
        SecureZeroMemory(token.data(), token.size());
    auto url = address, account = user;
    *this = Profile{};
    address = url;
    user = account;
    return save() || erased == ERROR_SUCCESS || erased == ERROR_FILE_NOT_FOUND ||
           erased == ERROR_PATH_NOT_FOUND;
}

Json Profile::target(const string& route_id) const {
    if (hex_id(route_id))
        for (const auto& j : tunnels)
            if (str(j, "id") == route_id && port(number(j, "port")) && hex_id(str(j, "revision")) &&
                !j.contains("access") && !j.contains("guard") && !j.contains("protected") &&
                j.contains("originTls") && j["originTls"].is_boolean() &&
                (website(str(j, "protocol"))
                     ? label(str(j, "label")) && flag(j, "public") && str(j, "source").empty()
                     : ((str(j, "protocol") == "tcp" || str(j, "protocol") == "udp") &&
                        mapping_port(number(j, "outside")) && !flag(j, "originTls") &&
                        (flag(j, "public") ? str(j, "source").empty()
                                           : source_address(str(j, "source"))))) &&
                Target::from(Target{str(j, "host"), number(j, "port")}.display()))
                return j;
    return nullptr;
}
} // namespace nl::win

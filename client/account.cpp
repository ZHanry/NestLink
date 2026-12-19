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
constexpr wchar_t key[] = LR"(Software\NestLink\Desktop)";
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
} // namespace

Profile Profile::load() {
    Profile profile;
    DWORD bytes{};
    if (RegGetValueW(HKEY_CURRENT_USER, key, value, RRF_RT_REG_BINARY, nullptr, nullptr, &bytes) !=
            ERROR_SUCCESS ||
        !bytes || bytes > 128 * 1024)
        return profile;
    std::vector<BYTE> buffer(bytes);
    if (RegGetValueW(HKEY_CURRENT_USER, key, value, RRF_RT_REG_BINARY, nullptr, buffer.data(), &bytes) !=
        ERROR_SUCCESS)
        return profile;
    DATA_BLOB input{bytes, buffer.data()};
    Blob output;
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                            &output.data))
        return profile;
    auto j = parse({reinterpret_cast<const char*>(output.data.pbData), output.data.cbData});
    profile.address = str(j, "address");
    profile.user = str(j, "user");
    if (!hex_id(str(j, "token"), 64) || !hex_id(str(j, "id")))
        return profile;
    try {
        Endpoint::from(profile.address);
    } catch (...) {
        return {};
    }
    profile.id = str(j, "id");
    profile.token = str(j, "token");
    profile.remember = true;
    profile.allow = flag(j, "allow");
    profile.network = std::max(0, number(j, "network"));
    if (j.contains("tunnels") && j["tunnels"].is_array())
        profile.tunnels = j["tunnels"];
    return profile;
}

bool Profile::save() const {
    Json state = {{"address", address}, {"user", user}};
    if (remember)
        state.update(
            {{"token", token}, {"id", id}, {"allow", allow}, {"network", network}, {"tunnels", tunnels}});
    auto payload = state.dump();
    DATA_BLOB input{static_cast<DWORD>(payload.size()), reinterpret_cast<BYTE*>(payload.data())};
    Blob output;
    auto success = CryptProtectData(&input, L"NestLink", nullptr, nullptr, nullptr,
                                    CRYPTPROTECT_UI_FORBIDDEN, &output.data);
    SecureZeroMemory(payload.data(), payload.size());
    if (!success)
        return false;
    return RegSetKeyValueW(HKEY_CURRENT_USER, key, value, REG_BINARY, output.data.pbData,
                           output.data.cbData) == ERROR_SUCCESS;
}

void Profile::forget() {
    RegDeleteKeyValueW(HKEY_CURRENT_USER, key, value);
    if (!token.empty())
        SecureZeroMemory(token.data(), token.size());
    token.clear();
    id.clear();
    remember = false;
    allow = true;
    network = 0;
    tunnels = Json::array();
    save();
}

Json Profile::target(const string& route) const {
    if (hex_id(route))
        for (const auto& j : tunnels)
            if (str(j, "id") == route && port(number(j, "port")) && label(str(j, "label")) &&
                Target::from(str(j, "host") + ":" + std::to_string(number(j, "port"))))
                return j;
    return nullptr;
}
} // namespace nl::win

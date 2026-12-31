#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace nl::guest {
enum class Tab { host, view };
enum class Link { off, connecting, online, failed };
inline constexpr std::array<int, 4> lifetimes{1, 3, 7, 0}; // days, 0 = permanent

struct Status {
    Link link{Link::off};
    std::string code, error; // code: nine digits, issued once
    bool password{}, saving{};
    std::int64_t until{}; // Unix seconds, 0 = permanent
    int days{1};          // last chosen lifetime
};

struct Target {
    std::string server, code, password, route; // empty password = ask the person there
};

inline std::int64_t expiry(std::int64_t now, int days) {
    return days ? now + std::int64_t{days} * 86400 : 0;
}

inline bool expired(const Status& s, std::int64_t now) {
    return s.password && s.until && now >= s.until;
}

// Accepts what people paste: spaces, dashes and full-width digits.
inline std::optional<std::string> device_code(std::wstring_view input) {
    std::string out;
    for (wchar_t c : input) {
        if (c >= 0xff10 && c <= 0xff19)
            c = static_cast<wchar_t>(c - 0xff10 + L'0');
        if (c >= L'0' && c <= L'9')
            out.push_back(static_cast<char>(c));
        else if (c != L' ' && c != L'-' && c != L'\t' && c != 0x3000 && c != 0xa0)
            return {};
    }
    if (out.size() != 9)
        return {};
    return out;
}

inline std::string grouped(const std::string& code) {
    return code.size() == 9 ? code.substr(0, 3) + " " + code.substr(3, 3) + " " + code.substr(6) : code;
}

inline bool password_ok(std::wstring_view text) {
    bool digit = false, letter = false;
    for (wchar_t c : text) {
        if (c >= L'0' && c <= L'9')
            digit = true;
        else if ((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z'))
            letter = true;
        else
            return false;
    }
    return digit && letter && text.size() >= 8 && text.size() <= 32;
}

// fill(unsigned char*, size_t) -> bool. Returns "" if the random source fails.
template <class Fill> std::string random_password(Fill&& fill) {
    constexpr std::string_view set = "abcdefghjkmnpqrstuvwxyz23456789";
    constexpr std::size_t limit = 256 - 256 % set.size(); // no modulo bias
    for (int attempt = 0; attempt < 64; ++attempt) {
        std::array<unsigned char, 64> bytes{};
        if (!fill(bytes.data(), bytes.size()))
            return {};
        std::string out;
        for (auto b : bytes)
            if (b < limit && out.size() < 12)
                out.push_back(set[b % set.size()]);
        if (out.size() == 12 && password_ok(std::wstring(out.begin(), out.end())))
            return out;
    }
    return {};
}
} // namespace nl::guest

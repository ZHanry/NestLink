#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <shellapi.h>
#include <bcrypt.h>
#include <wrl/client.h>
#include "protocol.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <span>
#include <thread>
#include <utility>
#include <vector>

namespace nl::win {
using std::wstring;
using std::wstring_view;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Microsoft::WRL::ComPtr;
using Notify = std::function<void(Json)>;

struct Failure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

inline void check(bool condition, const char* error) {
    if (!condition)
        throw Failure(error);
}

inline void hr(HRESULT result, const char* error) {
    check(SUCCEEDED(result), error);
}

struct Handle {
    HANDLE value{};

    explicit Handle(HANDLE h = nullptr)
        : value(h) {}

    Handle(Handle&& other) noexcept
        : value(std::exchange(other.value, nullptr)) {}

    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            reset();
            value = std::exchange(other.value, nullptr);
        }
        return *this;
    }

    void reset() {
        if (value && value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
        value = nullptr;
    }

    ~Handle() { reset(); }

    explicit operator bool() const { return value && value != INVALID_HANDLE_VALUE; }
};

struct Com {
    HRESULT result;

    explicit Com(DWORD mode = COINIT_MULTITHREADED)
        : result(CoInitializeEx(nullptr, mode)) {}

    ~Com() {
        if (SUCCEEDED(result))
            CoUninitialize();
    }

    Com(const Com&) = delete;
    Com& operator=(const Com&) = delete;
};

inline wstring wide(string_view s) {
    if (s.empty())
        return {};
    const auto n = static_cast<int>(s.size());
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), n, nullptr, 0);
    if (!count)
        return {};
    wstring text(count, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), n, text.data(), count);
    return text;
}

inline string utf8(wstring_view s) {
    if (s.empty())
        return {};
    const auto n = static_cast<int>(s.size());
    int count =
        WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), n, nullptr, 0, nullptr, nullptr);
    if (!count)
        return {};
    string text(count, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), n, text.data(), count, nullptr, nullptr);
    return text;
}

inline wstring executable() {
    wstring path(32768, L'\0');
    auto n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    check(n && n < path.size(), "install");
    path.resize(n);
    return path;
}

inline wstring random_name() {
    std::array<unsigned char, 16> bytes{};
    check(BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                          BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0,
          "random");
    static constexpr wchar_t alphabet[] = L"0123456789abcdef";
    wstring result;
    for (auto b : bytes) {
        result += alphabet[b >> 4];
        result += alphabet[b & 15];
    }
    return result;
}

// Created and reaped on the UI thread. Workers never dispatch synchronously to it.
class Tasks {
    std::vector<std::future<void>> active;

public:
    void collect() {
        std::erase_if(active, [](auto& f) { return f.wait_for(0s) == std::future_status::ready; });
    }

    template <class F> void start(F&& f) {
        collect();
        active.push_back(std::async(std::launch::async, std::forward<F>(f)));
    }

    void finish() { active.clear(); }
};
} // namespace nl::win

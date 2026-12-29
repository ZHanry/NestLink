#pragma once
#include "platform.hpp"

namespace nl::win {
class PrivacyShade {
    struct Cover {
        HWND window{};
        RECT area{};
        bool proven{};
    };

    std::vector<Cover> covers;
    bool locked{}, dirty{}, requested{};
    string warning;
    static LRESULT CALLBACK procedure(HWND, UINT, WPARAM, LPARAM);

public:
    ~PrivacyShade() { clear(); }

    void clear();

    bool active() const { return requested; }

    const string& issue() const { return warning; }

    bool changed() const { return active() && dirty; }

    bool hold(bool auto_lock, bool reprove);
    bool ensure(bool auto_lock, bool reprove, std::chrono::milliseconds budget,
                const std::function<bool()>& cancelled = {});
};
} // namespace nl::win

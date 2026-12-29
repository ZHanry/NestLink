#pragma once
#include "platform.hpp"

namespace nl::win {
class PrivacyShade {
    struct Cover {
        HWND window{};
        RECT area{};
    };

    std::vector<Cover> covers;
    bool locked{}, dirty{};
    static LRESULT CALLBACK procedure(HWND, UINT, WPARAM, LPARAM);
    bool show(const RECT&, std::vector<Cover>&);

public:
    ~PrivacyShade() { clear(); }

    void clear();

    bool active() const { return !covers.empty(); }

    bool changed() const { return active() && dirty; }

    bool ensure(bool auto_lock, bool force = false);
};
} // namespace nl::win

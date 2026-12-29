#pragma once
#include "platform.hpp"
#include <bitset>

namespace nl::win {
// A focused viewer has a single ordered path for chords. Windows does not
// update GetKeyState for keys handled before the shell sees them.
class ViewerKeys {
    friend struct ScreenTest;

    struct Chord {
        std::bitset<256> held;
        unsigned key(unsigned vk, bool down, bool extended, bool already_down, bool local_paste = false);
    };

    HWND window{};
    Handle cancel;
    std::thread worker;
    WPARAM generation{};
    std::atomic<bool> live{}, failed{};
    Chord chord;
    static thread_local ViewerKeys* current;
    static LRESULT CALLBACK route(int, WPARAM, LPARAM);
    void run();

public:
    static constexpr UINT message = WM_APP + 23;

    enum : unsigned {
        down = 1 << 8,
        extended = 1 << 9,
        repeat = 1 << 10,
        paste = 1 << 11,
        leave = 1 << 12,
        center = 1 << 13
    };

    ~ViewerKeys() { stop(); }

    void start(HWND target);
    bool stop();

    bool active() const { return live; }

    bool unavailable() const { return failed; }

    bool accepts(WPARAM id) const { return id == generation && worker.joinable() && !failed; }

    static bool focused(HWND target);
};
} // namespace nl::win

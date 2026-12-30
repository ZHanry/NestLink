#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <utility>

namespace nl::win {
using SetupClock = std::chrono::steady_clock;

// Drives Runtime::tick with posted messages. WM_TIMER is only generated when
// nothing else is pending, WM_PAINT included, so a busy window can starve it.
// The timer is one-shot and rearmed after each tick, leaving time for input.
class Pulse {
public:
    static constexpr unsigned floor_ms = 10, idle_ms = 500;

    // Rearms on every exit from the handler, including an exception.
    class Turn {
    public:
        explicit Turn(Pulse& p)
            : pulse(p)
            , owner(p.begin()) {}

        ~Turn() {
            if (owner)
                pulse.finish(ms);
        }

        Turn(const Turn&) = delete;
        Turn& operator=(const Turn&) = delete;

        explicit operator bool() const { return owner; }

        void next(unsigned interval) { ms = interval; }

    private:
        Pulse& pulse;
        unsigned ms{idle_ms};
        bool owner;
    };

    Pulse() = default;

    ~Pulse() { stop(); }

    Pulse(const Pulse&) = delete;
    Pulse& operator=(const Pulse&) = delete;

    bool start(HWND target, UINT message) {
        std::lock_guard guard(lock);
        if (timer)
            return true;
        window = target;
        id = message;
        queued = running = urgent = false;
        timer = CreateThreadpoolTimer(&Pulse::fire, this, nullptr);
        if (!timer)
            return false;
        arm(idle_ms);
        return true;
    }

    void stop() {
        PTP_TIMER old;
        {
            std::lock_guard guard(lock);
            old = std::exchange(timer, nullptr);
            if (!old)
                return;
            SetThreadpoolTimer(old, nullptr, 0, 0);
        }
        // fire() takes the lock, so wait for it outside.
        WaitForThreadpoolTimerCallbacks(old, TRUE);
        CloseThreadpoolTimer(old);
    }

    bool active() const {
        std::lock_guard guard(lock);
        return timer != nullptr;
    }

    // Any thread. Call after publishing the work the tick should see.
    void wake() {
        std::lock_guard guard(lock);
        if (!timer || queued)
            return;
        if (running) {
            urgent = true;
            return;
        }
        // Only move the tick earlier. Rearming each time would let a steady
        // stream of signals postpone it forever.
        if (SetupClock::now() + std::chrono::milliseconds(floor_ms) < due)
            arm(floor_ms);
    }

private:
    mutable std::mutex lock;
    PTP_TIMER timer{};
    HWND window{};
    UINT id{};
    bool queued{}, running{}, urgent{};
    SetupClock::time_point due{};

    void arm(unsigned ms) { // lock held
        due = SetupClock::now() + std::chrono::milliseconds(ms);
        ULARGE_INTEGER relative{};
        relative.QuadPart = static_cast<ULONGLONG>(-(static_cast<LONGLONG>(ms) * 10000));
        FILETIME when{relative.LowPart, relative.HighPart};
        SetThreadpoolTimer(timer, &when, 0, 0);
    }

    bool begin() {
        std::lock_guard guard(lock);
        queued = false;
        if (running)
            return false;
        running = true;
        return true;
    }

    void finish(unsigned ms) {
        std::lock_guard guard(lock);
        running = false;
        const bool soon = std::exchange(urgent, false);
        if (timer)
            arm(soon ? floor_ms : std::max(ms, unsigned(floor_ms)));
    }

    static VOID CALLBACK fire(PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER) {
        auto& self = *static_cast<Pulse*>(context);
        std::lock_guard guard(self.lock);
        if (!self.timer || self.queued || self.running)
            return;
        self.queued = PostMessageW(self.window, self.id, 0, 0) != FALSE;
        if (!self.queued)
            self.arm(idle_ms); // full message queue
    }
};
} // namespace nl::win

#include "runtime.hpp"
#include "pulse.hpp"
#include <cstdio>
#include <deque>
#include <stdexcept>
#include <thread>
#include <vector>

using namespace nl::win;
using namespace std::chrono_literals;

namespace nl::win {
struct MailboxTest {
    Runtime data;

    void attach(HWND window) { data.window = window; }

    bool post(std::function<void()> fn, size_t bytes = 1) { return data.post(std::move(fn), bytes); }

    bool empty() const { return data.mailbox.empty() && !data.pending_bytes; }
};
} // namespace nl::win

namespace {
constexpr UINT tick_message = WM_APP + 0x240;
int failures = 0;

void expect(bool ok, const char* what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    failures += !ok;
}

struct Fixture {
    Pulse pulse;
    MailboxTest box;
    HWND window{};
    int ticks{}, timers{}, paints{}, exceptions{};
    bool dirty{};
    std::function<void(Pulse::Turn&)> body;

    Fixture() {
        WNDCLASSW type{};
        type.lpfnWndProc = proc;
        type.hInstance = GetModuleHandleW(nullptr);
        type.lpszClassName = L"NestLinkSetupTest";
        RegisterClassW(&type);
        window = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, type.lpszClassName, L"", WS_POPUP,
                                 -32000, -32000, 8, 8, nullptr, nullptr, type.hInstance, nullptr);
        if (!window)
            throw std::runtime_error("window");
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
        box.attach(window);
    }

    ~Fixture() {
        pulse.stop();
        DestroyWindow(window);
    }

    static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
        auto self = reinterpret_cast<Fixture*>(GetWindowLongPtrW(w, GWLP_USERDATA));
        if (self && m == dispatch_message) {
            try {
                self->box.data.dispatch();
            } catch (const std::runtime_error&) {
                ++self->exceptions;
            }
            return 0;
        }
        if (self && m == WM_PAINT && self->dirty) {
            ++self->paints;
            ValidateRect(w, nullptr);
            InvalidateRect(w, nullptr, FALSE);
            return 0;
        }
        if (self && m == WM_TIMER) {
            ++self->timers;
            return 0;
        }
        if (self && m == tick_message) {
            try {
                Pulse::Turn turn(self->pulse);
                turn.next(50);
                ++self->ticks;
                if (self->body)
                    self->body(turn);
            } catch (const std::runtime_error&) {
            }
            return 0;
        }
        return DefWindowProcW(w, m, wp, lp);
    }

    void run(std::chrono::milliseconds time) {
        const auto end = SetupClock::now() + time;
        while (SetupClock::now() < end) {
            MSG msg{};
            if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
                DispatchMessageW(&msg);
            else
                MsgWaitForMultipleObjectsEx(0, nullptr, 5, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        }
    }
};

void ordered_wakes() {
    Fixture f;
    std::string order;
    bool posted = false;
    f.box.post([&] {
        order += 'A';
        // Post while B is still in the queue. There is no running tick.
        std::thread writer([&] { posted = f.box.post([&] { order += 'C'; }); });
        writer.join();
    });
    f.box.post([&] { order += 'B'; });
    f.run(200ms);
    expect(posted && order == "ABC" && f.box.empty(),
           "work arriving behind an active batch keeps its wake");

    order.clear();
    f.box.post([] { throw std::runtime_error("interrupted"); });
    f.box.post([&] { order += 'D'; });
    f.run(150ms);
    expect(f.exceptions == 1 && order == "D" && f.box.empty(),
           "a throwing callback cannot strand a revoke");
}

void nested_wakes() {
    Fixture f;
    std::string order;
    f.pulse.start(f.window, tick_message);
    f.box.post([&] {
        order += 'A';
        f.pulse.wake();
        f.box.post([&] { order += 'C'; });
        f.run(350ms); // a modal message loop, while A has not returned
        order += 'D';
    });
    f.box.post([&] { order += 'B'; }, 16 * 1024);
    f.run(500ms);
    expect(order == "ABCD" && f.ticks > 0 && f.box.empty(), "nested loop delivers revoke before new work");
}

void painting_does_not_starve_setup() {
    Fixture f;
    f.dirty = true;
    ShowWindow(f.window, SW_SHOWNOACTIVATE);
    InvalidateRect(f.window, nullptr, FALSE);
    SetTimer(f.window, 1, 50, nullptr); // the v1.5.0 driver, as a control
    expect(f.pulse.start(f.window, tick_message), "pulse starts");
    f.run(2000ms);
    KillTimer(f.window, 1);
    std::printf("     paints=%d WM_TIMER=%d pulse=%d\n", f.paints, f.timers, f.ticks);
    expect(f.ticks >= 10, "setup ticks continue while a window repaints");
    if (f.paints < 100)
        std::printf("skip control: this desktop does not paint\n");
    else
        std::printf("control: %s\n", f.timers * 4 <= f.ticks ? "WM_TIMER starved" : "WM_TIMER active");
}

void wake_storm_is_bounded() {
    Fixture f;
    f.body = [](Pulse::Turn& t) { t.next(500); };
    f.pulse.start(f.window, tick_message);
    std::atomic<bool> go{true};
    std::vector<std::thread> threads;
    for (int i = 0; i < 2; ++i)
        threads.emplace_back([&] {
            while (go) {
                f.pulse.wake();
                std::this_thread::yield();
            }
        });
    f.run(500ms);
    go = false;
    for (auto& t : threads)
        t.join();
    expect(f.ticks >= 5, "constant wakes do not postpone the tick");
    expect(f.ticks <= 60, "constant wakes are coalesced");
}

void wake_during_tick_is_kept() {
    Fixture f;
    f.body = [&](Pulse::Turn& t) {
        if (f.ticks == 1)
            f.pulse.wake();
        t.next(5000);
    };
    f.pulse.start(f.window, tick_message);
    f.run(1500ms);
    expect(f.ticks == 2, "a signal arriving during a tick causes one more");
}

void exception_keeps_the_pump() {
    Fixture f;
    f.body = [&](Pulse::Turn&) {
        if (f.ticks == 1)
            throw std::runtime_error("tick");
    };
    f.pulse.start(f.window, tick_message);
    f.run(1800ms);
    expect(f.ticks >= 3, "a throwing tick is rearmed");
}

void stop_is_final() {
    Fixture f;
    f.pulse.start(f.window, tick_message);
    std::atomic<bool> go{true};
    std::thread waker([&] {
        while (go) {
            f.pulse.wake();
            std::this_thread::yield();
        }
    });
    f.pulse.wake();
    f.run(300ms);
    f.pulse.stop();
    f.run(50ms); // a message posted before stop() may remain
    const int before = f.ticks;
    f.run(200ms);
    go = false;
    waker.join();
    expect(before > 0 && f.ticks == before, "no ticks after stop, even with concurrent wakes");
}

} // namespace

int main() {
    ordered_wakes();
    nested_wakes();
    painting_does_not_starve_setup();
    wake_storm_is_bounded();
    wake_during_tick_is_kept();
    exception_keeps_the_pump();
    stop_is_final();
    std::printf("%d failure(s)\n", failures);
    return failures != 0;
}

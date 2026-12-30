#include "inventory.hpp"
#include <future>
#include <iostream>

namespace nl::win {
// display.cpp is not linked, so nothing here can reach a real driver.
int follow_output(const std::vector<Output>& before, int previous, const std::vector<Output>& after) {
    if (previous < 0 || previous >= int(before.size()))
        return 0;
    for (size_t i = 0; i < after.size(); ++i)
        if (!after[i].identity.empty() && after[i].identity == before[previous].identity)
            return int(i);
    return 0;
}
} // namespace nl::win

using namespace nl::win;
using namespace std::chrono_literals;
using Change = Topology::Change;
using Steady = std::chrono::steady_clock;

namespace {
constexpr std::chrono::milliseconds patience = 150ms;
int failures{};

void expect(bool ok, const char* what) {
    if (!ok) {
        ++failures;
        std::cerr << "FAIL " << what << '\n';
    }
}

Output place(const wchar_t* device, LONG x, LONG width = 1920, LONG height = 1080) {
    Output item;
    item.area = {x, 0, x + width, height};
    item.device = device;
    item.info.size = {int(width), int(height)};
    item.info.scale = 100;
    return item;
}

Output described(Output item, const wchar_t* identity, int hz = 60) {
    item.identity = item.info.name = identity;
    item.hz = hz;
    item.modes.push_back({1920, 1080});
    item.scales.push_back(100);
    return item;
}

struct Driver {
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<Output> value;
    bool open{};
    int calls{};

    std::vector<Output> scan() {
        std::unique_lock lock(mutex);
        ++calls;
        changed.wait(lock, [&] { return open; });
        return value;
    }

    void release(std::vector<Output> next) {
        std::lock_guard lock(mutex);
        value = std::move(next);
        open = true;
        changed.notify_all();
    }

    void hang() {
        std::lock_guard lock(mutex);
        open = false;
    }

    int count() {
        std::lock_guard lock(mutex);
        return calls;
    }
};

DetailLane::Scan scan_with(std::shared_ptr<Driver> driver) {
    return [driver](std::span<const Output>) { return driver->scan(); };
}

std::optional<Topology::Snapshot> settle(Topology& desktop) {
    for (const auto end = Steady::now() + 5s; Steady::now() < end; std::this_thread::sleep_for(1ms))
        if (auto next = desktop.late())
            return next;
    return {};
}

Change update(Topology& desktop, int& selected) {
    auto change = desktop.merge(desktop.look(true), selected);
    if (change == Change::none)
        if (auto next = settle(desktop))
            change = desktop.merge(std::move(*next), selected);
    return change;
}

void stuck_driver_does_not_block_the_picture() {
    auto driver = std::make_shared<Driver>();
    DetailLane lane(scan_with(driver));
    const std::vector<Output> desk{place(L"D1", 0), place(L"D2", 1920)};
    const std::vector<Output> facts{described(desk[0], L"A"), described(desk[1], L"B")};
    Topology desktop(lane, [&] { return desk; }, patience);
    auto pending = std::async(std::launch::async, [&] { return desktop.look(true); });
    const bool prompt = pending.wait_for(3s) == std::future_status::ready;
    expect(prompt, "geometry is available while the driver hangs");
    if (!prompt) {
        driver->release(facts);
        pending.get();
        return;
    }
    int selected = 0;
    expect(desktop.merge(pending.get(), selected) == Change::desktop, "first geometry is usable");
    expect(!desktop.detailed(), "settings stay closed without identity");
    for (int i = 0; i < 8; ++i) {
        Topology again(lane, [&] { return desk; }, 1ms);
        again.look(true);
    }
    expect(driver->count() <= 1, "reconnects do not pile up driver calls");
    selected = 1;
    driver->release(facts);
    auto next = settle(desktop);
    expect(next && desktop.merge(std::move(*next), selected) == Change::details,
           "late details do not reset the desktop");
    expect(selected == 1 && desktop.detailed(), "late details keep the monitor");
}

void old_details_do_not_move_input() {
    auto driver = std::make_shared<Driver>();
    DetailLane lane(scan_with(driver));
    std::vector<Output> desk{place(L"D1", 0)};
    const auto old = described(desk[0], L"A");
    Topology desktop(lane, [&] { return desk; }, 1ms);
    int selected = 0;
    desktop.merge(desktop.look(true), selected);
    desk[0] = place(L"D1", 0, 2560, 1440);
    expect(desktop.merge(desktop.look(false), selected) == Change::desktop, "resize is seen at once");
    driver->release({old});
    expect(lane.wait(1, 5s).has_value(), "old scan finished");
    expect(!desktop.late(), "old layout is dropped");
    expect(desktop.outputs().front().area.right == 2560, "new input area is kept");
}

void sign_in_returns_to_the_same_monitor() {
    auto driver = std::make_shared<Driver>();
    DetailLane lane(scan_with(driver));
    std::vector<Output> desk{place(L"D1", 0), place(L"D2", 1920)};
    const std::vector<Output> facts{described(desk[0], L"A"), described(desk[1], L"B")};
    driver->release(facts);
    Topology desktop(lane, [&] { return desk; }, 5s);
    int selected = 0, kept = 0;
    expect(desktop.merge(desktop.look(true), selected) == Change::desktop && desktop.detailed(),
           "a healthy driver gives one complete list");
    selected = 1;
    driver->hang();
    selected = cross_login(false, true, selected, kept);
    expect(selected == 0, "sign-in uses its only surface");
    selected = cross_login(true, true, selected, kept); // Service retry.
    selected = cross_login(true, false, selected, kept);
    const auto begun = Steady::now();
    expect(desktop.merge(desktop.look(true), selected) == Change::none, "same desktop after sign-in");
    expect(Steady::now() - begun < 1s, "the return does not wait for the driver");
    expect(selected == 1, "the chosen monitor is restored");
    expect(!desktop.detailed(), "settings wait for a new identity check");
    driver->release(facts);
    auto next = settle(desktop);
    expect(next && desktop.merge(std::move(*next), selected) == Change::none && desktop.detailed(),
           "the identity check reopens settings");

    desk = {place(L"D2", 0), place(L"D1", -1920)};
    driver->release({described(desk[0], L"B"), described(desk[1], L"A")});
    expect(desktop.merge(desktop.look(true), selected) == Change::desktop && selected == 0,
           "a reordered monitor is followed by identity");
}

void only_a_real_replacement_resets() {
    auto driver = std::make_shared<Driver>();
    DetailLane lane(scan_with(driver));
    const std::vector<Output> desk{place(L"D1", 0)};
    driver->release({described(desk[0], L"A", 60)});
    Topology desktop(lane, [&] { return desk; }, 5s);
    int selected = 0;
    desktop.merge(desktop.look(true), selected);
    driver->release({described(desk[0], L"A", 120)});
    expect(update(desktop, selected) == Change::details, "refresh rate is not a new desktop");
    driver->release({described(desk[0], L"C", 120)});
    expect(update(desktop, selected) == Change::desktop, "a replaced panel is a new desktop");
}
} // namespace

int main() {
    stuck_driver_does_not_block_the_picture();
    old_details_do_not_move_input();
    sign_in_returns_to_the_same_monitor();
    only_a_real_replacement_resets();
    std::cout << (failures ? "failed\n" : "ok\n");
    return failures ? 1 : 0;
}

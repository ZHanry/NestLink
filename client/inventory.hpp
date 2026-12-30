#pragma once
#include "display.hpp"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <system_error>
#include <thread>
#include <vector>

namespace nl::win {
// Names, modes, scales and PnP identity are driver calls without an upper
// bound. They share one lane per process, so a call that never returns costs
// one thread, however often the viewer reconnects.
class DetailLane {
public:
    using Scan = std::function<std::vector<Output>(std::span<const Output> reuse)>;

    explicit DetailLane(Scan scan)
        : state(std::make_shared<State>()) {
        state->scan = std::move(scan);
    }

    // A ticket is only ever answered by a scan that began after it was issued.
    uint64_t request(bool fresh) {
        std::lock_guard lock(state->mutex);
        const auto ticket = ++state->wanted;
        state->fresh |= fresh;
        if (!state->running) {
            state->running = true;
            try {
                std::thread([shared = state] { work(*shared); }).detach();
            } catch (const std::system_error&) {
                state->running = false; // Geometry alone still streams.
            }
        }
        return ticket;
    }

    std::optional<std::vector<Output>> wait(uint64_t ticket, std::chrono::milliseconds patience) {
        std::unique_lock lock(state->mutex);
        if (!state->done.wait_for(lock, patience, [&] { return state->served >= ticket; }))
            return {};
        return state->result;
    }

private:
    struct State {
        std::mutex mutex;
        std::condition_variable done;
        Scan scan;
        std::vector<Output> result;
        uint64_t wanted{}, served{};
        bool running{}, fresh{};
    };

    static void work(State& state) {
        std::unique_lock lock(state.mutex);
        while (state.served != state.wanted) {
            const auto ticket = state.wanted;
            const auto reuse = state.fresh ? std::vector<Output>{} : state.result;
            state.fresh = false;
            lock.unlock();
            std::vector<Output> next;
            try {
                next = state.scan(reuse);
            } catch (const std::exception&) {
                next.clear();
            }
            lock.lock();
            state.result = std::move(next);
            state.served = ticket;
            state.done.notify_all();
        }
        state.running = false;
    }

    std::shared_ptr<State> state;
};

inline bool same_places(std::span<const Output> a, std::span<const Output> b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](const Output& x, const Output& y) {
        return EqualRect(&x.area, &y.area) && x.device == y.device && x.info.size == y.info.size &&
               x.info.scale == y.info.scale;
    });
}

inline int follow_place(std::span<const Output> before, int previous, std::span<const Output> after) {
    if (previous < 0 || previous >= int(before.size()))
        return 0;
    for (size_t i = 0; i < after.size(); ++i)
        if (after[i].device == before[previous].device)
            return int(i);
    return 0;
}

// The sign-in surface borrows index 0 and then returns the desktop's choice.
inline int cross_login(bool was_login, bool login, int selected, int& kept) {
    if (login) {
        if (!was_login)
            kept = selected;
        return 0;
    }
    return was_login ? kept : selected;
}

// Geometry decides what is captured and where input goes. Details may only
// decorate the newest geometry, never replace it.
class Topology {
public:
    enum class Change { none, details, desktop, lost };

    struct Snapshot {
        std::vector<Output> outputs;
        bool detailed{};
    };

    using Geometry = std::function<std::vector<Output>()>;

    Topology(DetailLane& lane, Geometry geometry,
             std::chrono::milliseconds budget = std::chrono::milliseconds(150))
        : lane(lane)
        , geometry(std::move(geometry))
        , budget(budget) {}

    // Takes at most one geometry pass plus the budget. The result can be discarded.
    Snapshot look(bool fresh) {
        auto outputs = geometry();
        if (outputs.empty())
            return {};
        if (fresh)
            verified = false;
        if (fresh || !ticket)
            ticket = lane.request(fresh);
        const bool settled = known && same_places(current, outputs);
        const auto patience = fresh && !settled ? budget : std::chrono::milliseconds::zero();
        if (auto found = answer(patience); found && same_places(outputs, *found))
            return {std::move(*found), true};
        return {std::move(outputs), false};
    }

    // Never waits. Details of an older layout are dropped.
    std::optional<Snapshot> late() {
        if (auto found = answer(std::chrono::milliseconds::zero()); found && same_places(current, *found))
            return Snapshot{std::move(*found), true};
        return {};
    }

    // Makes no display calls, so it is safe under the Host lock.
    Change merge(Snapshot next, int& selected) {
        if (next.outputs.empty())
            return Change::lost;
        if (same_places(current, next.outputs)) {
            if (!next.detailed)
                return Change::none;
            const bool same_devices =
                std::equal(current.begin(), current.end(), next.outputs.begin(), next.outputs.end(),
                           [](const Output& x, const Output& y) { return x.same_source(y); });
            if (!known || same_devices) {
                const bool news = !known || current != next.outputs;
                current = std::move(next.outputs);
                known = verified = true;
                return news ? Change::details : Change::none;
            }
        }
        selected = known && next.detailed ? follow_output(current, selected, next.outputs)
                                          : follow_place(current, selected, next.outputs);
        current = std::move(next.outputs);
        known = verified = next.detailed;
        return Change::desktop;
    }

    const std::vector<Output>& outputs() const { return current; }

    bool detailed() const { return known && verified; }

private:
    std::optional<std::vector<Output>> answer(std::chrono::milliseconds patience) {
        if (!ticket)
            return {};
        auto found = lane.wait(*ticket, patience);
        if (found)
            ticket.reset();
        return found;
    }

    DetailLane& lane;
    Geometry geometry;
    std::chrono::milliseconds budget;
    std::vector<Output> current;
    std::optional<uint64_t> ticket;
    bool known{}, verified{};
};

std::vector<Output> scan_geometry();
DetailLane& detail_lane();
} // namespace nl::win

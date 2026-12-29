#pragma once
#include "canvas.hpp"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <optional>
#include <utility>

namespace nl::win {
enum class BallSide { left, right };
enum class BallEvent { none, open, docked };

struct BallDock {
    BallSide side{BallSide::left};
    float along{.5f}; // 0 is the highest permitted position, 1 the lowest.
};

struct BallReply {
    bool consumed{}; // The message belongs to the viewer. Never forward it.
    bool redraw{};
    BallEvent event{BallEvent::none};
};

// Geometry and gestures of the full-screen ball. It has no window, timer or
// drawing of its own. Every coordinate is a client position in DIPs.
class FloatingBall {
public:
    static constexpr float size = 44, peek = 14, margin = 8, reserve = 64, slop = 5;
    static constexpr std::chrono::milliseconds dwell{150}, linger{1600}, intro{3000}, glide{180};

private:
    struct Spot {
        float x{}, y{};
        bool operator==(const Spot&) const = default;
    };
    enum class Phase { off, rest, pressed, dragging };

    float width{}, height{};
    BallDock home;
    Phase phase{Phase::off};
    bool tucked{}, over{}, held{}, gliding{}, animate{true};
    // A cancelled gesture stays local until its button is released.
    bool orphan{};
    Spot at, from, to, origin, grab;
    Clock::time_point since{}, over_since{}, tuck_after{};
    std::optional<Box> painted;

    float span() const { return std::max(0.f, height - size - 2 * reserve); }

    float top() const { return span() > 0 ? reserve : std::max(0.f, (height - size) / 2); }

    Spot target(bool hidden) const {
        const float y = top() + home.along * span();
        if (home.side == BallSide::left)
            return {hidden ? peek - size : margin, y};
        return {hidden ? width - peek : width - margin - size, y};
    }

    static bool covers(const Box& b, float x, float y) {
        // One extra DIP covers the antialiased rim.
        const float dx = x - (b.x + b.w / 2), dy = y - (b.y + b.h / 2), r = b.w / 2 + 1;
        return dx * dx + dy * dy <= r * r;
    }

    // Keep the ball out as the pointer travels between the cap and its body.
    bool corridor(float x, float y) const {
        return y >= at.y && y < at.y + size && (home.side == BallSide::left ? x < at.x + size : x >= at.x);
    }

    bool advance(Clock::time_point now) {
        if (!gliding)
            return false;
        using Seconds = std::chrono::duration<float>;
        const float t = std::clamp(Seconds(now - since) / Seconds(glide), 0.f, 1.f);
        const float left = 1 - t, eased = 1 - left * left * left;
        const Spot next =
            t < 1 ? Spot{from.x + (to.x - from.x) * eased, from.y + (to.y - from.y) * eased} : to;
        gliding = t < 1;
        return std::exchange(at, next) != next;
    }

    void settle(Clock::time_point now) {
        from = at;
        to = target(tucked);
        since = now;
        gliding = animate && from != to;
        if (!gliding)
            at = to;
    }

    void finish(bool commit, Clock::time_point now) {
        if (commit) {
            home.side = at.x + size / 2 < width / 2 ? BallSide::left : BallSide::right;
            if (span() > 0)
                home.along = std::clamp((at.y - top()) / span(), 0.f, 1.f);
        }
        phase = Phase::rest;
        tucked = over = false;
        tuck_after = now + linger;
        settle(now);
    }

public:
    bool visible() const { return phase != Phase::off; }

    bool active() const { return phase == Phase::pressed || phase == Phase::dragging; }

    bool hot() const { return over || active(); }

    BallDock dock() const { return home; }

    Box view() const { return {at.x, at.y, size, size}; }

    // Where a menu should open. It does not follow the animation.
    Box anchor() const {
        const auto spot = target(false);
        return {spot.x, spot.y, size, size};
    }

    // Only the cap is on screen: draw the grip instead of the logo.
    bool compact() const { return std::min(at.x + size, width) - std::max(at.x, 0.f) < 30; }

    // Reserve the pixels still on screen as well as the current position.
    bool owns(float x, float y) const {
        // A pointer at the very edge must still click the cap it just
        // revealed, even after the ball has glided 8 DIPs away from it.
        if (over && !tucked && phase == Phase::rest) {
            const auto cap = target(true);
            if (covers({cap.x, cap.y, size, size}, x, y))
                return true;
        }
        return (visible() && covers(view(), x, y)) || (painted && covers(*painted, x, y));
    }

    // Call only after a frame was completed successfully.
    void presented() {
        if (visible())
            painted = view();
        else
            painted.reset();
    }

    void motion(bool enabled) { animate = enabled; }

    bool resize(float w, float h, Clock::time_point now) {
        if (!(w > 0 && h > 0) || (w == width && h == height))
            return false;
        width = w;
        height = h;
        if (active()) {
            phase = Phase::rest;
            orphan = true;
            tuck_after = now + linger;
        }
        gliding = false;
        at = target(tucked);
        return visible();
    }

    bool enable(bool on, Clock::time_point now) {
        if (on == visible())
            return false;
        if (active())
            orphan = true;
        over = tucked = gliding = false;
        phase = on ? Phase::rest : Phase::off;
        if (on) {
            at = target(false);
            tuck_after = now + intro;
        }
        return true;
    }

    // Level triggered. Pass the current condition as often as convenient.
    bool hold(bool on, Clock::time_point now) {
        if (held == on)
            return false;
        held = on;
        if (!on) {
            tuck_after = std::max(tuck_after, now + linger);
            return false;
        }
        if (phase != Phase::rest || !tucked)
            return false;
        tucked = false;
        settle(now);
        return true;
    }

    // Restores a saved position, or moves the ball from the menu.
    bool put(BallDock next, Clock::time_point now) {
        cancel(now);
        home.side = next.side;
        home.along = std::isfinite(next.along) ? std::clamp(next.along, 0.f, 1.f) : .5f;
        settle(now);
        return visible();
    }

    BallReply press(float x, float y, Clock::time_point now) {
        bool redraw = advance(now);
        if (active()) { // The previous release was lost.
            finish(false, now);
            redraw = true;
        }
        orphan = false;
        if (!owns(x, y))
            return {false, redraw};
        if (!visible()) { // The last frame still shows a disabled ball.
            orphan = true;
            return {true, redraw};
        }
        gliding = false;
        phase = Phase::pressed;
        origin = {x, y};
        grab = {std::clamp(x - at.x, 0.f, size), std::clamp(y - at.y, 0.f, size)};
        return {true, true};
    }

    BallReply move(float x, float y, bool left_down, Clock::time_point now) {
        bool redraw = advance(now);
        if (orphan) {
            if (left_down)
                return {true, redraw};
            orphan = false;
        }
        if (active() && !left_down) { // Lost release: neither a click nor a drop.
            finish(false, now);
            redraw = true;
        }
        if (active()) {
            if (phase == Phase::pressed && std::hypot(x - origin.x, y - origin.y) < slop)
                return {true, redraw};
            phase = Phase::dragging;
            tucked = false;
            const Spot next{std::clamp(x - grab.x, 0.f, std::max(0.f, width - size)),
                            std::clamp(y - grab.y, 0.f, std::max(0.f, height - size))};
            redraw = std::exchange(at, next) != next || redraw;
            return {true, redraw};
        }
        const bool mine = owns(x, y);
        const bool inside = phase == Phase::rest && (mine || (!tucked && corridor(x, y)));
        if (inside != over) {
            over = inside;
            over_since = now;
            if (!inside)
                tuck_after = std::max(tuck_after, now + linger);
            redraw = true;
        }
        return {mine, redraw};
    }

    BallReply release(float x, float y, Clock::time_point now) {
        if (std::exchange(orphan, false))
            return {true, advance(now)};
        if (!active())
            return {false, advance(now)};
        // Moves can be coalesced away. The release position decides too.
        move(x, y, true, now);
        const bool dragged = phase == Phase::dragging;
        finish(dragged, now);
        return {true, true, dragged ? BallEvent::docked : BallEvent::open};
    }

    // Right and middle buttons, and the wheel.
    BallReply other(float x, float y, bool left_down) {
        if (!left_down)
            orphan = false;
        return {active() || orphan || owns(x, y)};
    }

    // Lost capture or focus, a local menu, or a cancelled mode.
    BallReply cancel(Clock::time_point now) {
        if (!active())
            return {};
        finish(false, now);
        orphan = true;
        return {true, true};
    }

    bool leave(Clock::time_point now) {
        if (active() || !std::exchange(over, false))
            return false;
        tuck_after = std::max(tuck_after, now + linger);
        return true;
    }

    bool tick(Clock::time_point now) {
        if (!visible())
            return false;
        const bool redraw = advance(now);
        if (phase != Phase::rest)
            return redraw;
        const bool reveal = tucked && over && now - over_since >= dwell;
        const bool tuck = !tucked && !over && !held && now >= tuck_after;
        if (!reveal && !tuck)
            return redraw;
        tucked = tuck;
        settle(now);
        return true;
    }
};
} // namespace nl::win

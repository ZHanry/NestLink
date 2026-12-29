#include "../client/ball.hpp"
#include <array>
#include <cstdio>
#include <limits>
#include <random>

namespace nl::win::ball_test {
using namespace std::chrono_literals;
int failures = 0;
constexpr float out_left = 8, in_left = -30;

void verify(bool ok, const char* what) {
    if (!ok) {
        ++failures;
        std::fprintf(stderr, "FAIL: %s\n", what);
    }
}

bool same(float a, float b) {
    return std::abs(a - b) < .01f;
}

struct Rig {
    float w, h;
    FloatingBall ball;
    Clock::time_point now{Clock::now()};

    explicit Rig(float width = 1280, float height = 720)
        : w(width)
        , h(height) {
        ball.resize(w, h, now);
        ball.enable(true, now);
        ball.presented();
    }

    void wait(std::chrono::milliseconds time) {
        for (const auto until = now + time; now < until;) {
            now = std::min<Clock::time_point>(now + 12ms, until);
            ball.tick(now);
            ball.presented();
        }
    }

    bool at(float x) const { return same(ball.view().x, x); }
};

void tucks_and_holds() {
    Rig r;
    verify(r.at(out_left) && same(r.ball.view().y, 338), "initial position");
    r.wait(2900ms);
    verify(r.at(out_left), "introduction cut short");
    r.wait(400ms);
    verify(r.at(in_left) && r.ball.compact(), "did not tuck");
    verify(r.ball.hold(true, r.now), "hold did not reveal");
    r.wait(10s);
    verify(r.at(out_left), "tucked while held");
    r.ball.hold(false, r.now);
    r.wait(1500ms);
    verify(r.at(out_left), "tucked too soon after hold");
    r.wait(400ms);
    verify(r.at(in_left), "hold never ended");
}

void click_opens_once() {
    Rig r;
    verify(r.ball.press(30, 360, r.now).consumed, "press missed");
    verify(r.ball.move(33, 362, true, r.now).consumed, "jitter leaked");
    const auto up = r.ball.release(33, 362, r.now);
    verify(up.consumed && up.event == BallEvent::open, "jitter lost the click");
    const auto again = r.ball.release(33, 362, r.now);
    verify(!again.consumed && again.event == BallEvent::none, "second open");
    r.wait(4s);
    verify(r.at(in_left), "not tucked after click");
    r.ball.press(5, 360, r.now);
    verify(r.ball.release(5, 360, r.now).event == BallEvent::open, "tucked ball not clickable");
}

void drag_docks_to_nearest_side() {
    Rig r;
    r.ball.press(30, 360, r.now);
    r.ball.move(900, 200, true, r.now);
    verify(r.at(878) && same(r.ball.view().y, 178), "ball left the pointer");
    verify(r.ball.release(900, 200, r.now).event == BallEvent::docked, "drag became a click");
    r.wait(300ms);
    verify(r.ball.dock().side == BallSide::right && r.at(1228) && same(r.ball.view().y, 178), "wrong dock");

    Rig back;
    back.ball.press(30, 360, back.now);
    back.ball.move(300, 360, true, back.now);
    back.ball.move(30, 360, true, back.now);
    verify(back.ball.release(30, 360, back.now).event == BallEvent::docked,
           "returning to the origin became a click");

    Rig fast;
    fast.ball.press(30, 360, fast.now);
    verify(fast.ball.release(600, 500, fast.now).event == BallEvent::docked,
           "coalesced drag became a click");
}

void cancel_keeps_the_rest_local() {
    Rig r;
    verify(!r.ball.cancel(r.now).consumed, "idle cancel");
    r.ball.press(30, 360, r.now);
    r.ball.move(900, 200, true, r.now);
    r.ball.cancel(r.now);
    verify(r.ball.dock().side == BallSide::left, "cancel committed the drag");
    r.wait(300ms);
    verify(r.ball.move(700, 500, true, r.now).consumed, "cancelled move leaked");
    verify(r.ball.other(700, 500, true).consumed, "button leaked after cancel");
    const auto up = r.ball.release(700, 500, r.now);
    verify(up.consumed && up.event == BallEvent::none, "cancelled release leaked");
    verify(!r.ball.press(700, 500, r.now).consumed, "next press was swallowed");
}

void lost_release_recovers() {
    Rig r;
    r.ball.press(30, 360, r.now);
    const auto moved = r.ball.move(300, 300, false, r.now);
    verify(!moved.consumed && moved.event == BallEvent::none && !r.ball.active(), "stuck gesture");
    r.ball.press(30, 360, r.now);
    verify(!r.ball.press(700, 300, r.now).consumed && !r.ball.active(), "stuck after second press");
}

void edge_hover_does_not_oscillate() {
    Rig r;
    r.wait(3300ms);
    // On the tucked cap, but beside the ball once it has slid out.
    verify(r.ball.move(1, 375, false, r.now).consumed, "cap not hit");
    r.wait(100ms);
    verify(r.at(in_left), "revealed before the dwell");
    r.wait(400ms);
    verify(r.at(out_left), "not revealed");
    for (const auto side : {BallSide::left, BallSide::right}) {
        for (auto delay = 0ms; delay <= 500ms; delay += 10ms) {
            Rig dock;
            dock.ball.put({side, .5f}, dock.now);
            dock.wait(3300ms);
            const float edge = side == BallSide::left ? 0 : dock.w - 1;
            verify(dock.ball.move(edge, 360, false, dock.now).consumed, "edge cap missed");
            dock.wait(delay);
            verify(dock.ball.press(edge, 360, dock.now).consumed &&
                       dock.ball.release(edge, 360, dock.now).event == BallEvent::open,
                   "revealed ball lost its edge click");
        }
    }
    for (int i = 0; i < 100; ++i) {
        verify(r.ball.move(1.f + i % 2, 375, false, r.now).consumed, "edge cap leaked input");
        r.wait(100ms);
        verify(r.at(out_left), "ball oscillates under the pointer");
    }
    r.ball.move(600, 300, false, r.now);
    r.wait(2100ms);
    verify(r.at(in_left), "not tucked after leaving");
    verify(r.ball.move(5, 360, false, r.now).consumed, "crossing missed");
    r.wait(48ms);
    verify(!r.ball.move(100, 360, false, r.now).consumed, "crossing claimed the picture");
    r.wait(1s);
    verify(r.at(in_left), "crossing revealed the ball");
}

void claims_only_visible_pixels() {
    Rig r;
    verify(!r.ball.owns(9, 339), "transparent corner took input");
    r.now += 3000ms;
    r.ball.tick(r.now);
    r.now += 200ms;
    r.ball.tick(r.now);
    verify(r.at(in_left) && r.ball.owns(45, 360), "ball still on screen would leak");
    r.ball.presented();
    verify(!r.ball.owns(45, 360), "old pixels still claimed");

    Rig off;
    off.ball.enable(false, off.now);
    verify(off.ball.press(30, 360, off.now).consumed, "disabled but visible ball leaked");
    const auto up = off.ball.release(30, 360, off.now);
    verify(up.consumed && up.event == BallEvent::none, "disabled ball opened");
    off.ball.presented();
    verify(!off.ball.owns(30, 360), "invisible ball claims input");
}

void resize_keeps_the_dock() {
    Rig r;
    r.ball.put({BallSide::right, .25f}, r.now);
    r.wait(300ms);
    r.ball.resize(1920, 1080, r.now);
    const float y = r.ball.view().y;
    verify(r.at(1868), "right dock after resize");
    verify(!r.ball.resize(0, 0, r.now) && r.at(1868), "minimizing moved the ball");
    r.ball.resize(300, 120, r.now);
    verify(same(r.ball.view().y, 38), "small client");
    r.ball.resize(1920, 1080, r.now);
    verify(same(r.ball.view().y, y), "position lost");
    r.ball.presented();
    r.ball.press(1890, y + 22, r.now);
    r.ball.resize(1280, 720, r.now);
    verify(!r.ball.active() && r.ball.move(600, 300, true, r.now).consumed &&
               r.ball.release(600, 300, r.now).event == BallEvent::none,
           "resize leaked a gesture");
}

void settings_and_motion() {
    Rig r;
    r.ball.put({BallSide::right, std::numeric_limits<float>::quiet_NaN()}, r.now);
    verify(same(r.ball.dock().along, .5f), "NaN position");
    r.ball.put({BallSide::left, 7}, r.now);
    verify(same(r.ball.dock().along, 1), "position out of range");
    Rig still;
    still.ball.motion(false);
    still.now += 3000ms;
    verify(still.ball.tick(still.now) && still.at(in_left), "reduced motion");
}

// The routing contract of Viewer::mouse, including per-button releases.
struct Desk {
    Rig rig;
    std::array<bool, 3> physical{}, remote{};
    int opened{};

    bool dragging() const { return remote[0] || remote[1] || remote[2]; }

    void send(int button, bool down, float x, float y) {
        const bool local = rig.ball.owns(x, y) || rig.ball.active();
        physical[button] = down;
        if (!dragging()) {
            const auto reply = button ? rig.ball.other(x, y, physical[0])
                               : down ? rig.ball.press(x, y, rig.now)
                                      : rig.ball.release(x, y, rig.now);
            opened += reply.event == BallEvent::open;
            if (reply.consumed)
                return;
            verify(!down || !local, "press leaked to the host");
        }
        if (down)
            remote[button] = true;
        else
            remote[button] = false; // Forwarded only if it was set before.
    }

    void move(float x, float y) {
        if (dragging())
            return;
        const bool local = rig.ball.owns(x, y) || rig.ball.active();
        verify(rig.ball.move(x, y, physical[0], rig.now).consumed || !local, "move leaked");
    }
};

void foreign_release_is_not_forwarded() {
    Desk d;
    d.send(1, true, 30, 360); // Right press on the ball.
    verify(!d.remote[1], "right press leaked");
    d.send(0, true, 700, 300); // Left press on the picture.
    verify(d.remote[0] && !d.remote[1], "host must not expect a right release");
    d.send(1, false, 700, 300);
    d.send(0, false, 30, 360); // A remote drag may end over the ball.
    verify(!d.dragging() && d.opened == 0, "remote drag ended in the ball");
}

void random_gestures() {
    std::mt19937 random(20261229);
    Desk d;
    auto& r = d.rig;
    auto pick = [&](float lo, float hi) { return std::uniform_real_distribution<float>(lo, hi)(random); };
    for (int step = 0; step < 50000 && failures < 20; ++step) {
        const Box b = r.ball.view();
        const bool close = random() % 2 == 0;
        const float x = close ? pick(b.x - 10, b.right() + 10) : pick(0, r.w);
        const float y = close ? pick(b.y - 10, b.bottom() + 10) : pick(0, r.h);
        const auto action = random() % 10;
        if (action < 3) {
            const int button = int(random() % 3);
            d.send(button, !d.physical[button], x, y);
        } else if (action < 7)
            d.move(x, y);
        else if (action == 7)
            r.wait(std::chrono::milliseconds(random() % 400));
        else if (action == 8) {
            if (!d.physical[0]) {
                d.send(0, true, x, y);
                d.send(0, false, x, y);
            }
        } else {
            const auto rare = random() % 16;
            if (rare == 0) { // Focus loss also resets the host.
                r.ball.cancel(r.now);
                d.remote = {};
            } else if (rare == 1) {
                r.w = pick(800, 2560);
                r.h = pick(400, 1440);
                r.ball.resize(r.w, r.h, r.now);
            } else if (rare == 2)
                r.ball.enable(!r.ball.visible(), r.now);
            else if (rare == 3)
                r.ball.hold(random() % 2 == 0, r.now);
        }
        const Box v = r.ball.view();
        verify(std::min(v.right(), r.w) - std::max(v.x, 0.f) >= FloatingBall::peek - .01f && v.y >= 0 &&
                   v.bottom() <= r.h + .01f,
               "ball out of reach");
        verify(r.ball.dock().along >= 0 && r.ball.dock().along <= 1, "dock out of range");
    }
    for (int button = 0; button < 3; ++button)
        if (d.physical[button])
            d.send(button, false, 5, 5);
    verify(!d.dragging() && !r.ball.active() && d.opened > 0, "unfinished gesture");
}

int run() {
    tucks_and_holds();
    click_opens_once();
    drag_docks_to_nearest_side();
    cancel_keeps_the_rest_local();
    lost_release_recovers();
    edge_hover_does_not_oscillate();
    claims_only_visible_pixels();
    resize_keeps_the_dock();
    settings_and_motion();
    foreign_release_is_not_forwarded();
    random_gestures();
    std::printf(failures ? "%d failure(s)\n" : "ball: ok\n", failures);
    return failures ? 1 : 0;
}
} // namespace nl::win::ball_test

int main() {
    return nl::win::ball_test::run();
}

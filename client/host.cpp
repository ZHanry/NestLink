#include "media.hpp"

namespace nl::win {
void Host::ack(int frame) {
    std::lock_guard lock(mutex);
    if (frame > acknowledged && frame <= serial) {
        acknowledged = frame;
        received_at = Clock::now();
        changed.notify_one();
    }
}

void Host::keyframe() {
    std::lock_guard lock(mutex);
    // Coalesce requests without losing the only request from a static
    // desktop. The media loop delivers it when the rate limit expires.
    repair_pending = true;
    changed.notify_one();
}

void Host::select(int index) {
    if (index < 0 || index >= 16)
        return;
    std::lock_guard lock(mutex);
    active = {};
    refresh = true;
    selected = index;
    changed.notify_one();
}

RECT Host::bounds() {
    std::lock_guard lock(mutex);
    return active;
}

int Host::switch_source(bool pause, const std::shared_ptr<ConsoleView>& view, bool local_pointer) {
    std::lock_guard lock(mutex);
    if (source != view) {
        if (source)
            source->stop();
        source = view;
        selected = 0;
    }
    active = {};
    paused = pause;
    client_cursor = local_pointer;
    refresh = true;
    changed.notify_all();
    return serial < INT_MAX ? serial + 1 : INT_MAX;
}

void Host::stop() {
    std::lock_guard lock(mutex);
    stopped = true;
    if (source)
        source->stop();
    changed.notify_all();
}

void Host::stream(const std::shared_ptr<Channel>& channel, const Notify& notify) {
    Com com;
    try {
        std::optional<DesktopSurface> surface;
        unsigned errors = 0;
        Picture previous;
        std::optional<VideoEncoder> encoder;

        struct Flight {
            int serial;
            Clock::time_point captured, transmitted;
            size_t bytes;
            CaptureMethod method;
            bool key;
            Clock::time_point progress{};
            bool arrived{};
        };

        std::deque<Flight> pending;
        FramePacing pacing;
        pacing.start(channel->transport_rtt(), Clock::now());
        int retried_ack = -1;
        // A repair invalidates references, not bytes already in the ordered link.
        size_t carried_bytes{};
        int carried_until{};
        auto sent = Clock::now() - 10s;
        Clock::time_point encoder_fault{};
        int previous_screen = -1;
        int last_pointer = -1;
        size_t previous_count = 0;
        auto monitors = screens();
        auto checked = Clock::now();
        RECT area{};
        auto interval = pacing.interval();
        auto due = Clock::now();
        std::shared_ptr<ConsoleView> view;
        for (;;) {
            auto start = Clock::now();
            if (!channel->direct() || channel->active_round() != round)
                return;
            bool key = false, local_pointer = false;
            {
                std::unique_lock lock(mutex);
                if (stopped)
                    return;
                if (source != view) {
                    view = source;
                    errors = 0;
                    encoder_fault = {};
                    pacing.codec_limit = max_video_edge;
                    capture_lost = false;
                    // A codec driver may block during shutdown. Never hold
                    // up stop, input or ACKs while releasing it.
                    lock.unlock();
                    surface.reset();
                    encoder.reset();
                    previous = {};
                    continue;
                }
                local_pointer = client_cursor;
                if (repair_pending && (refresh || start >= request_after)) {
                    repair_pending = false;
                    refresh = true;
                    request_after = start + 500ms;
                }
                if (std::exchange(refresh, false)) {
                    pacing.requested = requested_fps;
                    pacing.mbps = requested_mbps;
                    previous_screen = -1;
                    key = true;
                }
                while (!pending.empty() && pending.front().serial <= acknowledged) {
                    if (pending.front().serial == acknowledged) {
                        auto last_delay = int(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                  received_at - pending.front().captured)
                                                  .count());
                        channel->frame_time(last_delay, pending.front().method);
                        if (!key && !pending.front().key && acknowledged > 1) {
                            const auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(
                                received_at - pending.front().transmitted);
                            pacing.observe(channel->transport_rtt(), int(delay.count()), start);
                        }
                    }
                    pending.pop_front();
                }
                if (!pending.empty()) {
                    const auto age = start - pending.front().transmitted;
                    // Recovery and resize IDRs are much larger than the normal
                    // delta stream. A resize in response creates another IDR.
                    if (acknowledged && !pending.front().key &&
                        age > std::chrono::milliseconds(pacing.baseline * 2 + 200))
                        pacing.slow(start);
                    // A completely missed first IDR leaves no decoder error
                    // and no further frames on a still desktop. Repeat it once.
                    // Allow for fragmentation and retransmission when the
                    // first IDR alone fills the window on a long path.
                    const auto first_wait =
                        pacing.baseline > 55 && pending.front().bytes >= pacing.byte_window() ? 1600ms : 1000ms;
                    auto& first = pending.front();
                    channel->delivery_progress(first.transmitted, first.progress, first.arrived);
                    const auto silence = start - first.progress;
                    if (serial == 1 && silence >= first_wait &&
                        age >= 2 * std::chrono::milliseconds(channel->transport_rtt()))
                        key = true;
                    // The ordered channel may still be healthy while a viewer
                    // is slow to decode or present. Try one fresh IDR before
                    // renegotiating. Do not invalidate an older frame in flight.
                    if (silence > 5s) {
                        if (retried_ack == acknowledged) {
                            lock.unlock();
                            channel->interrupt(round);
                            return;
                        }
                        retried_ack = acknowledged;
                        key = true;
                    }
                }
                if (acknowledged >= carried_until)
                    carried_bytes = 0;
                if (key) {
                    for (const auto& item : pending)
                        carried_bytes = std::min(link_queue_bytes, carried_bytes + item.bytes);
                    carried_until = serial;
                    pending.clear();
                }
                // Bounded pipelining avoids a one-frame-per-RTT limit. Never
                // build an unbounded video backlog on a slow or paused viewer.
                size_t bytes = carried_bytes;
                for (const auto& sent_frame : pending)
                    bytes += sent_frame.bytes;
                // Reserve room for a maximum-size IDR and control traffic on
                // the existing link. Acknowledgements release both budgets.
                if (!key && !pending.empty() &&
                    (pending.size() >= pacing.window() || bytes >= pacing.byte_window())) {
                    changed.wait_for(lock, 33ms, [&] {
                        return stopped || refresh || acknowledged >= pending.front().serial;
                    });
                    continue;
                }
            }
            if (paused || (!view && !accessible_desktop())) {
                // Desktop duplication handles become invalid on a secure desktop switch.
                surface.reset();
                encoder.reset();
                pending.clear();
                previous = {};
                errors = 0;
                std::unique_lock lock(mutex);
                active = {};
                previous_screen = -1;
                changed.wait_for(lock, 350ms, [&] { return stopped || refresh; });
                continue;
            }
            if (start - checked > 2s || previous_screen < 0) {
                monitors = view ? std::vector<RECT>{{0, 0, 1, 1}} : screens();
                checked = start;
            }
            if (monitors.empty()) {
                capture_lost = true;
                std::unique_lock lock(mutex);
                active = {};
                previous_screen = -1;
                changed.wait_for(lock, 350ms, [&] { return stopped || refresh; });
                continue;
            }
            int monitor = selected.load();
            if (monitor >= static_cast<int>(monitors.size()))
                selected = monitor = 0;
            bool switched = monitor != previous_screen || !EqualRect(&area, &monitors[monitor]);
            area = monitors[monitor];
            if (switched || monitors.size() != previous_count) {
                // A hot-plug changes the selector even when the primary picture is unchanged.
                channel->tell({{"kind", "display"},
                               {"screen", monitor},
                               {"count", monitors.size()},
                               {"first", serial + 1LL}},
                              round);
                previous_count = monitors.size();
            }
            previous_screen = monitor;
            key = key || switched;
            bool force = key || start - sent >= 4s;
            const bool interaction = input_pending.exchange(false);
            if (interaction)
                interval = pacing.interval();
            auto delay = interval;
            const int limit = pacing.edge();
            bool captured = false;
            auto method = CaptureMethod::gdi;
            try {
                if (view) {
                    key = key || !previous.width;
                    captured = view->capture(previous, limit, force, !local_pointer);
                    delay = view->stage == ConsoleStage::probing ? 200ms : 100ms;
                    if (view->stage == ConsoleStage::interrupted) {
                        encoder.reset();
                        pending.clear();
                    }
                } else {
                    if (!surface)
                        surface.emplace();
                    captured = surface->capture(previous, area, limit, force, local_pointer, method);
                    if (pointer_shapes_enabled && local_pointer && !paused) {
                        const auto shape = surface->pointer(area);
                        if (shape != last_pointer || force) {
                            if (channel->send_stats(
                                    "J" + Json{{"kind", "pointer"}, {"shape", shape}, {"screen", monitor}}
                                              .dump(),
                                    round))
                                last_pointer = shape;
                        }
                    } else
                        last_pointer = -1;
                    if (surface->tracked())
                        delay = pacing.interval();
                    errors = 0;
                }
            } catch (const Failure&) {
                if (view) {
                    std::lock_guard lock(mutex);
                    if (view == source && !stopped) {
                        paused = true;
                        view->stop();
                        view->stage = ConsoleStage::failed;
                    }
                    continue;
                }
                surface.reset();
                // BitBlt may lose access between the desktop check and a lock or a
                // monitor change. Discard the surface and retry only on the user desktop.
                previous_screen = -1;
                std::unique_lock lock(mutex);
                active = {};
                if (!paused && accessible_desktop() && ++errors >= 5) {
                    capture_lost = true;
                    lock.unlock();
                    encoder.reset();
                    previous = {};
                    pending.clear();
                    lock.lock();
                }
                changed.wait_for(lock, capture_lost ? 1000ms : 350ms, [&] { return stopped || refresh; });
                continue;
            }
            if (captured) {
                if (!encoder)
                    encoder.emplace();
                check(serial < INT_MAX, "frame");
                string payload;
                try {
                    payload =
                        encoder->encode(previous, serial + 1, monitor, key,
                                        view ? 3500000u : pacing.budget(), view ? 10 : pacing.requested);
                } catch (const Failure& e) {
                    // A device reset can temporarily remove a working MFT.
                    // Recheck the desktop and permissions before trying again.
                    if (serial && encoder_fault == Clock::time_point{})
                        encoder_fault = Clock::now();
                    if (serial && Clock::now() - encoder_fault < 3s) {
                        std::unique_lock lock(mutex);
                        changed.wait_for(lock, 400ms, [&] { return stopped || refresh || paused; });
                    } else if (string_view(e.what()) != "hevc_mode" ||
                               !pacing.smaller_mode(previous.width, previous.height))
                        throw Failure("hevc_encoder");
                    previous_screen = -1;
                    continue;
                }
                encoder_fault = {};
                bool reserved = false, delivered = false;
                for (;;) {
                    std::unique_lock lock(mutex);
                    if (reserved)
                        changed.wait_for(lock, 15ms, [&] { return stopped || refresh || paused; });
                    if (stopped)
                        return;
                    if (refresh || paused || source != view || selected != monitor ||
                        (view ? view->cancelled() || local_station() != Station::locked
                              : !accessible_desktop())) {
                        previous_screen = -1;
                        break;
                    }
                    // Reserve just one serial, so a new rights.first also
                    // excludes a picture waiting for the queue to drain.
                    if (!reserved) {
                        capture_lost = false;
                        active = area;
                        ++serial;
                        reserved = true;
                    }
                    lock.unlock();
                    auto result = channel->send_video(payload, round);
                    if (result == Channel::Delivery::lost)
                        return;
                    if (result == Channel::Delivery::sent) {
                        delivered = true;
                        break;
                    }
                    // No fragment has left yet. Keep the encoder reference
                    // chain intact and recheck permissions before retrying.
                }
                if (!delivered)
                    continue;
                pending.push_back({serial, start, Clock::now(), payload.size(), method, bool(payload[6] & 1)});
                sent = start;
                interval = pacing.interval();
            } else
                interval = std::min(160000us, interval + 16ms);
            if (captured) {
                const auto period = view ? 100ms : pacing.interval();
                // Account for timer jitter without trying to replay a long stall.
                if (due + period <= start || due > start)
                    due = start;
                due += period;
                video_wait_until(due);
            } else {
                std::unique_lock lock(mutex);
                // Wake an idle capture loop for an actual accepted input.
                // A busy stream is still paced by the encoder and ACK window.
                changed.wait_until(lock, start + delay, [&] {
                    return stopped || refresh || input_pending ||
                           (repair_pending && Clock::now() >= request_after);
                });
            }
        }
    } catch (const std::exception& e) {
        notify({{"op", "host_error"}, {"code", e.what()}, {"sid", sid}});
    }
}
} // namespace nl::win

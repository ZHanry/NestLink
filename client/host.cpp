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

bool Host::select(int index, int generation) {
    std::lock_guard lock(mutex);
    if (stopped || source || configuring || display_dirty || revision != generation ||
        index < 0 || index >= int(catalog.size()) || selected == index)
        return false;
    active = {};
    display_dirty = refresh = true;
    selected = index;
    changed.notify_one();
    return true;
}

std::optional<RECT> Host::input_area(int index, int generation, int shown) {
    std::lock_guard lock(mutex);
    // An independent seen message can be delayed or lost. The input
    // carries the actual picture it refers to, but is not a timing sample
    // or confirmation of a pending display change.
    if (stopped || paused || configuring || selected != index ||
        (!source && (display_dirty || !revision || revision != generation ||
                     !displayed_frame(display_first, serial, shown) || IsRectEmpty(&active))))
        return {};
    return active;
}

void Host::rescan() {
    std::lock_guard lock(mutex);
    if (source || stopped)
        return;
    active = {};
    display_dirty = refresh = true;
    changed.notify_one();
}

int Host::switch_source(bool pause, const std::shared_ptr<ConsoleView>& view, bool local_pointer) {
    std::lock_guard lock(mutex);
    if (paused && !pause)
        display_dirty = true;
    if (source != view) {
        if (source)
            source->stop();
        // Sign-in borrows index 0. The desktop gets its own monitor back.
        selected = cross_login(bool(source), bool(view), selected, desktop_choice);
        source = view;
        display_dirty = true;
    }
    active = {};
    display_first = serial < INT_MAX ? serial + 1 : INT_MAX;
    announcing = true;
    paused = pause;
    client_cursor = local_pointer;
    refresh = true;
    changed.notify_all();
    return display_first;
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
            bool burst;
            Clock::time_point progress{};
            bool arrived{};
        };

        std::deque<Flight> pending;
        FramePacing pacing;
        Settle settle;
        auto last_method = CaptureMethod::gdi;
        pacing.start(channel->transport_rtt(), Clock::now());
        int retried_ack = -1;
        // A repair invalidates references, not bytes already in the ordered link.
        size_t carried_bytes{};
        int carried_until{};
        auto sent = Clock::now() - 10s;
        Clock::time_point encoder_fault{}, last_input{};
        int previous_screen = -1;
        PointerFeed feed;
        // Survives sign-in, so the way back starts from the known desktop.
        Topology desktop(detail_lane(), screens);
        bool describe = false, deferred = false;
        bool shade = false;
        auto checked = Clock::now();
        RECT area{};
        auto interval = pacing.interval();
        auto due = Clock::now();
        std::shared_ptr<ConsoleView> view;
        auto send_pointer = [&](int monitor, bool force) {
            if (!pointer_shapes_enabled || !surface || monitor < 0 || view || paused)
                return;
            auto allowed = [&] {
                std::lock_guard lock(mutex);
                return !stopped && !refresh && !paused && !source && client_cursor && selected == monitor;
            };
            if (!allowed())
                return;
            const auto now = Clock::now();
            const auto& state = surface->pointer(area, now);
            const auto revision = surface->pointer_revision();
            if (!feed.due(revision, state.data.size(), force, now))
                return;
            const auto message = "J" + pointer_message(state, monitor).dump();
            if (accessible_desktop() && allowed() && channel->send_stats(message, round))
                feed.sent(revision, state.data.size(), now);
        };
        // An application can change its pointer without changing any pixels.
        // Poll shapes even while capture backs off or the video window is full.
        auto rest = [&](Clock::time_point until, int monitor, auto&& wake) {
            while (Clock::now() < until) {
                std::unique_lock lock(mutex);
                auto next = client_cursor && pointer_shapes_enabled && !view
                                ? std::min(until, Clock::now() + 33ms)
                                : until;
                if (changed.wait_until(lock, next, wake) || next == until)
                    return;
                lock.unlock();
                send_pointer(monitor, false);
            }
        };
        for (;;) {
            auto start = Clock::now();
            if (!channel->connected() || channel->active_round() != round)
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
                    settle = {};
                    continue;
                }
                if (configuring || announcing) {
                    changed.wait_for(lock, 100ms, [&] { return stopped || (!configuring && !announcing); });
                    continue;
                }
                shade = shaded;
                local_pointer = client_cursor;
                if (repair_pending && (refresh || start >= request_after)) {
                    repair_pending = false;
                    refresh = true;
                    request_after = start + 500ms;
                }
                if (std::exchange(refresh, false)) {
                    // 中继预留输入、心跳和文件流量。不要覆盖用户下次直连的偏好。
                    pacing.requested = channel->relayed() ? std::min(30, requested_fps) : requested_fps;
                    pacing.mbps = channel->relayed() ? 5 : requested_mbps;
                    previous_screen = -1;
                    key = true;
                }
                while (!pending.empty() && pending.front().serial <= acknowledged) {
                    if (pending.front().serial == acknowledged) {
                        auto last_delay = int(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                  received_at - pending.front().captured)
                                                  .count());
                        channel->frame_time(last_delay, pending.front().method);
                        if (!key && !pending.front().burst && acknowledged > 1) {
                            const auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(
                                received_at - pending.front().transmitted);
                            pacing.observe(channel->transport_rtt(), int(delay.count()), start);
                        }
                    }
                    pending.pop_front();
                }
                if (!pending.empty()) {
                    const auto age = start - pending.front().transmitted;
                    // Keyframes and one-off detail predictions can be much
                    // larger than steady motion. Do not treat their own wire
                    // time as sustained congestion. ACK timeouts still apply.
                    if (acknowledged && !pending.front().burst &&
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
                    lock.unlock();
                    send_pointer(previous_screen, false);
                    continue;
                }
            }
            if (paused || (!view && !accessible_desktop())) {
                // Desktop duplication handles become invalid on a secure desktop switch.
                surface.reset();
                encoder.reset();
                pending.clear();
                previous = {};
                settle = {};
                errors = 0;
                std::unique_lock lock(mutex);
                active = {};
                previous_screen = -1;
                changed.wait_for(lock, 350ms, [&] { return stopped || refresh; });
                continue;
            }
            bool topology_changed = false;
            int monitor{}, generation{}, first{};
            std::optional<Topology::Snapshot> next;
            if (!view) {
                if (start - checked > 2s || previous_screen < 0) {
                    bool fresh{};
                    {
                        std::lock_guard lock(mutex);
                        fresh = display_dirty;
                    }
                    next = desktop.look(fresh);
                    checked = start;
                } else
                    next = desktop.late();
            }
            {
                std::unique_lock lock(mutex);
                if (stopped || refresh || configuring || source != view)
                    continue;
                auto change = Topology::Change::none;
                if (next) {
                    int choice = selected;
                    change = desktop.merge(std::move(*next), choice);
                    selected = choice;
                }
                if (change == Topology::Change::lost) {
                    // No usable input rectangle until the next successful
                    // inventory. Keep only the local list for identification.
                    capture_lost = display_dirty = true;
                    active = {};
                    catalog.clear();
                    previous_screen = -1;
                    changed.wait_for(lock, 350ms, [&] { return stopped || refresh; });
                    continue;
                }
                if (change == Topology::Change::desktop || display_dirty) {
                    catalog = view ? std::vector<Output>{} : desktop.outputs();
                    active = {};
                    display_dirty = false;
                    topology_changed = true;
                    revision = revision == INT_MAX ? 1 : revision + 1;
                    display_first = serial < INT_MAX ? serial + 1 : INT_MAX;
                } else if (change == Topology::Change::details) {
                    catalog = desktop.outputs();
                    describe = true;
                }
                catalog_known = !view && desktop.detailed();
                monitor = selected;
                generation = revision;
                first = display_first;
            }
            const RECT bounds = view ? RECT{0, 0, 1, 1} : desktop.outputs()[monitor].area;
            const bool switched =
                topology_changed || monitor != previous_screen || !EqualRect(&area, &bounds);
            area = bounds;
            if (switched && !view) {
                describe = true;
                if (topology_changed) {
                    // A device can be replaced without changing its desktop coordinates.
                    surface.reset();
                    previous = {};
                    settle = {};
                    feed = {};
                    notify({{"op", "topology"}, {"screen", monitor}, {"revision", generation}});
                }
            }
            // Use the first serial for this revision even if the full list arrives late.
            // Input still requires a matching revision and a frame on this monitor.
            if (describe && !view) {
                describe = !channel->send_stats(
                    "J" + display_list(desktop.outputs(), monitor, generation, first).dump(), round);
                if (deferred != describe) {
                    deferred = describe;
                    notify({{"op", "display_delivery"}, {"pending", deferred}});
                }
            }
            previous_screen = monitor;
            key = key || switched;
            bool force = key || start - sent >= 4s;
            const bool interaction = input_pending.exchange(false);
            if (interaction) {
                interval = pacing.interval();
                last_input = start;
            }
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
                    if (!surface) {
                        surface.emplace();
                        feed = {};
                    }
                    surface->shaded = shade;
                    captured = surface->capture(previous, area, limit, force, local_pointer, method);
                    send_pointer(monitor, force);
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
                    settle = {};
                    pending.clear();
                    lock.lock();
                }
                changed.wait_for(lock, capture_lost ? 1000ms : 350ms, [&] { return stopped || refresh; });
                continue;
            }
            // A single IDR is often too coarse for desktop text. Only repeat
            // the most recent validated pixels in an idle, healthy pipeline.
            // Real captures always win and every send repeats the grant check.
            settle.refill(pacing.budget(), start);
            const bool quiet = !view && !key && !captured && previous.width && pending.empty();
            const bool still = quiet && pacing.roomy();
            const bool sharpen = still && encoder && encoder->sharpens() && pacing.detailed_key() &&
                                 settle.sharpen(start, start < last_input + 400ms);
            const bool pass = sharpen || (still && settle.ready(start, interaction));
            const bool probe = quiet && !pass && encoder &&
                               pacing.needs_probe(encoder->sharpens(), start) &&
                               settle.probe(start, interaction);
            const bool refine = pass || probe;
            const bool detail = !view && (sharpen || (key && pacing.detailed_key() && pending.empty()));
            if (captured)
                last_method = method;
            else if (refine)
                method = last_method;
            size_t motion_bytes{};
            if (captured || refine) {
                if (!encoder)
                    encoder.emplace();
                check(serial < INT_MAX, "frame");
                string payload;
                try {
                    const bool force_key =
                        key || (sharpen && !predictive_detail(previous.width, previous.height));
                    payload = encoder->encode(previous, serial + 1, monitor, force_key,
                                              view ? 3500000u : pacing.budget(),
                                              view ? 10 : pacing.requested, detail);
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
                    if (refresh || configuring || paused || revision != generation || source != view || selected != monitor ||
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
                const bool intra = (payload[6] & 1) != 0;
                pending.push_back(
                    {serial, start, Clock::now(), payload.size(), method, intra || encoder->boosted});
                if (probe)
                    settle.probed(payload.size(), start);
                else if (refine)
                    settle.refined(payload.size(), intra || sharpen, start);
                else if (!view && pacing.mbps == 30) {
                    settle.changed(previous, intra, encoder->boosted, start);
                    if (pacing.roomy() && !intra)
                        motion_bytes = payload.size();
                }
                // Recovery probes do not postpone the periodic full recapture.
                if (!probe) {
                    sent = start;
                    interval = pacing.interval();
                }
            } else
                interval = std::min(160000us, interval + 16ms);
            if (captured || pass) {
                const auto period = view ? 100ms : pacing.interval();
                // Account for timer jitter without trying to replay a long stall.
                if (due + period <= start || due > start)
                    due = start;
                due += period;
                if (motion_bytes)
                    due = std::max(due, pacing.charge(motion_bytes, start));
                if (due - Clock::now() > 40ms) {
                    rest(due, monitor, [&] { return stopped || refresh || paused; });
                } else
                    video_wait_until(due);
            } else {
                // Wake an idle capture loop for an actual accepted input.
                // A busy stream is still paced by the encoder and ACK window.
                rest(start + delay, monitor, [&] {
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

#include "relay_stream.hpp"

namespace nl::win {
RelayStream::RelayStream(const Identity& local, const string& peer_key, const string& context,
                         const string& me, const string& peer, bool mesh, Receiver receive)
    : cipher(local, peer_key, context, me, peer)
    , max_message(relay_limit(mesh))
    , consume(std::move(receive)) {}

void RelayStream::stop() {
    {
        std::lock_guard lock(mutex);
        stopped = true;
        queue.clear();
        bytes = 0;
    }
    changed.notify_all();
}

void RelayStream::activate() {
    std::lock_guard lock(mutex);
    active = true;
    changed.notify_all();
}

bool RelayStream::enqueue(string_view data, size_t limit) {
    std::lock_guard lock(mutex);
    if (stopped || data.empty() || data.size() + 24 > max_message ||
        bytes + data.size() + 24 > limit || queue.size() >= link_queue_count)
        return false;
    queue.emplace_back(data);
    bytes += data.size() + 24;
    changed.notify_one();
    return true;
}

void RelayStream::writer(Wire& wire) {
    try {
        while (!stopped) {
            std::unique_lock lock(mutex);
            if (!stopped && reply.empty() && queue.empty() && Clock::now() < next) {
                const auto deadline = next; // a pong advances the next probe
                changed.wait_until(lock, deadline);
            }
            if (stopped)
                break;
            string message;
            const auto now = Clock::now();
            if (now >= next) {
                if (!pending.empty()) {
                    // Large frames can occupy a slow TCP path for multiple
                    // seconds. Any authenticated traffic shows it is alive,
                    // but a missing reply still has a hard upper bound.
                    next = std::min(std::max(sent, heard) + 30s, sent + 60s);
                    if (!active || now >= next)
                        break;
                    continue;
                }
                // Both endpoints prove possession of this attempt's keys
                // on this socket before any desktop or mesh traffic.
                pending = utf8(random_name()).substr(0, 16);
                sent = now;
                waiting = now;
                next = now + 12s;
                message = "h" + pending;
            } else if (!reply.empty()) {
                message = std::exchange(reply, {});
            } else if (!queue.empty()) {
                message = std::move(queue.front());
                queue.pop_front();
                bytes -= message.size() + 24;
            } else
                continue;
            lock.unlock();
            auto sealed = cipher.seal(message);
            if (stopped)
                break;
            wire.send(sealed, true);
        }
    } catch (const std::exception&) {
    }
    stop();
    wire.close();
}

void RelayStream::reader(Wire& wire) {
    while (!stopped) {
        auto packet = wire.receive(max_message);
        check(packet.binary && !stopped, "relay");
        auto data = cipher.open(packet.data);
        check(data && !data->empty(), "relay");
        std::unique_lock lock(mutex);
        heard = Clock::now();
        if (data->front() == 'h') {
            check(data->size() == 17 && hex_id(string_view(*data).substr(1)), "relay");
            // At most one unacknowledged probe per side. Reserve its reply
            // independently so a full upload queue cannot starve liveness.
            data->front() = 'a';
            reply = std::move(*data);
            changed.notify_all();
        } else if (data->front() == 'a') {
            check(!pending.empty() && data->size() == 17 && string_view(*data).substr(1) == pending, "relay");
            const auto now = Clock::now();
            int ms = std::max(1, int(std::chrono::duration_cast<std::chrono::milliseconds>(now - sent).count()));
            if (rtt >= 0)
                jitter = jitter < 0 ? std::abs(ms - rtt) : (3 * jitter + std::abs(ms - rtt) + 2) / 4;
            rtt = ms;
            pending.clear();
            waiting = Clock::time_point{};
            next = std::max(now, sent + 1s);
            changed.notify_all();
        } else {
            // A fast peer may send its hello between the proof and our
            // first UI tick. Hold just that one record, preserving order.
            check(rtt >= 0 && changed.wait_for(lock, 12s, [&] { return stopped || active; }) && !stopped,
                  "relay");
            lock.unlock();
            consume(*this, std::move(*data));
        }
    }
}

void RelayStream::run(const Endpoint& endpoint, const string& ticket) {
    try {
        if (stopped)
            return;
        Wire wire(endpoint, true);
        if (stopped)
            return;
        wire.send(Json{{"op", "relay"}, {"version", version}, {"ticket", ticket}}.dump());
        std::jthread sender([&] { writer(wire); });
        try {
            reader(wire);
        } catch (const std::exception&) {
        }
        stop();
    } catch (const std::exception&) {
        stop();
    }
}
} // namespace nl::win

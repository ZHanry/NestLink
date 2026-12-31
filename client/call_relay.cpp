#include "call_relay.hpp"

namespace nl::win {
void CallRelay::stop() {
    std::lock_guard lock(mutex);
    closed = true;
    changed.notify_all();
}

size_t CallRelay::buffered() {
    std::lock_guard lock(mutex);
    return queued;
}

bool CallRelay::enqueue(string packet) {
    std::lock_guard lock(mutex);
    if (closed || !relay_packet(packet) || queued + packet.size() > link_queue_bytes ||
        outgoing.size() >= link_queue_count)
        return false;
    queued += packet.size();
    outgoing.push_back(std::move(packet));
    changed.notify_one();
    return true;
}

bool CallRelay::read(std::deque<string>& batch) {
    std::lock_guard lock(mutex);
    if (closed)
        return false;
    batch.swap(incoming);
    received = 0;
    return true;
}

void CallRelay::run(const Endpoint& endpoint, const string& ticket) {
    try {
        Wire wire(endpoint, Wire::Route::relay);
        wire.send(Json{{"op", "relay"}, {"ticket", ticket}}.dump());
        std::jthread sender([&] {
            try {
                for (;;) {
                    std::unique_lock lock(mutex);
                    changed.wait(lock, [&] { return closed || !outgoing.empty(); });
                    if (closed)
                        break;
                    auto packet = std::move(outgoing.front());
                    outgoing.pop_front();
                    queued -= packet.size();
                    lock.unlock();
                    wire.send(packet, true);
                }
            } catch (const std::exception&) {
                stop();
            }
            wire.close();
        });
        try {
            for (;;) {
                auto packet = wire.receive(relay_limit);
                std::lock_guard lock(mutex);
                if (closed || !packet.binary || !relay_packet(packet.data) ||
                    received + packet.data.size() > link_queue_bytes || incoming.size() >= link_queue_count)
                    break;
                received += packet.data.size();
                incoming.push_back(std::move(packet.data));
            }
        } catch (const std::exception&) {
        }
        stop();
    } catch (const std::exception&) {
        stop();
    }
}
} // namespace nl::win

#include "burst.hpp"
#include <bcrypt.h>

namespace nl::win::paired_udp::sequence {
namespace {
using namespace std::chrono_literals;

int age(Time start) {
    return int(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count());
}
enum class Target { primary, secondary };
using Packet = std::array<uint8_t, 20>;

struct Request {
    Packet wire{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42};
    Endpoint site{}, reply{};
    bool sent{};

    void prepare(Endpoint service) {
        site = service;
        check(!BCryptGenRandom(nullptr, wire.data() + 8, 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG), "crypto");
    }

    bool matches(Endpoint from, const uint8_t* data) const {
        return sent && site == from && !std::memcmp(wire.data() + 4, data + 4, 16);
    }
};

bool post(SOCKET fd, Endpoint to, const void* data, size_t n) {
    const auto dst = to_addr(to);
    return sendto(fd, static_cast<const char*>(data), int(n), 0, reinterpret_cast<const sockaddr*>(&dst),
                  sizeof(dst)) == int(n);
}

struct Pass {
    Burst& burst;
    Survey& c;
    int block;
    Endpoint& exit;
    const string& data;
    Endpoint peer;
    bool repeat;
    std::array<Request, slots> r{}, s{};
    int waiting{}, ignored{};

    bool live() const { return !data.empty(); }

    void fail(Fault why) {
        if (burst.row.fault == Fault::none)
            burst.row.fault = why;
    }

    void dispatch() {
        for (int i = 0; i < slots; ++i) {
            r[i].prepare(c.primary);
            if (i < gaps && layout(live(), block, i) == Kind::service)
                s[i].prepare(c.secondary);
        }
        auto& next = c.next;
        while (Clock::now() < std::max(next[0], next[1]))
            c.poll(8ms);
        c.poll(0ms);
        const auto& card = c.card;
        if (!c.current() || !std::all_of(burst.binds.begin(), burst.binds.end(),
                                         [&](const Sample& b) { return b.socket.matches(card); }))
            return fail(Fault::card);
        // Sleep(2) commonly takes 15-16 ms on Windows. Use a timer scoped
        // to this burst, without changing system-wide timer resolution.
        Handle timer(CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                            TIMER_MODIFY_STATE | SYNCHRONIZE));
        LARGE_INTEGER delay{};
        delay.QuadPart = -20'000; // relative 2 ms in 100 ns units
        auto start = Clock::now(), previous = start;
        if (!repeat)
            burst.first = start;
        // Equal spacing even for the empty control. Never wait for an
        // answer or repeat a request inside the allocation sequence.
        for (int p = 0; p < 2 * slots - 1; ++p) {
            if (p && (!timer || !SetWaitableTimer(timer.value, &delay, 0, nullptr, nullptr, FALSE) ||
                      WaitForSingleObject(timer.value, 60) != WAIT_OBJECT_0))
                std::this_thread::sleep_for(2ms);
#ifdef NL_DIRECT_LOOPBACK
            // Reproduce a Windows scheduling pause inside the verified live group.
            if (p == 4 && !repeat && live() &&
                GetEnvironmentVariableA("NESTLINK_FIXTURE_STALL", nullptr, 0))
                std::this_thread::sleep_for(65ms);
#endif
            check(!c.cancel.stop_requested(), "cancel");
            const int i = p / 2;
            auto now = Clock::now();
            if (!repeat) {
                burst.row.elapsed = age(start);
                burst.row.worst = std::max(burst.row.worst, age(previous));
            }
            previous = now;
            auto fd = burst.at(i).socket.fd;
            if (p % 2) {
                const auto kind = layout(live(), block, i);
                if (kind == Kind::blank)
                    continue;
                if (kind == Kind::marker) {
                    if (!repeat) {
                        check(!burst.submitted && data.size() == 64 && allowed(peer), "protocol");
                        if (!post(fd, peer, data.data(), data.size()))
                            return fail(Fault::io);
                        burst.submitted = true;
                    }
                    continue;
                }
            }
            auto& q = p % 2 ? s[i] : r[i];
            if (!post(fd, q.site, q.wire.data(), q.wire.size()))
                return fail(Fault::io);
            q.sent = true;
            ++waiting;
            ++burst.row.sent;
        }
        // At most two bursts per second, four R and two S requests
        // per burst. Share the cooldown with the usual STUN rechecks.
        next[0] = next[1] = Clock::now() + 620ms;
    }

    void accept(int i, Request& q, Target target, const Reply& reply) {
        if (q.reply.port) {
            if (q.reply != reply.mapping)
                fail(Fault::changed);
            ++ignored;
            return;
        }
        if (!allowed(reply.mapping))
            return fail(Fault::reply);
        if (!exit.port)
            exit = reply.mapping;
        if (exit.ip != reply.mapping.ip)
            return fail(Fault::exit);
        auto& bind = burst.at(i);
        const auto index = size_t(target);
        auto& first = bind.replies[index];
        if (bind.repeats[index] && first.mapping != reply.mapping)
            return fail(Fault::changed);
        // The packet source and transaction already matched in drain().
        // A basic STUN site need not advertise RFC 5780 behavior discovery.
        // An explicit conflicting RESPONSE-ORIGIN is still rejected there.
        first = reply;
        ++bind.repeats[index];
        if (target == Target::primary)
            bind.last = Clock::now();
        q.reply = reply.mapping;
        --waiting;
        ++burst.row.answered;
        if (repeat && bind.repeats[size_t(target)] == 2)
            (target == Target::primary ? burst.r : burst.s)[i] = q.reply.port;
    }

    void drain(int i, Time until, const Pass* prior) {
        for (int n = 0; n < 12 && ignored < 64 && burst.row.fault == Fault::none; ++n) {
            if (Clock::now() >= until)
                return;
            std::array<uint8_t, 1024> bytes{};
            sockaddr_in from{};
            int length = sizeof(from);
            int size = recvfrom(burst.at(i).socket.fd, reinterpret_cast<char*>(bytes.data()),
                                int(bytes.size()), 0, reinterpret_cast<sockaddr*>(&from), &length);
            if (size == SOCKET_ERROR) {
                auto err = WSAGetLastError();
                if (err == WSAEWOULDBLOCK)
                    return;
                if (!transient_datagram(err))
                    return fail(Fault::io);
                ++ignored;
                continue;
            }
            if (length != sizeof(from) || from.sin_family != AF_INET || size < 20) {
                ++ignored;
                continue;
            }
            const auto remote = from_addr(from);
            auto* q = r[i].matches(remote, bytes.data())   ? &r[i]
                      : s[i].matches(remote, bytes.data()) ? &s[i]
                                                           : nullptr;
            if (!q) {
                // A delayed first transaction can contradict a sample.
                // It must never count as the second independent reply.
                if (prior) {
                    for (auto* first : {&prior->r[i], &prior->s[i]}) {
                        if (first->matches(remote, bytes.data()) && first->reply.port) {
                            auto late = decode({bytes.data(), size_t(size)});
                            if (!late || late->mapping != first->reply)
                                return fail(Fault::changed);
                        }
                    }
                }
                ++ignored;
                continue;
            }
            auto reply = decode({bytes.data(), size_t(size)});
            if (!reply || (reply->origin.port && reply->origin != q->site))
                return fail(Fault::reply);
            accept(i, *q, q == &r[i] ? Target::primary : Target::secondary, *reply);
        }
    }

    void run(const Pass* prior = nullptr) {
        dispatch();
        const auto until = Clock::now() + 1450ms;
        bool retried = false;
        while (waiting && Clock::now() < until && burst.row.fault == Fault::none && ignored < 64) {
            c.poll(6ms);
            for (int i = 0; i < slots && Clock::now() < until; ++i)
                drain(i, until, prior);
            // Loss of a single reply must not invalidate the entire live
            // comparison. Only retry outstanding STUN transactions, once,
            // on their original socket after the allocation burst. Reuse
            // the transaction ID so duplicates cannot confirm a mapping.
            if (c.retry_missing && !retried && waiting && burst.row.fault == Fault::none &&
                Clock::now() >= std::max(c.next[0], c.next[1])) {
                retried = true;
                for (int i = 0; i < slots; ++i)
                    for (auto q : {&r[i], &s[i]})
                        if (q->sent && !q->reply.port && !c.cancel.stop_requested())
                            post(burst.at(i).socket.fd, q->site, q->wire.data(), q->wire.size());
                c.next[0] = c.next[1] = Clock::now() + 620ms;
            }
        }
        if (ignored >= 64)
            fail(Fault::reply);
    }
};
} // namespace

void Burst::run(Survey& c, int block, Endpoint& exit, const string& data, Endpoint peer,
                std::span<const Row> controls) {
    const bool live = !data.empty();
    check(allowed(c.primary) && allowed(c.secondary) && c.primary != c.secondary && first == Time{} &&
              block >= 0 &&
              (live ? block == max_controls && classify(controls) != Model::none && exit.port &&
                          allowed(peer) && peer != c.primary && peer != c.secondary
                    : block < max_controls),
          "authorization");
    row.block = block;
    const auto& card = c.card;
    for (int i = 0; i < slots; ++i) {
        auto& b = binds[i];
        if (!c.open_fresh(b.socket)) {
            row.fault = Fault::bind;
            return;
        }
        order[i] = i;
    }
    // An ascending local port allocation sequence cannot by itself explain
    // an ascending public sequence after this permutation.
    std::sort(order.begin(), order.end(),
              [&](int x, int y) { return binds[x].socket.port < binds[y].socket.port; });
    const auto sorted = order;
    order = {sorted[1], sorted[3], sorted[0], sorted[2]};
    Pass initial{*this, c, block, exit, data, peer, false};
    initial.run();
    if (row.fault == Fault::none) {
        Pass repeat{*this, c, block, exit, data, peer, true};
        repeat.run(&initial);
    }
    Row result = summarize(r, s, live, block);
    if (row.fault != Fault::none)
        result.fault = row.fault;
    result.elapsed = row.elapsed;
    result.worst = row.worst;
    result.sent = row.sent;
    result.answered = row.answered;
    row = result;
    if (!c.current() ||
        !std::all_of(binds.begin(), binds.end(), [&](const Sample& b) { return b.socket.matches(card); }))
        row.fault = Fault::card;
}
} // namespace nl::win::paired_udp::sequence

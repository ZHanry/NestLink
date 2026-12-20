
#include "channel.hpp"
#include <rtc/rtc.h>
#include <map>

namespace nl::win {
namespace {
// The C API can complete callbacks after the owner has begun teardown. Never give
// a worker thread a raw pointer to a desktop window or to a Channel.
std::mutex registry_lock;
std::map<int, std::weak_ptr<Channel::Inbox>> registry;

std::shared_ptr<Channel::Inbox> lookup(int id) {
    std::lock_guard lock(registry_lock);
    auto it = registry.find(id);
    return it == registry.end() ? nullptr : it->second.lock();
}

constexpr size_t piece = 16 * 1024 - 1;
} // namespace

struct Channel::Inbox {
    Cipher cipher;
    std::mutex lock;
    Receiver consume;
    string partial, description;
    Clock::time_point last{};
    std::atomic<bool> gathered{};

    Inbox(const Identity& local, const string& remote, const string& context, const string& me,
          const string& peer, Receiver callback)
        : cipher(local, remote, context, me, peer)
        , consume(std::move(callback)) {}

    void deliver(string_view message, bool direct) {
        if (!consume)
            return;
        auto plain = cipher.open(message);
        if (!plain)
            return;
        if (plain->front() == 'S') {
            if (!direct && plain->size() <= 32768 && description.empty())
                description = plain->substr(1);
            return;
        }
        consume(std::move(*plain));
    }

    void fragment(string_view part) {
        if (part.empty() || part.size() > piece + 1)
            return;
        std::lock_guard guard(lock);
        if (!consume)
            return;
        const char kind = part.front();
        part.remove_prefix(1);
        last = Clock::now();
        if (kind == 'h')
            return;
        if (kind == 's') {
            partial.clear();
            deliver(part, true);
            return;
        }
        if (kind == 'b')
            partial.clear();
        else if ((kind != 'c' && kind != 'e') || partial.empty())
            return;
        if (partial.size() + part.size() > max_frame) {
            partial.clear();
            return;
        }
        partial.append(part);
        if (kind == 'e') {
            deliver(partial, true);
            partial.clear();
        }
    }
};

Channel::Channel(const Identity& local, const string& remote, const string& context, const string& me,
                 const string& peer, Relay forward, Receiver callback)
    : relay(std::move(forward))
    , inbox(std::make_shared<Inbox>(local, remote, context, me, peer, std::move(callback))) {}

Channel::~Channel() {
    stop();
}

void Channel::stop() {
    if (stopped.exchange(true))
        return;
    connected = false;
    {
        std::lock_guard lock(registry_lock);
        registry.erase(pc);
        registry.erase(dc);
    }
    {
        std::lock_guard guard(inbox->lock);
        inbox->consume = {};
    }
    std::lock_guard lock(writer);
    if (dc >= 0)
        rtcDeleteDataChannel(std::exchange(dc, -1));
    if (pc >= 0)
        rtcDeletePeerConnection(std::exchange(pc, -1));
}

void Channel::begin(bool initiator, const string& stun) {
    if (stopped || pc >= 0)
        return;
    offer = initiator;
    rtcConfiguration config{};
    config.disableAutoNegotiation = true;
    config.maxMessageSize = static_cast<int>(piece + 1);
    const char* server = stun.c_str();
    if (!stun.empty()) {
        config.iceServers = &server;
        config.iceServersCount = 1;
    }
    pc = rtcCreatePeerConnection(&config);
    if (pc < 0)
        return;
    rtcDataChannelInit init{};
    init.negotiated = true;
    init.manualStream = true;
    init.stream = 0;
    dc = rtcCreateDataChannelEx(pc, "nestlink", &init);
    if (dc < 0)
        return;
    {
        std::lock_guard lock(registry_lock);
        registry[pc] = registry[dc] = inbox;
    }
    rtcSetGatheringStateChangeCallback(pc, [](int id, rtcGatheringState state, void*) {
        if (state == RTC_GATHERING_COMPLETE)
            if (auto target = lookup(id))
                target->gathered = true;
    });
    rtcSetMessageCallback(dc, [](int id, const char* data, int size, void*) {
        try {
            if (data && size > 0)
                if (auto target = lookup(id))
                    target->fragment({data, static_cast<size_t>(size)});
        } catch (const std::exception&) {
        }
    });
    if (offer && rtcSetLocalDescription(pc, "offer") >= 0)
        gathering = Clock::now();
}

void Channel::tick() {
    if (stopped || dc < 0)
        return;
    auto now = Clock::now();
    string remote;
    Clock::time_point last;
    {
        std::lock_guard guard(inbox->lock);
        remote = std::exchange(inbox->description, {});
        last = inbox->last;
    }
    if (!remote_set && !remote.empty() && remote.starts_with("v=0") && remote.find('\0') == string::npos) {
        if (rtcSetRemoteDescription(pc, remote.c_str(), offer ? "answer" : "offer") >= 0) {
            remote_set = true;
            if (!offer && rtcSetLocalDescription(pc, "answer") >= 0)
                gathering = now;
        }
    }
    // Send a single complete SDP description rather than one message per candidate.
    // An inaccessible STUN port must not delay local-network negotiation indefinitely.
    if (!sent_sdp && gathering != Clock::time_point{} && (inbox->gathered || now - gathering > 4s)) {
        char sdp[32768]{};
        if (rtcGetLocalDescription(pc, sdp, sizeof(sdp)) > 0)
            sent_sdp = send("S" + string(sdp), true);
    }
    bool open = rtcIsOpen(dc);
    if (open && now >= heartbeat) {
        heartbeat = now + 2s;
        std::lock_guard lock(writer);
        open = rtcSendMessage(dc, "h", 1) >= 0;
    }
    connected = open && last != Clock::time_point{} && now - last < 6s;
}

bool Channel::direct() const {
    return connected && !stopped;
}

void Channel::fallback() {
    connected = false;
    std::lock_guard guard(inbox->lock);
    inbox->last = {};
}

bool Channel::transmit(string_view envelope) {
    auto backlog = rtcGetBufferedAmount(dc);
    if (backlog < 0 || static_cast<size_t>(backlog) + envelope.size() > link_queue_bytes)
        return false;
    bool first = true;
    while (!envelope.empty()) {
        bool last = envelope.size() <= piece;
        char mark = first ? (last ? 's' : 'b') : (last ? 'e' : 'c');
        auto part = mark + string(envelope.substr(0, piece));
        if (rtcSendMessage(dc, part.data(), static_cast<int>(part.size())) < 0)
            return false;
        envelope.remove_prefix(part.size() - 1);
        first = false;
    }
    return true;
}

bool Channel::send(string_view data, bool via_relay) {
    if (data.empty() || data.size() + 24 + 1 + sid_size > max_frame || stopped)
        return false;
    try {
        std::lock_guard lock(writer);
        if (stopped)
            return false;
        auto envelope = inbox->cipher.seal(data);
        if (!via_relay && direct()) {
            if (transmit(envelope))
                return true;
            connected = false;
        }
        return relay(std::move(envelope));
    } catch (const std::exception&) {
        return false;
    }
}

void Channel::receive(string_view envelope) {
    std::lock_guard guard(inbox->lock);
    inbox->deliver(envelope, false);
}
} // namespace nl::win

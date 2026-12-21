#include "ice.hpp"
#include <rtc/rtc.h>

namespace nl::win {
namespace {
// libdatachannel 0.25 has a selected-pair API, but no C API for STUN counts.
// During negotiation consume only the fixed libjuice events below. Never print,
// queue or forward the underlying log line. Unknown formats give no measurement.
std::mutex lifecycle, guard;
std::vector<IceChecks*> pending;

// An authenticated check can precede the peer's trickled candidate (RFC 8445
// section 7.3). A changed source port may be known only at nomination.
// Hold a bounded set of pending events without retaining endpoint strings.
struct EarlyCheck {
    size_t tag;
    int IceChecks::*metric;
};

std::array<EarlyCheck, 48> early{};
size_t buffered{};

void RTC_API event_sink(rtcLogLevel level, const char* text) noexcept {
    if (level != RTC_LOG_VERBOSE || !text)
        return;
    string_view line(text);
    if (!line.starts_with("rtc::impl::IceTransport::LogCallback@"))
        return;
    const auto split = line.find(": juice: ");
    if (split != string_view::npos)
        IceChecks::observe(line.substr(split + 9));
}
} // namespace

void IceChecks::watch() {
    std::lock_guard lock(lifecycle);
    if (active)
        return;
    if (pending.empty())
        rtcInitLogger(RTC_LOG_VERBOSE, event_sink);
    std::lock_guard data(guard);
    pending.push_back(this);
    active = true;
}

void IceChecks::finish() {
    std::lock_guard lock(lifecycle);
    if (!active)
        return;
    {
        std::lock_guard data(guard);
        std::erase(pending, this);
        active = false;
        endpoints.clear();
        if (pending.empty()) {
            early.fill({});
            buffered = 0;
        }
    }
    // Changing library callbacks can wait for an in-flight event. Do not
    // hold the counter lock while changing the logger.
    if (pending.empty())
        rtcInitLogger(RTC_LOG_NONE, event_sink);
}

void IceChecks::peer(const string& address, const string& port) {
    if (!ip_family(address) || !nl::port(decimal(port)))
        return;
    const auto tag = std::hash<string_view>{}(address + ":" + port);
    std::lock_guard lock(guard);
    if (!active || endpoints.size() >= 48 || !endpoints.insert(tag).second)
        return;
    for (auto other : pending)
        if (other != this && other->endpoints.contains(tag))
            ambiguous = other->ambiguous = true;
    for (size_t i = 0; i < buffered;) {
        if (early[i].tag != tag) {
            ++i;
            continue;
        }
        auto& counter = this->*early[i].metric;
        if (counter < 4096)
            ++counter;
        early[i] = early[--buffered];
        early[buffered] = {};
    }
}

void IceChecks::observe(string_view line) {
    // The poll thread dispatches a datagram synchronously. Only count requests
    // and responses verified by libjuice, and only for one unambiguous peer.
    static thread_local size_t sender{};
    static thread_local bool datagram{};
    constexpr string_view received = "Received STUN datagram from ";
    constexpr string_view sending = ": Sending request to ";
    if (line.starts_with(received)) {
        sender = std::hash<string_view>{}(line.substr(received.size()));
        datagram = true;
        return;
    }
    auto tag = sender;
    int IceChecks::*metric{};
    if (line.starts_with("STUN entry ")) {
        auto pos = line.find(sending);
        if (pos == string_view::npos)
            return;
        auto endpoint = line.substr(pos + sending.size());
        tag = std::hash<string_view>{}(endpoint.substr(0, endpoint.find(' ')));
        metric = &IceChecks::checks;
    } else if (datagram && line == "Received STUN Binding request") {
        metric = &IceChecks::requests;
    } else if (datagram && line == "Received STUN Binding success response from peer") {
        metric = &IceChecks::responses;
    } else if (datagram && line == "Candidate pair check succeeded") {
        metric = &IceChecks::succeeded;
    } else {
        return;
    }
    std::lock_guard lock(guard);
    IceChecks* target{};
    for (auto item : pending) {
        if (!item->endpoints.contains(tag))
            continue;
        if (target)
            item->ambiguous = target->ambiguous = true;
        target = item;
    }
    if (target && !target->ambiguous && target->*metric < 4096)
        ++(target->*metric);
    else if (!target && !pending.empty() && buffered < early.size()) {
        // Don't buffer ordinary STUN-server probes. A peer can trigger an
        // outbound check from an as-yet unadvertised port.
        if (metric != &IceChecks::checks ||
            std::any_of(early.begin(), early.begin() + buffered, [tag](auto e) { return e.tag == tag; }))
            early[buffered++] = {tag, metric};
    }
}

void IceChecks::describe(Json& path) const {
    std::lock_guard lock(guard);
    if (!ambiguous && (checks || requests || responses)) {
        path["checks"] = checks;
        path["requests"] = requests;
        path["responses"] = responses;
        path["succeeded"] = succeeded;
    }
}
} // namespace nl::win

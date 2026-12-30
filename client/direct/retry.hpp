#pragma once
#include "ice.hpp"
#include "secure.hpp"
#include "nl_ice.h"

namespace nl::win::paired_udp {
inline constexpr int wire_version = 2;

inline bool mapping_failure(string_view reason) {
    return reason == "mapping" || reason == "pattern" || reason == "live" || reason == "unstable" ||
           reason == "same_exit" || reason == "both_vary";
}

// One owner in the session and at most one outstanding borrow in RTC.
// Retirement may finish asynchronously after Channel drops the RTC handle.
struct VerifiedSocket final : nl_ice_socket {
    IcePath local;
    string remote;
    uint16_t port{};
    bool anchor{};

    static std::shared_ptr<VerifiedSocket> own(SOCKET fd, const Interface&, uint16_t port,
                                               const IP& address, uint16_t target, bool anchor);

private:
    std::atomic<int> owners{1};
    VerifiedSocket() = default;
    ~VerifiedSocket();
};

struct DirectSession {
    // Persists across signaling reconnects for the same call. Before the
    // live binding exchange a cancelled measurement has no peer target.
    bool binding_exchanged{};
    std::shared_ptr<VerifiedSocket> verified;
};

// The Channel thread alone handles encrypted signaling and ICE generations.
// A worker owns the short-lived STUN and authenticated UDP exchange.
class Retry {
public:
    enum Mode { ordinary, measure, reuse };

    enum State { pending, failed, ready };

    using Send = std::function<bool(Json)>;

    virtual ~Retry() = default;
    virtual Mode mode(const IceOptions&) const = 0;
    virtual bool keeps_binding(const IceOptions&) const = 0;
    virtual bool start(Mode mode, const IceOptions&, bool offerer, int generation, int attempt = 0) = 0;
    virtual string reason() const = 0;
    virtual string comparison() const = 0;
    virtual bool can_defer() const = 0;
    virtual bool can_resurvey() const = 0;
    virtual bool renew() = 0;
    virtual void selected() = 0;
    virtual void input(const Json&) = 0;
    virtual State poll(const Send& send) = 0;
    virtual void restart() = 0;
    virtual void cancel() = 0;
    virtual std::shared_ptr<VerifiedSocket> result() const = 0;
    virtual void forget() = 0;
};

std::unique_ptr<Retry> make_retry(Tasks&, std::shared_ptr<DirectSession>, const Identity&,
                                  const string& remote, const string& context, const string& me,
                                  const string& peer);
} // namespace nl::win::paired_udp

#pragma once
#include "account.hpp"

namespace nl::win {
Json login(const Endpoint&, const Profile& device, const string& password, const string& name);

int check_site(const string& url);
// Fixed public service names only. These labels are the only DNS data
// ever put in a field report.
enum class FieldDns { off, ok, lookup, timeout, fake, no_public, cert, network, http, invalid };

struct FieldResolution {
    FieldDns system{}, https{};
};

string field_behavior_v4(FieldResolution& result);
string resolve_stun_v4(const string& endpoint);

struct Message {
    string data;
    bool binary{};
};

class Wire {
    struct Impl;
    std::unique_ptr<Impl> impl;

public:
    Wire(const Endpoint&, bool stream, bool assistance = false);
    ~Wire();
    Wire(const Wire&) = delete;
    Wire& operator=(const Wire&) = delete;
    void send(string_view data, bool binary = false);
    Message receive(size_t limit = max_frame);
    void close() noexcept;
};

class Link {
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<Message> queue;
    size_t bytes{};
    bool stopped{}, logout{}, ready{};
    Clock::time_point last = Clock::now();
    void writer(Wire&);
    void run(const Endpoint&, const Json& opening, const std::function<void(Message)>&);

public:
    void connect(const Endpoint&, const string& token, const std::function<void(Message)>& consume,
                 const string& public_key, const string& station = {});
    void visit(const Endpoint&, const string& code, const string& public_key, const string& nonce,
               bool password, const std::function<void(Message)>& consume);
    bool send(string data, bool binary, bool optional = false);

    bool tell(const Json& j) { return send(j.dump(), false, str(j, "op") == "path"); }

    void stop(bool sign_out = false);
};
} // namespace nl::win

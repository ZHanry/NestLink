#include "tunnel.hpp"
#include "tls.hpp"
#include "transfer.hpp"
#include "mesh.hpp"
#include "media.hpp"
#include <iostream>

using namespace nl;
using namespace nl::win;
#define CHECK(expr)                                                                                        \
    do {                                                                                                   \
        if (!(expr))                                                                                       \
            throw std::runtime_error("Failed at line " + std::to_string(__LINE__) + ": " #expr);           \
    } while (false)

namespace {
string setting(const wchar_t* key) {
    wchar_t value[1024]{};
    auto n = GetEnvironmentVariableW(key, value, 1024);
    return n && n < 1024 ? utf8(wstring_view(value, n)) : "";
}

// Simulated mappings that must leave the two peers without a direct path.
bool no_path(string_view nat) {
    return nat == "blocked" || nat == "symmetric" || nat == "strict-host" || nat == "strict-viewer";
}

Profile test_device(const Endpoint& ep, const string& user) {
    Profile device;
    device.user = user;
    device.address = ep.url;
    device.device_key = utf8(random_name() + random_name());
    device.identity = Identity::create();
    return device;
}

class TestClient {
    Endpoint ep;
    std::thread worker;
    std::mutex lock;
    std::condition_variable received;
    std::deque<Message> items;
    string error;

public:
    Link link;
    string id;
    Identity identity;

    TestClient(Endpoint ep, string user, string password, string name)
        : ep(ep) {
        auto device = test_device(ep, user);
        auto auth = login(ep, device, password, name);
        identity = std::move(device.identity);
        id = str(auth, "id");
        worker = std::thread([this, auth] {
            try {
                link.connect(
                    this->ep, str(auth, "token"),
                    [this](Message m) {
                        std::lock_guard guard(lock);
                        items.push_back(std::move(m));
                        received.notify_all();
                    },
                    identity.public_key);
            } catch (const std::exception& e) {
                std::lock_guard guard(lock);
                error = e.what();
                received.notify_all();
            }
        });
    }

    ~TestClient() {
        link.stop(true);
        worker.join();
    }

    std::optional<Message> poll() {
        std::lock_guard guard(lock);
        if (!error.empty())
            throw Failure(error);
        if (items.empty())
            return {};
        auto m = std::move(items.front());
        items.pop_front();
        return m;
    }

    Message next() {
        std::unique_lock guard(lock);
        if (!received.wait_for(guard, 15s, [&] { return !items.empty() || !error.empty(); }))
            throw Failure("No response");
        if (items.empty())
            throw Failure(error);
        auto m = std::move(items.front());
        items.pop_front();
        return m;
    }

    Json wait(string op) {
        for (int i = 0; i < 80; i++) {
            auto j = parse(next().data);
            if (str(j, "op") == op)
                return j;
            if (str(j, "op") == "error")
                throw Failure(str(j, "code"));
        }
        throw Failure("Missing " + op);
    }
};

Picture sample() {
    Picture image{1280, 720, {}};
    image.bgra.resize(1280 * 720 * 4);
    for (unsigned y = 0; y < image.height; ++y)
        for (unsigned x = 0; x < image.width; ++x) {
            auto i = (y * image.width + x) * 4;
            image.bgra[i] = static_cast<BYTE>((x + y) / 8);
            image.bgra[i + 1] = static_cast<BYTE>((x / 20 + y / 20) % 2 ? 80 : 160);
            image.bgra[i + 2] = static_cast<BYTE>(y / 4);
        }
    return image;
}

// Real WSS carries only authenticated negotiation. Every test payload is
// checked after crossing the selected WebRTC channel in both directions.
struct DirectCall {
    TestClient &a, &b;
    string prefix;
    std::mutex lock;
    std::deque<string> to_host, to_viewer;
    std::optional<Cipher> host_signals, viewer_signals;
    bool recover_mapping{};
    Channel host, viewer;

    DirectCall(TestClient& a, TestClient& b, const string& sid, const string& context)
        : a(a)
        , b(b)
        , prefix("R" + sid)
        , host(
              a.identity, b.identity.public_key, context, a.id, b.id,
              [this](string data) { return this->a.link.send(prefix + data, true); },
              [this](string data) {
                  std::lock_guard guard(lock);
                  to_host.push_back(std::move(data));
              })
        , viewer(
              b.identity, a.identity.public_key, context, b.id, a.id,
              [this](string data) { return this->b.link.send(prefix + data, true); },
              [this](string data) {
                  std::lock_guard guard(lock);
                  to_viewer.push_back(std::move(data));
              }) {
        IceOptions options;
        auto endpoint = setting(L"NESTLINK_TEST_WAN_STUN");
        if (!endpoint.empty()) {
            CHECK(stun_endpoint(endpoint) && public_stun_ip(endpoint.substr(0, endpoint.find(':'))));
            auto cards = network_interfaces();
            auto nic = std::find_if(cards.begin(), cards.end(), [](const auto& card) {
                return card.physical() && card.index && !card.address.empty();
            });
            CHECK(nic != cards.end());
            options.server = endpoint;
            options.dns = "literal";
            options.policy = "auto";
            options.interfaces = {*nic};
            recover_mapping = true;
        } else if (int port = decimal(setting(L"NESTLINK_TEST_MAPPING_PORT")); nl::port(port)) {
            options.server = "127.0.0.1:" + std::to_string(port);
            options.dns = "literal";
            options.policy = "loop";
            options.interfaces = {{"loop", "127.0.0.1", "ethernet", "", L"Fixture", 8}};
            options.interfaces.front().index = 1;
        }
        if (!options.server.empty()) {
            host_signals.emplace(a.identity, b.identity.public_key, context, a.id, b.id);
            viewer_signals.emplace(b.identity, a.identity.public_key, context, b.id, a.id);
        }
        host.begin(true, options);
        if (recover_mapping)
            options.interfaces.front().ipv6.clear(); // IPv4-only viewer, as in --wan-recovery.
        viewer.begin(false, options);
        auto nat = setting(L"NESTLINK_TEST_NAT");
        bool blocked = host_signals && no_path(nat);
        auto deadline = Clock::now() + (blocked || recover_mapping ? 78s : 18s);
        while (Clock::now() < deadline && (!host.direct() || !viewer.direct())) {
            pump();
            if (blocked) {
                CHECK(!host.direct() && !viewer.direct() && !host.send("Vframe") && !viewer.send("Jinput"));
                if (host.phase() == "failed" && viewer.phase() == "failed")
                    break;
            }
        }
        if (blocked) {
            CHECK(host.phase() == "failed" && viewer.phase() == "failed");
            for (auto info : {host.diagnostics(), viewer.diagnostics()}) {
                auto path = info.at("paths").at(0);
                CHECK(number(info, "round") == 3 && str(info, "stun") == "mapped" &&
                      number(path, "added") > 0 && number(path, "checks") > 0 && flag(path, "pinned") &&
                      number(path, "socketMatch") == 1 && number(path, "sent") == number(path, "checks") &&
                      number(path, "toMapped") > 0 && number(path, "sameExit") == 1 &&
                      number(path, "datagrams") == 0 && number(path, "afterPeer") == 1 &&
                      number(path, "firstMs") >= 0 && number(path, "lastMs") > number(path, "firstMs") &&
                      number(path, "requests") == 0 && number(path, "responses") == 0 &&
                      !flag(path, "nominated") && !flag(path, "open"));
            }
            std::cout << "PASS: native peers mapped, no peer replies, no WSS application bytes\n";
            return;
        }
        CHECK(host.direct() && viewer.direct());
        if (host_signals) {
            bool changed = false, other_port = false;
            for (const auto* side : {&host, &viewer}) {
                auto info = side->diagnostics();
                auto remote = str(info, "pairRemote");
                CHECK(str(info, "stun") == "mapped" && (remote == "srflx" || remote == "prflx") &&
                      !flag(info, "lan") && !str(info, "pairLocal").empty());
                const auto& paths = info.at("paths");
                auto selected = std::find_if(paths.begin(), paths.end(),
                                             [](const Json& path) { return flag(path, "selected"); });
                CHECK(selected != paths.end());
                const auto& path = *selected;
                if (recover_mapping) {
                    CHECK(number(info, "round") == 2 && number(path, "slot") == 2);
                    std::cout << "Mapped pair round=" << number(info, "round")
                              << " slot=" << number(path, "slot") << " pinned=" << flag(path, "pinned")
                              << " nominated=" << flag(path, "nominated") << std::endl;
                }
                CHECK(flag(path, "nominated") && flag(path, "open") && number(path, "checks") > 0 &&
                      number(path, "requests") > 0 && number(path, "responses") > 0 &&
                      number(path, "succeeded") > 0 && number(path, "datagrams") > 0 &&
                      number(path, "sent") > 0 && number(path, "sameExit") == 1 && flag(path, "pinned") &&
                      number(path, "socketMatch") == 1);
                if (nat == "noise")
                    CHECK(number(path, "unknown") > 0 && number(path, "rejected") == 0);
                if (nat == "delayed")
                    CHECK(number(path, "mapping") >= 150);
                if (nat == "remap-host" || nat == "remap-viewer") {
                    // Only the far end of the named peer learns a new port. This ties the
                    // role the translator read from the checks to the actual host and viewer.
                    bool learns = (side == &host) == (nat == "remap-viewer");
                    CHECK((remote == "prflx") == learns && (number(path, "otherPort") > 0) == learns);
                }
                changed |= remote == "prflx";
                other_port |= number(path, "otherPort") > 0;
            }
            CHECK(changed == nat.starts_with("remap") && other_port == changed);
        }
    }

    void pump() {
        auto drain = [&](TestClient& client, Channel& channel, std::optional<Cipher>& signals) {
            while (auto m = client.poll()) {
                if (m->binary) {
                    CHECK(m->data.starts_with(prefix) && signal_packet(m->data));
                    auto envelope = string_view(m->data).substr(prefix.size());
                    if (signals) {
                        // This fixture represents two separate LANs. Don't let same-machine
                        // host candidates short-circuit the translated UDP endpoints.
                        auto clear = signals->open(envelope.substr(2));
                        CHECK(clear && clear->starts_with('S'));
                        auto message = parse(string_view(*clear).substr(1));
                        CHECK(str(message, "sdp").find("a=candidate:") == string::npos);
                        if (str(message, "op") == "candidate") {
                            if (str(message, "candidate").find(" typ srflx") == string::npos)
                                continue;
                            if (recover_mapping && number(message, "g") == 1 && number(message, "k") == 0)
                                continue; // Same recovery control as channel_tests --wan-recovery.
                        }
                    }
                    channel.receive(envelope);
                }
            }
            channel.tick();
        };
        drain(a, host, host_signals);
        drain(b, viewer, viewer_signals);
        std::this_thread::sleep_for(1ms);
    }

    string record(bool from_host) {
        auto until = Clock::now() + 6s;
        while (Clock::now() < until) {
            pump();
            std::lock_guard guard(lock);
            auto& items = from_host ? to_viewer : to_host;
            if (!items.empty()) {
                auto data = std::move(items.front());
                items.pop_front();
                return data;
            }
        }
        throw Failure("direct message timeout");
    }
};

void soak(DirectCall& call, int seconds) {
    VideoEncoder encoder(setting(L"NESTLINK_TEST_SOFTWARE") == "1");
    VideoDecoder decoder;
    auto source = sample();
    auto start = Clock::now();
    int i = 0;
    size_t total = 0;
    std::vector<int> latency, encoding, decoding, transport;
    int hardware = 0, switches = 0;
    bool previous_hardware = false;
    auto ms = [](auto delay) {
        return int(std::chrono::duration_cast<std::chrono::milliseconds>(delay).count());
    };
    while (Clock::now() - start < std::chrono::seconds(seconds)) {
        auto t = Clock::now();
        for (unsigned y = 120; y < 440; ++y)
            memset(source.bgra.data() + (y * source.width + (i * 13) % 1100) * 4, i % 255, 150 * 4);
        auto frame = encoder.encode(source, i + 1, 0, i % 90 == 0);
        auto encoded = Clock::now();
        total += frame.size();
        CHECK(call.host.send(frame));
        auto clear = call.record(true);
        CHECK(clear == frame);
        auto view = VideoFrame::parse(clear);
        CHECK(view);
        if (view->hardware != previous_hardware) {
            CHECK(view->key);
            previous_hardware = view->hardware;
            ++switches;
            std::cout << "frame " << i + 1 << ": " << (view->hardware ? "GPU" : "software") << " IDR at "
                      << ms(Clock::now() - start) << " ms" << std::endl;
        }
        hardware += view->hardware;
        auto arrived = Clock::now();
        auto image = decoder.decode(*view);
        auto decoded = Clock::now();
        CHECK(image.width == 1280 && image.height == 720);
        auto seen = "J" + Json{{"kind", "seen"}, {"frame", i + 1}}.dump();
        CHECK(call.viewer.send(seen));
        CHECK(call.record(false) == seen);
        auto acknowledged = Clock::now();
        encoding.push_back(ms(encoded - t));
        transport.push_back(ms(arrived - encoded + (acknowledged - decoded)));
        decoding.push_back(ms(decoded - arrived));
        if (i % 10 == 0) {
            auto event = Json{{"kind", "move"}, {"x", i % 65536}, {"y", 4567}}.dump();
            CHECK(call.viewer.send("J" + event));
            CHECK(call.record(false) == "J" + event);
        }
        latency.push_back(static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count()));
        if (++i % 300 == 0)
            std::cout << "frames " << i << ", last " << latency.back() << " ms" << std::endl;
        video_wait_until(t + 33ms);
    }
    auto report = [](const char* stage, std::vector<int>& samples) {
        std::cout << stage << " first " << samples.front();
        std::sort(samples.begin(), samples.end());
        std::cout << ", p50/p95/max (ms) " << samples[samples.size() / 2] << "/"
                  << samples[samples.size() * 95 / 100] << "/" << samples.back() << std::endl;
    };
    report("encoding", encoding);
    report("transport + acknowledgement", transport);
    report("decoding", decoding);
    report("total", latency);
    std::cout << "PASS " << seconds << " s, " << i << " synthetic H.264 frames, " << total / i
              << " bytes/frame, " << hardware << " GPU frames, " << switches << " switches" << std::endl;
    CHECK(switches <= 2);
}

void tls_fixture(const string& url, bool trusted) {
    auto ep = Endpoint::from(url);
    CHECK(ep.tls && ep.host == L"localhost");
    CHECK(local_status({"127.0.0.1", ep.port, true}, "https") == (trusted ? "connected" : "certificate"));
    auto password = setting(L"NESTLINK_TEST_PASSWORD");
    auto device = test_device(ep, "test");
    if (!trusted) {
        bool rejected = false;
        try {
            login(ep, device, password, "native");
        } catch (const Failure& e) {
            rejected = string_view(e.what()) == "certificate";
        }
        CHECK(rejected);
        return;
    }
    CHECK(check_site(url) == 204);
    CHECK(check_site(url) == 307);
    // Exercise application data (including TLS 1.3 session tickets), not just the handshake.
    {
        auto s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(ep.port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(connect(s, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
        LocalTls tls(s, "127.0.0.1");
        auto data = string(70001, 'z');
        tls.send(
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 70001\r\nConnection: close\r\n\r\n" +
            data);
        string response;
        for (;;) {
            auto block = tls.receive();
            if (block.empty())
                break;
            response += block;
            CHECK(response.size() < 128 * 1024);
        }
        closesocket(s);
        CHECK(response.starts_with("HTTP/1.1 200") && response.ends_with("\r\n\r\n" + data));
    }
    auto result = login(ep, device, password, "native");
    Wire wire(ep, false);
    wire.send(Json{{"op", "auth"},
                   {"version", version},
                   {"token", str(result, "token")},
                   {"publicKey", device.identity.public_key}}
                  .dump());
    CHECK(str(parse(wire.receive().data), "op") == "welcome");
    string data(5 * chunk + 17, 'x');
    wire.send(data, true);
    auto response = wire.receive();
    CHECK(response.binary && response.data == data);
    wire.close();
    bool redirect_blocked = false;
    try {
        login(ep, device, password, "redirect");
    } catch (const Failure& e) {
        redirect_blocked = string_view(e.what()) == "server";
    }
    CHECK(redirect_blocked);
}

// This test only generates an image and verifies input messages. It never captures or controls a desktop.
void synthetic_host(const Endpoint& ep, const string& password) {
    CHECK(!ep.tls && ep.host == L"127.0.0.1");
    TestClient a(ep, "admin", password, "Native-Synthetic");
    auto welcome = a.wait("welcome");
    IceOptions options;
    options.interfaces = network_interfaces();
    options.server = str(welcome, "stunServer");
    CHECK(options.server.empty() || options.server.starts_with("127.0.0.1:"));
    if (int port = decimal(setting(L"NESTLINK_TEST_MAPPING_PORT")); nl::port(port))
        options.server = "127.0.0.1:" + std::to_string(port);
    options.dns = stun_resolution(options.server);
    if (setting(L"NESTLINK_TEST_MULTIPATH") == "1")
        options.policy = "auto";
    if (setting(L"NESTLINK_TEST_PINNED") == "1") {
        auto physical = std::find_if(options.interfaces.begin(), options.interfaces.end(),
                                     [](const auto& card) { return card.physical(); });
        CHECK(physical != options.interfaces.end());
        options.policy = physical->id;
    }
    bool blocked = setting(L"NESTLINK_TEST_BLOCKED") == "1";
    a.link.tell({{"op", "allow"}, {"enabled", true}});
    a.link.tell({{"op", "ping"}});
    a.wait("pong");
    std::cout << "READY" << std::endl;
    auto invitation = a.wait("invite");
    auto sid = str(invitation, "sid");
    CHECK(flag(invitation, "web"));
    auto host_nonce = utf8(random_name());
    a.link.tell(
        {{"op", "answer"}, {"sid", sid}, {"accept", true}, {"control", true}, {"nonce", host_nonce}});
    auto start = a.wait("start");
    auto context = "call/" + sid + "/" + str(start, "viewerNonce") + "/" + host_nonce;
    std::atomic<bool> verified{}, seen{}, input{}, refresh{};
    bool motion = setting(L"NESTLINK_TEST_MOTION") == "1";
    bool switching = motion && setting(L"NESTLINK_TEST_SWITCHING") == "1";
    int last_picture = switching ? 210 : 96;
    string grant;
    std::atomic<int> ack{};
    std::mutex incoming_lock;
    std::deque<string> incoming;
    auto output = wide(setting(L"NESTLINK_TEST_DOWNLOAD"));
    CHECK(!output.empty());
    std::shared_ptr<Transfer> transfer;
    bool dropped = false, sent = false;
    Cipher check_host(a.identity, str(start, "publicKey"), context, a.id, str(start, "id"));
    size_t signal_bytes = 0;
    auto audit = [&](string_view data, Cipher& receiver) {
        CHECK(data.starts_with("S2"));
        auto plain = receiver.open(data.substr(2));
        CHECK(plain && plain->starts_with('S'));
        auto op = str(parse(string_view(*plain).substr(1)), "op");
        CHECK(op == "ready" || op == "offer" || op == "answer" || op == "candidate" || op == "status" ||
              op == "paths" || op == "retry" || op == "pause" || op == "failed" || op == "go");
        signal_bytes += data.size();
    };
    Channel channel(
        a.identity, str(start, "publicKey"), context, a.id, str(start, "id"),
        [&](string data) {
            CHECK(data.starts_with("S2"));
            return a.link.send("R" + sid + data, true);
        },
        [&](string data) {
            if (data.starts_with('B') || data.starts_with('J')) {
                std::lock_guard guard(incoming_lock);
                incoming.push_back(data);
            }
            if (!data.starts_with('J'))
                return;
            auto j = parse(string_view(data).substr(1));
            auto kind = str(j, "kind");
            if (kind == "hello")
                verified = true;
            if (kind == "keyframe")
                refresh = true;
            if (kind == "seen") {
                seen = true;
                ack = number(j, "frame");
            }
        });
    channel.begin(true, options);
    auto picture = sample();
    VideoEncoder encoder(setting(L"NESTLINK_TEST_SOFTWARE") == "1");
    auto encode = [&](int index, bool key = true) {
        for (unsigned y = 32; y < 124; ++y)
            memset(picture.bgra.data() + (y * picture.width + (index * 20) % 1100) * 4, 245, 20 * 4);
        auto data = encoder.encode(picture, index, 0, key);
        auto view = VideoFrame::parse(data);
        CHECK(view && (!key || view->key));
        return data;
    };
    bool started = false, direct = false, lost = false, recovered = false;
    Clock::time_point next_motion{};
    std::array<Clock::time_point, 8> sent_at{};
    int timed = 0;
    auto send_frame = [&](int serial, bool key) {
        sent_at[serial % sent_at.size()] = Clock::now();
        CHECK(channel.send(encode(serial, key)));
    };
    int video_index = 2;
    int skipped = 0;
    bool repaired = false, path_changed = false;
    auto deadline = Clock::now() + (setting(L"NESTLINK_TEST_FULL_FILE") == "1" ? 360s : 105s);
    while (Clock::now() < deadline) {
        channel.tick();
        while (auto m = a.poll()) {
            if (!m->binary && str(parse(m->data), "op") == "ended") {
                CHECK(blocked && channel.authenticated() && !verified && !started && !channel.direct());
                CHECK(signal_bytes && !channel.send("V" + string(2048, 'f')) &&
                      !channel.tell({{"kind", "rights"}}));
                std::cout << "PASS: blocked UDP, inbound signals " << signal_bytes
                          << " bytes; application bytes via WSS 0" << std::endl;
                return;
            }
            if (m->binary && m->data.starts_with("R" + sid)) {
                auto body = string_view(m->data).substr(17);
                audit(body, check_host);
                channel.receive(body);
            }
        }
        if (verified && !started && channel.direct()) {
            started = true;
            grant = utf8(random_name()).substr(0, 16);
            CHECK(
                channel.tell({{"kind", "rights"}, {"grant", grant}, {"control", true}, {"locked", false}}));
            if (!lost)
                send_frame(1, true);
            else {
                recovered = true;
                if (switching)
                    path_changed = true;
                else
                    send_frame(4, true);
            }
        }
        if (int current = ack; current > timed) {
            channel.frame_time(int(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       Clock::now() - sent_at[current % sent_at.size()])
                                       .count()),
                               false);
            timed = current;
        }
        if (seen && !direct && channel.direct()) {
            CHECK(!blocked);
            direct = true;
            send_frame(2, false);
        } else if (direct && !lost && !channel.direct()) {
            lost = true;
            started = verified = false;
            grant.clear();
            CHECK(!channel.send("V" + string(4096, 'x')));
        }
        if (motion && input && started && channel.direct() && video_index < last_picture &&
            (path_changed || video_index - ack < 4) && Clock::now() >= next_motion &&
            (!skipped || video_index != skipped + 1 || refresh)) {
            next_motion = Clock::now() + 33ms;
            bool force = refresh.exchange(false) || path_changed;
            path_changed = false;
            if (skipped && video_index == skipped + 1 && force)
                repaired = true;
            ++video_index;
            sent_at[video_index % sent_at.size()] = Clock::now();
            auto data = encode(video_index, force);
            // If the encoder switched to a hardware IDR just after the loss,
            // try again on the next delta. An IDR needs no previous references.
            auto key = VideoFrame::parse(data)->key;
            if (video_index == skipped + 1 && key && !repaired)
                skipped = 0;
            if (!skipped && video_index >= 20 && !key) {
                skipped = video_index;
                continue;
            }
            // The intentional close can race an in-flight encode. As in
            // Host::stream, discard this frame and require a fresh keyframe
            // on the re-negotiated channel. All other send failures are fatal.
            if (!channel.send(data)) {
                CHECK(switching && !lost && video_index >= 40 && !channel.direct());
                channel.interrupt();
            }
        }
        std::deque<string> commands;
        {
            std::lock_guard guard(incoming_lock);
            commands.swap(incoming);
        }
        for (auto& data : commands) {
            if (data.front() == 'B') {
                CHECK(transfer && data.substr(1, 16) == transfer->id);
                // Simulate a stalled direct path. The first 32 KiB must be retransmitted directly.
                if (!std::exchange(dropped, true))
                    continue;
                auto n = transfer->receive(string_view(data).substr(17));
                CHECK(n >= 0);
                CHECK(channel.tell({{"kind", "receipt"}, {"id", transfer->id}, {"offset", n}}));
                if (transfer->done()) {
                    transfer = Transfer::send_file(output);
                    CHECK(transfer && channel.tell(transfer->description()));
                }
                continue;
            }
            auto event = parse(string_view(data).substr(1));
            auto kind = str(event, "kind");
            if (kind == "key" && number(event, "key") == 65 && flag(event, "down") &&
                str(event, "grant") == grant && !grant.empty() && number(event, "sequence") > 0)
                input = true;
            if (kind == "offer") {
                CHECK(input && ack >= 2 && direct && !transfer);
                transfer = Transfer::offer(event);
                CHECK(transfer && !transfer->clipboard && transfer->size > 4 * chunk);
                CHECK(transfer->accept(output));
                CHECK(channel.tell({{"kind", "accept"}, {"id", transfer->id}}));
            } else if (kind == "accept" || kind == "receipt") {
                CHECK(transfer && str(event, "id") == transfer->id);
                auto offset = kind == "accept" ? -1 : number(event, "offset");
                CHECK(transfer->reply(offset, [&](string packet) {
                    if (!std::exchange(sent, true))
                        return true; // Drop a direct block on the return trip as well.
                    return channel.send(packet);
                }));
            } else if (kind == "cancel") {
                throw Failure("file transfer cancelled");
            }
        }
        if (transfer && !transfer->incoming) {
            CHECK(transfer->retry(Clock::now(), [&](string packet) { return channel.send(packet); }));
            if (transfer->done()) {
                if (motion)
                    CHECK(repaired && ack == last_picture && (!switching || (lost && recovered)));
                std::cout << "PASS: WebCrypto, CNG, direct H.264, input and two-way file retry; direct="
                          << direct << " interrupted=" << lost << " recovered=" << recovered << std::endl;
                // Allow the browser to save the completed file before ending the call.
                a.wait("ended");
                return;
            }
        }
        std::this_thread::sleep_for(15ms);
    }
    std::cerr << "verified " << verified << " ack " << ack << " direct " << direct << " input " << input
              << "\\n";
    throw Failure("native host timeout");
}

// Full signaling and transport with synthetic adapters. No network interface,
// firewall rule, local application or elevated process is created by this test.
void network_link(const Endpoint& ep, const string& password) {
    CHECK(!ep.tls && ep.host == L"127.0.0.1");
    TestClient a(ep, "admin", password, "Synthetic provider");
    auto guest = setting(L"NESTLINK_GUEST");
    TestClient b(ep, guest, setting(L"NESTLINK_GUEST_PASSWORD"), "Synthetic guest");
    a.wait("welcome");
    b.wait("welcome");
    a.link.tell({{"op", "create"}, {"name", "integration-" + utf8(random_name())}});
    auto host = a.wait("assigned");
    int net = number(host, "network");
    CHECK(net > 0);
    host["op"] = "ready";
    CHECK(a.link.tell(host));
    a.link.tell({{"op", "grant_service"},
                 {"network", net},
                 {"guest", guest},
                 {"protocol", "udp"},
                 {"port", 12000}});
    a.wait("granted");
    string service;
    for (auto& item : a.wait("state").at("networks").get<Json>()) {
        if (number(item, "id") == net)
            service = str(item["services"].front(), "id");
    }
    CHECK(hex_id(service));
    b.link.tell({{"op", "join"}, {"network", net}});
    auto peer = b.wait("assigned");
    peer["op"] = "ready";
    CHECK(b.link.tell(peer));
    auto local = *parse_ip(str(host, "ip")), remote = *parse_ip(str(peer, "ip"));
    auto packet = [&](int port) {
        string bytes(84, '\0');
        bytes[0] = 0x45;
        bytes[3] = 84;
        bytes[8] = 64;
        bytes[9] = 17;
        std::copy(remote.begin(), remote.end(), bytes.begin() + 12);
        std::copy(local.begin(), local.end(), bytes.begin() + 16);
        bytes[20] = 0x50;
        bytes[22] = static_cast<char>(port >> 8);
        bytes[23] = static_cast<char>(port);
        bytes[25] = 64;
        std::fill(bytes.begin() + 28, bytes.end(), 'x');
        return bytes;
    };
    auto expected = packet(12000);
    std::atomic<int> delivered{}, signals{};
    Mesh provider(
        a.identity, a.id, "admin", {}, local, net,
        [&](string bytes) { return a.link.send(std::move(bytes), true); },
        [&](string bytes) {
            if (bytes == expected)
                ++delivered;
        });
    Mesh visitor(
        b.identity, b.id, guest, {}, remote, net,
        [&](string bytes) {
            if (bytes.find(string(30, 'x')) != string::npos)
                return false;
            ++signals;
            return b.link.send(std::move(bytes), true);
        },
        [](string) {});
    auto x = a.wait("pair"), y = b.wait("pair");
    CHECK(a.link.tell(provider.invitation(x)) && b.link.tell(visitor.invitation(y)));
    CHECK(provider.begin(a.wait("pair_start")) && visitor.begin(b.wait("pair_start")));
    CHECK(!visitor.send(packet(12001)) && !visitor.send(expected));
    auto pump = [](TestClient& client, Mesh& mesh) {
        while (auto message = client.poll()) {
            if (message->binary)
                CHECK(mesh.receive(message->data));
            else
                CHECK(str(parse(message->data), "op") != "error");
        }
        mesh.tick();
    };
    auto deadline = Clock::now() + 16s;
    while (Clock::now() < deadline &&
           (!visitor.status(a.id).reachable || !provider.status(b.id).reachable)) {
        pump(a, provider);
        pump(b, visitor);
        std::this_thread::sleep_for(20ms);
    }
    CHECK(!delivered && signals > 0 && visitor.status(a.id).direct && provider.status(b.id).direct);
    int count = signals;
    CHECK(visitor.send(expected));
    deadline = Clock::now() + 4s;
    while (Clock::now() < deadline && delivered < 1)
        std::this_thread::sleep_for(10ms);
    CHECK(delivered == 1 && signals == count);
    a.link.tell({{"op", "revoke_service"}, {"id", service}, {"network", net}});
    provider.remove(str(a.wait("unpair"), "sid"));
    visitor.remove(str(b.wait("unpair"), "sid"));
    CHECK(str(b.wait("left"), "reason") == "revoked" && !visitor.send(expected));
    a.link.tell({{"op", "delete_network"}, {"network", net}});
    a.wait("left");
    std::cout << "PASS: cross-account enrollment, scoped direct IPv4 transfer and live "
                 "revocation\n";
}

void integration(const string& url) {
    auto ep = Endpoint::from(url);
    auto password = setting(L"NESTLINK_TEST_PASSWORD");
    if (!setting(L"NESTLINK_TEST_WAN_STUN").empty())
        CHECK(!ep.tls && ep.host == L"127.0.0.1" && setting(L"NESTLINK_TEST_MAPPING_PORT").empty() &&
              setting(L"NESTLINK_TEST_NAT").empty());
    if (!setting(L"NESTLINK_GUEST").empty()) {
        network_link(ep, password);
        return;
    }
    if (setting(L"NESTLINK_SYNTHETIC_HOST") == "1") {
        synthetic_host(ep, password);
        return;
    }
    TestClient a(ep, "admin", password, "Windows host");
    a.wait("welcome");
    TestClient b(ep, "admin", password, "Windows viewer");
    b.wait("welcome");
    CHECK(a.link.tell({{"op", "allow"}, {"enabled", true}}));
    a.link.tell({{"op", "ping"}});
    a.wait("pong");
    auto first = utf8(random_name()), second = utf8(random_name());
    b.link.tell({{"op", "ask"}, {"id", a.id}, {"nonce", first}});
    auto invite = a.wait("invite");
    auto sid = str(invite, "sid");
    CHECK(hex_id(sid));
    a.link.tell({{"op", "answer"}, {"sid", sid}, {"accept", true}, {"control", true}, {"nonce", second}});
    auto host_start = a.wait("start");
    auto viewer_start = b.wait("start");
    CHECK(str(host_start, "role") == "host" && str(viewer_start, "role") == "viewer");
    auto context = "call/" + sid + "/" + first + "/" + second;
    {
        DirectCall call(a, b, sid, context);
        if (!call.host.direct()) {
            CHECK(no_path(setting(L"NESTLINK_TEST_NAT")));
            b.link.tell({{"op", "end"}, {"sid", sid}});
            a.wait("ended");
            return;
        }
        auto frame = string(240000, 'p');
        CHECK(call.host.send(frame));
        CHECK(call.record(true) == frame);
        CHECK(call.viewer.send("test reply") && call.record(false) == "test reply");
        auto duration = decimal(setting(L"NESTLINK_SOAK_SECONDS"));
        if (duration > 0)
            soak(call, duration);
    }
    b.link.tell({{"op", "end"}, {"sid", sid}});
    a.wait("ended");
    int port_number = decimal(setting(L"NESTLINK_TEST_PORT"));
    if (nl::port(port_number)) {
        Target target{"127.0.0.1", port_number};
        auto protocol = setting(L"NESTLINK_TEST_MAPPING");
        if (protocol.empty())
            protocol = "https";
        else
            CHECK((protocol == "tcp" || protocol == "udp") && !ep.tls && ep.host == L"127.0.0.1");
        if (protocol == "https")
            CHECK(reachable(target));
        a.link.tell({{"op", "publish"},
                     {"protocol", protocol},
                     {"outside", protocol == "udp" ? 30006 : 30005},
                     {"public", true},
                     {"label", "e2e"},
                     {"port", port_number}});
        auto route = a.wait("published");
        route["op"] = "enable";
        a.link.tell(route);
        a.link.tell({{"op", "ping"}});
        a.wait("pong");
        std::cout << "PUBLISHED" << std::endl;
        auto count = std::clamp(decimal(setting(L"NESTLINK_TEST_VISITORS")), 1, 12);
        Tasks jobs;
        WebStandby standby;
        std::vector<std::future<bool>> visitors;
        for (int i = 0; i < count; ++i) {
            auto s = a.wait("stream");
            CHECK(str(s, "id") == str(route, "id"));
            auto pending = standby.take(jobs, ep, protocol);
            visitors.push_back(std::async(
                std::launch::async, [ep, s, target, protocol, pending = std::move(pending)]() mutable {
                    Tunnel tunnel(str(s, "id"));
                    return tunnel.run(ep, str(s, "ticket"), target, protocol, std::move(pending));
                }));
        }
        if (protocol == "udp") {
            string line;
            CHECK(std::getline(std::cin, line) && line == "done");
            a.link.tell({{"op", "pause_route"},
                         {"id", str(route, "id")},
                         {"revision", str(route, "revision")},
                         {"paused", true}});
        }
        for (auto& stream : visitors)
            CHECK(stream.get());
        a.link.tell({{"op", "unpublish"}, {"id", str(route, "id")}});
        a.link.tell({{"op", "ping"}});
        a.wait("pong");
    }
    std::cout << "Windows link passed\n";
}
} // namespace

int main() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    try {
        Com com;
        CHECK(!sample().bgra.empty());
        RECT desktop{-1920, -300, 1920, 1080}, left{-1920, -300, 0, 780}, right{0, 0, 1920, 1080};
        auto start = absolute_point(left, desktop, 0, 0),
             end = absolute_point(right, desktop, 65535, 65535);
        CHECK(start.x == 0 && start.y == 0 && end.x == 65535 && end.y == 65535);
        CHECK(absolute_point(left, desktop, 65535, 65535).x < absolute_point(right, desktop, 0, 0).x);
        auto local = Identity::create(), remote = Identity::create();
        const string me(16, 'a'), peer(16, 'b');
        Cipher out(local, remote.public_key, "call/v1", me, peer);
        Cipher in(remote, local.public_key, "call/v1", peer, me);
        auto one = out.seal("first"), two = out.seal("second");
        auto changed = one;
        changed.back() ^= 1;
        CHECK(!in.open(changed) && !out.open(one));
        CHECK(in.open(two) == "second" && in.open(one) == "first" && !in.open(one));
        CHECK(out.open(in.seal("reply")) == "reply");
        Cipher other(remote, local.public_key, "net/v1", peer, me);
        CHECK(!other.open(out.seal("another session")));
        CHECK(!VideoFrame::parse("invalid"));
        auto ep = Endpoint::from("  My.Home.TEST:444/  ");
        CHECK(ep.host == L"my.home.test" && ep.port == 444 && ep.tls);
        for (auto bad : {"http://example.com", "https://u@host", "example.com/home", "a:0", "host:65536",
                         "host?a=b", "e..a", "javascript:alert(1)"}) {
            bool refused = false;
            try {
                Endpoint::from(bad);
            } catch (const Failure&) {
                refused = true;
            }
            CHECK(refused);
        }
        CHECK(utf8(wide("中文")) == "中文");
        CHECK(!reachable(Target{"127.0.0.1", 0}));
        auto v6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (v6 != INVALID_SOCKET) {
            sockaddr_in6 loopback6{};
            loopback6.sin6_family = AF_INET6;
            loopback6.sin6_addr = in6addr_loopback;
            int n = sizeof(loopback6);
            CHECK(bind(v6, reinterpret_cast<sockaddr*>(&loopback6), n) == 0);
            CHECK(getsockname(v6, reinterpret_cast<sockaddr*>(&loopback6), &n) == 0);
            CHECK(listen(v6, 4) == 0);
            auto port = ntohs(loopback6.sin6_port);
            CHECK(reachable({"::1", port}));
            CHECK(reachable({"localhost", port}));
            CHECK(!reachable({"127.0.0.1", port}));
            closesocket(v6);
        }
        CHECK(Target::from("3000")->display() == "localhost:3000");
        CHECK(!Target::from("23062", "http"));
        CHECK(Target::from("23062")->display() == "localhost:23062");
        CHECK(!Target::from("23062")->tls && !Target::from("http://localhost:23062")->tls);
        CHECK(Target::from(" HTTPS://LOCALHOST:8443/ ")->display() == "https://localhost:8443");
        CHECK(Target::from("http://192.168.1.1/")->port == 80);
        CHECK(Target::from("https://[::1]")->display() == "https://[::1]:443");
        for (auto mode : {"tcp", "udp"}) {
            CHECK(!Target::from("http://localhost", mode));
            CHECK(!Target::from("https://localhost:8443", mode));
            CHECK(!Target::from("127.0.0.1:8443", mode)->tls);
        }
        for (auto valid :
             {"10.10.1.13:80", "172.16.0.1:1", "172.31.0.1:65535", "192.168.1.25:3000", "127.0.0.1:4000"}) {
            auto target = Target::from(valid);
            CHECK(target && target->display() == valid);
        }
        for (auto invalid : {"",
                             ":80",
                             "0",
                             "65536",
                             "example.test:80",
                             "127.1:80",
                             "0.0.0.0:80",
                             "127.0.0.2:80",
                             "1.1.1.1:80",
                             "172.32.0.1:80",
                             "172.15.0.1:80",
                             "192.169.0.1:80",
                             "169.254.169.254:80",
                             "192.168.01.1:80",
                             "192.168.1.1:80/",
                             "http://192.168.1.1:80/a",
                             "http://user@localhost",
                             "http://127.0.0.1?x",
                             "[::2]:80",
                             "::1:80"})
            CHECK(!Target::from(invalid));
        auto url = setting(L"NESTLINK_TEST_URL");
        auto fixture = setting(L"NESTLINK_TLS_FIXTURE");
        if (!fixture.empty())
            tls_fixture(url, fixture == "trusted");
        else if (!url.empty())
            integration(url);
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    WSACleanup();
    return 0;
}

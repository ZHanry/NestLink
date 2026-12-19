#include "tunnel.hpp"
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

    TestClient(Endpoint ep, string user, string password, string name)
        : ep(ep) {
        auto auth = login(ep, user, password, name);
        id = str(auth, "id");
        worker = std::thread([this, auth] {
            try {
                link.connect(this->ep, str(auth, "token"), [this](Message m) {
                    std::lock_guard guard(lock);
                    items.push_back(std::move(m));
                    received.notify_all();
                });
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

string sample() {
    Picture image{1280, 720, {}};
    image.bgra.resize(1280 * 720 * 4);
    for (unsigned y = 0; y < image.height; ++y)
        for (unsigned x = 0; x < image.width; ++x) {
            auto i = (y * image.width + x) * 4;
            image.bgra[i] = static_cast<BYTE>((x + y) / 8);
            image.bgra[i + 1] = static_cast<BYTE>((x / 20 + y / 20) % 2 ? 80 : 160);
            image.bgra[i + 2] = static_cast<BYTE>(y / 4);
        }
    auto data = encode_jpeg(image, 0.8f);
    auto copy = decode_jpeg(data);
    CHECK(copy.width == image.width && copy.height == image.height &&
          copy.bgra.size() == image.bgra.size());
    return data;
}

void soak(TestClient& host, TestClient& viewer, const string& sid, int seconds) {
    auto jpeg = sample();
    auto frame = "F" + sid + jpeg;
    auto start = Clock::now();
    int i = 0;
    std::vector<int> latency;
    while (Clock::now() - start < std::chrono::seconds(seconds)) {
        auto t = Clock::now();
        CHECK(host.link.send(frame, true));
        for (;;) {
            auto m = viewer.next();
            if (!m.binary)
                continue;
            CHECK(m.data == frame);
            auto image = decode_jpeg(string_view(m.data).substr(1 + sid_size));
            CHECK(image.width == 1280);
            break;
        }
        CHECK(viewer.link.tell({{"op", "seen"}, {"sid", sid}}));
        host.wait("seen");
        if (i % 10 == 0) {
            CHECK(viewer.link.tell(
                {{"op", "input"}, {"sid", sid}, {"kind", "move"}, {"x", i % 65536}, {"y", 4567}}));
            CHECK(number(host.wait("input"), "x") == i % 65536);
        }
        latency.push_back(static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count()));
        if (++i % 300 == 0)
            std::cout << "frames " << i << ", last " << latency.back() << " ms" << std::endl;
        std::this_thread::sleep_until(t + 200ms);
    }
    std::sort(latency.begin(), latency.end());
    std::cout << "PASS " << seconds << " s, " << i << " synthetic frames, " << jpeg.size()
              << " bytes, p50/p95/max (ms) " << latency[latency.size() / 2] << "/"
              << latency[latency.size() * 95 / 100] << "/" << latency.back() << std::endl;
}

void tls_fixture(const string& url, bool trusted) {
    auto ep = Endpoint::from(url);
    CHECK(ep.tls && ep.host == L"localhost");
    auto password = setting(L"NESTLINK_TEST_PASSWORD");
    if (!trusted) {
        bool rejected = false;
        try {
            login(ep, "test", password, "native");
        } catch (const Failure& e) {
            rejected = string_view(e.what()) == "certificate";
        }
        CHECK(rejected);
        return;
    }
    auto result = login(ep, "test", password, "native");
    Wire wire(ep, false);
    wire.send(Json{{"op", "auth"}, {"version", version}, {"token", str(result, "token")}}.dump());
    CHECK(str(parse(wire.receive().data), "op") == "welcome");
    string data(5 * chunk + 17, 'x');
    wire.send(data, true);
    auto response = wire.receive();
    CHECK(response.binary && response.data == data);
    wire.close();
    bool redirect_blocked = false;
    try {
        login(ep, "test", password, "redirect");
    } catch (const Failure& e) {
        redirect_blocked = string_view(e.what()) == "server";
    }
    CHECK(redirect_blocked);
}

void integration(const string& url) {
    auto ep = Endpoint::from(url);
    auto password = setting(L"NESTLINK_TEST_PASSWORD");
    TestClient a(ep, "admin", password, "Windows host");
    a.wait("welcome");
    TestClient b(ep, "admin", password, "Windows viewer");
    b.wait("welcome");
    CHECK(a.link.tell({{"op", "allow"}, {"enabled", true}}));
    a.link.tell({{"op", "ping"}});
    a.wait("pong");
    b.link.tell({{"op", "ask"}, {"id", a.id}});
    auto invite = a.wait("invite");
    auto sid = str(invite, "sid");
    CHECK(hex_id(sid));
    a.link.tell({{"op", "answer"}, {"sid", sid}, {"accept", true}});
    CHECK(str(a.wait("start"), "role") == "host");
    CHECK(str(b.wait("start"), "role") == "viewer");
    auto frame = "F" + sid + string(240000, '\x70');
    CHECK(a.link.send(frame, true));
    for (;;) {
        auto m = b.next();
        if (m.binary) {
            CHECK(m.data == frame);
            break;
        }
    }
    b.link.tell({{"op", "seen"}, {"sid", sid}});
    a.wait("seen");
    auto duration = decimal(setting(L"NESTLINK_SOAK_SECONDS"));
    if (duration > 0)
        soak(a, b, sid, duration);
    b.link.tell({{"op", "end"}, {"sid", sid}});
    a.wait("ended");
    int port_number = decimal(setting(L"NESTLINK_TEST_PORT"));
    if (nl::port(port_number)) {
        Target target{"127.0.0.1", port_number};
        CHECK(reachable(target));
        a.link.tell({{"op", "publish"}, {"label", "e2e"}, {"port", port_number}});
        auto route = a.wait("published");
        route["op"] = "enable";
        a.link.tell(route);
        a.link.tell({{"op", "ping"}});
        a.wait("pong");
        std::cout << "PUBLISHED" << std::endl;
        auto count = std::clamp(decimal(setting(L"NESTLINK_TEST_VISITORS")), 1, 12);
        std::vector<std::future<bool>> visitors;
        for (int i = 0; i < count; ++i) {
            auto s = a.wait("stream");
            CHECK(str(s, "id") == str(route, "id"));
            visitors.push_back(std::async(std::launch::async, [ep, s, target] {
                Tunnel tunnel(str(s, "id"));
                return tunnel.run(ep, str(s, "ticket"), target);
            }));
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
        CHECK(!sample().empty());
        bool rejected = false;
        try {
            decode_jpeg("invalid");
        } catch (const Failure&) {
            rejected = true;
        }
        CHECK(rejected);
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
        CHECK(Target::from("3000")->display() == "127.0.0.1:3000");
        for (auto valid :
             {"10.10.1.13:80", "172.16.0.1:1", "172.31.0.1:65535", "192.168.1.25:3000", "127.0.0.1:4000"}) {
            auto target = Target::from(valid);
            CHECK(target && target->display() == valid);
        }
        for (auto invalid :
             {"", ":80", "0", "65536", "example.test:80", "127.1:80", "0.0.0.0:80", "127.0.0.2:80",
              "1.1.1.1:80", "172.32.0.1:80", "172.15.0.1:80", "192.169.0.1:80", "169.254.169.254:80",
              "192.168.01.1:80", "192.168.1.1:80/", "http://192.168.1.1:80", "::1:80"})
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

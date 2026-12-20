#include "connection.hpp"

namespace nl::win {
namespace {
struct Internet {
    HINTERNET value{};
    Internet() = default;
    Internet(const Internet&) = delete;
    Internet& operator=(const Internet&) = delete;

    ~Internet() { reset(); }

    void reset() {
        if (value)
            WinHttpCloseHandle(std::exchange(value, nullptr));
    }
};

void http_check(bool success) {
    if (success)
        return;
    switch (GetLastError()) {
        case ERROR_WINHTTP_NAME_NOT_RESOLVED:
            throw Failure("dns");
        case ERROR_WINHTTP_SECURE_FAILURE:
            throw Failure("certificate");
        case ERROR_WINHTTP_TIMEOUT:
            throw Failure("timeout");
        default:
            throw Failure("connect");
    }
}

struct Request {
    Internet session, connection, request;

    Request(const Endpoint& ep, LPCWSTR method, LPCWSTR path) {
        session.value =
            WinHttpOpen(wide("NestLink/" NESTLINK_VERSION).c_str(),
                        ep.tls ? WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY : WINHTTP_ACCESS_TYPE_NO_PROXY,
                        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        http_check(session.value != nullptr);
        http_check(WinHttpSetTimeouts(session.value, 5000, 8000, 12000, 15000) != FALSE);
        DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        http_check(WinHttpSetOption(session.value, WINHTTP_OPTION_REDIRECT_POLICY, &policy,
                                    sizeof(policy)) != FALSE);
        connection.value = WinHttpConnect(session.value, ep.host.c_str(), ep.port, 0);
        http_check(connection.value != nullptr);
        request.value = WinHttpOpenRequest(connection.value, method, path, nullptr, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, ep.tls ? WINHTTP_FLAG_SECURE : 0);
        http_check(request.value != nullptr);
        DWORD disable = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        http_check(WinHttpSetOption(request.value, WINHTTP_OPTION_DISABLE_FEATURE, &disable,
                                    sizeof(disable)) != FALSE);
    }

    DWORD send(string_view data = {}) {
        auto req = request.value;
        auto size = static_cast<DWORD>(data.size());
        http_check(WinHttpSendRequest(
                       req, size ? L"Content-Type: application/json\r\n" : WINHTTP_NO_ADDITIONAL_HEADERS,
                       size ? static_cast<DWORD>(-1) : 0, size ? const_cast<char*>(data.data()) : nullptr,
                       size, size, 0) != FALSE);
        http_check(WinHttpReceiveResponse(req, nullptr) != FALSE);
        DWORD status{}, length = sizeof(status);
        http_check(WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                       WINHTTP_HEADER_NAME_BY_INDEX, &status, &length,
                                       WINHTTP_NO_HEADER_INDEX) != FALSE);
        return status;
    }
};
} // namespace

int check_site(const string& url, const string& access) {
    auto ep = Endpoint::from(url);
    check(ep.tls, "https");
    auto probe = [&](LPCWSTR verb) {
        Request request(ep, verb, L"/");
        if (!access.empty()) {
            check(hex_id(access, 32), "protection");
            auto header = L"X-NestLink-Access: " + wide(access) + L"\r\n";
            http_check(
                WinHttpAddRequestHeaders(request.request.value, header.c_str(), static_cast<DWORD>(-1),
                                         WINHTTP_ADDREQ_FLAG_REPLACE | WINHTTP_ADDREQ_FLAG_ADD) != FALSE);
        }
        // Read response headers only. Redirects stay disabled, including on fallback.
        return static_cast<int>(request.send());
    };
    auto status = probe(L"HEAD");
    return status == 405 || status == 501 ? probe(L"GET") : status;
}

Json login(const Endpoint& ep, const Profile& device, const string& password, const string& name) {
    check(device.address == ep.url && hex_id(device.device_key, 64) &&
              hex_id(device.identity.public_key, 130),
          "identity");
    check(username(device.user) && !password.empty() && password.size() <= 256 && display_name(name),
          "credentials");
    Request request(ep, L"POST", L"/api/login");
    auto body = Json{{"user", device.user},
                     {"password", password},
                     {"name", name},
                     {"version", version},
                     {"web", false},
                     {"deviceKey", device.device_key},
                     {"publicKey", device.identity.public_key}}
                    .dump();
    DWORD status = request.send(body);
    SecureZeroMemory(body.data(), body.size());
    string data;
    for (;;) {
        char buffer[4096];
        DWORD count{};
        http_check(WinHttpReadData(request.request.value, buffer, sizeof(buffer), &count) != FALSE);
        if (!count)
            break;
        check(data.size() + count <= max_text, "server");
        data.append(buffer, count);
    }
    Json j = parse(data);
    if (status == 401)
        throw Failure("credentials");
    if (status == 429)
        throw Failure("limit");
    if (status != 200) {
        auto error = str(j, "error");
        if (error == "version" || error == "device_limit" || error == "identity")
            throw Failure(error);
        throw Failure("server");
    }
    check(hex_id(str(j, "token"), 64) && hex_id(str(j, "id")) && str(j, "version") == version, "server");
    return j;
}

struct Wire::Impl {
    Request upgrade;
    Internet socket;
    std::atomic<bool> closing{};

    Impl(const Endpoint& ep, bool stream)
        : upgrade(ep, L"GET", stream ? L"/v1/stream" : L"/v1/link") {
        auto req = upgrade.request.value;
        http_check(WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0) != FALSE);
        check(upgrade.send() == 101, "websocket");
        socket.value = WinHttpWebSocketCompleteUpgrade(req, 0);
        http_check(socket.value != nullptr);
        upgrade.request.reset();
        DWORD timeout = 1200;
        WinHttpSetOption(socket.value, WINHTTP_OPTION_WEB_SOCKET_CLOSE_TIMEOUT, &timeout, sizeof(timeout));
    }
};

Wire::Wire(const Endpoint& ep, bool stream)
    : impl(std::make_unique<Impl>(ep, stream)) {}

Wire::~Wire() {
    close();
}

void Wire::close() noexcept {
    if (!impl->closing.exchange(true))
        WinHttpWebSocketClose(impl->socket.value, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
}

void Wire::send(string_view data, bool binary) {
    auto type = binary ? WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE
                       : WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE;
    check(!impl->closing && WinHttpWebSocketSend(impl->socket.value, type, const_cast<char*>(data.data()),
                                                 static_cast<DWORD>(data.size())) == NO_ERROR,
          "disconnect");
}

Message Wire::receive(size_t limit) {
    Message msg;
    std::array<char, chunk> block;
    for (;;) {
        DWORD size{};
        WINHTTP_WEB_SOCKET_BUFFER_TYPE type{};
        auto code = WinHttpWebSocketReceive(impl->socket.value, block.data(),
                                            static_cast<DWORD>(block.size()), &size, &type);
        check(code == NO_ERROR && type != WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE, "disconnect");
        msg.binary = type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE ||
                     type == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE;
        check(msg.data.size() + size <= (msg.binary ? limit : std::min(limit, max_snapshot)), "server");
        msg.data.append(block.data(), size);
        if (type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE ||
            type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE)
            return msg;
    }
}

bool Link::send(string data, bool binary) {
    std::lock_guard lock(mutex);
    if (stopped || !ready)
        return false;
    if (binary && data.starts_with('P') &&
        (bytes + data.size() > packet_queue_bytes || queue.size() >= packet_queue_count))
        return false;
    if (bytes + data.size() > link_queue_bytes || queue.size() >= link_queue_count) {
        stopped = true;
        changed.notify_all();
        return false;
    }
    bytes += data.size();
    queue.push_back({std::move(data), binary});
    changed.notify_one();
    return true;
}

void Link::stop(bool sign_out) {
    std::lock_guard lock(mutex);
    stopped = true;
    logout = logout || sign_out;
    changed.notify_all();
}

void Link::writer(Wire& wire) {
    constexpr auto heartbeat = 7s;
    auto ping = Clock::now() + heartbeat;
    try {
        {
            std::unique_lock lock(mutex);
            if (!changed.wait_for(lock, 12s, [&] { return ready || stopped; }))
                stopped = true;
        }
        for (;;) {
            std::unique_lock lock(mutex);
            changed.wait_until(lock, std::min(ping, last + 3 * heartbeat),
                               [&] { return stopped || !queue.empty(); });
            if (stopped || Clock::now() - last >= 3 * heartbeat) {
                auto sign_out = logout;
                lock.unlock();
                if (sign_out)
                    wire.send(R"({"op":"logout"})");
                break;
            }
            if (Clock::now() >= ping) {
                ping = Clock::now() + heartbeat;
                lock.unlock();
                wire.send(R"({"op":"ping"})");
                continue;
            }
            if (queue.empty())
                continue;
            auto msg = std::move(queue.front());
            queue.pop_front();
            bytes -= msg.data.size();
            lock.unlock();
            wire.send(msg.data, msg.binary);
        }
    } catch (const Failure&) {
    }
    wire.close();
}

void Link::connect(const Endpoint& ep, const string& token, const std::function<void(Message)>& consume,
                   const string& public_key) {
    Wire wire(ep, false);
    wire.send(
        Json{{"op", "auth"}, {"version", version}, {"token", token}, {"publicKey", public_key}}.dump());
    // Start the watchdog before receiving the welcome message. A lost route
    // after the HTTP upgrade must not hold the client in "connecting".
    std::jthread sender([&] { writer(wire); });
    try {
        auto hello = wire.receive(max_text);
        auto json = parse(hello.data);
        if (str(json, "op") == "error")
            throw Failure(str(json, "code"));
        check(!hello.binary && str(json, "op") == "welcome" && str(json, "version") == version, "version");
        {
            std::lock_guard lock(mutex);
            if (stopped)
                return;
            ready = true;
            last = Clock::now();
            changed.notify_all();
        }
        consume(std::move(hello));
        for (;;) {
            auto msg = wire.receive();
            {
                std::lock_guard lock(mutex);
                last = Clock::now();
                if (stopped)
                    break;
            }
            consume(std::move(msg));
        }
    } catch (...) {
        stop();
        throw;
    }
    stop();
}
} // namespace nl::win

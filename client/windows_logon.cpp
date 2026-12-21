
#include "windows_logon.hpp"
#include <wtsapi32.h>
#include <iphlpapi.h>

namespace nl::win {
namespace {
struct SocketOwner {
    SOCKET value = INVALID_SOCKET;

    ~SocketOwner() {
        if (value != INVALID_SOCKET)
            closesocket(value);
    }
};

SOCKET local_socket() {
    return WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                      WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}

sockaddr_in loopback(unsigned short port_number) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port_number);
    return addr;
}

// Do not accept an unrelated program racing mstsc on the ephemeral loopback port.
bool belongs_to(DWORD pid, const sockaddr_in& client, const sockaddr_in& server) {
    DWORD size{};
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) !=
            ERROR_INSUFFICIENT_BUFFER ||
        !size || size > 32 * 1024 * 1024)
        return false;
    std::vector<BYTE> buffer(size);
    auto table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buffer.data());
    if (GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
        return false;
    for (DWORD n = 0; n < table->dwNumEntries; ++n) {
        auto& r = table->table[n];
        if (r.dwOwningPid == pid && r.dwLocalAddr == client.sin_addr.s_addr &&
            r.dwLocalPort == client.sin_port && r.dwRemoteAddr == server.sin_addr.s_addr &&
            r.dwRemotePort == server.sin_port)
            return true;
    }
    return false;
}

// The loopback listener must belong to the Windows Remote Desktop service.
bool terminal_service(SOCKET socket, const sockaddr_in& server) {
    auto manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        return false;
    auto service = OpenServiceW(manager, L"TermService", SERVICE_QUERY_STATUS);
    CloseServiceHandle(manager);
    if (!service)
        return false;
    SERVICE_STATUS_PROCESS info{};
    DWORD size{};
    bool running = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&info),
                                        sizeof(info), &size) &&
                   info.dwCurrentState == SERVICE_RUNNING && info.dwProcessId;
    CloseServiceHandle(service);
    sockaddr_in address{};
    int len = sizeof(address);
    return running && !getsockname(socket, reinterpret_cast<sockaddr*>(&address), &len) &&
           belongs_to(info.dwProcessId, server, address);
}

constexpr size_t window = 16 * chunk;
} // namespace

bool workstation_locked() {
    LPWSTR data{};
    DWORD size{};
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx,
                                     &data, &size))
        return false;
    auto info = reinterpret_cast<WTSINFOEXW*>(data);
    bool locked = info && size >= sizeof(WTSINFOEXW) && info->Level == 1 &&
                  info->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_LOCK;
    WTSFreeMemory(data);
    return locked;
}

SOCKET WindowsLogon::open_viewer() {
    SocketOwner listener{local_socket()};
    auto s = listener.value;
    auto address = loopback(0);
    int size = sizeof(address), on = 1;
    check(s != INVALID_SOCKET &&
              setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<char*>(&on), sizeof(on)) ==
                  0 &&
              bind(s, reinterpret_cast<const sockaddr*>(&address), size) == 0 && listen(s, 2) == 0 &&
              getsockname(s, reinterpret_cast<sockaddr*>(&address), &size) == 0,
          "rdp");
    wchar_t system[MAX_PATH + 1]{};
    auto length = GetSystemDirectoryW(system, MAX_PATH);
    check(length && length < MAX_PATH && !stopped, "rdp");
    auto path = wstring(system) + LR"(\mstsc.exe)";
    auto cmd =
        L"\"" + path + L"\" /public /prompt /v:127.0.0.1:" + std::to_wstring(ntohs(address.sin_port));
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION process{};
    check(CreateProcessW(path.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, system, &startup,
                         &process) != FALSE,
          "rdp");
    Handle client(process.hProcess), thread(process.hThread);
    auto deadline = Clock::now() + 120s;
    while (!stopped && Clock::now() < deadline && WaitForSingleObject(client.value, 0) == WAIT_TIMEOUT) {
        fd_set read{};
        FD_SET(s, &read);
        timeval delay{0, 200000};
        if (select(0, &read, nullptr, nullptr, &delay) <= 0)
            continue;
        sockaddr_in peer{};
        int len = sizeof(peer);
        SocketOwner candidate{accept(s, reinterpret_cast<sockaddr*>(&peer), &len)};
        if (candidate.value != INVALID_SOCKET && belongs_to(process.dwProcessId, peer, address))
            return std::exchange(candidate.value, INVALID_SOCKET);
    }
    return INVALID_SOCKET;
}

void WindowsLogon::receive(string_view record) {
    // One acknowledgement per record. No unbounded buffering while the OS login UI is waiting.
    if (stopped || record.size() < 18 || record.substr(1, 16) != id)
        return;
    std::lock_guard lock(mutex);
    auto payload = record.substr(18);
    if (record[17] == 'a') {
        auto count = decimal(payload);
        if (count > 0 && static_cast<size_t>(count) <= outstanding)
            outstanding -= count;
        else
            stopped = true;
    } else if (record[17] == 'd' && !payload.empty() && payload.size() <= chunk &&
               pending_bytes + payload.size() <= window && pending.size() < 256) {
        pending.emplace_back(payload);
        pending_bytes += payload.size();
    } else
        stopped = true;
    if (stopped && connected != INVALID_SOCKET)
        shutdown(connected, SD_BOTH);
    changed.notify_all();
}

void WindowsLogon::stop() {
    std::lock_guard lock(mutex);
    stopped = true;
    if (connected != INVALID_SOCKET)
        shutdown(connected, SD_BOTH);
    changed.notify_all();
}

void WindowsLogon::pump(SOCKET socket) {
    auto prefix = "D" + id;
    std::jthread output([&] {
        std::array<char, chunk> buffer;
        while (!stopped) {
            {
                std::unique_lock lock(mutex);
                changed.wait(lock, [&] { return stopped || outstanding + chunk <= window; });
                if (stopped)
                    break;
            }
            // shutdown(SD_BOTH) need not cancel a receive already posted to Winsock.
            // Use bounded readiness checks so local stop also releases an idle NLA session.
            fd_set readable{};
            FD_SET(socket, &readable);
            timeval limit{0, 250000};
            auto ready = select(0, &readable, nullptr, nullptr, &limit);
            if (ready == 0)
                continue;
            if (stopped || ready < 0)
                break;
            auto n = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
            if (n <= 0)
                break;
            {
                std::lock_guard lock(mutex);
                outstanding += n;
            }
            if (!channel->send(prefix + "d" + string(buffer.data(), n), true))
                break;
        }
        stop();
    });
    while (!stopped) {
        string data;
        {
            std::unique_lock lock(mutex);
            changed.wait(lock, [&] { return stopped || !pending.empty(); });
            if (stopped)
                break;
            data = std::move(pending.front());
            pending.pop_front();
            pending_bytes -= data.size();
        }
        size_t offset = 0;
        while (offset < data.size()) {
            auto sent = send(socket, data.data() + offset, static_cast<int>(data.size() - offset), 0);
            if (sent <= 0) {
                stop();
                return;
            }
            offset += sent;
        }
        if (!channel->send(prefix + "a" + std::to_string(offset), true))
            break;
    }
    stop();
}

bool WindowsLogon::run(bool controller) {
    bool opened = false;
    try {
        SocketOwner socket{controller ? open_viewer() : local_socket()};
        check(socket.value != INVALID_SOCKET, "rdp");
        if (!controller) {
            auto local = loopback(3389);
            check(rdp_enabled() && workstation_locked() && !stopped &&
                      connect(socket.value, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) ==
                          0 &&
                      terminal_service(socket.value, local),
                  "rdp");
        }
        {
            std::lock_guard lock(mutex);
            if (stopped)
                return false;
            connected = socket.value;
        }
        int on = 1, timeout = 15000;
        setsockopt(socket.value, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char*>(&on), sizeof(on));
        setsockopt(socket.value, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char*>(&timeout),
                   sizeof(timeout));
        if (!controller) {
            Json ready = {{"kind", "windows"}, {"action", "ready"}, {"id", id}};
            if (browser) {
                auto fingerprint = rdp_certificate();
                wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]{};
                DWORD size = std::size(name);
                check(hex_id(fingerprint, 64) && GetComputerNameW(name, &size), "rdp");
                ready["certificate"] = fingerprint;
                ready["computer"] = utf8(name);
            }
            check(!stopped && workstation_locked() && channel->tell(ready, true), "rdp");
        }
        opened = true;
        pump(socket.value);
        std::lock_guard lock(mutex);
        connected = INVALID_SOCKET;
    } catch (const std::exception&) {
        std::lock_guard lock(mutex);
        connected = INVALID_SOCKET;
    }
    return opened;
}
} // namespace nl::win

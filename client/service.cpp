#include "console.hpp"
#include <wtsapi32.h>
#include <aclapi.h>

namespace nl::win {
namespace {
struct Service {
    SC_HANDLE h{};

    ~Service() {
        if (h)
            CloseServiceHandle(h);
    }

    SERVICE_STATUS_PROCESS status() const {
        SERVICE_STATUS_PROCESS info{};
        DWORD size{};
        check(h && QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&info),
                                        sizeof(info), &size),
              "service");
        return info;
    }

    void wait_for(DWORD state) const {
        for (unsigned i = 0; i < 150; ++i) {
            if (status().dwCurrentState == state)
                return;
            Sleep(100);
        }
        throw Failure("service");
    }
};

void configure(SC_HANDLE service) {
    wchar_t privileges[] =
        SE_CHANGE_NOTIFY_NAME L"\0" SE_ASSIGNPRIMARYTOKEN_NAME L"\0" SE_INCREASE_QUOTA_NAME L"\0" SE_TCB_NAME L"\0";
    SERVICE_REQUIRED_PRIVILEGES_INFOW required{privileges};
    SC_ACTION actions[] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 30000}, {SC_ACTION_NONE, 0}};
    SERVICE_FAILURE_ACTIONSW recovery{86400, nullptr, nullptr, 3, actions};
    wchar_t description[] = L"在本机登录 NestLink 并允许远程控制后，为同一账号提供当前控制台的锁屏连接。";
    SERVICE_DESCRIPTIONW detail{description};
    check(ChangeServiceConfig2W(service, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &required) &&
              ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &recovery) &&
              ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, &detail),
          "service");
}

Handle token_for(HANDLE process, DWORD access = TOKEN_QUERY) {
    HANDLE token{};
    check(OpenProcessToken(process, access, &token) != FALSE, "service");
    return Handle(token);
}

struct User {
    alignas(TOKEN_USER) BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    PSID sid{};

    explicit User(HANDLE token) {
        DWORD size{};
        check(GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &size) != FALSE, "service");
        sid = reinterpret_cast<const TOKEN_USER*>(buffer)->User.Sid;
    }
};

// Compare the installed client's own user SID with the pre-existing interactive
// user. Only read the WTS token, never pass it to a child, pipe or network.
LUID signed_in_user(DWORD session, HANDLE client) {
    HANDLE raw{};
    check(WTSQueryUserToken(session, &raw) != FALSE, "service");
    Handle current(raw);
    auto origin = token_for(client);
    User interactive(current.value), app(origin.value);
    TOKEN_STATISTICS info{};
    DWORD size{};
    check(EqualSid(interactive.sid, app.sid) &&
              GetTokenInformation(current.value, TokenStatistics, &info, sizeof(info), &size),
          "service");
    return info.AuthenticationId;
}

Handle stop, changed;
std::atomic<DWORD> attached{MAXDWORD};
std::atomic<bool> revoked{}, unlocked{};
SERVICE_STATUS_HANDLE registration{};

void report(DWORD state, DWORD error = NO_ERROR) {
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwWin32ExitCode = error;
    if (state == SERVICE_RUNNING)
        status.dwControlsAccepted =
            SERVICE_ACCEPT_SESSIONCHANGE | SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    if (state == SERVICE_STOP_PENDING || state == SERVICE_START_PENDING)
        status.dwWaitHint = 5000;
    SetServiceStatus(registration, &status);
}

DWORD WINAPI handle_event(DWORD control, DWORD event, LPVOID data, LPVOID) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        report(SERVICE_STOP_PENDING);
        SetEvent(stop.value);
    } else if (control == SERVICE_CONTROL_SESSIONCHANGE && data) {
        auto session = static_cast<WTSSESSION_NOTIFICATION*>(data)->dwSessionId;
        if (session == attached) {
            if (event == WTS_SESSION_UNLOCK)
                unlocked = true;
            if (event == WTS_SESSION_LOGOFF || event == WTS_CONSOLE_DISCONNECT ||
                event == WTS_REMOTE_CONNECT || event == WTS_REMOTE_DISCONNECT || event == WTS_SESSION_LOGON)
                revoked = true;
            SetEvent(changed.value);
        }
    } else if (control != SERVICE_CONTROL_INTERROGATE)
        return ERROR_CALL_NOT_IMPLEMENTED;
    return NO_ERROR;
}

// Only our fixed, installed executable can run here. Drop service privileges
// before any screen or input work. A job owns one worker, with no descendants.
Handle start_console(DWORD session, DWORD client, const string& nonce, DWORD& pid) {
    check(hex_id(nonce, 32) && station(session) == Station::locked && !revoked, "service");
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    check(job && SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits,
                                         sizeof(limits)),
          "service");
    auto own = token_for(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY |
                                                  TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID);
    HANDLE raw{};
    check(CreateRestrictedToken(own.value, DISABLE_MAX_PRIVILEGE, 0, nullptr, 0, nullptr, 0, nullptr,
                                &raw) != FALSE,
          "service");
    Handle worker(raw);
    check(SetTokenInformation(worker.value, TokenSessionId, &session, sizeof(session)) != FALSE, "service");
    auto path = executable();
    auto command = L"\"" + path + L"\" --console " + std::to_wstring(client) + L" " + wide(nonce);
    wchar_t desktop[] = L"winsta0\\winlogon";
    STARTUPINFOW start{sizeof(start)};
    start.lpDesktop = desktop;
    PROCESS_INFORMATION info{};
    check(CreateProcessAsUserW(worker.value, path.c_str(), command.data(), nullptr, nullptr, FALSE,
                               CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &start,
                               &info) != FALSE,
          "service");
    Handle process(info.hProcess), thread(info.hThread);
    if (!AssignProcessToJobObject(job.value, process.value)) {
        TerminateProcess(process.value, 1);
        throw Failure("service");
    }
    check(!revoked && station(session) == Station::locked && ResumeThread(thread.value) != MAXDWORD,
          "service");
    pid = info.dwProcessId;
    return job;
}

// A read-only event handle survives a broker crash while its authorized
// client lives. A new logon, a recycled PID, or another executable cannot
// reuse it. The event contains no keys, account settings or Windows secrets.
struct Approval {
    Handle event;

    ~Approval() {
        if (event && revoked)
            SetEvent(event.value);
    }

    void verify(Pipe& pipe, DWORD session, DWORD pid, HANDLE client, LUID logon) {
        FILETIME created{}, exited{}, kernel{}, user{};
        check(GetProcessTimes(client, &created, &exited, &kernel, &user) != FALSE, "service");
        auto prefix = string("Global\\NestLink-Approval-") + std::to_string(session) + "-" +
                      std::to_string(pid) + "-" + std::to_string(created.dwHighDateTime) + "-" +
                      std::to_string(created.dwLowDateTime) + "-" + std::to_string(logon.HighPart) + "-" +
                      std::to_string(logon.LowPart) + "-";
        auto request = pipe.receive(stop.value, 2000);
        if (request == "new") {
            check(station(session) == Station::normal && !revoked, "authorization");
            request = prefix + utf8(random_name());
            PSECURITY_DESCRIPTOR security{};
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                      L"O:SYD:P(A;;GA;;;SY)(A;;0x00100000;;;IU)", SDDL_REVISION_1, &security, nullptr),
                  "service");
            SECURITY_ATTRIBUTES sa{sizeof(sa), security, FALSE};
            auto h = CreateEventW(&sa, TRUE, FALSE, wide(request).c_str());
            auto error = GetLastError();
            LocalFree(security);
            event = Handle(h);
            check(h && error != ERROR_ALREADY_EXISTS, "service");
        } else {
            check(request.starts_with(prefix) && hex_id(string_view(request).substr(prefix.size()), 32),
                  "authorization");
            event = Handle(
                OpenEventW(READ_CONTROL | SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, wide(request).c_str()));
            check(bool(event), "authorization");
            PSID owner{};
            PSECURITY_DESCRIPTOR security{};
            auto result = GetSecurityInfo(event.value, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
                                          nullptr, nullptr, nullptr, &security);
            bool trusted = result == ERROR_SUCCESS && owner && IsWellKnownSid(owner, WinLocalSystemSid);
            LocalFree(security);
            check(trusted && WaitForSingleObject(event.value, 0) == WAIT_TIMEOUT, "authorization");
        }
        check(!revoked && station(session) != Station::offline && pipe.send(request, stop.value),
              "service");
    }
};

void serve(Pipe& control) {
    ULONG pid{}, session{};
    check(GetNamedPipeClientProcessId(control.pipe.value, &pid) &&
              GetNamedPipeClientSessionId(control.pipe.value, &session) && session && pid,
          "service");
    Handle client(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
    DWORD actual{};
    check(client && same_program(pid) && ProcessIdToSessionId(pid, &actual) && actual == session,
          "service");
    revoked = unlocked = false;
    attached = session;
    const auto logon = signed_in_user(session, client.value);
    Approval approval;
    approval.verify(control, session, pid, client.value, logon);
    Handle job;
    for (;;) {
        HANDLE waits[] = {stop.value, client.value, changed.value, control.read()};
        auto ready = WaitForMultipleObjects(4, waits, FALSE, INFINITE);
        if (ready < WAIT_OBJECT_0 + 2 || ready >= WAIT_OBJECT_0 + 4 || revoked)
            return;
        auto state = station(session);
        if (state == Station::offline) {
            revoked = true;
            return;
        }
        if (unlocked.exchange(false) || state != Station::locked)
            job.reset();
        if (ready == WAIT_OBJECT_0 + 2)
            continue;
        auto nonce = control.take();
        auto user = signed_in_user(session, client.value);
        check(user.HighPart == logon.HighPart && user.LowPart == logon.LowPart &&
                  state == Station::locked && hex_id(nonce, 32),
              "service");
        job.reset();
        DWORD child{};
        job = start_console(session, pid, nonce, child);
        check(control.send(std::to_string(child), stop.value), "service");
    }
}

void WINAPI broker(DWORD, LPWSTR*) {
    registration = RegisterServiceCtrlHandlerExW(console_service, handle_event, nullptr);
    if (!registration)
        return;
    report(SERVICE_START_PENDING);
    stop = Handle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    changed = Handle(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    if (!stop || !changed) {
        report(SERVICE_STOPPED, ERROR_NOT_ENOUGH_MEMORY);
        return;
    }
    bool starting = true;
    while (WaitForSingleObject(stop.value, 0) == WAIT_TIMEOUT) {
        try {
            Pipe control;
            control.create(console_pipe, L"D:P(A;;GA;;;SY)(A;;GRGW;;;IU)", 4096);
            // A successful SCM start must mean CreateFile can already connect.
            if (std::exchange(starting, false))
                report(SERVICE_RUNNING);
            if (control.accept(stop.value, INFINITE))
                serve(control);
        } catch (const std::exception&) {
            if (starting) {
                report(SERVICE_STOPPED, ERROR_PIPE_NOT_CONNECTED);
                return;
            }
            WaitForSingleObject(stop.value, 250);
        }
        attached = MAXDWORD;
    }
    report(SERVICE_STOPPED);
}
} // namespace

bool service_process(DWORD pid) {
    Service scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    Service service{OpenServiceW(scm.h, console_service, SERVICE_QUERY_STATUS)};
    auto info = service.status();
    return info.dwCurrentState == SERVICE_RUNNING && info.dwProcessId == pid;
}

int service_main() {
    SERVICE_TABLE_ENTRYW entries[] = {{const_cast<wchar_t*>(console_service), broker}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(entries) ? 0 : 1;
}

int console_main(wstring_view parent, wstring_view nonce) {
    try {
        auto client = decimal(utf8(parent));
        auto self = token_for(GetCurrentProcess());
        BOOL job{};
        check(client > 0 && hex_id(utf8(nonce), 32) &&
                  IsWellKnownSid(User(self.value).sid, WinLocalSystemSid) &&
                  IsProcessInJob(GetCurrentProcess(), nullptr, &job) && job &&
                  local_station() == Station::locked,
              "service");
        Pipe pipe;
        pipe.connect(nonce);
        ULONG pid{}, session{};
        check(GetNamedPipeServerProcessId(pipe.pipe.value, &pid) && pid == static_cast<ULONG>(client) &&
                  GetNamedPipeServerSessionId(pipe.pipe.value, &session) &&
                  session == WTSGetActiveConsoleSessionId() && same_program(pid),
              "service");
        console_frames(pipe);
        return 0;
    } catch (const std::exception&) {
        return 1;
    }
}

int service_setup(wstring_view action) {
    try {
        auto command = L"\"" + executable() + L"\" --service";
        bool install = action == L"--install-service";
        Service scm{OpenSCManagerW(nullptr, nullptr,
                                   SC_MANAGER_CONNECT | (install ? SC_MANAGER_CREATE_SERVICE : 0))};
        check(scm.h != nullptr, "service");
        constexpr DWORD access = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START |
                                 SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE;
        Service service{OpenServiceW(scm.h, console_service, access)};
        bool created = false;
        if (!service.h) {
            check(GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST, "service");
            if (!install)
                return 0;
            service.h = CreateServiceW(scm.h, console_service, L"NestLink Console", access,
                                       SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                       command.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
            check(service.h != nullptr, "service");
            created = true;
        } else {
            alignas(QUERY_SERVICE_CONFIGW) BYTE bytes[8192]{};
            auto config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(bytes);
            DWORD size{};
            check(QueryServiceConfigW(service.h, config, sizeof(bytes), &size) &&
                      config->dwServiceType == SERVICE_WIN32_OWN_PROCESS &&
                      !_wcsicmp(config->lpBinaryPathName, command.c_str()) &&
                      !_wcsicmp(config->lpServiceStartName, L"LocalSystem"),
                  "service");
            auto state = service.status().dwCurrentState;
            if (state != SERVICE_STOPPED) {
                SERVICE_STATUS prior{};
                check(state == SERVICE_STOP_PENDING ||
                          ControlService(service.h, SERVICE_CONTROL_STOP, &prior),
                      "service");
                service.wait_for(SERVICE_STOPPED);
            }
        }
        if (install) {
            try {
                configure(service.h);
                check(StartServiceW(service.h, 0, nullptr) != FALSE, "service");
                service.wait_for(SERVICE_RUNNING);
            } catch (...) {
                if (created)
                    DeleteService(service.h);
                throw;
            }
        } else if (action == L"--remove-service")
            check(DeleteService(service.h) != FALSE, "service");
        return 0;
    } catch (const std::exception&) {
        return 1;
    }
}
} // namespace nl::win

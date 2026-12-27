#pragma once
#include "platform.hpp"
#include <sddl.h>

namespace nl::win {
inline wstring pipe_name(wstring_view nonce) {
    return LR"(\\.\pipe\NestLink-)" + wstring(nonce);
}

inline bool same_program(DWORD pid) {
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process)
        return false;
    wstring path(32768, L'\0');
    DWORD n = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process.value, 0, path.data(), &n))
        return false;
    path.resize(n);
    return _wcsicmp(path.c_str(), executable().c_str()) == 0;
}

class IO {
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};

public:
    OVERLAPPED ov{};

    IO() {
        check(bool(event), "pipe");
        ov.hEvent = event.value;
    }

    void reset() {
        ov = {};
        ov.hEvent = event.value;
        ResetEvent(event.value);
    }

    bool wait(HANDLE pipe, HANDLE stop, DWORD timeout) {
        HANDLE waits[] = {event.value, stop};
        if (WaitForMultipleObjects(stop ? 2 : 1, waits, FALSE, timeout) == WAIT_OBJECT_0)
            return true;
        CancelIoEx(pipe, &ov);
        DWORD ignored{};
        GetOverlappedResult(pipe, &ov, &ignored, TRUE);
        return false;
    }
};

// Fixed-size messages only. Each pipe is local and authenticates the process
// at the other end before accepting any application data.
class Pipe {
    IO input, output;
    std::array<char, mtu> buffer;
    bool pending{};

public:
    Handle pipe;

    void create(wstring_view name, const wchar_t* acl, DWORD capacity = 256 * 1024) {
        PSECURITY_DESCRIPTOR sd{};
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(acl, SDDL_REVISION_1, &sd, nullptr) !=
                  FALSE,
              "pipe");
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        pipe = Handle(CreateNamedPipeW(
            pipe_name(name).c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, capacity,
            capacity, 3000, &sa));
        LocalFree(sd);
        check(bool(pipe), "pipe");
    }

    bool accept(HANDLE stop, DWORD timeout) {
        IO io;
        if (ConnectNamedPipe(pipe.value, &io.ov))
            return true;
        auto error = GetLastError();
        if (error == ERROR_PIPE_CONNECTED)
            return true;
        if (error != ERROR_IO_PENDING || !io.wait(pipe.value, stop, timeout))
            return false;
        DWORD count{};
        return GetOverlappedResult(pipe.value, &io.ov, &count, FALSE) != FALSE;
    }

    void connect(wstring_view name) {
        pipe = Handle(
            CreateFileW(pipe_name(name).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr));
        DWORD mode = PIPE_READMODE_MESSAGE;
        check(pipe && SetNamedPipeHandleState(pipe.value, &mode, nullptr, nullptr), "pipe");
    }

    ~Pipe() {
        if (pending) {
            CancelIoEx(pipe.value, &input.ov);
            DWORD ignored;
            GetOverlappedResult(pipe.value, &input.ov, &ignored, TRUE);
        }
    }

    HANDLE read() {
        if (!pending) {
            input.reset();
            check(ReadFile(pipe.value, buffer.data(), static_cast<DWORD>(buffer.size()), nullptr,
                           &input.ov) ||
                      GetLastError() == ERROR_IO_PENDING,
                  "pipe");
            pending = true;
        }
        return input.ov.hEvent;
    }

    string take() {
        DWORD got{};
        pending = false;
        check(GetOverlappedResult(pipe.value, &input.ov, &got, FALSE) && got, "pipe");
        return string(buffer.data(), got);
    }

    string receive(HANDLE stop, DWORD timeout) {
        read();
        check(input.wait(pipe.value, stop, timeout), "pipe");
        return take();
    }

    void receive_pixels(std::span<unsigned char> dst, HANDLE stop) {
        check(!pending && !dst.empty() && dst.size() <= 1280 * 1280 * 4, "pipe");
        input.reset();
        DWORD n{};
        if (!ReadFile(pipe.value, dst.data(), static_cast<DWORD>(dst.size()), nullptr, &input.ov))
            check(GetLastError() == ERROR_IO_PENDING && input.wait(pipe.value, stop, 3000), "pipe");
        check(GetOverlappedResult(pipe.value, &input.ov, &n, FALSE) && n == dst.size(), "pipe");
    }

    bool send(string_view msg, HANDLE stop = nullptr) {
        // A synchronous WriteFile can complete without passing through IO::wait.
        if (stop && WaitForSingleObject(stop, 0) != WAIT_TIMEOUT)
            return false;
        output.reset();
        DWORD n = 0;
        if (!WriteFile(pipe.value, msg.data(), static_cast<DWORD>(msg.size()), nullptr, &output.ov)) {
            if (GetLastError() != ERROR_IO_PENDING || !output.wait(pipe.value, stop, 3000))
                return false;
        }
        return GetOverlappedResult(pipe.value, &output.ov, &n, FALSE) && n == msg.size();
    }
};

} // namespace nl::win

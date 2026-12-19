#include "network.hpp"
#include <iphlpapi.h>
#include <netioapi.h>
#include <shlobj.h>
#include <sddl.h>

namespace nl::win {
namespace {
wstring pipe_name(wstring_view nonce) {
    return LR"(\\.\pipe\NestLink-)" + wstring(nonce);
}

bool same_program(DWORD pid) {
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
        check(bool(event), "adapter");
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

class Pipe {
    IO input, output;
    std::array<char, mtu> buffer;
    bool pending{};

public:
    Handle pipe;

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
                  "adapter");
            pending = true;
        }
        return input.ov.hEvent;
    }

    string take() {
        DWORD got{};
        pending = false;
        check(GetOverlappedResult(pipe.value, &input.ov, &got, FALSE) && got, "adapter");
        return string(buffer.data(), got);
    }

    bool send(string_view msg, HANDLE stop = nullptr) {
        output.reset();
        DWORD n = 0;
        if (!WriteFile(pipe.value, msg.data(), static_cast<DWORD>(msg.size()), nullptr, &output.ov)) {
            if (GetLastError() != ERROR_IO_PENDING || !output.wait(pipe.value, stop, 3000))
                return false;
        }
        return GetOverlappedResult(pipe.value, &output.ov, &n, FALSE) && n == msg.size();
    }
};

class Wintun {
    HMODULE module{};
    using Token = void*;
    Token(WINAPI* create)(LPCWSTR, LPCWSTR, const GUID*) {};
    void(WINAPI* destroy)(Token){};
    void(WINAPI* luid)(Token, NET_LUID*){};
    Token(WINAPI* start)(Token, DWORD) {};
    void(WINAPI* end)(Token){};
    HANDLE(WINAPI* read_event)(Token) {};
    BYTE*(WINAPI* receive)(Token, DWORD*){};
    void(WINAPI* release)(Token, const BYTE*){};
    BYTE*(WINAPI* allocate)(Token, DWORD){};
    void(WINAPI* inject)(Token, const BYTE*){};
    Token adapter{}, session{};

    template <class T> void load(T& f, const char* name) {
        auto p = GetProcAddress(module, name);
        check(p != nullptr, "driver");
        static_assert(sizeof(p) == sizeof(f));
        memcpy(&f, &p, sizeof(f));
    }

    static bool overlaps(const IP& ip) {
        PMIB_IPFORWARD_TABLE2 table{};
        check(GetIpForwardTable2(AF_INET, &table) == NO_ERROR, "route");
        std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> guard(table, FreeMibTable);
        uint32_t local{};
        memcpy(&local, ip.data(), 4);
        for (ULONG i = 0; i < table->NumEntries; i++) {
            const auto& prefix = table->Table[i].DestinationPrefix;
            if (prefix.PrefixLength < 10)
                continue;
            auto net = prefix.Prefix.Ipv4.sin_addr.S_un.S_addr;
            auto bits = std::min<int>(24, prefix.PrefixLength);
            if ((ntohl(net ^ local) >> (32 - bits)) == 0)
                return true;
        }
        return false;
    }

public:
    ~Wintun() {
        if (session)
            end(session);
        if (adapter)
            destroy(adapter);
        if (module)
            FreeLibrary(module);
    }

    void open(const IP& ip) {
        check(virtual_ip(ip) && !overlaps(ip), "route");
        auto path = executable();
        path = path.substr(0, path.find_last_of(L'\\') + 1) + L"wintun.dll";
        Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, nullptr));
        check(bool(file), "driver");
        auto size = GetFileSize(file.value, nullptr);
        check(size > 0 && size < 2 * 1024 * 1024, "driver");
        std::vector<BYTE> image(size);
        DWORD n{};
        check(ReadFile(file.value, image.data(), size, &n, nullptr) && n == size, "driver");
        BYTE hash[32]{};
        constexpr BYTE expected[] = {0xe5, 0xda, 0x84, 0x47, 0xdc, 0x2c, 0x32, 0x0e, 0xdc, 0x0f, 0xc5,
                                     0x2f, 0xa0, 0x18, 0x85, 0xc1, 0x03, 0xde, 0x8c, 0x11, 0x84, 0x81,
                                     0xf6, 0x83, 0x64, 0x3c, 0xac, 0xc3, 0x22, 0x0d, 0xaf, 0xce};
        check(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, image.data(), size, hash, sizeof(hash)) ==
                      0 &&
                  memcmp(hash, expected, sizeof(hash)) == 0,
              "driver");
        module = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        check(module != nullptr, "driver");
        load(create, "WintunCreateAdapter");
        load(destroy, "WintunCloseAdapter");
        load(luid, "WintunGetAdapterLUID");
        load(start, "WintunStartSession");
        load(end, "WintunEndSession");
        load(read_event, "WintunGetReadWaitEvent");
        load(receive, "WintunReceivePacket");
        load(release, "WintunReleaseReceivePacket");
        load(allocate, "WintunAllocateSendPacket");
        load(inject, "WintunSendPacket");
        adapter = create(L"NestLink", L"NestLink", nullptr);
        check(adapter != nullptr, "adapter");
        NET_LUID id{};
        luid(adapter, &id);
        MIB_IPINTERFACE_ROW row{};
        InitializeIpInterfaceEntry(&row);
        row.InterfaceLuid = id;
        row.Family = AF_INET;
        check(GetIpInterfaceEntry(&row) == NO_ERROR, "route");
        row.SitePrefixLength = 0;
        row.NlMtu = static_cast<ULONG>(mtu);
        row.DadTransmits = 0;
        row.ForwardingEnabled = FALSE;
        row.WeakHostReceive = FALSE;
        row.WeakHostSend = FALSE;
        check(SetIpInterfaceEntry(&row) == NO_ERROR, "route");
        MIB_UNICASTIPADDRESS_ROW addr{};
        InitializeUnicastIpAddressEntry(&addr);
        addr.InterfaceLuid = id;
        addr.Address.Ipv4.sin_family = AF_INET;
        memcpy(&addr.Address.Ipv4.sin_addr, ip.data(), 4);
        addr.OnLinkPrefixLength = 24;
        addr.DadState = IpDadStatePreferred;
        check(CreateUnicastIpAddressEntry(&addr) == NO_ERROR, "route");
        session = start(adapter, 2 * 1024 * 1024);
        check(session != nullptr, "adapter");
    }

    HANDLE event() { return read_event(session); }

    void write(string_view bytes) {
        BYTE* p = allocate(session, static_cast<DWORD>(bytes.size()));
        if (!p) {
            check(GetLastError() == ERROR_BUFFER_OVERFLOW, "adapter");
            return;
        }
        memcpy(p, bytes.data(), bytes.size());
        inject(session, p);
    }

    void drain(Pipe& pipe, const IP& ip) {
        for (unsigned i = 0; i < 64; ++i) {
            DWORD n{};
            auto p = receive(session, &n);
            if (!p) {
                check(GetLastError() == ERROR_NO_MORE_ITEMS, "adapter");
                break;
            }
            auto bytes = string_view(reinterpret_cast<const char*>(p), n);
            bool ok = !packet(bytes, ip, true) || pipe.send(bytes);
            release(session, p);
            check(ok, "adapter");
        }
    }
};
} // namespace

bool installed() {
    PWSTR program_files = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, 0, nullptr, &program_files)))
        return false;
    wstring path = wstring(program_files) + LR"(\NestLink\NestLink.exe)";
    CoTaskMemFree(program_files);
    return _wcsicmp(path.c_str(), executable().c_str()) == 0;
}

bool elevated() {
    HANDLE raw{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw))
        return false;
    Handle token(raw);
    TOKEN_ELEVATION state{};
    DWORD size{};
    return GetTokenInformation(token.value, TokenElevation, &state, sizeof(state), &size) &&
           state.TokenIsElevated;
}

int adapter_main(wstring_view pid, wstring_view nonce, wstring_view address) {
    Pipe pipe;
    try {
        auto parent = decimal(utf8(pid));
        auto ip = parse_ip(utf8(address));
        check(elevated() && parent > 0 && ip.has_value() && hex_id(utf8(nonce), 32), "adapter");
        pipe.pipe = Handle(
            CreateFileW(pipe_name(nonce).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr));
        ULONG owner{};
        check(pipe.pipe && GetNamedPipeServerProcessId(pipe.pipe.value, &owner) &&
                  owner == static_cast<ULONG>(parent) && same_program(owner),
              "adapter");
        DWORD mode = PIPE_READMODE_MESSAGE;
        check(SetNamedPipeHandleState(pipe.pipe.value, &mode, nullptr, nullptr) != 0, "adapter");
        Wintun adapter;
        adapter.open(*ip);
        check(pipe.send("R"), "adapter");
        for (;;) {
            HANDLE waits[] = {pipe.read(), adapter.event()};
            auto result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (result == WAIT_OBJECT_0) {
                auto bytes = pipe.take();
                if (packet(bytes, *ip, false))
                    adapter.write(bytes);
            } else if (result == WAIT_OBJECT_0 + 1)
                adapter.drain(pipe, *ip);
            else
                break;
        }
    } catch (const Failure& e) {
        if (pipe.pipe)
            pipe.send("E" + string(e.what()));
        return 1;
    }
    return 0;
}

void Adapter::bind(std::function<void(string)> session) {
    std::lock_guard lock(mutex);
    active = std::move(session);
    inbound.clear();
    ResetEvent(data.value);
}

void Adapter::stop() {
    SetEvent(stopping.value);
}

void Adapter::feed(string bytes) {
    if (!ready || !packet(bytes, address, false))
        return;
    std::lock_guard lock(mutex);
    if (inbound.size() >= 512 || !active)
        return;
    inbound.push_back(std::move(bytes));
    SetEvent(data.value);
}

void Adapter::run(const Notify& notify) {
    try {
        Com com(COINIT_APARTMENTTHREADED);
        check(stopping && data && virtual_ip(address), "adapter");
        auto nonce = random_name();
        auto path = executable();
        auto arguments = L"--adapter " + std::to_wstring(GetCurrentProcessId()) + L" " + nonce + L" " +
                         wide(format_ip(address));
        Pipe pipe;
        PSECURITY_DESCRIPTOR sd{};
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                  L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) != FALSE,
              "adapter");
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        pipe.pipe = Handle(CreateNamedPipeW(
            pipe_name(nonce).c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
            256 * 1024, 256 * 1024, 3000, &sa));
        LocalFree(sd);
        check(bool(pipe.pipe), "adapter");
        SHELLEXECUTEINFOW launch{sizeof(launch)};
        launch.lpVerb = L"runas";
        launch.lpFile = path.c_str();
        launch.lpParameters = arguments.c_str();
        launch.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        launch.nShow = SW_HIDE;
        check(ShellExecuteExW(&launch) != FALSE, "denied");
        Handle helper(launch.hProcess);
        IO io;
        if (!ConnectNamedPipe(pipe.pipe.value, &io.ov)) {
            auto err = GetLastError();
            if (err == ERROR_IO_PENDING)
                check(io.wait(pipe.pipe.value, stopping.value, 15000), "adapter");
            else
                check(err == ERROR_PIPE_CONNECTED, "adapter");
        }
        ULONG pid{};
        check(GetNamedPipeClientProcessId(pipe.pipe.value, &pid) && pid == GetProcessId(helper.value),
              "adapter");
        for (;;) {
            HANDLE waits[] = {stopping.value, pipe.read(), data.value, helper.value};
            const auto result = WaitForMultipleObjects(4, waits, FALSE, ready ? INFINITE : 30000);
            if (result == WAIT_OBJECT_0)
                break;
            if (result == WAIT_OBJECT_0 + 1) {
                auto bytes = pipe.take();
                if (!ready) {
                    if (bytes.starts_with('E'))
                        throw Failure(bytes.substr(1));
                    check(bytes == "R", "adapter");
                    ready = true;
                    notify({{"op", "adapter_ready"}});
                } else if (packet(bytes, address, true)) {
                    std::function<void(string)> send;
                    {
                        std::lock_guard lock(mutex);
                        send = active;
                    }
                    if (send)
                        send(std::move(bytes));
                }
            } else if (result == WAIT_OBJECT_0 + 2) {
                std::deque<string> packets;
                {
                    std::lock_guard lock(mutex);
                    packets.swap(inbound);
                    ResetEvent(data.value);
                }
                for (auto& bytes : packets)
                    check(pipe.send(bytes, stopping.value), "adapter");
            } else
                throw Failure("adapter");
        }
    } catch (const std::exception& e) {
        if (WaitForSingleObject(stopping.value, 0) != WAIT_OBJECT_0)
            notify({{"op", "adapter_error"}, {"code", e.what()}});
    }
    ready = false;
}
} // namespace nl::win

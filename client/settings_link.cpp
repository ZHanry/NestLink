#include "settings.hpp"
#include "pipe.hpp"

namespace nl::win {
namespace {
class LocalLink final : public SettingsLink {
    Handle stop{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Handle wake{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    const wstring name = random_name();
    Handle disarmed{CreateEventW(nullptr, TRUE, FALSE, settings_disarm(name).c_str())};
    std::mutex mutex;
    std::deque<string> queued;

public:
    bool request(Json command) override {
        std::lock_guard lock(mutex);
        if (!stop || !wake || WaitForSingleObject(stop.value, 0) != WAIT_TIMEOUT || queued.size() >= 2)
            return false;
        auto text = command.dump();
        if (text.size() > mtu)
            return false;
        queued.push_back(std::move(text));
        return SetEvent(wake.value) != FALSE;
    }

    void close(bool disarm) override {
        if (disarm)
            SetEvent(disarmed.value);
        SetEvent(stop.value);
    }

    void run(const Notify& notify) override {
        Handle child;
        try {
            check(stop && wake && disarmed, "guard");
            Pipe endpoint;
            endpoint.create(name, L"D:P(A;;GA;;;SY)(A;;GA;;;OW)", 4096);
            auto path = executable();
            auto command = L"\"" + path + L"\" --session-settings " +
                           std::to_wstring(GetCurrentProcessId()) + L" " + name;
            STARTUPINFOW start{sizeof(start)};
            PROCESS_INFORMATION info{};
            check(CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                                 nullptr, nullptr, &start, &info) != FALSE,
                  "guard");
            child = Handle(info.hProcess);
            CloseHandle(info.hThread);
            ULONG pid{};
            check(endpoint.accept(stop.value, 6000) &&
                      GetNamedPipeClientProcessId(endpoint.pipe.value, &pid) && pid == info.dwProcessId &&
                      WaitForSingleObject(child.value, 0) == WAIT_TIMEOUT,
                  "guard");
            for (;;) {
                HANDLE handles[] = {stop.value, endpoint.read(), wake.value, child.value};
                auto event = WaitForMultipleObjects(4, handles, FALSE, INFINITE);
                if (event == WAIT_OBJECT_0) {
                    // Even after the child has closed its side of the
                    // pipe, a final status may be buffered for our read.
                    endpoint.send(WaitForSingleObject(disarmed.value, 0) == WAIT_OBJECT_0 ? "revoke"
                                                                                          : "end");
                    // There may still be a command reply and any number of
                    // topology updates. Report exactly one terminal outcome.
                    const auto deadline = Clock::now() + 30s;
                    while (Clock::now() < deadline) {
                        auto left =
                            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now())
                                .count();
                        auto result =
                            parse(endpoint.receive(child.value, DWORD(std::max<int64_t>(1, left))), mtu);
                        if (flag(result, "finished")) {
                            notify(std::move(result));
                            return;
                        }
                    }
                    break;
                }
                if (event == WAIT_OBJECT_0 + 1) {
                    auto result = parse(endpoint.take(), mtu);
                    check(result.is_object(), "guard");
                    const bool finished = flag(result, "finished");
                    notify(std::move(result));
                    if (finished)
                        return;
                } else if (event == WAIT_OBJECT_0 + 2) {
                    std::deque<string> work;
                    {
                        std::lock_guard lock(mutex);
                        work.swap(queued);
                    }
                    for (const auto& text : work) {
                        if (WaitForSingleObject(stop.value, 0) != WAIT_TIMEOUT)
                            break;
                        // Finish this message before sending the stop command.
                        // Revocation is already visible through the event.
                        check(endpoint.send(text), "guard");
                    }
                } else
                    break;
            }
        } catch (const std::exception&) {
            // Closing the only parent-side pipe also requests rollback.
        }
        notify({{"closed", true}});
    }
};
} // namespace

std::shared_ptr<SettingsLink> make_settings_link() {
    return std::make_shared<LocalLink>();
}
} // namespace nl::win

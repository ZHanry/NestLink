#pragma once
#include "clipboard.hpp"
#include <fstream>

namespace nl::win::test {
namespace fs = std::filesystem;

// No OS clipboard access, even when the host and viewer run in one process.
class TestClipboard final : public ClipboardPort {
    mutable std::mutex lock;
    std::atomic<DWORD> seq{1};
    ClipboardContent content{"before consent"};
    ClipResult disposition = ClipResult::ok;
    bool render{};
    std::atomic<bool> owns{};

public:
    const fs::path dir = fs::temp_directory_path() / (L"NestLink-Test-" + random_name());
    std::atomic<bool> listening{}, allowed{true}, can_listen{true};
    std::atomic<int> reads{}, writes{}, busy_reads{}, busy_writes{};
    std::function<void()> before_write, after_write;

    TestClipboard() { check(fs::create_directory(dir), "test clipboard directory"); }

    ~TestClipboard() override {
        std::error_code error;
        for (int attempt = 0; attempt < 5; ++attempt) {
            fs::remove_all(dir, error);
            if (!error)
                break;
            std::this_thread::sleep_for(20ms);
        }
    }

    fs::path root() const override { return dir / L"NestLink-Clipboard"; }

    bool listen(bool enable) override {
        listening = enable && can_listen;
        return !enable || listening;
    }

    DWORD sequence() const override { return seq; }
    bool owns_copy() const override { return owns; }

    ClipboardContent value() const {
        std::lock_guard guard(lock);
        return content;
    }

    void copy(ClipboardContent next, ClipResult result = ClipResult::ok, bool delayed = false) {
        std::lock_guard guard(lock);
        content = std::move(next);
        disposition = result;
        render = delayed;
        owns = false;
        ++seq;
    }

    void synthesize_format() {
        std::lock_guard guard(lock);
        check(owns, "we must own the synthesized clipboard");
        ++seq;
    }

    ClipResult read(ClipboardContent& result, DWORD& expected) override {
        std::lock_guard guard(lock);
        if (busy_reads > 0) {
            --busy_reads;
            return ClipResult::busy;
        }
        if (expected != seq || owns)
            return ClipResult::ignored;
        if (std::exchange(render, false))
            expected = ++seq;
        result = content;
        ++reads;
        return disposition;
    }

    ClipResult write(const ClipboardContent& next, DWORD& expected,
                     const std::function<bool()>& gate) override {
        if (before_write && !busy_writes)
            before_write();
        {
            std::lock_guard guard(lock);
            if (busy_writes > 0) {
                --busy_writes;
                return ClipResult::busy;
            }
            if (expected != seq || !gate())
                return ClipResult::ignored;
            content = next;
            owns = true;
            expected = ++seq;
            ++writes;
        }
        if (after_write)
            after_write();
        return ClipResult::ok;
    }
};

inline string bytes(const fs::path& path) {
    std::ifstream stream(path, std::ios::binary);
    check(bool(stream), "open test file");
    return string(std::istreambuf_iterator<char>(stream), {});
}

inline ClipboardContent documents(const TestClipboard& port) {
    ClipboardContent out;
    for (const auto& [name, size] : {std::pair{L"项目说明.txt", 32768 * 6 + 7}, {L"空白.dat", 0}, {L"tail.bin", 12}}) {
        auto path = port.dir / name;
        std::ofstream file(path, std::ios::binary);
        check(bool(file << string(size, char(size))), "write test source");
        out.files.push_back(path.wstring());
    }
    return out;
}

inline void verify_documents(const ClipboardContent& original, const TestClipboard& port) {
    auto copy = port.value();
    check(copy.text.empty() && copy.files.size() == original.files.size(), "batch size");
    for (size_t i = 0; i < copy.files.size(); ++i) {
        fs::path path = copy.files[i], source = original.files[i];
        check(path.parent_path().parent_path() == port.root() && path.filename() == source.filename() &&
                  bytes(path) == bytes(source), "received contents");
        check(bytes(path.wstring() + L":Zone.Identifier") == "[ZoneTransfer]\r\nZoneId=3\r\n", "security zone");
    }
}
} // namespace nl::win::test

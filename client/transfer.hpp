
#pragma once
#include "platform.hpp"
#include <map>

namespace nl::win {
constexpr int file_limit = 128 * 1024 * 1024;
constexpr int text_limit = 64 * 1024;

bool valid_file_name(string_view name);
bool same_local_path(const wchar_t* resolved, const wchar_t* supplied);

// Paths come from the local file dialog, private clipboard stage or a
// verified folder held open for the lifetime of a file-manager transfer.
class Transfer {
    Handle file;
    wstring partial, destination;
    std::optional<FILE_BASIC_INFO> original;
    string text;
    int offset{}, confirmed{};
    std::map<int, string> blocks;
    Clock::time_point retry_at{};
    bool append(string_view data);
    bool staged{};
    bool opened{}, empty_sent{}, complete{};
    bool advance(const std::function<bool(string)>& send);

public:
    string id, name;
    bool incoming{}, clipboard{};
    int size{};
    Clock::time_point deadline{};
    ~Transfer();
    static std::shared_ptr<Transfer> offer(const Json& j);
    static std::shared_ptr<Transfer> send_file(const wstring& path, bool automatic = false);
    bool unchanged() const;
    bool single_link() const;
    bool settled() const;
    bool commit(const std::function<bool()>& allowed);
    static std::shared_ptr<Transfer> send_text(string content);
    bool accept(const wstring& path, bool defer_publish = false);
    bool reply(int received, const std::function<bool(string)>& send);
    int receive(string_view data);
    bool retry(Clock::time_point now, const std::function<bool(string)>& send);

    bool done() const { return complete; }

    bool waiting() const { return !opened; }

    int percent() const { return size ? int(100LL * (incoming ? offset : confirmed) / size) : 0; }

    const string& contents() const { return text; }

    Json description() const;
};
} // namespace nl::win

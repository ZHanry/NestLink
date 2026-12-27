
#pragma once
#include "platform.hpp"
#include <map>

namespace nl::win {
constexpr int file_limit = 128 * 1024 * 1024;
constexpr int text_limit = 64 * 1024;

// Exactly one transfer per call. No path is ever taken from the other machine.
// The caller picks both the source and destination in native dialogs.
class Transfer {
    Handle file;
    wstring partial, destination;
    string text;
    int offset{}, confirmed{};
    std::map<int, string> blocks;
    Clock::time_point retry_at{};
    bool append(string_view data);
    bool opened{}, empty_sent{}, complete{};
    bool advance(const std::function<bool(string)>& send);

public:
    string id, name;
    bool incoming{}, clipboard{};
    int size{};
    Clock::time_point deadline{};
    ~Transfer();
    static std::shared_ptr<Transfer> offer(const Json& j);
    static std::shared_ptr<Transfer> send_file(const wstring& path);
    static std::shared_ptr<Transfer> send_text(string content);
    bool accept(const wstring& path);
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

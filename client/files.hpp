#pragma once
#include "file_folder.hpp"

namespace nl::win {
enum class FileStatus { queued, waiting, running, done, failed, canceled };

struct FileJob {
    string id;
    bool pull{};
    wstring source, target, name, saved_as;
    uint64_t bytes{};
    FileStatus status{FileStatus::queued};
    int percent{};
    wstring error;
    string batch; // nonempty only for a viewer copy dialog
};

struct FileState {
    std::shared_ptr<const FileListing> panes[2];
    DWORD drives[2]{};
    uint64_t navigation[2]{}; // The address request each pane actually answers.
    std::vector<FileJob> jobs;
    wstring notice;
    unsigned version{};
    uint64_t enqueued{}; // Last submission processed, including queue-full replies.
    bool paused{};
};

enum class FileActivity { idle, listing, sending, receiving };

// One serialized I/O worker per open file session. Only the viewing side
// initiates requests. Empty grant means explicit, locally accepted offers only.
class FileSession {
public:
    using Send = std::function<bool(string_view)>;
    using Allowed = std::function<bool()>;
    using Manual = std::function<void(string, std::shared_ptr<Transfer>)>;
    FileSession(bool host, string grant, wstring root, Send send, Allowed allowed, Manual manual = {});
    ~FileSession();
    void run();
    void stop();
    bool alive() const;
    bool automatic() const;
    bool snapshot(FileState& view) const;
    FileActivity activity() const;
    void receive(string packet);
    void manual_update(string id, FileStatus state, int percent = 0);

    void browse(bool remote, wstring path = {}, wstring create = {}, uint64_t navigation = 0);
    uint64_t enqueue(std::vector<FileJob> files);
    void cancel(string id = {}, string batch = {});
    void retry(string id);
    void pause(bool enabled);
    void clear();

private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};
} // namespace nl::win

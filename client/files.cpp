#include "files.hpp"

namespace nl::win {
namespace {
string fresh_id() {
    return utf8(random_name()).substr(0, 16);
}

bool finished(FileStatus s) {
    return s == FileStatus::done || s == FileStatus::failed || s == FileStatus::canceled;
}

struct ActiveFile {
    string id;
    FileFolder folder;
    std::shared_ptr<Transfer> item;
    wstring saved_as;
    Clock::time_point deadline{Clock::now() + 30s};
    bool manual{}, committing{};
};

Json encode_row(const FileEntry& row) {
    return {{"name", utf8(row.name)}, {"dir", row.folder}, {"size", row.bytes}, {"time", row.modified}};
}

bool decode_row(const Json& row, FileEntry& result) {
    auto name = str(row, "name");
    if (!valid_file_name(name) || !row.contains("size") || !row.at("size").is_number_unsigned() ||
        !row.contains("time") || !row.at("time").is_number_unsigned())
        return false;
    result = {wide(name), flag(row, "dir"), row.at("size").get<uint64_t>(), row.at("time").get<uint64_t>()};
    return true;
}
} // namespace

struct FileSession::Impl {
    const bool host;
    const string prefix;
    wstring root;
    Send send;
    Allowed allowed;
    Manual manual;
    std::atomic<bool> stopped{};
    std::atomic<uint64_t> submissions{};
    std::atomic<FileActivity> activity{};
    Clock::time_point activity_deadline{}, check_at{};
    std::mutex mutex;
    std::condition_variable wake;
    std::deque<std::function<void()>> work;
    size_t pending{};
    FileState visible;
    // Worker-only state below. Immutable folder snapshots avoid copying
    // thousands of entries for a progress update.
    FileState state;
    bool refresh[2]{};
    std::unique_ptr<ActiveFile> active;
    std::shared_ptr<FileListing> remote;
    string request;
    size_t cursor{};
    Clock::time_point listing_deadline{};

    Impl(bool hosting, string grant, wstring base, Send sender, Allowed gate, Manual offer)
        : host(hosting)
        , prefix(hex_id(grant) ? "F" + grant : "")
        , root(std::move(base))
        , send(std::move(sender))
        , allowed(std::move(gate))
        , manual(std::move(offer)) {}

    bool live(bool force = false) {
        if (stopped)
            return false;
        auto now = Clock::now();
        if (force || now >= check_at) {
            if (!allowed())
                stopped = true;
            check_at = now + 60ms;
        }
        return !stopped;
    }

    void post(std::function<void()> fn, size_t weight = 0) {
        std::lock_guard lock(mutex);
        if (stopped)
            return;
        if (work.size() >= 128 || pending + weight > 2 * 1024 * 1024) {
            stopped = true;
        } else {
            pending += weight;
            work.emplace_back([this, fn = std::move(fn), weight] {
                {
                    std::lock_guard lock(mutex);
                    pending -= weight;
                }
                fn();
            });
        }
        wake.notify_one();
    }

    void publish() {
        if (host)
            return;
        std::lock_guard lock(mutex);
        ++state.version;
        visible = state;
    }

    void notice(wstring message) {
        state.notice = std::move(message);
        publish();
    }

    bool transmit(string_view content) {
        if (prefix.empty() || content.size() + prefix.size() > max_text)
            return false;
        string packet = prefix + string(content);
        for (int attempt = 0; attempt < 100 && live(); ++attempt) {
            if (send(packet))
                return true;
            std::unique_lock lock(mutex);
            wake.wait_for(lock, 20ms, [&] { return stopped.load(); });
        }
        return false;
    }

    bool tell(Json msg) { return transmit("J" + msg.dump()); }

    bool status(const string& id, const char* kind) { return tell({{"id", id}, {"kind", kind}}); }

    void list_result(wstring error = {}) {
        if (!host && remote) {
            remote->error = std::move(error);
            if (!remote->error.empty())
                remote->rows.clear();
            sort_files(*remote);
            state.panes[1] = remote;
            publish();
        }
        remote.reset();
        request.clear();
        cursor = 0;
    }

    void browse(bool peer, wstring path, const wstring& create) {
        if (host)
            return;
        state.notice.clear();
        refresh[peer] = false;
        if (!peer && path.empty())
            path = root;
        auto next = std::make_shared<FileListing>();
        next->path = path;
        auto loading = std::make_shared<FileListing>();
        loading->path = path;
        loading->loading = true;
        state.panes[peer] = loading;
        publish();
        if (peer) {
            remote = next;
            request = fresh_id();
            cursor = 0;
            listing_deadline = Clock::now() + 20s;
            if (prefix.empty() || !shared_folder(path) ||
                !tell({{"kind", "list"}, {"id", request}, {"path", utf8(path)}, {"create", utf8(create)}}))
                list_result(L"无法读取远端目录");
            return;
        }
        try {
            FileFolder local;
            state.drives[0] = file_drives();
            if (!local.open(path))
                next->error = L"无法打开此本地目录";
            else {
                if (!create.empty() && !local.create(create, [&] { return live(true); }))
                    state.notice = L"新建失败，请检查名称和写入权限";
                if (!local.scan(*next, [&] { return live(); }))
                    next->error = L"无法列出本地文件";
            }
            sort_files(*next);
        } catch (const std::exception&) {
            next->rows.clear();
            next->error = L"无法处理目录";
        }
        state.panes[0] = next;
        publish();
    }

    void send_page() {
        Json page{{"kind", "page"}, {"id", request}, {"from", cursor}, {"more", remote->more}};
        if (!cursor)
            page["drives"] = file_drives();
        Json rows = Json::array();
        // No further page is sent until this one has been consumed.
        size_t bytes{};
        while (cursor < remote->rows.size() && bytes < 48 * 1024) {
            auto row = encode_row(remote->rows[cursor++]);
            bytes += row.dump().size() + 1;
            rows.push_back(std::move(row));
        }
        page["rows"] = std::move(rows);
        const bool last = cursor == remote->rows.size();
        page["last"] = last;
        listing_deadline = Clock::now() + 20s;
        if (!tell(std::move(page)) || last)
            list_result();
    }

    void list_request(const string& id, const Json& msg) {
        list_result();
        if (!active)
            activity = FileActivity::listing;
        activity_deadline = Clock::now() + 4s;
        auto path = wide(str(msg, "path")), create = wide(str(msg, "create"));
        FileFolder folder;
        if (!msg.contains("path") || !msg["path"].is_string() || !folder.open_shared(root, path)) {
            // The Downloads known folder may have been moved or deleted.
            // Offer the drive picker even when the first listing fails.
            tell({{"kind", "inaccessible"}, {"id", id}, {"drives", file_drives()}});
            return;
        }
        if (!create.empty() && !folder.create(create, [&] { return live(true); })) {
            status(id, "mkdir_failed");
            return;
        }
        auto next = std::make_shared<FileListing>();
        if (!folder.scan(*next, [&] { return live(); })) {
            tell({{"kind", "inaccessible"}, {"id", id}, {"drives", file_drives()}});
            return;
        }
        remote = std::move(next);
        request = id;
        cursor = 0;
        send_page();
    }

    void accept_page(const Json& msg) {
        if (number(msg, "from") != int(cursor) || !msg.contains("rows") || !msg["rows"].is_array() ||
            cursor + msg["rows"].size() > folder_limit || (!flag(msg, "last") && msg["rows"].empty())) {
            list_result(L"目录内容无效");
            return;
        }
        for (const auto& row : msg["rows"]) {
            FileEntry entry;
            if (!decode_row(row, entry)) {
                list_result(L"无法读取文件信息");
                return;
            }
            remote->rows.push_back(std::move(entry));
        }
        cursor = remote->rows.size();
        remote->more = flag(msg, "more");
        listing_deadline = Clock::now() + 20s;
        if (flag(msg, "last"))
            list_result();
        else if (!tell({{"kind", "next"}, {"id", request}, {"from", cursor}}))
            list_result(L"未能加载下一页");
    }

    FileJob* find(const string& id) {
        for (auto& job : state.jobs)
            if (job.id == id)
                return &job;
        return nullptr;
    }

    void progress(FileStatus phase, int percent) {
        if (!active)
            return;
        if (auto job = find(active->id); job && (job->percent != percent || job->status != phase)) {
            job->percent = percent;
            job->status = phase;
            publish();
        }
    }

    void finish(FileStatus final, wstring why = {}, bool report = false) {
        if (!active)
            return;
        auto item = std::move(active);
        if (host && final == FileStatus::done)
            activity_deadline = Clock::now() + 4s;
        else
            activity = FileActivity::idle;
        if (report) {
            if (item->manual && manual)
                manual(item->id, {});
            else
                status(item->id, final == FileStatus::canceled ? "cancel" : "error");
        }
        if (auto job = find(item->id)) {
            job->status = final;
            job->error = std::move(why);
            if (final == FileStatus::done) {
                job->percent = 100;
                job->saved_as = item->saved_as;
                const auto& destination = state.panes[!job->pull];
                if (!item->manual && destination && destination->path == job->target)
                    refresh[!job->pull] = true;
            }
            publish();
        }
    }

    void fail(wstring why = L"传输失败") { finish(FileStatus::failed, std::move(why), true); }

    bool next_job() {
        if (active || host)
            return false;
        // Refresh after the last job for this folder, even if it failed, was
        // canceled or is paused. A later navigation already clears the flag.
        for (bool peer : {false, true}) {
            const auto& destination = state.panes[peer];
            if (!refresh[peer] || !destination || destination->loading)
                continue;
            const auto more = std::any_of(state.jobs.begin(), state.jobs.end(), [&](const auto& job) {
                return job.status == FileStatus::queued && job.pull != peer &&
                       job.target == destination->path;
            });
            if (!more || state.paused)
                browse(peer, destination->path, {});
        }
        if (state.paused)
            return false;
        auto it = std::find_if(state.jobs.begin(), state.jobs.end(),
                               [](auto& j) { return j.status == FileStatus::queued; });
        if (it == state.jobs.end())
            return false;
        auto& job = *it;
        if (!valid_file_name(utf8(job.name))) {
            job.error = L"不支持此文件名";
            job.status = FileStatus::failed;
            publish();
            return true;
        }
        active = std::make_unique<ActiveFile>();
        active->id = job.id;
        if (job.pull) {
            if (prefix.empty() || !shared_folder(job.source) || !active->folder.open(job.target)) {
                fail(L"请检查接收目录");
                return true;
            }
            progress(FileStatus::waiting, 0);
            if (!tell({{"kind", "get"},
                       {"id", job.id},
                       {"path", utf8(job.source)},
                       {"name", utf8(job.name)}}))
                fail(L"远端无响应");
        } else {
            if (!active->folder.open(job.source)) {
                fail(L"需要普通本地文件");
                return true;
            }
            const auto path = join_file(job.source, job.name);
            WIN32_FILE_ATTRIBUTE_DATA info{};
            if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &info)) {
                fail(L"文件不存在或无法访问");
                return true;
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                fail(L"请选择文件，暂不支持文件夹");
                return true;
            }
            job.bytes = (uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
            if (job.bytes > file_limit) {
                fail(L"超过 128 MiB");
                return true;
            }
            auto item = active->folder.read(job.name, false);
            if (!item) {
                fail(L"无法读取本地文件");
                return true;
            }
            item->id = job.id;
            job.name = wide(item->name);
            job.bytes = item->size;
            progress(FileStatus::waiting, 0);
            if (prefix.empty()) {
                if (!manual) {
                    finish(FileStatus::failed, L"当前无法手动发送");
                    return true;
                }
                active->manual = true;
                active->deadline = item->deadline;
                manual(job.id, std::move(item));
                return true;
            }
            active->item = item;
            auto offer = item->description();
            offer["kind"] = "put";
            offer["path"] = utf8(job.target);
            if (!shared_folder(job.target) || !tell(std::move(offer)))
                fail(L"无法发送到此目录");
        }
        return true;
    }

    bool prepare(const Json& msg) {
        auto item = Transfer::offer(msg);
        if (!item || item->clipboard || item->id != active->id)
            return false;
        if (!host) {
            auto job = find(active->id);
            if (!job || !job->pull || item->name != utf8(job->name) || job->bytes != uint64_t(item->size))
                return false;
        }
        if (!live(true) || !active->folder.prepare(*item, active->saved_as))
            return false;
        active->item = std::move(item);
        progress(FileStatus::running, 0);
        return tell({{"kind", "accept"}, {"id", active->id}, {"saved", utf8(active->saved_as)}});
    }

    void incoming(const string& id, const Json& msg, bool put) {
        if (active && id != active->id)
            finish(FileStatus::canceled);
        if (active || !msg.contains("path") || !msg["path"].is_string() ||
            !valid_file_name(str(msg, "name"))) {
            status(id, "error");
            return;
        }
        active = std::make_unique<ActiveFile>();
        active->id = id;
        activity = put ? FileActivity::receiving : FileActivity::sending;
        if (!active->folder.open_shared(root, wide(str(msg, "path")))) {
            fail();
            return;
        }
        if (put) {
            if (!prepare(msg))
                fail();
        } else {
            active->item = active->folder.read(wide(str(msg, "name")), true);
            if (!active->item) {
                fail();
                return;
            }
            active->item->id = id;
            auto offer = active->item->description();
            offer["kind"] = "file";
            if (!tell(std::move(offer)))
                fail();
        }
    }

    void block(string_view packet) {
        if (!active || packet.size() < 21 || packet.substr(1, 16) != active->id || !active->item ||
            !active->item->incoming)
            return;
        auto& item = *active->item;
        const auto n = item.done() ? item.size : item.receive(packet.substr(17));
        if (n < 0 || !tell({{"kind", "ack"}, {"id", active->id}, {"offset", n}})) {
            fail(L"写入失败");
            return;
        }
        progress(FileStatus::running, item.percent());
    }

    void command(const Json& msg) {
        auto id = str(msg, "id"), kind = str(msg, "kind");
        if (!hex_id(id))
            return;
        if (host) {
            if (kind == "list") {
                list_request(id, msg);
                return;
            }
            if (kind == "next" && remote && request == id && number(msg, "from") == int(cursor)) {
                send_page();
                return;
            }
            if (kind == "put" || kind == "get") {
                incoming(id, msg, kind == "put");
                return;
            }
        } else if (remote && request == id) {
            if (!cursor && (kind == "page" || kind == "inaccessible"))
                state.drives[1] = std::max(0, number(msg, "drives", 0)) & 0x03ffffff;
            if (kind == "page")
                accept_page(msg);
            else if (kind == "mkdir_failed") {
                auto path = remote->path;
                browse(true, path, {});
                notice(L"新建远端文件夹失败，请检查名称和权限");
            } else
                list_result(L"无法打开远端目录，请检查路径和权限或选择其他磁盘");
            return;
        }
        if (!active || id != active->id)
            return;
        if (kind == "cancel" || kind == "error") {
            finish(kind == "cancel" ? FileStatus::canceled : FileStatus::failed,
                   kind == "error" ? L"对方无法读取或保存" : L"");
            return;
        }
        if (!active->item) {
            if (!host && kind == "file" && !prepare(msg))
                fail(L"文件已变化或无法保存");
            return;
        }
        auto& item = *active->item;
        if (!item.incoming && (kind == "accept" || kind == "ack")) {
            if (item.done())
                return;
            if (kind == "accept") {
                auto name = str(msg, "saved");
                if (!valid_file_name(name)) {
                    fail();
                    return;
                }
                active->saved_as = wide(name);
            }
            auto receipt = kind == "accept" ? -1 : number(msg, "offset", -2);
            if ((kind == "ack" && receipt < 0) ||
                !item.reply(receipt, [&](string bytes) { return transmit(bytes); })) {
                fail(L"源文件已变化或连接中断");
                return;
            }
            progress(FileStatus::running, item.percent());
            // The receiver stages bytes until the sender has rechecked the
            // original handle after its last acknowledgement.
            if (item.done()) {
                if (!item.settled()) {
                    fail(L"文件已变化或正在写入");
                    return;
                }
                if (!status(id, "commit")) {
                    fail();
                    return;
                }
                active->committing = true;
                item.deadline = Clock::now() + 90s;
            }
        } else if (item.incoming && kind == "commit") {
            if (!item.commit([&] { return live(true); })) {
                fail(L"无法保存，请检查空间或同名文件");
                return;
            }
            status(id, "done");
            finish(FileStatus::done);
        } else if (!item.incoming && item.done() && kind == "done")
            finish(FileStatus::done);
    }

    void check_time() {
        auto now = Clock::now();
        if (remote && now >= listing_deadline)
            list_result(L"读取超时，请刷新");
        if (!active) {
            if (now >= activity_deadline)
                activity = FileActivity::idle;
            return;
        }
        auto& item = active->item;
        if (now >= (item ? item->deadline : active->deadline))
            fail(active->committing ? L"保存未确认，请先刷新目录" : L"传输超时，请刷新目录后重试");
        else if (item && !item->retry(now, [&](string bytes) { return transmit(bytes); }))
            fail();
    }

    void run() {
        Com com;
        if (root.empty())
            root = downloads_directory();
        bool again = false;
        while (live()) {
            std::function<void()> task;
            {
                std::unique_lock lock(mutex);
                if (!again)
                    wake.wait_for(lock, active ? 100ms : 500ms, [&] { return stopped || !work.empty(); });
                if (!work.empty()) {
                    task = std::move(work.front());
                    work.pop_front();
                }
            }
            if (!live())
                break;
            try {
                if (task)
                    task();
                check_time();
                again = live() && next_job();
            } catch (const std::exception&) {
                fail(L"无法处理此文件");
                list_result(L"无法处理目录");
                again = true;
            }
        }
        stopped = true;
        active.reset();
        activity = FileActivity::idle;
    }
};

FileSession::FileSession(bool host, string grant, wstring root, Send send, Allowed allowed, Manual manual)
    : impl(std::make_unique<Impl>(host, std::move(grant), std::move(root), std::move(send),
                                  std::move(allowed), std::move(manual))) {}

FileSession::~FileSession() = default;

void FileSession::run() {
    impl->run();
}

bool FileSession::alive() const {
    return !impl->stopped;
}

bool FileSession::automatic() const {
    return !impl->prefix.empty();
}

FileActivity FileSession::activity() const {
    return impl->activity;
}

void FileSession::stop() {
    std::lock_guard lock(impl->mutex);
    impl->stopped = true;
    impl->wake.notify_all();
}

bool FileSession::snapshot(FileState& view) const {
    std::lock_guard lock(impl->mutex);
    if (view.version == impl->visible.version)
        return false;
    view = impl->visible;
    return true;
}

void FileSession::receive(string packet) {
    const auto len = packet.size();
    if (!automatic() || len > max_text || len <= impl->prefix.size() || !packet.starts_with(impl->prefix))
        return;
    impl->post(
        [p = impl.get(), packet = std::move(packet)] {
            auto data = string_view(packet).substr(p->prefix.size());
            if (data.front() == 'J')
                p->command(parse(data.substr(1)));
            else if (data.front() == 'B')
                p->block(data);
        },
        len);
}

void FileSession::manual_update(string id, FileStatus status, int percent) {
    impl->post([p = impl.get(), id = std::move(id), status, percent] {
        if (!p->active || !p->active->manual || p->active->id != id)
            return;
        if (finished(status))
            p->finish(status, status == FileStatus::failed ? L"手动传输失败" : L"");
        else {
            p->active->deadline = Clock::now() + 90s;
            p->progress(status, percent);
        }
    });
}

void FileSession::browse(bool remote, wstring path, wstring create, uint64_t navigation) {
    impl->post([p = impl.get(), remote, path = std::move(path), create = std::move(create), navigation] {
        // Internal refreshes keep this serial, including a failed mkdir.
        p->state.navigation[remote] = navigation;
        p->browse(remote, path, create);
    });
}

uint64_t FileSession::enqueue(std::vector<FileJob> jobs) {
    if (impl->host || jobs.empty())
        return 0;
    const auto submitted = ++impl->submissions;
    impl->post([p = impl.get(), jobs = std::move(jobs), submitted]() mutable {
        auto& state = p->state;
        state.enqueued = submitted;
        state.notice.clear();
        if (jobs.size() + state.jobs.size() > task_limit)
            std::erase_if(state.jobs, [](auto& job) { return job.status == FileStatus::done; });
        if (jobs.size() + state.jobs.size() > task_limit) {
            p->notice(L"队列最多 128 项，请清理记录或分批添加");
            return;
        }
        for (auto& job : jobs) {
            job.id = fresh_id();
            job.status = FileStatus::queued;
            job.percent = 0;
            if (!job.pull && !job.bytes && valid_file_name(utf8(job.name))) {
                WIN32_FILE_ATTRIBUTE_DATA info{};
                FileFolder folder;
                if (p->live() && folder.open(job.source) &&
                    GetFileAttributesExW(join_file(job.source, job.name).c_str(), GetFileExInfoStandard, &info))
                    job.bytes = uint64_t(info.nFileSizeHigh) << 32 | info.nFileSizeLow;
            }
            state.jobs.push_back(std::move(job));
        }
        p->publish();
    });
    return submitted;
}

void FileSession::cancel(string id, string batch) {
    impl->post([p = impl.get(), id = std::move(id), batch = std::move(batch)] {
        const auto selected = [&](const FileJob& job) {
            return (id.empty() || job.id == id) && (batch.empty() || job.batch == batch);
        };
        for (auto& job : p->state.jobs)
            if (selected(job) && job.status == FileStatus::queued)
                job.status = FileStatus::canceled;
        auto current = p->active ? p->find(p->active->id) : nullptr;
        if (p->active && (current ? selected(*current)
                                  : batch.empty() && (id.empty() || id == p->active->id))) {
            if (p->active->committing)
                p->state.notice = L"对方正在保存，已无法取消";
            else
                p->finish(FileStatus::canceled, {}, true);
        }
        p->publish();
    });
}

void FileSession::retry(string id) {
    impl->post([p = impl.get(), id = std::move(id)] {
        if (auto job = p->find(id);
            job && (job->status == FileStatus::failed || job->status == FileStatus::canceled)) {
            job->status = FileStatus::queued;
            job->id = fresh_id();
            job->batch.clear();
            job->error.clear();
            job->percent = 0;
            p->publish();
        }
    });
}

void FileSession::pause(bool enabled) {
    impl->post([p = impl.get(), enabled] {
        p->state.paused = enabled;
        p->publish();
    });
}

void FileSession::clear() {
    impl->post([p = impl.get()] {
        std::erase_if(p->state.jobs, [](const auto& job) { return finished(job.status); });
        p->state.notice.clear();
        p->publish();
    });
}
} // namespace nl::win

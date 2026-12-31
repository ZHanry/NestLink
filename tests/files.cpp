#include "files.hpp"
#include "file_progress.hpp"
#include "drop_folder.hpp"
#include <shlobj.h>
#include <fstream>
#include <iostream>

using namespace nl;
using namespace nl::win;
namespace fs = std::filesystem;

namespace {
void write_file(const fs::path& path, const string& data) {
    std::ofstream stream(path, std::ios::binary);
    check(bool(stream.write(data.data(), data.size())), "write fixture");
}

string read_file(const fs::path& path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream)
        throw Failure("open result " + utf8(path.filename().wstring()) + " errno=" + std::to_string(errno));
    return {std::istreambuf_iterator<char>(stream), {}};
}

struct Scratch {
    fs::path dir;
    fs::path a{dir / "viewer"}, b{dir / "host"};

    explicit Scratch(const fs::path& base = fs::temp_directory_path())
        : dir(base / (L"NestLink-Files-" + random_name())) {
        fs::create_directories(a);
        fs::create_directories(b);
    }

    ~Scratch() {
        std::error_code error;
        for (int attempt = 0; attempt < 5; ++attempt) {
            fs::remove_all(dir, error);
            if (!error)
                return;
            std::this_thread::sleep_for(20ms);
        }
    }
};

const string grant = "dd00112233445566";

struct Pair : Scratch {
    std::atomic<bool> allowed{true}, hold{}, hold_done{}, stalled{}, leaked{};
    std::atomic<int> pages{}, busy{2};
    FileSession viewer{false, grant, a.wstring(),
                       [&](string_view packet) {
                           if (packet.find(utf8(a.wstring())) != string_view::npos)
                               leaked = true;
                           if (hold && packet[17] == 'B') {
                               stalled = true;
                               return true;
                           }
                           host.receive(string(packet));
                           return true;
                       },
                       [&] { return allowed.load(); }};
    FileSession host{true, grant, b.wstring(),
                     [&](string_view packet) {
                         if (packet.find(utf8(b.wstring())) != string_view::npos)
                             leaked = true;
                         if (busy > 0) {
                             --busy;
                             return false;
                         }
                         if (hold_done && packet.find("\"kind\":\"done\"") != string_view::npos) {
                             stalled = true;
                             return false;
                         }
                         if (packet.find("\"kind\":\"page\"") != string_view::npos)
                             ++pages;
                         viewer.receive(string(packet));
                         return true;
                     },
                     [&] { return allowed.load(); }};
    std::thread ht{[&] { host.run(); }}, vt{[&] { viewer.run(); }};
    FileState view;

    ~Pair() {
        viewer.stop();
        host.stop();
        ht.join();
        vt.join();
    }

    void wait(auto condition, const char* why) {
        const auto end = Clock::now() + 10s;
        do {
            viewer.snapshot(view);
            if (condition())
                return;
            std::this_thread::sleep_for(5ms);
        } while (Clock::now() < end);
        for (auto& job : view.jobs)
            std::cerr << "job " << utf8(job.name) << " status=" << int(job.status)
                      << " error=" << utf8(job.error) << "\n";
        for (auto& listing : view.panes)
            if (listing)
                std::cerr << "list count=" << listing->rows.size() << " error=" << utf8(listing->error)
                          << "\n";
        throw Failure(why);
    }

    FileJob push(wstring name, wstring target = {}) { return {{}, false, a.wstring(), target, name}; }
};

void queued_size() {
    Pair pair;
    write_file(pair.a / L"one.bin", string(300000, 'x'));
    pair.viewer.pause(true);
    std::vector<FileJob> jobs{pair.push(L"one.bin")};
    pair.viewer.enqueue(std::move(jobs));
    pair.wait([&] { return !pair.view.jobs.empty(); }, "queued");
    check(pair.view.jobs[0].bytes == 300000, "size known while queued");
}

struct FakeDialog final : IOperationsProgressDialog {
    ULONG refs{1}; // owned by the test
    PDOPSTATUS status{PDOPS_RUNNING};
    OPPROGDLGF flags{};
    int starts{}, stops{};
    ULONGLONG points{}, points_total{}, size_total{}, items_total{};

    STDMETHODIMP QueryInterface(REFIID id, void** out) override {
        const bool known = id == __uuidof(IUnknown) || id == __uuidof(IOperationsProgressDialog);
        *out = known ? this : nullptr;
        if (known)
            AddRef();
        return known ? S_OK : E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override { return ++refs; }
    STDMETHODIMP_(ULONG) Release() override { return --refs; }
    STDMETHODIMP StartProgressDialog(HWND, OPPROGDLGF value) override {
        flags = value;
        ++starts;
        return S_OK;
    }
    STDMETHODIMP StopProgressDialog() override { ++stops; return S_OK; }
    STDMETHODIMP SetOperation(SPACTION) override { return S_OK; }
    STDMETHODIMP SetMode(PDMODE) override { return S_OK; }
    STDMETHODIMP UpdateProgress(ULONGLONG p, ULONGLONG pt, ULONGLONG, ULONGLONG st, ULONGLONG,
                                ULONGLONG it) override {
        points = p;
        points_total = pt;
        size_total = st;
        items_total = it;
        return S_OK;
    }
    STDMETHODIMP UpdateLocations(IShellItem*, IShellItem*, IShellItem*) override { return S_OK; }
    STDMETHODIMP ResetTimer() override { return S_OK; }
    STDMETHODIMP PauseTimer() override { return S_OK; }
    STDMETHODIMP ResumeTimer() override { return S_OK; }
    STDMETHODIMP GetMilliseconds(ULONGLONG*, ULONGLONG*) override { return E_NOTIMPL; }
    STDMETHODIMP GetOperationStatus(PDOPSTATUS* out) override { *out = status; return S_OK; }
};

struct CopyRig {
    Pair pair;
    FakeDialog dialog;
    std::vector<CopyResult> results;
    std::shared_ptr<FileSession> session{std::shared_ptr<void>{}, &pair.viewer}; // not owning
    CopyProgress progress{[this](const CopyResult& r) { results.push_back(r); },
                          [this](IOperationsProgressDialog** out) {
                              dialog.AddRef();
                              *out = &dialog;
                              return S_OK;
                          }};

    void copy(std::initializer_list<const wchar_t*> names) {
        std::vector<FileJob> jobs;
        for (auto name : names)
            jobs.push_back(pair.push(name));
        check(progress.copy(nullptr, session, std::move(jobs)), "copy accepted");
    }

    void until(auto condition, const char* why) {
        const auto end = Clock::now() + 15s;
        while (!condition()) {
            check(Clock::now() < end, why);
            progress.tick();
            std::this_thread::sleep_for(5ms);
        }
    }
};

void copy_cancel() {
    CopyRig rig;
    write_file(rig.pair.a / L"one.bin", string(300000, 'x'));
    write_file(rig.pair.a / L"two.bin", string(1000, 'y'));
    rig.pair.hold = true;
    rig.copy({L"one.bin", L"two.bin"});
    rig.until([&] { return rig.pair.stalled && rig.dialog.starts == 1 && rig.dialog.size_total > 0; }, "dialog shown");
    check(rig.dialog.size_total == 301000 && rig.dialog.items_total == 2, "true totals");
    check(rig.dialog.points < rig.dialog.points_total, "not complete before saved");
    check(!(rig.dialog.flags & OPPROGDLG_ENABLEPAUSE), "no false pause");
    rig.dialog.status = PDOPS_CANCELLED;
    rig.until([&] { return !rig.results.empty(); }, "cancel settles");
    check(rig.results[0].canceled == 2 && rig.results[0].saved == 0, "both canceled");
    check(rig.dialog.stops == 1, "dialog closed once");
    check(!fs::exists(rig.pair.b / L"one.bin") && !fs::exists(rig.pair.b / L"two.bin"), "nothing saved");
}

void copy_revoked() {
    CopyRig rig;
    write_file(rig.pair.a / L"one.bin", string(300000, 'x'));
    rig.pair.hold = true;
    rig.copy({L"one.bin"});
    rig.until([&] { return rig.pair.stalled && rig.dialog.starts == 1 && rig.dialog.size_total > 0; }, "dialog shown");
    rig.pair.allowed = false;
    rig.until([&] { return !rig.results.empty(); }, "revocation settles");
    check(rig.results[0].saved == 0 && rig.results[0].failed + rig.results[0].canceled == 1,
          "revoked is not success");
    check(rig.dialog.stops == 1, "dialog closed");
}

void copy_keeps_existing() {
    CopyRig rig;
    write_file(rig.pair.a / L"same.txt", "new");
    write_file(rig.pair.b / L"same.txt", "old");
    rig.copy({L"same.txt"});
    rig.until([&] { return !rig.results.empty(); }, "conflict settles");
    check(rig.results[0].saved == 1 && rig.results[0].renamed == 1, "saved under a new name");
    check(read_file(rig.pair.b / L"same.txt") == "old", "existing file kept");
}

void copy_full_queue() {
    CopyRig rig;
    rig.pair.viewer.pause(true);
    rig.pair.viewer.enqueue(std::vector<FileJob>(task_limit, rig.pair.push(L"manager.txt")));
    rig.copy({L"dropped.txt"});
    rig.until([&] { return !rig.results.empty(); }, "worker refusal");
    check(rig.results[0].failed == 1 && !rig.progress.active() && rig.dialog.starts == rig.dialog.stops,
          "queue full must dismiss the dialog and report failure");
}

void copy_isolated() {
    CopyRig rig;
    write_file(rig.pair.a / L"manual.txt", "manual");
    write_file(rig.pair.a / L"dropped.txt", "dropped");
    rig.pair.viewer.pause(true);
    rig.pair.viewer.enqueue({rig.pair.push(L"manual.txt")});
    rig.copy({L"dropped.txt"});
    rig.until([&] { return rig.dialog.items_total == 1 && rig.dialog.size_total == 7; }, "one batch");
    rig.dialog.status = PDOPS_CANCELLED;
    rig.until([&] { return !rig.results.empty(); }, "cancel batch");
    rig.pair.viewer.pause(false);
    rig.pair.wait([&] { return rig.pair.view.jobs.front().status == FileStatus::done; }, "other job");
    check(read_file(rig.pair.b / L"manual.txt") == "manual" && !fs::exists(rig.pair.b / L"dropped.txt"),
          "cancel affected file manager");
}

void pinned(const fs::path& from, const char* why) {
    auto to = from;
    to += L"-moved";
    const bool moved = MoveFileW(from.c_str(), to.c_str()) != FALSE;
    const DWORD error = moved ? ERROR_SUCCESS : GetLastError();
    if (moved)
        MoveFileW(to.c_str(), from.c_str());
    check(!moved && error == ERROR_SHARING_VIOLATION, why);
}

std::shared_ptr<Transfer> stage(const fs::path& path, const FileFolder& folder, wstring& saved) {
    auto source = Transfer::send_file(path.wstring(), true);
    check(bool(source), "open source");
    auto incoming = Transfer::offer(source->description());
    check(incoming && folder.prepare(*incoming, saved), "prepare");
    check(source->reply(
              -1, [&](string packet) { return incoming->receive(string_view(packet).substr(17)) >= 0; }) &&
              incoming->done(),
          "stage bytes");
    return incoming;
}

void directory_pins() {
    Scratch s;
    const auto leaf = s.b / L"接收";
    fs::create_directory(leaf);
    write_file(s.a / "v", "contents");
    {
        FileFolder folder;
        check(folder.open(s.b.wstring(), L"接收"), "open relative folder");
        auto all = [&] {
            pinned(leaf, "leaf pin");
            pinned(s.b, "root pin");
            pinned(s.dir, "ancestor pin");
        };
        all(); // nothing staged: the original failure
        const bool removed = RemoveDirectoryW(leaf.c_str()) != FALSE;
        const DWORD error = GetLastError();
        check(!removed && error == ERROR_SHARING_VIOLATION, "delete pin");
        wstring saved;
        auto incoming = stage(s.a / "v", folder, saved);
        all();
        check(!fs::exists(leaf / "v"), "premature publish");
        check(incoming->commit([] { return true; }), "commit under own pins");
        all();
        check(read_file(leaf / "v") == "contents" &&
                  read_file((leaf / "v").wstring() + L":Zone.Identifier").find("ZoneId=3") != string::npos,
              "content and MOTW");
    }
    bool moved{};
    for (int i = 0; i < 100 && !moved; ++i) { // tolerate a brief antivirus scan
        moved = MoveFileW(leaf.c_str(), (s.b / L"renamed").c_str()) != FALSE;
        if (!moved)
            std::this_thread::sleep_for(20ms);
    }
    check(moved, "pins released");
}

void no_overwrite() {
    Scratch s;
    write_file(s.a / "report.txt", "incoming");
    FileFolder folder;
    wstring saved;
    check(folder.open(s.b.wstring()), "open destination");
    auto collide = [&](std::shared_ptr<Transfer> incoming) {
        const bool published = incoming->commit([] { return true; });
        const DWORD error = GetLastError();
        check(!published && (error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS),
              "late collision");
    };
    auto first = stage(s.a / "report.txt", folder, saved);
    check(saved == L"report.txt", "original name");
    write_file(s.b / "REPORT.TXT", "winner");
    collide(std::move(first));
    check(read_file(s.b / "report.txt") == "winner", "existing file preserved");

    auto second = stage(s.a / "report.txt", folder, saved);
    check(saved == L"report (2).txt" && second->commit([] { return true; }), "next free name");
    check(read_file(s.b / saved) == "incoming" && read_file(s.b / "report.txt") == "winner",
          "both files kept");

    auto third = stage(s.a / "report.txt", folder, saved);
    fs::create_directory(s.b / saved);
    collide(std::move(third));
    check(fs::is_directory(s.b / saved), "existing directory preserved");
    check(std::distance(fs::directory_iterator(s.b), fs::directory_iterator{}) == 3, "no staged leftovers");
}

void cancel_during_commit() {
    Pair p;
    p.hold_done = true;
    write_file(p.a / "v", "contents");
    p.viewer.enqueue({p.push(L"v")});
    p.wait([&] { return p.stalled.load(); }, "host committed");
    p.viewer.snapshot(p.view);
    check(read_file(p.b / "v") == "contents", "published before confirmation");
    const auto before = p.view.version;
    p.viewer.cancel();
    p.wait([&] { return p.view.version != before; }, "cancel processed");
    check(p.view.jobs.front().status == FileStatus::running, "saved file reported as canceled");
    p.hold_done = false; // within transmit()'s roughly 2 s retry budget
    p.wait([&] { return p.view.jobs.front().status == FileStatus::done; }, "true final state");
}

void source_writer() {
    Scratch s;
    const auto path = s.a / "v";
    write_file(path, "contents");
    auto source = Transfer::send_file(path.wstring(), true);
    check(source && source->settled(), "idle source");
    std::this_thread::sleep_for(50ms); // distinct timestamp tick
    {
        Handle writer(CreateFileW(path.c_str(), GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                  OPEN_EXISTING, 0, nullptr));
        DWORD n{};
        check(writer && WriteFile(writer.value, "CONTENTS", 8, &n, nullptr) && n == 8, "in-place write");
        check(!source->settled(), "open writer accepted");
    }
    check(!source->settled(), "changed source accepted");
}

void exchange() {
    Pair p;
    string large(chunk * 7 + 27, '!');
    large[chunk + 1] = '\0';
    write_file(p.a / L"照片.bin", large);
    write_file(p.a / "empty", "");
    write_file(p.b / "report.txt", "report");
    p.viewer.browse(false, {}, {}, 1);
    p.viewer.browse(true, {}, L"接收", 2);
    p.wait(
        [&] {
            return p.view.panes[0] && p.view.panes[1] && p.view.panes[0]->rows.size() == 2 &&
                   p.view.panes[1]->rows.size() == 2;
        },
        "initial folders and creation");
    check(p.view.navigation[0] == 1 && p.view.navigation[1] == 2, "per-pane navigation");
    check(p.view.panes[1]->rows.front().folder && p.view.panes[1]->rows.front().name == L"接收",
          "folders first");
    p.viewer.pause(true);
    p.viewer.enqueue({p.push(L"照片.bin", L"接收"),
                      p.push(L"empty"),
                      p.push(L"照片.bin", L"接收"),
                      {{}, true, L"", p.a.wstring(), L"report.txt", {}, 6}});
    p.wait([&] { return p.view.paused && p.view.jobs.size() == 4; }, "pause queue");
    check(!fs::exists(p.b / "empty"), "pause started file");
    p.viewer.browse(true, L"接收", {}, 3);
    p.viewer.pause(false);
    p.wait([&] { return p.view.jobs.back().status == FileStatus::done; }, "two-way queue");
    check(read_file(p.b / L"接收" / L"照片.bin") == large &&
              read_file(p.b / L"接收" / L"照片 (2).bin") == large && read_file(p.b / "empty").empty() &&
              read_file(p.a / "report.txt") == "report",
          "binary round trip, collision, zero file");
    check(read_file(p.a / "report.txt:Zone.Identifier").find("ZoneId=3") != string::npos, "MOTW");
    p.wait([&] { return !p.view.panes[1]->loading && p.view.panes[1]->rows.size() == 2 &&
                      p.view.panes[1]->path == L"接收"; }, "remote refresh after upload");
    check(p.view.navigation[0] == 1 && p.view.navigation[1] == 3, "refresh kept navigation");
    check(!p.leaked, "absolute folder appeared on wire");
    p.viewer.clear();
    p.wait([&] { return p.view.jobs.empty(); }, "clear completed");
}

void mixed_queue() {
    Pair p;
    write_file(p.a / "first.txt", "complete");
    fs::create_directory(p.a / "folder");
    p.viewer.browse(true);
    p.wait([&] { return p.view.panes[1] && !p.view.panes[1]->loading; }, "initial drop target");
    p.viewer.enqueue({p.push(L"first.txt"), p.push(L"folder")});
    p.wait([&] { return p.view.jobs.size() == 2 && p.view.jobs.back().status == FileStatus::failed; },
           "folder should be reported");
    check(p.view.jobs.front().status == FileStatus::done && read_file(p.b / "first.txt") == "complete",
          "valid drop lost to later error");
    p.wait(
        [&] { return p.view.panes[1]->rows.size() == 1 && p.view.panes[1]->rows[0].name == L"first.txt"; },
        "refresh after partial success");
}

void drive_navigation() {
    // User TEMP is typically under the hidden AppData folder. Put the
    // explicit drive path under the test working directory instead.
    Scratch visible(fs::current_path());
    Pair p;
    fs::remove(p.b);
    p.viewer.browse(true);
    p.wait([&] { return p.view.panes[1] && !p.view.panes[1]->loading; }, "missing Downloads");
    auto volume = visible.b.root_path().wstring();
    const auto mask = 1u << (towupper(volume.front()) - L'A');
    check(!p.view.panes[1]->error.empty() && (p.view.drives[1] & mask), "no drive recovery");
    p.viewer.browse(true, visible.b.wstring(), L"目标");
    p.wait(
        [&] {
            const auto& pane = p.view.panes[1];
            return pane->path == visible.b.wstring() && !pane->loading && pane->rows.size() == 1;
        },
        "browse drive and create folder");
    const auto folder = visible.b / L"目标";
    const string bytes = "explicit drive path";
    write_file(p.a / "send.txt", bytes);
    p.viewer.enqueue({p.push(L"send.txt", folder.wstring()),
                      {{}, true, folder.wstring(), p.a.wstring(), L"send.txt", {}, bytes.size()}});
    p.wait([&] { return p.view.jobs.size() == 2 && p.view.jobs.back().status == FileStatus::done; },
           "drive push and pull");
    check(read_file(folder / "send.txt") == bytes && read_file(p.a / "send (2).txt") == bytes,
          "wrong drive target");
    FileFolder checked;
    check(checked.open_shared({}, volume), "drive root");
    check(SetFileAttributesW(folder.c_str(), FILE_ATTRIBUTE_HIDDEN) &&
              !checked.open_shared({}, folder.wstring()),
          "hidden folder accepted");
    for (auto path : {LR"(C:relative)", LR"(C:\..\escape)", LR"(C:\one\..\two)", LR"(C:/forward)",
                      LR"(C:\\nested)", LR"(C:\x:stream)", LR"(1:\)", LR"(\\server\share)", LR"(\\?\C:\)"})
        check(!shared_folder(path) && !checked.open_shared(p.b.wstring(), path), "unsafe drive path");
    check(!fs::exists(p.b), "missing Downloads recreated");
}

void drop_destinations() {
    Scratch visible(fs::current_path());
    write_file(visible.b / "test.txt", "not a folder");
    auto resolve = [](const fs::path& path) {
        ComPtr<IShellItem> item;
        hr(SHCreateItemFromParsingName(path.c_str(), nullptr, IID_PPV_ARGS(&item)), "shell item");
        return drop_folder_path(item.Get());
    };
    check(resolve(visible.b) == visible.b.wstring(), "shell folder identity");
    check(resolve(visible.b / "test.txt").empty(), "file icon treated as folder");
    ComPtr<IShellItem> computer;
    hr(SHGetKnownFolderItem(FOLDERID_ComputerFolder, KF_FLAG_DEFAULT, nullptr, IID_PPV_ARGS(&computer)),
       "This PC");
    check(drop_folder_path(computer.Get()).empty() && drop_folder_path(nullptr).empty(),
          "virtual shell item became a folder");
    check(drop_folder({LONG_MIN, LONG_MIN}).empty(), "offscreen point must not choose Downloads");
}

void manual_queue() {
    struct Manual : Scratch {
        std::atomic<unsigned> offered{}, canceled{}, wire{};
        FileSession viewer{false,
                           "",
                           a.wstring(),
                           [&](string_view) {
                               ++wire;
                               return false;
                           },
                           [] { return true; },
                           [&](string id, std::shared_ptr<Transfer> item) {
                               if (!item) {
                                   ++canceled;
                                   return;
                               }
                               if (id == item->id && !item->clipboard)
                                   ++offered;
                           }};
        FileState view;
        std::thread worker{[&] { viewer.run(); }};

        ~Manual() {
            viewer.stop();
            worker.join();
        }

        void wait(const std::function<bool()>& ready) {
            const auto end = Clock::now() + 5s;
            while (Clock::now() < end) {
                viewer.snapshot(view);
                if (ready())
                    return;
                std::this_thread::sleep_for(5ms);
            }
            throw Failure("manual offer timeout");
        }
    } m;

    write_file(m.a / "letter.txt", "manual");
    FileJob job{{}, false, m.a.wstring(), {}, L"letter.txt"};
    m.viewer.browse(true);
    m.viewer.enqueue({job, job});
    m.wait([&] { return m.offered == 1 && m.view.jobs.size() == 2; });
    check(!m.viewer.automatic() && m.view.panes[1] && !m.view.panes[1]->error.empty() &&
              m.view.jobs[0].status == FileStatus::waiting && m.view.jobs[1].status == FileStatus::queued,
          "manual transfer requires consent for each file");
    const auto first = m.view.jobs[0].id;
    m.viewer.manual_update(first, FileStatus::failed);
    m.wait([&] { return m.offered == 2 && m.view.jobs[1].status == FileStatus::waiting; });
    m.viewer.manual_update(first, FileStatus::done);
    m.viewer.cancel();
    m.wait([&] { return m.canceled == 1 && m.view.jobs[1].status == FileStatus::canceled; });
    check(!m.wire && m.view.jobs[0].status == FileStatus::failed, "manual decline or stale result");
}

void paging() {
    Pair p;
    for (int i = 0; i < 710; ++i)
        write_file(p.b / ("long-filename-for-pages-" + std::to_string(i) + ".bin"), "");
    p.viewer.browse(true);
    p.wait([&] { return p.view.panes[1] && p.view.panes[1]->rows.size() == 710; }, "multi-page listing");
    check(p.pages >= 2 && !p.leaked, "bounded directory pages");
}

void reject() {
    Pair p;
    for (auto path : {L"..", L".", L"..\\elsewhere", L"\\outside", L"C:\\", L"//server", L"a\\\\b", L"CON",
                      L"f:stream", L"f.", L"first\\LPT1.doc", L"x\\a\\", L"a/b", L"x\u202e"}) {
        check(!relative_folder(path), "invalid component");
    }
    FileFolder root;
    check(root.open(p.b.wstring()) && !root.create(L"..", [] { return true; }) &&
              !root.create(L"revoked", [] { return false; }),
          "safe folder creation");
    pinned(p.b, "directory pin");
    write_file(p.dir / "other.txt", "not shared");
    fs::create_hard_link(p.dir / "other.txt", p.b / "other.txt");
    check(!root.read(L"other.txt", true), "cross-folder hard link");
    auto create = [](string path, string name) {
        return Json{{"kind", "list"}, {"id", "0011223344556677"}, {"path", path}, {"create", name}}.dump();
    };
    p.host.receive("FaaaaaaaaaaaaaaaaJ" + create("", "denied"));
    p.host.receive("F" + grant + "J" + create("..", "denied"));
    p.host.receive("F" + grant + "J" + create("", "..\\denied"));
    p.viewer.receive("F" + grant + "J" + create("", "denied"));
    p.viewer.browse(true);
    p.wait([&] { return p.view.panes[1] && !p.view.panes[1]->loading; }, "server drained");
    check(!fs::exists(p.b / "denied") && !fs::exists(p.a / "denied") && !fs::exists(p.dir / "denied"),
          "wrong grant, traversal or reverse request");
    fs::create_directory(p.a / "folder");
    write_file(p.a / "big.bin", "");
    fs::resize_file(p.a / "big.bin", file_limit + 1);
    p.viewer.enqueue({p.push(L"folder"), p.push(L"big.bin")});
    p.wait([&] { return p.view.jobs.size() == 2 && p.view.jobs.back().status == FileStatus::failed; },
           "unsupported drops");
    check(p.view.jobs.front().error.find(L"文件夹") != wstring::npos &&
              p.view.jobs.back().error.find(L"128") != wstring::npos,
          "visible rejection");
}

void interruption(bool revoke) {
    Pair p;
    p.hold = true;
    write_file(p.a / "large.bin", string(chunk * 16, 'x'));
    p.viewer.enqueue({p.push(L"large.bin")});
    p.wait([&] { return p.stalled.load(); }, "in-flight");
    if (revoke)
        p.allowed = false;
    else
        p.viewer.cancel();
    p.wait(
        [&] {
            return fs::is_empty(p.b) &&
                   (revoke ? !p.host.alive() && !p.viewer.alive()
                           : !p.view.jobs.empty() && p.view.jobs.front().status == FileStatus::canceled);
        },
        "cancel removed partial file");
    if (!revoke) {
        p.hold = false;
        p.viewer.retry(p.view.jobs.front().id);
        p.wait([&] { return p.view.jobs.front().status == FileStatus::done; }, "retry");
    }
}

void commit_gate() {
    Scratch s;
    write_file(s.a / "v", "contents");
    auto source = Transfer::send_file((s.a / "v").wstring(), true);
    auto receiver = Transfer::offer(source->description());
    FileFolder folder;
    wstring saved;
    check(folder.open(s.b.wstring()) && folder.prepare(*receiver, saved), "prepare");
    check(source->reply(
              -1, [&](string packet) { return receiver->receive(string_view(packet).substr(17)) == 8; }),
          "receive staged bytes");
    check(receiver->done() && !fs::exists(s.b / "v"), "premature publish");
    int checks{};
    check(!receiver->commit([&] { return ++checks == 1; }) && checks == 2 && !fs::exists(s.b / "v"),
          "revoke at publish");
    receiver.reset();
    check(fs::is_empty(s.b), "staged cleanup");
}

} // namespace

int main() {
    try {
        Com com(COINIT_APARTMENTTHREADED);
        queued_size();
        copy_cancel();
        copy_revoked();
        copy_keeps_existing();
        copy_isolated();
        copy_full_queue();
        std::cout << "PASS native dialog, cancel isolation, revoke, collision, queue sizes\n";
        exchange();
        std::cout << "PASS exchange\n";
        drive_navigation();
        std::cout << "PASS drive_navigation\n";
        drop_destinations();
        std::cout << "PASS drop_destinations\n";
        manual_queue();
        std::cout << "PASS manual queue\n";
        mixed_queue();
        std::cout << "PASS mixed queue\n";
        paging();
        std::cout << "PASS paging\n";
        reject();
        std::cout << "PASS reject\n";
        interruption(false);
        interruption(true);
        commit_gate();
        std::cout << "PASS commit_gate\n";
        directory_pins();
        std::cout << "PASS directory_pins\n";
        no_overwrite();
        std::cout << "PASS no_overwrite\n";
        source_writer();
        std::cout << "PASS source_writer\n";
        cancel_during_commit();
        std::cout << "PASS cancel_during_commit\n";
        std::cout << "PASS two panes, paging, queue, binary, collision, manual and automatic boundaries, "
                     "cancel, retry and revoke\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << " (Win32 " << GetLastError() << ")\n";
        return 1;
    }
}

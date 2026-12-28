#include "test_clipboard.hpp"
#include "clipboard_cache.hpp"
#include <iostream>
#include <winioctl.h>

using namespace nl;
using namespace nl::win;
using namespace nl::win::test;

namespace {
template <class Predicate> void until(Predicate ready, const char* problem, Clock::duration limit = 3s) {
    auto end = Clock::now() + limit;
    while (!ready()) {
        check(Clock::now() < end, problem);
        std::this_thread::sleep_for(2ms);
    }
}

constexpr auto first = "aaaaaaaaaaaaaaaa", second = "bbbbbbbbbbbbbbbb";

struct Pair {
    std::shared_ptr<TestClipboard> a = std::make_shared<TestClipboard>(), b = std::make_shared<TestClipboard>();
    std::mutex mutex;
    std::deque<std::pair<bool, string>> network;
    std::atomic<int> sent{}, texts{}, blocks{};
    bool hold{}, duplicate{}, synthesize{};
    string refuse;
    ClipboardSync viewer{a, first, second, true, [&](string_view p) { return send(true, p); }, [&] { return a->allowed.load(); }};
    ClipboardSync host{b, second, first, false, [&](string_view p) { return send(false, p); }, [&] { return b->allowed.load(); }};
    std::thread left, right;

    Pair() = default;

    void start() {
        left = std::thread([&] { viewer.run(); });
        right = std::thread([&] { host.run(); });
    }

    ~Pair() {
        viewer.stop();
        host.stop();
        if (left.joinable())
            left.join();
        if (right.joinable())
            right.join();
    }

    bool send(bool from_viewer, string_view p) {
        std::lock_guard lock(mutex);
        if (synthesize && from_viewer && p[37] == 'A' && static_cast<unsigned char>(p[54]) != 255) {
            synthesize = false;
            a->synthesize_format();
            return false;
        }
        auto fault = refuse.find(p[37]);
        if (fault != string::npos) {
            refuse.erase(fault, 1);
            return false;
        }
        if (hold)
            network.emplace_back(from_viewer, p);
        else {
            auto& dest = from_viewer ? host : viewer;
            dest.receive(string(p));
            if (duplicate && (p[37] == 'B' || p[37] == 'A'))
                dest.receive(string(p));
        }
        ++sent;
        texts += p[37] == 'T';
        blocks += p[37] == 'B';
        return true;
    }

    void release() {
        std::lock_guard lock(mutex);
        hold = false;
        for (auto& [from_viewer, data] : network)
            (from_viewer ? host : viewer).receive(std::move(data));
        network.clear();
    }

    bool waiting(ClipboardSync& side) {
        auto& port = &side == &viewer ? a : b;
        return side.paste(port->sequence()) == ClipboardSync::Paste::pending;
    }

    bool can_paste(ClipboardSync& side) {
        auto& port = &side == &viewer ? a : b;
        return side.paste(port->sequence()) == ClipboardSync::Paste::ready;
    }

    void copy_text(bool from_viewer, string text, bool delayed = false) {
        auto& source = from_viewer ? a : b;
        auto& destination = from_viewer ? b : a;
        auto& worker = from_viewer ? viewer : host;
        int before = destination->writes;
        source->copy({text}, ClipResult::ok, delayed);
        worker.changed();
        until([&] { return destination->writes > before && !waiting(worker); }, "text not delivered");
        check(destination->value().text == text && can_paste(worker), "text was not confirmed");
    }
};

void basic() {
    Pair pair;
    pair.start();
    pair.viewer.changed();
    pair.host.changed();
    pair.host.receive("C" + string(first) + second + string("\0\0\0\3Tstale", 10));
    std::this_thread::sleep_for(80ms);
    check(!pair.a->reads && !pair.b->reads && !pair.sent && !pair.b->writes, "copied prior content or stale token");
    pair.b->busy_writes = 3;
    pair.a->busy_reads = 2;
    pair.copy_text(true, "双向复制\r\n😺", true);
    pair.host.changed();
    pair.viewer.changed();
    pair.copy_text(false, string(text_limit, 'z'));
    pair.copy_text(true, "同一段文字");
    pair.copy_text(true, "同一段文字");
    check(pair.texts == 4 && pair.a->writes == 1 && pair.b->writes == 3, "reflection or spurious deduplication");
}

void ignored() {
    for (bool side : {true, false}) {
        Pair pair;
        pair.start();
        auto& source = side ? pair.a : pair.b;
        auto& stream = side ? pair.viewer : pair.host;
        for (int i = 0; i < 3; ++i) {
            source->copy({"never share this"}, ClipResult::ignored);
            stream.changed();
            until([&] { return source->reads == i + 1 && !pair.waiting(stream); }, "exclusion not observed");
        }
        check(!pair.texts && !pair.can_paste(stream), "exclusion leaked or pasted old content");
        pair.copy_text(!side, "other side after protected copies");
    }
}

void simultaneous() {
    Pair pair;
    pair.hold = true;
    pair.start();
    pair.a->copy({"viewer wins"});
    pair.b->copy({"simultaneous host"});
    pair.host.changed();
    pair.viewer.changed();
    until([&] { return pair.sent == 2; }, "queued simultaneous copies");
    pair.release();
    until([&] { return !pair.waiting(pair.viewer) && !pair.waiting(pair.host); }, "collision deadlock");
    check(pair.a->value().text == "viewer wins" && pair.b->value().text == "viewer wins", "collision lost");
    pair.copy_text(false, "later host wins");
}

void after_write() {
    Pair pair;
    pair.b->after_write = [&] { pair.b->copy({"newer"}); };
    pair.start();
    pair.a->copy({"first"});
    pair.viewer.changed();
    until([&] { return pair.a->value().text == "newer"; }, "new copy after publish was lost");
    check(pair.texts == 2, "echo after publish");
}

void before_write() {
    enum class Change { format, copy, cancel, stop };
    for (int busy : {0, 3})
        for (auto change : {Change::format, Change::copy, Change::cancel, Change::stop}) {
            std::atomic<bool> hit{};
            std::shared_ptr<TestClipboard> port;
            {
                Pair pair;
                port = pair.a;
                port->before_write = [&] {
                    if (port->writes != 1 || hit)
                        return;
                    if (change == Change::format)
                        port->synthesize_format();
                    if (change == Change::copy)
                        port->copy({"local wins"});
                    if (change == Change::cancel)
                        pair.viewer.cancel();
                    if (change == Change::stop)
                        pair.viewer.stop();
                    hit = true;
                };
                pair.start();
                pair.copy_text(false, "base");
                port->busy_writes = busy;
                pair.b->copy({"next"});
                pair.host.changed();
                until([&] { return hit.load(); }, "commit not reached");
                pair.viewer.changed();
                if (change == Change::format)
                    until([&] { return port->writes == 2; }, "own format canceled commit");
                if (change == Change::copy)
                    until([&] { return pair.b->value().text == "local wins"; }, "local copy lost");
                if (change == Change::cancel)
                    pair.copy_text(false, "after");
            } // Check the final clipboard after both workers have exited.
            const auto text = change == Change::format   ? "next"
                              : change == Change::copy   ? "local wins"
                              : change == Change::cancel ? "after"
                                                         : "base";
            const int writes = change == Change::format || change == Change::cancel ? 2 : 1;
            check(port->value().text == text && port->writes == writes, "stale clipboard commit");
        }
}

void synthetic_format() {
    Pair pair;
    pair.start();
    pair.copy_text(false, "host copy");
    int before = pair.sent;
    pair.a->synthesize_format();
    const auto pressed = pair.a->sequence();
    pair.a->synthesize_format();
    pair.viewer.changed();
    until([&] { return !pair.waiting(pair.viewer); }, "synthesized format handling");
    check(pair.sent == before && pair.can_paste(pair.viewer), "own clipboard blocked paste or displaced an update");
    check(pair.viewer.paste(pressed) == ClipboardSync::Paste::ready, "paste between formats was blocked");
    pair.copy_text(false, "next copy");
    check(pair.viewer.paste(pressed) == ClipboardSync::Paste::blocked, "old paste used a newer copy");
    pair.copy_text(true, "still bidirectional");
}

void format_during_transfer() {
    Pair pair;
    pair.synthesize = true;
    pair.start();
    pair.copy_text(false, "host text");
    auto next = documents(*pair.b);
    pair.b->copy(next);
    pair.host.changed();
    until([&] { return !pair.waiting(pair.host); }, "batch stuck after format change");
    check(pair.a->writes == 2 && pair.can_paste(pair.host), "format change canceled incoming batch");
    verify_documents(next, *pair.a);
}

void format_while_busy() {
    Pair pair;
    pair.start();
    pair.copy_text(false, "host text");
    const auto original = pair.a->sequence();
    int before = pair.sent;
    pair.a->busy_reads = 60;
    pair.a->synthesize_format();
    pair.viewer.changed();
    until([&] { return !pair.waiting(pair.viewer); }, "busy clipboard did not settle");
    check(pair.sent == before && pair.can_paste(pair.viewer) &&
              pair.viewer.paste(original) == ClipboardSync::Paste::ready, "busy format change blocked paste");
}

void files(bool duplicate) {
    Pair pair;
    pair.duplicate = duplicate;
    auto one = documents(*pair.a);
    auto two = documents(*pair.b);
    pair.start();
    pair.a->copy(one);
    pair.viewer.changed();
    until([&] { return !pair.waiting(pair.viewer); }, "files stuck");
    check(pair.b->writes == 1 && pair.can_paste(pair.viewer), "file batch not confirmed");
    verify_documents(one, *pair.b);
    pair.b->copy(two);
    pair.host.changed();
    until([&] { return !pair.waiting(pair.host); }, "reverse files stuck");
    check(pair.a->writes == 1 && pair.can_paste(pair.host), "reverse file batch not confirmed");
    verify_documents(two, *pair.a);
}

void changed_source() {
    Pair pair;
    pair.hold = true;
    auto one = documents(*pair.a);
    pair.start();
    pair.a->copy(one);
    pair.viewer.changed();
    until([&] { return pair.sent == 1; }, "file offer");
    std::ofstream(fs::path(one.files.back()), std::ios::app) << "edited";
    pair.release();
    until([&] { return pair.host.status() == ClipboardSync::Status::failed; }, "mutation not canceled");
    check(!pair.can_paste(pair.viewer) && !pair.b->writes && pair.b->value().text == "before consent", "partial publish");
    check(fs::is_empty(pair.b->root()), "mutation cache remnants");
    pair.copy_text(false, "recovered");
}

void busy_network() {
    Pair pair;
    pair.refuse = "TFABDYYSX";
    pair.start();
    pair.copy_text(true, "busy channel");
    auto content = documents(*pair.a);
    pair.a->copy(content);
    pair.viewer.changed();
    until([&] { return !pair.waiting(pair.viewer); }, "busy queue didn't recover");
    check(pair.can_paste(pair.viewer), "missing final receipt");
    verify_documents(content, *pair.b);
    pair.a->copy({"skipped"}, ClipResult::ignored);
    pair.viewer.changed();
    until([&] { return !pair.waiting(pair.viewer); }, "private copy stuck");
    check(!pair.can_paste(pair.viewer), "stale paste");
    pair.b->copy({"host only"}, ClipResult::ignored);
    pair.host.changed();
    until([&] { return pair.can_paste(pair.viewer); }, "remote paste not restored");
    pair.b->busy_writes = 40;
    pair.a->copy(content);
    pair.viewer.changed();
    until([&] { return pair.b->busy_writes < 40; }, "second commit");
    pair.host.cancel();
    until([&] { return !pair.waiting(pair.viewer); }, "cancellation failed");
    std::lock_guard guard(pair.mutex);
    check(pair.refuse.empty() && !pair.can_paste(pair.viewer), "busy message coverage");
}

void invalid() {
    Pair pair;
    pair.start();
    auto one = documents(*pair.a);
    for (const ClipboardContent& content : std::vector<ClipboardContent>{
             {string(text_limit + 1, 'o')}, {string("a\0b", 3)}, {string("\xff", 1)},
             {{}, {one.files[1], one.files[1]}}, {{}, {pair.a->dir.wstring()}},
             {{}, {one.files[1] + L":unwanted"}}, {{}, {L"\\\\invalid.invalid\\share\\file.txt"}},
             {{}, std::vector<wstring>(clipboard_files + 1, one.files[0])}}) {
        int previous = pair.a->reads;
        pair.a->copy(content);
        pair.viewer.changed();
        until([&] { return pair.a->reads > previous && !pair.waiting(pair.viewer); }, "invalid copy stuck");
        check(!pair.can_paste(pair.viewer) && !pair.b->writes, "published invalid clipboard");
    }
    pair.copy_text(true, "after invalid data");
}

void short_paths() {
    TestClipboard port;
    const auto source = port.dir / L"Long report name.html";
    std::ofstream(source) << "test";
    wchar_t alias[MAX_PATH]{};
    auto length = GetShortPathNameW(source.c_str(), alias, MAX_PATH);
    check(length && length < MAX_PATH, "get short path");
    if (!_wcsicmp(alias, source.c_str())) {
        std::cout << "8.3 names unavailable on this volume\n";
        return;
    }
    auto item = Transfer::send_file(alias, true);
    check(item && item->name == "Long report name.html", "short path did not preserve the real name");
    auto root = fs::path(alias).parent_path() / port.root().filename();
    {
        ClipboardStage stage;
        check(stage.create(root, {item}, item->size), "short cache root");
        stage.published = true;
        fs::last_write_time(stage.path, fs::file_time_type::clock::now() - 30h);
    }
    clean_clipboard_cache(root);
    check(fs::is_empty(root), "short cache root cleanup");
    const auto hidden = port.dir / L"Long report \u202ename.html";
    std::ofstream(hidden) << "test";
    length = GetShortPathNameW(hidden.c_str(), alias, MAX_PATH);
    check(length && length < MAX_PATH && !Transfer::send_file(alias, true), "short path hid a rejected name");
}

void cache() {
    TestClipboard port;
    const auto root = port.root();
    check(fs::create_directory(root), "create cache");
    auto item = Transfer::offer({{"id", first}, {"type", "file"}, {"name", "item.txt"}, {"size", 4}});
    check(bool(item), "cache item");
    const auto unrelated = root / (L"NL-" + random_name());
    fs::create_directory(unrelated);
    std::ofstream(unrelated / "keep") << "other";
    const auto now = fs::file_time_type::clock::now();
    fs::last_write_time(unrelated, now - 48h);
    auto publish = [&](auto date, bool extra = false) {
        ClipboardStage stage;
        check(stage.create(root, {item}, 4), "create batch");
        check(!MoveFileW(stage.path.c_str(), (root / "moved").c_str()), "stage could be renamed");
        std::ofstream(fs::path(stage.content.files[0])) << "test";
        if (extra)
            std::ofstream(stage.path / "extra.txt") << "keep";
        stage.published = true;
        fs::last_write_time(stage.path, date);
        return stage.path;
    };
    auto fresh = publish(now);
    auto expired = publish(now - 30h, true);
    clean_clipboard_cache(root);
    check(bytes(unrelated / "keep") == "other" && bytes(fresh / "item.txt") == "test" &&
              !fs::exists(expired / "item.txt") && bytes(expired / "extra.txt") == "keep",
          "removed unrelated content or expired batch left behind");
    auto old = publish(now - 3h);
    // Use logical lengths on sparse test files to exercise the quota
    // without transmitting hundreds of MiB through the test channel.
    std::vector<fs::path> batches{old};
    for (int i = 0; i < 3; ++i)
        batches.push_back(publish(now - std::chrono::minutes(i + 20)));
    for (size_t i = 0; i < batches.size(); ++i) {
        auto file = batches[i] / "item.txt";
        Handle sparse(CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        DWORD done{};
        check(sparse && DeviceIoControl(sparse.value, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &done, nullptr),
              "sparse test file");
        LARGE_INTEGER length{};
        length.QuadPart = file_limit;
        check(SetFilePointerEx(sparse.value, length, nullptr, FILE_BEGIN) && SetEndOfFile(sparse.value), "logical length");
        sparse.reset();
        fs::last_write_time(batches[i], now - (i ? 40min : 180min));
    }
    auto next = publish(now);
    check(!fs::exists(old) && fs::exists(fresh) && fs::exists(next), "quota cleanup");
}

void cancel_batch() {
    Pair pair;
    auto one = documents(*pair.a);
    pair.b->busy_writes = 40;
    pair.start();
    pair.a->copy(one);
    pair.viewer.changed();
    until([&] { return pair.b->busy_writes < 40; }, "did not reach commit");
    pair.host.cancel();
    until([&] { return !pair.waiting(pair.viewer) && pair.host.status() == ClipboardSync::Status::failed; },
          "batch not canceled");
    check(!pair.b->writes && fs::is_empty(pair.b->root()) && !pair.can_paste(pair.viewer), "files after cancel");
    pair.copy_text(false, "new copy after cancellation");
}

void locked_batch() {
    TestClipboard port;
    const auto root = port.root();
    const auto item = Transfer::offer({{"id", first}, {"type", "file"}, {"name", "held.txt"}, {"size", 4}});
    Handle busy;
    fs::path path;
    {
        ClipboardStage stage;
        check(item && stage.create(root, {item}, 4), "create blocked batch");
        path = stage.path;
        std::ofstream(path / "held.txt") << "data";
        stage.complete = 1;
        busy = Handle(CreateFileW(stage.content.files.front().c_str(), GENERIC_READ, FILE_SHARE_READ,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        check(bool(busy), "hold completed file");
    }
    check(fs::exists(path / "held.txt"), "open file unexpectedly removed");
    busy.reset();
    fs::last_write_time(path, fs::file_time_type::clock::now() - 30h);
    clean_clipboard_cache(root);
    check(fs::is_empty(root), "canceled file lost its cache index");
}

void revoke() {
    Pair pair;
    pair.b->busy_writes = 50;
    pair.start();
    pair.a->copy({"do not publish"});
    pair.viewer.changed();
    until([&] { return pair.b->busy_writes < 50; }, "busy writer");
    pair.b->allowed = false;
    pair.a->allowed = false;
    until([&] { return !pair.viewer.alive() && !pair.host.alive(); }, "revocation ignored");
    check(!pair.b->writes && !pair.waiting(pair.viewer) && !pair.can_paste(pair.viewer), "pending paste after revocation");
}
} // namespace

int main() {
    int failures = 0;
    auto run = [&](const char* name, auto test) {
        try {
            test();
            std::cout << "PASS " << name << "\n";
        } catch (const std::exception& e) {
            ++failures;
            std::cerr << "FAIL " << name << " " << e.what() << "\n";
        }
    };
    run("fresh copies, delayed rendering and contention", basic);
    run("ignored copies and revision clock", ignored);
    run("simultaneous copies", simultaneous);
    run("missed change after publish", after_write);
    run("clipboard changes immediately before publish", before_write);
    run("late synthesized formats", synthetic_format);
    run("synthesized format during receipt", format_during_transfer);
    run("synthesized format while busy", format_while_busy);
    run("multi-file batch", [] { files(false); });
    run("duplicate final blocks", [] { files(true); });
    run("source mutation and cleanup", changed_source);
    run("busy data channel and paste recovery", busy_network);
    run("invalid content", invalid);
    run("short paths and resolved file names", short_paths);
    run("cache retention and quota", cache);
    run("cancel staged batch", cancel_batch);
    run("clean a canceled batch after a file unlocks", locked_batch);
    run("revoke while busy", revoke);
    return failures ? 1 : 0;
}

#include "clipboard_cache.hpp"

namespace nl::win {
namespace {
using Item = std::shared_ptr<Transfer>;

string word(uint32_t n) {
    string bytes;
    for (int shift : {24, 16, 8, 0})
        bytes.push_back(char((n >> shift) & 255));
    return bytes;
}

uint32_t read_word(string_view bytes) {
    uint32_t value{};
    for (unsigned char c : bytes.substr(0, 4))
        value = (value << 8) | c;
    return value;
}

struct Batch {
    bool outbound{};
    ClipboardStage stage;
    std::vector<Item> items;
    size_t index{};
    int bytes{}, completed{};
    Clock::time_point deadline = Clock::now() + 30s;

    bool add(Item item) {
        if (!item || item->clipboard || item->size > file_limit - bytes ||
            std::any_of(items.begin(), items.end(), [&](const Item& prior) {
                return prior->id == item->id || !_wcsicmp(wide(prior->name).c_str(), wide(item->name).c_str());
            }))
            return false;
        bytes += item->size;
        items.push_back(std::move(item));
        return true;
    }

    // A timeout must close the unfinished file before its stage is removed.
    Transfer* current() const { return index < items.size() ? items[index].get() : nullptr; }
};
} // namespace

struct ClipboardSync::Impl {
    std::shared_ptr<ClipboardPort> port;
    const string outgoing, incoming;
    const bool viewer;
    Send send;
    Allowed allowed;
    std::atomic<bool> stopped{}, canceled{};
    // Publish the three fields atomically to the UI at the end of each pass.
    // Delayed rendering can move the sequence while reading a single copy.
    DWORD settled{}, initial{};
    Paste outcome = Paste::ready;
    std::atomic<Status> state{Status::idle};
    std::atomic<int> percent{};
    std::mutex mutex;
    std::condition_variable wake;
    std::deque<string> packets;
    bool changed{};
    size_t queued{};

    // Only the worker accesses the batch and logical clock. The low bit
    // gives simultaneous copies a deterministic winner (the viewer).
    uint32_t revision{};
    DWORD observed{}, origin{};
    bool paste_ready{true};
    Clock::time_point gate_due{};
    std::unique_ptr<Batch> batch;
    Clock::time_point clear_after{};

    Impl(std::shared_ptr<ClipboardPort> p, const string& local, const string& peer, bool controlling,
         Send sender, Allowed gate)
        : port(std::move(p))
        , outgoing("C" + peer + local)
        , incoming("C" + local + peer)
        , viewer(controlling)
        , send(std::move(sender))
        , allowed(std::move(gate))
        , observed(port->sequence()) {
        settled = initial = origin = observed;
    }

    bool live(bool refresh = false) {
        if (stopped)
            return false;
        const auto now = Clock::now();
        if (refresh || now >= gate_due) {
            if (!allowed())
                stopped = true;
            gate_due = now + 100ms;
        }
        return !stopped;
    }

    bool same_copy(DWORD seq) {
        // A paste can synthesize another format on our own clipboard even
        // during a transfer. Keep the original sequence valid for Ctrl+V.
        if (seq != observed && seq && port->owns_copy())
            observed = seq;
        return seq == observed;
    }

    bool current() {
        return !stopped && !canceled && same_copy(port->sequence());
    }

    // Ordered reliable channel. A refusal means this message wasn't queued.
    // Retry in order on the worker only. Every wait is interruptible, and
    // stale transfers must never delay an opt-out or a later local copy.
    bool transmit(string_view data) {
        auto packet = outgoing + word(revision) + string(data);
        const bool reply = data == "X" || data == "S" || data == "Y";
        for (unsigned tries = 0; tries < 100 && live(); ++tries) {
            if (!reply && !current())
                return false;
            if (send(packet))
                return true;
            std::unique_lock lock(mutex);
            wake.wait_for(lock, 20ms, [&] { return stopped || (!reply && canceled); });
        }
        return false;
    }

    void finish(Status result, bool cancel = false) {
        if (cancel && batch)
            transmit("X");
        batch.reset();
        state = result;
        percent = 0;
        clear_after = result == Status::idle ? Clock::time_point{} : Clock::now() + 3500ms;
    }

    bool open_next() {
        const auto item = batch->current();
        if (!item)
            return true;
        // A file near the end of a large batch starts its own timeout here.
        batch->deadline = item->deadline = Clock::now() + 30s;
        if (batch->outbound)
            return true;
        return current() && item->accept(batch->stage.content.files.at(batch->index)) &&
               transmit("A" + item->id + word(UINT32_MAX));
    }

    bool receive_files(string_view data) {
        const auto message = parse(data);
        if (!message.contains("files"))
            return false;
        const auto& list = message.at("files");
        if (!list.is_array() || list.empty() || list.size() > clipboard_files)
            return false;
        for (const auto& item : list)
            if (!item.is_object() || !batch->add(Transfer::offer(item)))
                return false;
        state = Status::receiving;
        return current() && batch->stage.create(port->root(), batch->items, batch->bytes) && open_next();
    }

    bool publish() {
        for (int retry = 0; retry < 50 && current(); ++retry) {
            if (!live(true))
                return false;
            auto expected = observed;
            const auto result = port->write(batch->stage.content, expected, [&] { return !stopped && !canceled; });
            if (result == ClipResult::ok) {
                batch->stage.published = true;
                paste_ready = true;
                origin = observed = expected;
                transmit("Y");
                finish(Status::ready);
                return true;
            }
            if (result == ClipResult::ignored && current() && expected != observed)
                continue;
            if (result != ClipResult::busy)
                break;
            std::this_thread::sleep_for(20ms);
        }
        return false;
    }

    void update_progress(const Transfer& file) {
        batch->deadline = Clock::now() + 30s;
        percent = batch->bytes ? int((100LL * batch->completed + int64_t(file.size) * file.percent()) /
                                     batch->bytes) : 0;
        if (file.done()) {
            batch->completed += file.size;
            ++batch->index;
        }
    }

    bool send_block(string block) { return current() && transmit(block); }

    bool command(string_view data) {
        if (!batch || !current())
            return false;
        if (data == "X") {
            finish(Status::failed);
            return true;
        }
        if (batch->outbound && data == "Y" && !batch->current()) {
            paste_ready = true;
            finish(batch->items.empty() ? Status::idle : Status::ready);
            return true;
        }
        if (!batch->outbound && data == "D" && !batch->current() && !batch->items.empty())
            return publish();
        // The sender can retry the last window while a disk flush is in
        // progress. Late duplicate chunks and receipts from a finished file
        // cannot be allowed to cancel the next file or the final commit.
        if (data.size() >= 21 && (data[0] == 'A' || data[0] == 'B') &&
            std::any_of(batch->items.begin(), batch->items.begin() + batch->index,
                        [&](const Item& done) { return done->id == data.substr(1, 16); }))
            return true;
        const auto file = batch->current();
        if (!file || data.size() < 21 || data.substr(1, 16) != file->id)
            return false;
        if (batch->outbound && data[0] == 'A' && data.size() == 21) {
            const uint32_t n = read_word(data.substr(17));
            if (n == UINT32_MAX && !file->waiting())
                return true;
            if ((n != UINT32_MAX && n > uint32_t(file->size)) ||
                !file->reply(n == UINT32_MAX ? -1 : int(n), [&](string block) { return send_block(std::move(block)); }))
                return false;
            update_progress(*file);
            if (!file->done())
                return true;
            if (batch->current())
                return open_next();
            // No file becomes visible until all remote bytes have arrived
            // and every source still matches the handle selected at copy time.
            return std::all_of(batch->items.begin(), batch->items.end(), [](const auto& it) {
                       return it->unchanged();
                   }) && current() && transmit("D");
        }
        if (!batch->outbound && data[0] == 'B' && data.size() <= chunk + 21) {
            const int n = file->receive(data.substr(17));
            if (n < 0)
                return false;
            if (file->done())
                ++batch->stage.complete;
            if (!current() || !transmit("A" + file->id + word(n)))
                return false;
            update_progress(*file);
            return !file->done() || open_next();
        }
        return false;
    }

    bool offer(ClipboardContent& content) {
        batch = std::make_unique<Batch>();
        batch->outbound = true;
        state = Status::sending;
        if (content.files.empty()) {
            // Send short-lived text as binary UTF-8. JSON escaping must not
            // truncate a large copy or impose an extra round trip on paste.
            if (content.text.empty() || content.text.size() > text_limit ||
                content.text.find('\0') != string::npos || wide(content.text).empty())
                return false;
            return current() && transmit("T" + content.text);
        }
        if (content.files.size() > clipboard_files)
            return false;
        Json list = Json::array();
        for (const auto& path : content.files) {
            if (!current() || !batch->add(Transfer::send_file(path, true)))
                return false;
            list.push_back(batch->items.back()->description());
        }
        return current() && transmit("F" + Json{{"files", std::move(list)}}.dump());
    }

    void local_copy() {
        auto seq = port->sequence();
        if (same_copy(seq))
            return;
        origin = observed = seq;
        ClipboardContent content;
        auto result = ClipResult::ignored;
        for (int retry = 0; seq && retry < 50 && current(); ++retry) {
            if (!live(true))
                return;
            content = {};
            result = port->read(content, seq);
            observed = seq;
            if (result != ClipResult::busy)
                break;
            std::this_thread::sleep_for(20ms);
        }
        paste_ready = false;
        if (batch)
            finish(Status::idle, true);
        // Supersede the previous clipboard even if this copy is excluded.
        revision = ((revision >> 1) + 1) * 2 + uint32_t(viewer);
        if (result == ClipResult::ok && offer(content))
            return;
        finish(result == ClipResult::ignored ? Status::idle : Status::skipped);
        transmit("S");
    }

    void message(string_view packet) {
        packet.remove_prefix(incoming.size());
        const auto rev = read_word(packet);
        packet.remove_prefix(4);
        if (packet.empty() || !rev || rev >= 0xfffffff0)
            return;
        if (packet == "S") {
            // Synchronize the logical clock even when the copy is private
            // or unsupported. This carries no format, name, bytes or reason.
            if (rev > revision) {
                if (batch)
                    finish(Status::failed);
                revision = rev;
                // A newer remote-only clipboard (for example an image)
                // can always be pasted on the remote desktop itself.
                paste_ready = true;
            }
            return;
        }
        if (packet.front() == 'T' || packet.front() == 'F') {
            if (bool(rev & 1) == viewer)
                return;
            if (rev <= revision) {
                if (rev < revision)
                    transmit("S");
                return;
            }
            finish(Status::idle, true);
            revision = rev;
            paste_ready = true;
            if (!current()) {
                transmit("X");
                return;
            }
            batch = std::make_unique<Batch>();
            const auto data = packet.substr(1);
            if (packet.front() == 'T') {
                if (!data.empty() && data.size() <= text_limit && data.find('\0') == string_view::npos &&
                    !wide(data).empty()) {
                    batch->stage.content.text = string(data);
                    if (publish())
                        return;
                }
            } else if (receive_files(data))
                return;
            finish(Status::failed, true);
        } else if (batch && rev == revision && !command(packet))
            finish(Status::failed, true);
    }

    void run() {
        Com apartment;
        while (!stopped) {
            string packet;
            {
                std::unique_lock lock(mutex);
                wake.wait_for(lock, batch ? 100ms : 500ms, [&] {
                    return stopped || canceled || changed || !packets.empty();
                });
                if (stopped)
                    break;
                changed = false;
                if (!packets.empty()) {
                    packet = std::move(packets.front());
                    queued -= packet.size();
                    packets.pop_front();
                }
            }
            try {
                if (!live())
                    break;
                if (canceled.exchange(false))
                    finish(Status::failed, true);
                // Sequence numbers are cheap and also repair a missed
                // notification or a copy racing the end of our own write.
                local_copy();
                if (!packet.empty() && live())
                    message(packet);
                const auto now = Clock::now();
                if (batch) {
                    auto pending = batch->current();
                    if (now >= batch->deadline ||
                        (pending && !pending->retry(now, [&](string block) { return send_block(std::move(block)); })))
                        finish(Status::failed, true);
                } else if (clear_after != Clock::time_point{} && now >= clear_after)
                    finish(Status::idle);
            } catch (const std::exception&) {
                // An unreadable format, missing disk or locked cache must not
                // tear down the remote desktop or leak paths into its logs.
                finish(Status::failed, true);
            }
            std::lock_guard lock(mutex);
            initial = origin;
            settled = observed;
            outcome = state == Status::sending ? Paste::pending : paste_ready ? Paste::ready : Paste::blocked;
        }
        stopped = true;
        batch.reset();
        state = Status::idle;
        percent = 0;
    }
};

ClipboardSync::ClipboardSync(std::shared_ptr<ClipboardPort> port, string local, string peer, bool viewer,
                             Send send, Allowed allowed)
    : impl(std::make_unique<Impl>(std::move(port), local, peer, viewer, std::move(send), std::move(allowed))) {}

ClipboardSync::~ClipboardSync() = default;

void ClipboardSync::run() { impl->run(); }

void ClipboardSync::changed() {
    std::lock_guard lock(impl->mutex);
    impl->changed = true;
    impl->wake.notify_one();
}

void ClipboardSync::receive(string packet) {
    if (packet.size() < 38 || packet.size() > clipboard_packet || !packet.starts_with(impl->incoming))
        return;
    std::lock_guard lock(impl->mutex);
    if (impl->stopped)
        return;
    if (impl->packets.size() >= 32 || impl->queued + packet.size() > 1024 * 1024) {
        impl->canceled = true;
        impl->packets.clear();
        impl->queued = 0;
    } else {
        impl->queued += packet.size();
        impl->packets.push_back(std::move(packet));
    }
    impl->wake.notify_one();
}

void ClipboardSync::cancel() {
    std::lock_guard lock(impl->mutex);
    impl->canceled = true;
    impl->wake.notify_one();
}

void ClipboardSync::stop() {
    std::lock_guard lock(impl->mutex);
    impl->stopped = true;
    impl->wake.notify_one();
}

int ClipboardSync::progress() const { return impl->percent; }

ClipboardSync::Status ClipboardSync::status() const { return impl->state; }

bool ClipboardSync::alive() const { return !impl->stopped; }

ClipboardSync::Paste ClipboardSync::paste(DWORD sequence) const {
    const auto current = impl->port->sequence();
    std::lock_guard lock(impl->mutex);
    if (impl->stopped)
        return Paste::blocked;
    if (current != impl->settled)
        return Paste::pending;
    // A paste can land between two delayed formats of this same copy.
    // DWORD subtraction also handles the sequence counter wrapping.
    return sequence - impl->initial <= impl->settled - impl->initial ? impl->outcome : Paste::blocked;
}
} // namespace nl::win

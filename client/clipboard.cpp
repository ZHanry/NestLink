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
    char format{};
    string blob;
    size_t next{}, confirmed{};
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

    struct Packet {
        string data;
        DWORD at{}; // Clipboard sequence when the packet arrived.
    };

    std::deque<Packet> packets;
    bool changed{};
    std::optional<DWORD> requested;
    bool can_request{true}, displaced{};
    string recent_text;
    uint32_t recent_revision{}, retry_revision{};
    Clock::time_point forget_text{};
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
        for (int retry = 0; retry < 150 && current(); ++retry) {
            if (!live(true))
                return false;
            auto expected = observed;
            const auto result =
                port->write(batch->stage.content, expected, [&] { return !canceled && live(true); });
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

    // Large text and screenshots stay in memory. The four-chunk window is
    // independent of the number of frames being drawn by the viewer.
    bool blob_command(string_view data) {
        auto& b = *batch;
        if (data.size() < 5)
            return false;
        const auto pos = size_t(read_word(data.substr(1)));
        const size_t bytes = b.bytes;
        b.deadline = Clock::now() + 30s;
        if (b.outbound) {
            if (data[0] != 'R' || data.size() != 5 || pos < b.confirmed || pos > b.next || pos >= bytes ||
                pos % chunk)
                return false;
            b.confirmed = pos;
            percent = int(pos * 100 / bytes);
            while (b.next < bytes && b.next < pos + chunk * 4) {
                auto n = std::min(chunk, bytes - b.next);
                if (!transmit("P" + word(uint32_t(b.next)) + b.blob.substr(b.next, n)))
                    return false;
                b.next += n;
            }
            return true;
        }
        if (data[0] != 'P' || pos != b.blob.size() || pos >= bytes ||
            data.size() - 5 != std::min(chunk, bytes - pos))
            return false;
        b.blob.append(data.substr(5));
        percent = int(b.blob.size() * 100 / bytes);
        if (b.blob.size() < bytes)
            return transmit("R" + word(uint32_t(b.blob.size())));
        if (b.format == 'I')
            b.stage.content.image = std::move(b.blob);
        else {
            if (b.blob.find('\0') != string::npos || wide(b.blob).empty())
                return false;
            b.stage.content.text = std::move(b.blob);
        }
        return publish();
    }

    bool command(string_view data) {
        if (!batch || !current())
            return false;
        if (data == "X") {
            finish(Status::failed);
            return true;
        }
        if (batch->outbound && data == "Y" && !batch->current() &&
            (!batch->format || batch->next == batch->blob.size())) {
            paste_ready = true;
            finish(batch->items.empty() ? Status::idle : Status::ready);
            return true;
        }
        if (batch->format)
            return blob_command(data);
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
        if (!content.image.empty() || content.text.size() > text_limit) {
            const bool image = !content.image.empty();
            if (!content.files.empty() ||
                (image ? !content.text.empty() || content.image.size() > clipboard_png_limit
                       : content.text.size() > shared_text_limit ||
                             content.text.find('\0') != string::npos || wide(content.text).empty()))
                return false;
            batch->format = image ? 'I' : 'L';
            batch->blob = std::move(image ? content.image : content.text);
            batch->bytes = int(batch->blob.size());
            return current() && transmit(string(1, batch->format) + word(batch->bytes));
        }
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

    // A local copy is later than all notices that were already in the queue.
    // Preserve the viewer tie-break only for copies made before delivery.
    uint32_t clock_before(DWORD copy, const Packet& next) {
        uint32_t latest = revision;
        auto hear = [&](const Packet& packet) {
            if (packet.data.size() <= incoming.size() + 4 || !packet.at || int32_t(copy - packet.at) <= 0)
                return;
            const auto body = string_view(packet.data).substr(incoming.size());
            const auto rev = read_word(body);
            const auto op = body.substr(4);
            const bool notice = op == "S" || (bool(rev & 1) != viewer &&
                                              string_view("TIFL").find(op.front()) != string_view::npos);
            if (notice && rev < 0xfffffff0)
                latest = std::max(latest, rev);
        };
        hear(next);
        std::lock_guard lock(mutex);
        for (const auto& packet : packets)
            hear(packet);
        return latest;
    }

    void local_copy(std::optional<DWORD> paste, const Packet& next) {
        auto seq = port->sequence();
        // Pre-existing contents or a copy held busy beyond the retry window
        // require a fresh paste in this grant. Never retry excluded formats.
        const bool explicit_paste =
            viewer && revision == retry_revision && paste && *paste == seq && !port->owns_copy();
        if (!explicit_paste && same_copy(seq))
            return;
        const auto start = seq;
        observed = seq;
        ClipboardContent content;
        auto result = ClipResult::ignored;
        for (int retry = 0; seq && retry < 150 && current(); ++retry) {
            if (!live(true))
                return;
            content = {};
            result = port->read(content, seq);
            observed = seq;
            if (result != ClipResult::busy)
                break;
            std::this_thread::sleep_for(20ms);
        }
        // A clipboard manager may republish another delayed format between
        // Ctrl+V and the acknowledgement. Keep the original press valid only
        // for the exact same text, never for another file or a private copy.
        if (result != ClipResult::ok || content.text.empty() || !content.files.empty() ||
            !content.image.empty() || recent_revision != revision || content.text != recent_text)
            origin = start;
        string{}.swap(recent_text);
        paste_ready = false;
        if (batch)
            finish(Status::idle, true);
        // Supersede the previous clipboard even if this copy is excluded.
        revision = ((clock_before(start, next) >> 1) + 1) * 2 + uint32_t(viewer);
        if (result == ClipResult::busy)
            retry_revision = revision;
        if (result == ClipResult::ok) {
            if (content.text.size() <= shared_text_limit && content.files.empty() &&
                content.image.empty()) {
                recent_text = content.text;
                recent_revision = revision;
                forget_text = Clock::now() + 1500ms;
            }
            if (offer(content))
                return;
        }
        finish(result == ClipResult::ignored ? Status::idle : Status::skipped);
        transmit("S");
    }

    void remote_copy(uint32_t rev) {
        revision = rev;
        // The sender already has this clipboard, even when the viewer cannot
        // publish it locally. Allow a new paste on the host, never a key that
        // was queued for an earlier copy.
        paste_ready = true;
        std::lock_guard lock(mutex);
        displaced = true;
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
                remote_copy(rev);
            }
            return;
        }
        if (packet.front() == 'T' || packet.front() == 'F' || packet.front() == 'I' ||
            packet.front() == 'L') {
            if (bool(rev & 1) == viewer)
                return;
            if (rev <= revision) {
                if (rev < revision)
                    transmit("S");
                return;
            }
            finish(Status::idle, true);
            remote_copy(rev);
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
            } else if (packet.front() == 'F') {
                if (receive_files(data))
                    return;
            } else if (data.size() == 4) {
                const auto n = read_word(data);
                const bool image = packet.front() == 'I';
                if (n > (image ? 0u : unsigned(text_limit)) &&
                    n <= (image ? clipboard_png_limit : shared_text_limit)) {
                    batch->bytes = int(n);
                    batch->format = packet.front();
                    state = Status::receiving;
                    if (transmit("R" + word(0)))
                        return;
                }
            }
            finish(Status::failed, true);
        } else if (batch && rev == revision && !command(packet))
            finish(Status::failed, true);
    }

    void run() {
        Com apartment;
        while (!stopped) {
            Packet packet;
            std::optional<DWORD> paste;
            {
                std::unique_lock lock(mutex);
                wake.wait_for(lock, batch ? 100ms : 500ms, [&] {
                    return stopped || canceled || changed || !packets.empty();
                });
                if (stopped)
                    break;
                changed = false;
                paste = std::exchange(requested, std::nullopt);
                if (!packets.empty()) {
                    packet = std::move(packets.front());
                    queued -= packet.data.size();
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
                local_copy(paste, packet);
                if (!packet.data.empty() && live())
                    message(packet.data);
                const auto now = Clock::now();
                if (!recent_text.empty() && (now >= forget_text || recent_revision != revision))
                    string{}.swap(recent_text);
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
            can_request = revision == retry_revision;
            initial = origin;
            settled = observed;
            outcome = (requested || !packets.empty() || state == Status::sending) ? Paste::pending
                      : paste_ready                                               ? Paste::ready
                                                                                  : Paste::blocked;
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

void ClipboardSync::request_paste(DWORD sequence) {
    std::lock_guard lock(impl->mutex);
    impl->displaced = false;
    if (impl->viewer && impl->can_request && sequence == impl->settled) {
        impl->requested = sequence;
        impl->outcome = Paste::pending;
    }
    impl->changed = true;
    impl->wake.notify_one();
}

void ClipboardSync::receive(string packet) {
    if (packet.size() < 38 || packet.size() > clipboard_packet || !packet.starts_with(impl->incoming))
        return;
    const auto at = impl->port->sequence();
    std::lock_guard lock(impl->mutex);
    if (impl->stopped)
        return;
    // The worker may block in delayed rendering or OpenClipboard before the
    // sequence changes. Don't let a key cross that commit with stale content.
    impl->outcome = Paste::pending;
    if (impl->packets.size() >= 32 || impl->queued + packet.size() > 1024 * 1024) {
        impl->canceled = true;
        impl->packets.clear();
        impl->queued = 0;
    } else {
        impl->queued += packet.size();
        impl->packets.push_back({std::move(packet), at});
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

ClipboardSync::Paste ClipboardSync::paste(DWORD sequence, bool for_request) const {
    const auto current = impl->port->sequence();
    std::lock_guard lock(impl->mutex);
    if (impl->stopped || (for_request && impl->displaced))
        return Paste::blocked;
    if (current != impl->settled)
        return Paste::pending;
    // A paste can land between two delayed formats of this same copy.
    // DWORD subtraction also handles the sequence counter wrapping.
    return sequence - impl->initial <= impl->settled - impl->initial ? impl->outcome : Paste::blocked;
}
} // namespace nl::win

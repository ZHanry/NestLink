#pragma once
#include "transfer.hpp"
#include <filesystem>

namespace nl::win {
inline constexpr size_t clipboard_files = 20;
inline constexpr size_t clipboard_packet = text_limit + 38;
inline constexpr size_t shared_text_limit = 1024 * 1024;
inline constexpr size_t clipboard_png_limit = 32 * 1024 * 1024;

struct ClipboardContent {
    string text;
    std::vector<wstring> files;
    // A PNG re-encoded from pixels. No native handles, source paths or HTML.
    string image;
};

enum class ClipResult { ok, busy, ignored, failed };

// The application installs the Win32 port on its real window. Headless
// runtimes don't subscribe to a clipboard. Tests supply independent ports.
struct ClipboardPort {
    virtual ~ClipboardPort() = default;
    virtual bool listen(bool enable) = 0;
    virtual DWORD sequence() const = 0;
    virtual bool owns_copy() const = 0;
    // expected is checked under the clipboard lock. Return the final sequence
    // of the read (delayed rendering) or of our own write, never a later copy.
    virtual ClipResult read(ClipboardContent& content, DWORD& expected) = 0;
    virtual ClipResult write(const ClipboardContent& content, DWORD& expected,
                             const std::function<bool()>& allowed) = 0;
    virtual std::filesystem::path root() const = 0;
};

std::shared_ptr<ClipboardPort> system_clipboard(HWND owner);

// One worker for the lifetime of one mutually enabled input grant. Clipboard
// rendering, file reads and disk flushes never block the UI or WebRTC thread.
class ClipboardSync {
public:
    using Send = std::function<bool(string_view)>;
    using Allowed = std::function<bool()>;
    enum class Paste { ready, pending, blocked };
    enum class Status { idle, sending, receiving, ready, failed, skipped };

    ClipboardSync(std::shared_ptr<ClipboardPort> port, string local, string peer, bool viewer, Send send,
                  Allowed allowed);
    ~ClipboardSync();
    void run();
    void changed();
    void request_paste(DWORD sequence);
    void receive(string packet);
    void cancel();
    void stop();
    int progress() const;
    Paste paste(DWORD sequence, bool for_request = false) const;
    Status status() const;
    bool alive() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};
} // namespace nl::win

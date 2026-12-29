#include "clipboard_image.hpp"
#include <shlobj.h>
#include <shlobj_core.h>

namespace nl::win {
namespace {
struct Open {
    bool ok;

    explicit Open(HWND window)
        : ok(OpenClipboard(window) != FALSE) {}

    void close() {
        if (std::exchange(ok, false))
            CloseClipboard();
    }

    ~Open() { close(); }
};

struct View {
    HANDLE memory{};
    const void* data{};
    size_t size{};

    explicit View(UINT format) {
        memory = GetClipboardData(format);
        if (memory) {
            size = GlobalSize(memory);
            data = GlobalLock(memory);
        }
    }

    ~View() {
        if (data)
            GlobalUnlock(memory);
    }
};

struct Block {
    HGLOBAL data{};

    explicit Block(size_t size)
        : data(GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, size)) {}

    ~Block() {
        if (data)
            GlobalFree(data);
    }

    bool fill(const std::function<void(BYTE*)>& write) {
        if (data)
            if (auto dest = static_cast<BYTE*>(GlobalLock(data))) {
                write(dest);
                GlobalUnlock(data);
                return true;
            }
        return false;
    }

    bool publish(UINT type) {
        if (!type || !data || !SetClipboardData(type, data))
            return false;
        data = nullptr;
        return true;
    }
};

class WindowsClipboard final : public ClipboardPort {
    HWND window;
    const UINT marker = RegisterClipboardFormatW(L"NestLink.Received");
    const UINT excluded = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    const UINT history = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    const UINT cloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
    const UINT ignore = RegisterClipboardFormatW(L"Clipboard Viewer Ignore");
    const UINT effect = RegisterClipboardFormatW(CFSTR_PREFERREDDROPEFFECT);
    const UINT png = RegisterClipboardFormatW(L"PNG");
    bool listening{};

    bool declines(UINT format) const {
        if (!IsClipboardFormatAvailable(format))
            return false;
        View value(format);
        return !value.data || value.size < sizeof(DWORD) || !*static_cast<const DWORD*>(value.data);
    }

public:
    explicit WindowsClipboard(HWND owner)
        : window(owner) {}

    ~WindowsClipboard() override { listen(false); }

    bool listen(bool enable) override {
        if (enable && !listening) {
            if (!window || !marker || !effect || !excluded || !ignore || !history || !cloud ||
                !AddClipboardFormatListener(window))
                return false;
            listening = true;
        } else if (!enable && listening) {
            RemoveClipboardFormatListener(window);
            listening = false;
        }
        return true;
    }

    DWORD sequence() const override { return GetClipboardSequenceNumber(); }

    bool owns_copy() const override {
        return GetClipboardOwner() == window && IsClipboardFormatAvailable(marker);
    }

    ClipResult read(ClipboardContent& content, DWORD& expected) override {
        Open clip(window);
        if (!clip.ok)
            return ClipResult::busy;
        if (sequence() != expected)
            return ClipResult::ignored;
        struct Rendered {
            DWORD& at;
            bool active{true};

            ~Rendered() {
                if (active)
                    at = GetClipboardSequenceNumber();
            }
        } settle{expected};

        if (GetClipboardOwner() == window || IsClipboardFormatAvailable(marker) ||
            IsClipboardFormatAvailable(excluded) || IsClipboardFormatAvailable(ignore) ||
            declines(history) || declines(cloud))
            return ClipResult::ignored;
        if (IsClipboardFormatAvailable(CF_HDROP)) {
            // A cut must never delete the original or imply a cross-device move.
            if (IsClipboardFormatAvailable(effect)) {
                View value(effect);
                if (!value.data || value.size < sizeof(DWORD) ||
                    ((*static_cast<const DWORD*>(value.data) & (DROPEFFECT_COPY | DROPEFFECT_MOVE)) ==
                     DROPEFFECT_MOVE))
                    return ClipResult::ignored;
            }
            View files(CF_HDROP);
            if (!files.data || files.size < sizeof(DROPFILES) || files.size > 2 * 1024 * 1024)
                return ClipResult::failed;
            const auto& header = *static_cast<const DROPFILES*>(files.data);
            if (!header.fWide || header.pFiles < sizeof(DROPFILES) || header.pFiles % sizeof(wchar_t) ||
                header.pFiles >= files.size)
                return ClipResult::failed;
            auto p = reinterpret_cast<const wchar_t*>(static_cast<const BYTE*>(files.data) + header.pFiles);
            size_t left = (files.size - header.pFiles) / sizeof(wchar_t);
            while (left && *p) {
                const auto length = wcsnlen_s(p, left);
                if (length >= left || length > 32767 || content.files.size() >= clipboard_files)
                    return ClipResult::failed;
                content.files.emplace_back(p, length);
                p += length + 1;
                left -= length + 1;
            }
            return left && !content.files.empty() ? ClipResult::ok : ClipResult::failed;
        }
        // Cells can put a bitmap preview first. Prefer their editable text.
        // Otherwise respect format order (a screenshot tool may append a URL).
        const bool text_available = IsClipboardFormatAvailable(CF_UNICODETEXT);
        const bool cells =
            text_available && (IsClipboardFormatAvailable(CF_SYLK) || IsClipboardFormatAvailable(CF_DIF));
        UINT image{};
        for (UINT format = cells ? 0 : EnumClipboardFormats(0); format;
             format = EnumClipboardFormats(format)) {
            if (text_available && (format == CF_UNICODETEXT || format == CF_TEXT || format == CF_OEMTEXT))
                break;
            if (format == png || format == CF_DIB || format == CF_DIBV5 || format == CF_BITMAP) {
                image = format == CF_BITMAP ? CF_DIB : format;
                break;
            }
        }
        if (image) {
            string pixels;
            {
                View value(image);
                if (!value.data)
                    return ClipResult::busy;
                if (value.size >
                    (image == png ? clipboard_png_limit : max_clipboard_bitmap + sizeof(BITMAPV5HEADER)))
                    return ClipResult::failed;
                pixels.assign(static_cast<const char*>(value.data), value.size);
            }
            expected = sequence();
            settle.active = false;
            clip.close();
            content.image = clipboard_png(pixels, image != png);
            return content.image.empty() ? ClipResult::failed : ClipResult::ok;
        }
        if (!text_available)
            return ClipResult::ignored;
        View value(CF_UNICODETEXT);
        if (!value.data)
            return ClipResult::busy;
        auto text = static_cast<const wchar_t*>(value.data);
        auto count = std::min<size_t>(value.size / sizeof(wchar_t), shared_text_limit + 1);
        auto n = wcsnlen_s(text, count);
        if (!n)
            return ClipResult::ignored;
        if (n >= count)
            return ClipResult::failed;
        content.text = utf8(wstring_view(text, n));
        return content.text.empty() || content.text.size() > shared_text_limit ? ClipResult::failed
                                                                               : ClipResult::ok;
    }

    ClipResult write(const ClipboardContent& content, DWORD& expected,
                     const std::function<bool()>& allowed) override {
        const bool files = !content.files.empty(), image = !content.image.empty();
        auto text = wide(content.text);
        if (int(files) + int(image) + int(!content.text.empty()) != 1 ||
            content.files.size() > clipboard_files ||
            (!content.text.empty() && (text.empty() || content.text.size() > shared_text_limit ||
                                       text.find(L'\0') != wstring::npos)))
            return ClipResult::failed;
        auto dib = image ? clipboard_dib(content.image) : string{};
        if (image && dib.empty())
            return ClipResult::failed;
        size_t bytes = files   ? sizeof(DROPFILES) + sizeof(wchar_t)
                       : image ? dib.size()
                               : (text.size() + 1) * sizeof(wchar_t);
        for (const auto& path : content.files) {
            if (path.empty() || path.size() >= 32767 || path.find(L'\0') != wstring::npos)
                return ClipResult::failed;
            bytes += (path.size() + 1) * sizeof(wchar_t);
        }
        // Allocate and populate every format before touching the clipboard.
        Block data(bytes), source(sizeof(DWORD)), skip(sizeof(DWORD)), copy(sizeof(DWORD));
        if (!source.data || !skip.data ||
            !copy.fill([](BYTE* p) { *reinterpret_cast<DWORD*>(p) = DROPEFFECT_COPY; }) ||
            !data.fill([&](BYTE* dest) {
                if (image) {
                    memcpy(dest, dib.data(), bytes);
                    return;
                }
                if (!files) {
                    memcpy(dest, text.c_str(), bytes);
                    return;
                }
                auto header = reinterpret_cast<DROPFILES*>(dest);
                header->fWide = TRUE;
                header->pFiles = sizeof(DROPFILES);
                dest += sizeof(DROPFILES);
                for (const auto& path : content.files) {
                    const auto count = (path.size() + 1) * sizeof(wchar_t);
                    memcpy(dest, path.c_str(), count);
                    dest += count;
                }
                // GMEM_ZEROINIT supplies the extra terminator after the list.
            }))
            return ClipResult::failed;
        Open clip(window);
        if (!clip.ok)
            return ClipResult::busy;
        if (sequence() != expected || !allowed())
            return ClipResult::ignored;
        if (!EmptyClipboard() || !source.publish(marker) || !skip.publish(excluded) ||
            (files && !copy.publish(effect)) ||
            !data.publish(files   ? CF_HDROP
                          : image ? CF_DIB
                                  : CF_UNICODETEXT))
            return ClipResult::failed;
        expected = sequence();
        clip.close();
        // Closing can synthesize additional formats. Only claim that update
        // if we still own it after taking the second sequence sample.
        const auto after = sequence();
        if (GetClipboardOwner() == window)
            expected = after;
        return ClipResult::ok;
    }

    std::filesystem::path root() const override {
        PWSTR raw{};
        if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw)))
            return {};
        std::filesystem::path base(raw);
        CoTaskMemFree(raw);
        return base / L"NestLink-Clipboard";
    }
};
} // namespace

std::shared_ptr<ClipboardPort> system_clipboard(HWND owner) {
    return std::make_shared<WindowsClipboard>(owner);
}
} // namespace nl::win

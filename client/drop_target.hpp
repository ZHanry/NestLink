#pragma once
#include <windows.h>
#include <utility>
#include <ole2.h>
#include <atomic>
#include <functional>
#include <string>
#include <vector>

namespace nl::win {
constexpr UINT drop_limit = 128;

// ready/refused: a drag is over the window. none/failed: it has ended.
enum class DropState { none, ready, refused, failed };

struct DropHooks {
    // Identifies the live session and grant. Empty refuses the drop.
    std::function<std::string()> ticket;
    std::function<void(DropState)> changed;
    // Queue the work and return at once: the drag source is blocked meanwhile.
    std::function<bool(const std::string&, std::vector<std::wstring>, POINTL)> dropped;
};

class DropTarget final : public IDropTarget {
    std::atomic<ULONG> references{1};
    DropHooks hooks;
    std::string ticket;
    DropState state = DropState::none;
    bool files{}, open{true};

    ~DropTarget() = default;
    std::string current() const noexcept;
    void show(DropState next) noexcept;
    bool judge(DWORD allowed) noexcept;

public:
    explicit DropTarget(DropHooks value)
        : hooks(std::move(value)) {}

    bool dragging() const noexcept { return state == DropState::ready || state == DropState::refused; }

    void close() noexcept;

    STDMETHODIMP QueryInterface(REFIID id, void** out) override;
    STDMETHODIMP_(ULONG) AddRef() override;
    STDMETHODIMP_(ULONG) Release() override;
    STDMETHODIMP DragEnter(IDataObject* data, DWORD keys, POINTL point, DWORD* effect) override;
    STDMETHODIMP DragOver(DWORD keys, POINTL point, DWORD* effect) override;
    STDMETHODIMP DragLeave() override;
    STDMETHODIMP Drop(IDataObject* data, DWORD keys, POINTL point, DWORD* effect) override;
};

// Use on the UI thread, and reset in WM_DESTROY.
class DropRegistration {
    HWND window{};
    DropTarget* target{};

public:
    DropRegistration() = default;
    DropRegistration(const DropRegistration&) = delete;
    DropRegistration& operator=(const DropRegistration&) = delete;

    ~DropRegistration() { reset(); }

    HRESULT attach(HWND next, DropHooks hooks);
    void reset() noexcept;

    bool dragging() const noexcept { return target && target->dragging(); }
};
} // namespace nl::win

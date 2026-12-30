#include "drop_target.hpp"
#include <shellapi.h>
#include <memory>
#include <new>
#include <utility>

namespace nl::win {
namespace {
FORMATETC file_format() {
    return {CF_HDROP, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL};
}

// All or nothing: a partial list would silently omit files.
std::vector<std::wstring> drop_paths(IDataObject* data) {
    auto format = file_format();
    STGMEDIUM medium{};
    if (FAILED(data->GetData(&format, &medium)))
        return {};
    std::unique_ptr<STGMEDIUM, decltype(&ReleaseStgMedium)> release(&medium, ReleaseStgMedium);
    if (medium.tymed != TYMED_HGLOBAL || !medium.hGlobal)
        return {};
    const auto drop = static_cast<HDROP>(medium.hGlobal);
    const UINT count = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
    if (!count || count > drop_limit)
        return {};
    std::vector<std::wstring> paths;
    paths.reserve(count);
    for (UINT i = 0; i < count; ++i) {
        const UINT length = DragQueryFileW(drop, i, nullptr, 0);
        if (!length || length > 32767)
            return {};
        std::wstring path(length + 1, L'\0');
        if (DragQueryFileW(drop, i, path.data(), length + 1) != length)
            return {};
        path.resize(length);
        paths.push_back(std::move(path));
    }
    return paths;
}
} // namespace

std::string DropTarget::current() const noexcept {
    try {
        return open && hooks.ticket ? hooks.ticket() : std::string{};
    } catch (...) {
        return {};
    }
}

void DropTarget::show(DropState next) noexcept {
    if (!open || state == next)
        return;
    state = next;
    try {
        if (hooks.changed)
            hooks.changed(next);
    } catch (...) {
    }
}

// A changed grant ends this drag's admission, even if control returns.
bool DropTarget::judge(DWORD allowed) noexcept {
    if (!ticket.empty() && current() != ticket)
        ticket.clear();
    const bool ready = files && !ticket.empty() && (allowed & DROPEFFECT_COPY);
    show(ready ? DropState::ready : DropState::refused);
    return ready;
}

void DropTarget::close() noexcept {
    open = false;
    files = false;
    state = DropState::none;
    ticket.clear();
}

STDMETHODIMP DropTarget::QueryInterface(REFIID id, void** out) {
    if (!out)
        return E_POINTER;
    *out = nullptr;
    if (id != __uuidof(IUnknown) && id != __uuidof(IDropTarget))
        return E_NOINTERFACE;
    *out = static_cast<IDropTarget*>(this);
    AddRef();
    return S_OK;
}

STDMETHODIMP_(ULONG) DropTarget::AddRef() {
    return ++references;
}

STDMETHODIMP_(ULONG) DropTarget::Release() {
    const ULONG left = --references;
    if (!left)
        delete this;
    return left;
}

STDMETHODIMP DropTarget::DragEnter(IDataObject* data, DWORD, POINTL, DWORD* effect) {
    if (!data || !effect)
        return E_INVALIDARG;
    const DWORD allowed = *effect;
    *effect = DROPEFFECT_NONE;
    auto format = file_format();
    files = data->QueryGetData(&format) == S_OK;
    ticket = files ? current() : std::string{};
    if (judge(allowed))
        *effect = DROPEFFECT_COPY;
    return S_OK;
}

STDMETHODIMP DropTarget::DragOver(DWORD, POINTL, DWORD* effect) {
    if (!effect)
        return E_INVALIDARG;
    const DWORD allowed = *effect;
    *effect = DROPEFFECT_NONE;
    if (judge(allowed))
        *effect = DROPEFFECT_COPY;
    return S_OK;
}

STDMETHODIMP DropTarget::DragLeave() {
    files = false;
    ticket.clear();
    show(DropState::none);
    return S_OK;
}

STDMETHODIMP DropTarget::Drop(IDataObject* data, DWORD, POINTL point, DWORD* effect) {
    if (!data || !effect)
        return E_INVALIDARG;
    const DWORD allowed = *effect;
    *effect = DROPEFFECT_NONE;
    const bool ready = judge(allowed);
    const auto admitted = std::exchange(ticket, {});
    files = false;
    bool delivered = false;
    if (ready) {
        try {
            auto paths = drop_paths(data);
            // GetData may pump messages, so check the grant again.
            if (!paths.empty() && current() == admitted && hooks.dropped)
                delivered = hooks.dropped(admitted, std::move(paths), point);
        } catch (...) {
        }
    }
    show(delivered ? DropState::none : DropState::failed);
    if (delivered)
        *effect = DROPEFFECT_COPY;
    return S_OK;
}

HRESULT DropRegistration::attach(HWND next, DropHooks hooks) {
    reset();
    auto made = new (std::nothrow) DropTarget(std::move(hooks));
    if (!made)
        return E_OUTOFMEMORY;
    const HRESULT result = RegisterDragDrop(next, made);
    if (FAILED(result)) {
        made->Release();
        return result;
    }
    window = next;
    target = made;
    return S_OK;
}

void DropRegistration::reset() noexcept {
    if (!target)
        return;
    const auto old = std::exchange(target, nullptr);
    old->close();
    RevokeDragDrop(std::exchange(window, nullptr));
    old->Release();
}
} // namespace nl::win

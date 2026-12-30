#include "drop_target.hpp"
#include <shlobj.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>

using namespace nl::win;

void check(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        std::exit(1);
    }
}

struct Files final : IDataObject {
    std::vector<std::wstring> paths{L"C:\\下载\\报告.txt", L"C:\\b.bin"};
    std::function<void()> reading;
    bool supported = true;
    int reads = 0;

    STDMETHODIMP QueryInterface(REFIID, void** out) override {
        *out = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP_(ULONG) AddRef() override { return 2; }

    STDMETHODIMP_(ULONG) Release() override { return 1; }

    STDMETHODIMP GetData(FORMATETC*, STGMEDIUM* medium) override {
        ++reads;
        if (reading)
            reading();
        size_t chars = 1;
        for (const auto& path : paths)
            chars += path.size() + 1;
        const auto memory = GlobalAlloc(GHND, sizeof(DROPFILES) + chars * sizeof(wchar_t));
        if (!memory)
            return E_OUTOFMEMORY;
        const auto head = static_cast<DROPFILES*>(GlobalLock(memory));
        head->pFiles = sizeof(DROPFILES);
        head->fWide = TRUE;
        auto out = reinterpret_cast<wchar_t*>(head + 1);
        for (const auto& path : paths)
            out = std::copy(path.begin(), path.end(), out) + 1;
        GlobalUnlock(memory);
        medium->tymed = TYMED_HGLOBAL;
        medium->hGlobal = memory;
        medium->pUnkForRelease = nullptr;
        return S_OK;
    }

    STDMETHODIMP GetDataHere(FORMATETC*, STGMEDIUM*) override { return E_NOTIMPL; }

    STDMETHODIMP QueryGetData(FORMATETC* format) override {
        return supported && format->cfFormat == CF_HDROP ? S_OK : DV_E_FORMATETC;
    }

    STDMETHODIMP GetCanonicalFormatEtc(FORMATETC*, FORMATETC*) override { return E_NOTIMPL; }

    STDMETHODIMP SetData(FORMATETC*, STGMEDIUM*, BOOL) override { return E_NOTIMPL; }

    STDMETHODIMP EnumFormatEtc(DWORD, IEnumFORMATETC**) override { return E_NOTIMPL; }

    STDMETHODIMP DAdvise(FORMATETC*, DWORD, IAdviseSink*, DWORD*) override { return E_NOTIMPL; }

    STDMETHODIMP DUnadvise(DWORD) override { return E_NOTIMPL; }

    STDMETHODIMP EnumDAdvise(IEnumSTATDATA**) override { return E_NOTIMPL; }
};

struct Fixture {
    bool accept{true};
    std::string live = "session-a";
    std::vector<DropState> states;
    std::vector<std::wstring> sent;
    POINTL delivered{};
    DropTarget* target = new DropTarget(
        DropHooks{[this] { return live; }, [this](DropState state) { states.push_back(state); },
                  [this](const std::string&, std::vector<std::wstring> paths, POINTL point) {
                      delivered = point;
                      if (!accept)
                          return false;
                      sent = std::move(paths);
                      return true;
                  }});

    ~Fixture() { target->Release(); }

    DWORD enter(Files& data, DWORD effect = DROPEFFECT_COPY) {
        check(target->DragEnter(&data, 0, {}, &effect) == S_OK, "DragEnter");
        return effect;
    }

    DWORD over(DWORD effect = DROPEFFECT_COPY) {
        check(target->DragOver(0, {}, &effect) == S_OK, "DragOver");
        return effect;
    }

    DWORD drop(Files& data, DWORD effect = DROPEFFECT_COPY) {
        check(target->Drop(&data, 0, {-1278, 842}, &effect) == S_OK, "Drop");
        return effect;
    }
};

void test_no_session() {
    Files data;
    Fixture f;
    f.live.clear();
    check(f.enter(data) == DROPEFFECT_NONE && f.target->dragging(), "no session refuses, input still held");
    check(f.drop(data) == DROPEFFECT_NONE && f.sent.empty() && !data.reads, "no session never reads paths");
}

void test_copy() {
    Files data;
    Fixture f;
    check(f.enter(data, DROPEFFECT_COPY | DROPEFFECT_MOVE) == DROPEFFECT_COPY, "copy only, never move");
    check(f.over() == DROPEFFECT_COPY && !data.reads, "hover does not read paths");
    check(f.drop(data) == DROPEFFECT_COPY && f.sent == data.paths, "all paths delivered");
    check(f.delivered.x == -1278 && f.delivered.y == 842, "release point, including negative screen origin");
    check(f.states == std::vector{DropState::ready, DropState::none} && !f.target->dragging(),
          "hover cleared");
}

void test_revocation() {
    Files data;
    Fixture f;
    f.enter(data);
    f.live = "session-b";
    check(f.over() == DROPEFFECT_NONE, "new grant is not adopted mid-drag");
    f.live = "session-a";
    check(f.over() == DROPEFFECT_NONE, "refusal lasts for this drag");
    f.target->DragLeave();
    check(f.enter(data) == DROPEFFECT_COPY, "re-entry is admitted");
    data.reading = [&] { f.live.clear(); };
    check(f.drop(data) == DROPEFFECT_NONE && f.sent.empty(), "revoked while reading");
    check(f.states.back() == DropState::failed, "failure is reported");
}

void test_unsupported() {
    Files data;
    Fixture f;
    check(f.enter(data, DROPEFFECT_MOVE) == DROPEFFECT_NONE, "move-only source refused");
    f.target->DragLeave();
    data.supported = false;
    check(f.enter(data) == DROPEFFECT_NONE && f.target->dragging(), "text drag refused, input still held");
    f.target->DragLeave();
    check(!f.target->dragging(), "leave ends the hold");
    data.supported = true;
    data.paths.assign(drop_limit + 1, L"C:\\a");
    f.enter(data);
    check(f.drop(data) == DROPEFFECT_NONE && f.sent.empty(), "oversized batch refused whole");
}

void test_close() {
    Files data;
    Fixture f;
    f.enter(data);
    const auto seen = f.states.size();
    f.target->close();
    check(f.drop(data) == DROPEFFECT_NONE && f.sent.empty() && f.states.size() == seen,
          "silent after close");
}

void test_drop_rejected() {
    Files data;
    Fixture f;
    f.enter(data);
    f.accept = false;
    check(f.drop(data) == DROPEFFECT_NONE && f.sent.empty() && f.states.back() == DropState::failed,
          "rejected destination claimed a successful copy");
    f.enter(data);
    f.accept = true;
    const auto before = f.states.size();
    data.reading = [&] { f.target->close(); };
    check(f.drop(data) == DROPEFFECT_NONE && f.sent.empty() && f.states.size() == before,
          "target closed during get data");
}

void test_registration() {
    check(SUCCEEDED(OleInitialize(nullptr)), "OleInitialize");
    const auto window =
        CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 10, 10, nullptr, nullptr, nullptr, nullptr);
    check(window != nullptr, "window");
    {
        DropRegistration first, second;
        check(first.attach(window, {}) == S_OK, "attach");
        check(second.attach(window, {}) == DRAGDROP_E_ALREADYREGISTERED, "one target per window");
        first.reset();
        check(second.attach(window, {}) == S_OK, "attach after reset");
    }
    DestroyWindow(window);
    OleUninitialize();
}

int main() {
    test_no_session();
    test_copy();
    test_revocation();
    test_unsupported();
    test_close();
    test_drop_rejected();
    test_registration();
    std::puts("PASS: drop target");
}

#pragma once
#include "canvas.hpp"
#include <functional>

namespace nl::win {
struct SignalView {
    wstring latency = L"—", fps = L"—", throughput = L"—", loss = L"—";
    wstring delay = L"—", jitter = L"—", route = L"—", viewer = L"—", host = L"—";
    wstring encoder = L"—", capture = L"—", resolution = L"—", scale = L"—";
    bool operator==(const SignalView&) const = default;
};

class SignalPopup {
    friend struct ScreenTest;
    HWND window{};
    UINT dpi{96};
    Canvas canvas;
    SignalView view;
    std::function<SignalView()> source;
    void paint(HDC dc, const RECT& area);
    static LRESULT CALLBACK procedure(HWND, UINT, WPARAM, LPARAM);

public:
    static constexpr int width = 320, height = 346, gap = 6, margin = 8;
    SignalPopup() = default;
    SignalPopup(const SignalPopup&) = delete;
    SignalPopup& operator=(const SignalPopup&) = delete;

    ~SignalPopup() { close(); }

    static RECT bounds(RECT anchor, RECT area, UINT dpi);

    bool is_open() const { return window != nullptr; }

    bool contains(POINT screen) const;
    bool open(HWND owner, RECT anchor, RECT area, std::function<SignalView()> read);
    void refresh();
    void close();
};
} // namespace nl::win

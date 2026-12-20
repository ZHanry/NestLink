#pragma once
#include "canvas.hpp"
#include "media.hpp"

namespace nl::win {
class Viewer {
    friend struct ScreenTest;
    HWND window{};
    Picture picture;
    RECT content{}, restore{};
    bool full{}, drag{}, pending_move{}, control{true}, locked{}, recovering{}, direct{};
    int monitor{}, displays{1};
    bool unlock{}, authenticating{};
    Box login;
    int header{}, last_x{-1}, last_y{-1};
    std::function<void()> end;
    std::function<void(Json)> input;
    wstring name, share = L"传递";
    Canvas canvas;
    void toggle();
    void paint(HDC dc);
    void flush_move();
    void mouse(UINT msg, WPARAM wp, LPARAM lp);
    static LRESULT CALLBACK procedure(HWND, UINT, WPARAM, LPARAM);
    LRESULT handle(UINT, WPARAM, LPARAM);

public:
    void open(const wstring& peer, std::function<void(Json)> input, std::function<void()> end);
    void show(Picture p);
    void sync(bool operate, bool hidden, bool offline, bool p2p, int selected, int count, bool can_unlock,
              bool active, const wstring& transfer);

    HWND owner() const { return window; }

    void close();
};
} // namespace nl::win

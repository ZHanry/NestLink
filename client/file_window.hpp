#pragma once
#include "caption_press.hpp"
#include "canvas.hpp"
#include "drop_target.hpp"
#include "files.hpp"
#include <commctrl.h>

namespace nl::win {
std::vector<wstring> select_local_files(HWND owner);

class FileWindow {
    friend struct ScreenTest;
    CaptionPress caption_press;

    enum Command {
        upload = 100,
        download,
        choose,
        pause_queue,
        cancel_item,
        retry_item,
        cancel_all,
        clear_queue,
        queue_id,
        local_base = 120,
        remote_base = 130,
        back = 0,
        up,
        refresh,
        make_folder,
        address,
        table
    };

    struct Pane {
        HWND path{}, list{};
        std::shared_ptr<const FileListing> listing;
        std::vector<wstring> history;
        DWORD drives{};
        int checked{};
        bool creating{}, editing{};
        uint64_t requested{};
        Box bounds;

        bool ready() const {
            return !creating && !editing && listing && !listing->loading && listing->error.empty();
        }
    } panes[2];

    HWND window{}, queue{}, tip{};
    UINT dpi{96};
    float width{}, height{}, queue_height{184}, queue_top{};
    HFONT font{};
    HIMAGELIST icons{};
    bool changing{}, splitting{};
    uint64_t navigation{};
    wstring incoming_status;
    std::shared_ptr<FileSession> session;
    FileState state;
    Canvas canvas, control;
    wstring local_name, peer_name, hint, warning;
    DropRegistration drops;
    DropState dragging{};
    string ticket;
    std::vector<string> queue_ids;

    int px(float value) const { return int(value * dpi / 96.f + .5f); }

    float dip(int value) const { return value * 96.f / dpi; }

    void initialize();
    void dispose();
    void scale(UINT value);
    void layout();
    void paint(HDC dc);
    void paint_button(const DRAWITEMSTRUCT& info);
    void update(bool force = false);
    void controls();
    void refresh_table(int side);
    void refresh_queue();
    void address_text(int side);
    void browse(int side, wstring path, wstring create = {});
    void navigate(int side, wstring path, bool history = true);
    void submit(int side);
    void enter_folder(int side, int index);
    void choose_files();
    void transfer(int side);
    void command(int id);
    LRESULT notify(NMHDR* message);
    LRESULT handle(UINT msg, WPARAM wp, LPARAM lp);
    static LRESULT CALLBACK procedure(HWND, UINT, WPARAM, LPARAM);

public:
    ~FileWindow() { close(); }

    std::function<void()> finish;
    std::function<void(HWND)> receive;
    void incoming(const wstring& label);

    bool open(HWND parent, std::shared_ptr<FileSession> current, const wstring& local, const wstring& peer,
              wstring message, bool activate = true);
    bool add_files(std::vector<wstring> paths, bool shortcut = false);
    bool translate(MSG& msg);
    void close();
};
} // namespace nl::win

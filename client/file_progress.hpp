#pragma once
#include "files.hpp"
#include <shobjidl.h>
#include <wrl/client.h>

namespace nl::win {
struct CopyResult {
    int saved{}, renamed{}, failed{}, canceled{};
    wstring error;
};

wstring copy_text(const CopyResult& result);

// Shows only viewer drops from one FileSession in Explorer's own copy dialog. UI thread (STA) only.
class CopyProgress {
public:
    using Report = std::function<void(const CopyResult&)>;
    using Create = std::function<HRESULT(IOperationsProgressDialog**)>;

    explicit CopyProgress(Report report, Create create = {});
    CopyProgress(const CopyProgress&) = delete;
    CopyProgress& operator=(const CopyProgress&) = delete;
    ~CopyProgress();

    // False for manual sessions: those keep the confirmed-offer flow.
    bool copy(HWND owner, std::shared_ptr<FileSession> session, std::vector<FileJob> jobs);

    bool active() const { return !batch.empty(); }

    void tick();   // about every 100 ms
    void detach(); // before the viewer window or the session goes away

private:
    void update(bool alive);
    void open();
    void show();
    void settle();

    Report report;
    Create create;
    HWND owner{};
    std::shared_ptr<FileSession> session;
    Microsoft::WRL::ComPtr<IOperationsProgressDialog> dialog;
    FileState view;
    std::vector<FileJob> wave; // files covered by the current dialog
    string batch;
    string shown;
    PDMODE mode{PDM_DEFAULT};
    int awaiting{};
    bool canceling{}, tried{}, busy{};
    uint64_t submission{};
    int refused{};
};
} // namespace nl::win

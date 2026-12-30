#include "file_progress.hpp"
#include <shlobj.h>
#include <algorithm>
#include <filesystem>
#include <ranges>

namespace nl::win {
namespace {
using Microsoft::WRL::ComPtr;

bool over(FileStatus status) {
    return status == FileStatus::done || status == FileStatus::failed || status == FileStatus::canceled;
}

uint64_t moved(const FileJob& job) {
    if (over(job.status))
        return job.bytes;
    const auto percent = uint64_t(std::clamp(job.percent, 0, 100));
    return job.bytes / 100 * percent + job.bytes % 100 * percent / 100;
}

// Display only. It never touches the disk, so a slow share cannot stall video.
ComPtr<IShellItem> shell_item(const wstring& path) {
    ComPtr<IShellItem> result;
    if (auto list = SHSimpleIDListFromPath(path.c_str())) {
        SHCreateItemFromIDList(list, IID_PPV_ARGS(result.GetAddressOf()));
        ILFree(list);
    }
    return result;
}
} // namespace

wstring copy_text(const CopyResult& r) {
    if (!r.failed && !r.canceled) {
        auto text = L"已复制 " + std::to_wstring(r.saved) + L" 个文件";
        if (r.renamed)
            text += L"，" + std::to_wstring(r.renamed) + L" 个因重名已另存";
        return text;
    }
    wstring text = r.failed ? std::to_wstring(r.failed) + L" 个文件未能复制" : wstring(L"已取消复制");
    if (r.saved)
        text += L"，" + std::to_wstring(r.saved) + L" 个已保存";
    if (!r.error.empty())
        text += L"：" + r.error;
    return text;
}

CopyProgress::CopyProgress(Report next, Create make)
    : report(std::move(next))
    , create(std::move(make)) {
    if (!create)
        create = [](IOperationsProgressDialog** out) {
            return CoCreateInstance(CLSID_ProgressDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(out));
        };
}

CopyProgress::~CopyProgress() {
    if (dialog)
        dialog->StopProgressDialog();
}

bool CopyProgress::copy(HWND next_owner, std::shared_ptr<FileSession> next, std::vector<FileJob> jobs) {
    if (!next || !next->alive() || !next->automatic() || jobs.empty() || jobs.size() > task_limit)
        return false;
    if (busy || canceling || (session && next != session) ||
        jobs.size() + wave.size() + awaiting > task_limit)
        return false;
    if (batch.empty())
        batch = utf8(random_name()).substr(0, 16);
    for (auto& job : jobs)
        job.batch = batch;
    session = std::move(next);
    owner = next_owner;
    awaiting += int(jobs.size());
    submission = session->enqueue(std::move(jobs));
    return true;
}

void CopyProgress::tick() {
    if (!session || busy)
        return;
    busy = true;                         // shell calls may pump messages
    const bool alive = session->alive(); // read first, so a final state is not missed
    session->snapshot(view);
    update(alive);
    busy = false;
}

void CopyProgress::detach() {
    if (!session || busy)
        return;
    busy = true;
    session->snapshot(view);
    update(false);
    session.reset();
    view = {};
    batch.clear();
    busy = false;
}

void CopyProgress::update(bool alive) {
    for (const auto& job : view.jobs) {
        if (job.batch != batch)
            continue;
        if (auto known = std::ranges::find(wave, job.id, &FileJob::id); known != wave.end()) {
            *known = job;
            continue;
        }
        wave.push_back(job);
        if (awaiting)
            --awaiting;
    }
    // Never turn a missing receipt into success.
    for (auto& job : wave)
        if (!over(job.status) &&
            (!alive || std::ranges::find(view.jobs, job.id, &FileJob::id) == view.jobs.end())) {
            job.status = FileStatus::failed;
            job.error = L"传输已中断，请核对目标文件夹";
        }

    // An earlier transfer or slow local volume can delay enqueue. Only
    // a worker receipt or a stopped session can settle outstanding jobs.
    if (awaiting && (!alive || view.enqueued >= submission))
        refused += std::exchange(awaiting, 0);
    if (!awaiting && std::ranges::all_of(wave, over, &FileJob::status)) {
        settle();
        session.reset();
        batch.clear();
        view = {};
        return;
    }
    if (!dialog && !tried)
        open();
    if (!dialog)
        return;

    PDOPSTATUS status{};
    if (!canceling && session && SUCCEEDED(dialog->GetOperationStatus(&status)) &&
        status == PDOPS_CANCELLED) {
        canceling = true;
        session->cancel({}, batch);
    }
    show();
}

void CopyProgress::open() {
    tried = true; // without a dialog the copy continues and is still reported
    ComPtr<IOperationsProgressDialog> next;
    if (FAILED(create(next.GetAddressOf())) || !next ||
        FAILED(next->StartProgressDialog(owner, OPPROGDLG_DONTDISPLAYDESTPATH)))
        return;
    next->SetOperation(SPACTION_COPYING);
    dialog = std::move(next);
}

void CopyProgress::show() {
    uint64_t size{}, total{}, items{};
    const FileJob* current{};
    for (const auto& job : wave) {
        size += moved(job);
        total += job.bytes;
        items += over(job.status);
        if (!over(job.status) &&
            (!current || (current->status == FileStatus::queued && job.status != FileStatus::queued)))
            current = &job;
    }
    // One point per file: empty files count, and the bar is full only once all are saved.
    dialog->UpdateProgress(size + items, total + wave.size() + awaiting, size, total, items,
                           wave.size() + awaiting);
    const PDMODE next =
        !current || current->status == FileStatus::waiting || current->status == FileStatus::queued
            ? PDM_INDETERMINATE
            : PDM_RUN;
    if (mode != next) {
        mode = next;
        dialog->SetMode(mode);
    }
    if (current && current->id != shown) {
        shown = current->id;
        if (!current->pull) {
            const auto path = (std::filesystem::path(current->source) / current->name).wstring();
            dialog->UpdateLocations(shell_item(current->source).Get(), nullptr, shell_item(path).Get());
        }
    }
}

void CopyProgress::settle() {
    const auto ended = std::exchange(wave, {});
    const auto closing = std::exchange(dialog, {});
    canceling = tried = false;
    mode = PDM_DEFAULT;
    shown.clear();
    CopyResult result;
    result.failed = std::exchange(refused, 0);
    if (result.failed)
        result.error = view.notice.empty() ? wstring(L"未能加入复制队列") : view.notice;
    for (const auto& job : ended) {
        if (job.status == FileStatus::done) {
            ++result.saved;
            if (!job.saved_as.empty() &&
                std::filesystem::path(job.saved_as).filename().wstring() != job.name)
                ++result.renamed;
        } else if (job.status == FileStatus::canceled) {
            ++result.canceled;
        } else {
            ++result.failed;
            if (result.error.empty())
                result.error = job.error;
        }
    }
    if (closing)
        closing->StopProgressDialog();
    if (report)
        report(result);
}
} // namespace nl::win

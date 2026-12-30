#pragma once
#include "transfer.hpp"
#include <filesystem>

namespace nl::win {
inline constexpr size_t folder_limit = 4000;
inline constexpr size_t task_limit = 128;

struct FileEntry {
    wstring name;
    bool folder{};
    uint64_t bytes{}, modified{};
};

struct FileListing {
    wstring path;
    std::vector<FileEntry> rows;
    wstring error;
    bool more{}, loading{};
};

wstring downloads_directory();
DWORD file_drives();
bool drive_path(wstring_view path);
bool relative_folder(wstring_view path);
bool shared_folder(wstring_view path);
wstring join_file(wstring_view dir, wstring_view name);
void sort_files(FileListing& listing);

// Keep every ancestor open without delete sharing. For an explicit drive
// path, check every component below the volume root like a remote subfolder.
class FileFolder {
    std::vector<Handle> held;
    wstring absolute;

public:
    bool open(const wstring& local, const wstring& relative = {});
    bool open_shared(const wstring& downloads, const wstring& path);
    bool scan(FileListing& result, const std::function<bool()>& current) const;
    bool create(const wstring& name, const std::function<bool()>& current) const;
    std::shared_ptr<Transfer> read(const wstring& name, bool remote) const;
    bool prepare(Transfer& incoming, wstring& saved_as) const;
};
} // namespace nl::win

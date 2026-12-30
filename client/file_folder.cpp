#include "file_folder.hpp"
#include <shlobj.h>

namespace nl::win {
namespace {
constexpr DWORD unavailable = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE |
                              FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
constexpr DWORD private_entry = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;

bool safe_name(const wstring& name) {
    auto utf = utf8(name);
    return valid_file_name(utf) && wide(utf) == name &&
           !(name.starts_with(L".nestlink-") && name.ends_with(L".part"));
}

bool local_volume(const wchar_t* root) {
    auto type = GetDriveTypeW(root);
    return type == DRIVE_FIXED || type == DRIVE_REMOVABLE;
}

bool components(wstring_view path) {
    if (path.empty())
        return true;
    for (;;) {
        auto slash = path.find(L'\\');
        if (!safe_name(wstring(path.substr(0, slash))))
            return false;
        if (slash == wstring_view::npos)
            return true;
        path.remove_prefix(slash + 1);
    }
}

uint64_t filetime(FILETIME t) {
    return uint64_t(t.dwHighDateTime) << 32 | t.dwLowDateTime;
}
} // namespace

wstring downloads_directory() {
    PWSTR path{};
    if (FAILED(SHGetKnownFolderPath(FOLDERID_Downloads, KF_FLAG_DONT_VERIFY, nullptr, &path)))
        return {};
    wstring result(path);
    CoTaskMemFree(path);
    return result;
}

DWORD file_drives() {
    auto drives = GetLogicalDrives();
    for (int d = 0; d < 26; ++d) {
        wchar_t root[]{wchar_t(L'A' + d), L':', L'\\', 0};
        if ((drives & (1u << d)) && !local_volume(root))
            drives &= ~(1u << d);
    }
    return drives;
}

bool drive_path(wstring_view path) {
    return path.size() >= 3 && path.substr(1, 2) == L":\\" &&
           ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z'));
}

bool relative_folder(wstring_view path) {
    return path.size() <= 2048 && components(path);
}

bool shared_folder(wstring_view path) {
    return relative_folder(drive_path(path) ? path.substr(3) : path);
}

wstring join_file(wstring_view dir, wstring_view name) {
    wstring result(dir);
    if (!dir.empty() && !name.empty() && dir.back() != L'\\')
        result += L'\\';
    return result.append(name);
}

void sort_files(FileListing& listing) {
    std::sort(listing.rows.begin(), listing.rows.end(), [](const FileEntry& a, const FileEntry& b) {
        if (a.folder != b.folder)
            return a.folder;
        return CompareStringOrdinal(a.name.c_str(), -1, b.name.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    });
}

bool FileFolder::open_shared(const wstring& downloads, const wstring& path) {
    if (drive_path(path))
        return open(path.substr(0, 3), path.substr(3));
    return open(downloads, path);
}

bool FileFolder::open(const wstring& local, const wstring& relative) {
    held.clear();
    absolute.clear();
    if (local.size() > 32760 || !drive_path(local) || !components(wstring_view(local).substr(3)) ||
        !relative_folder(relative))
        return false;
    if (!local_volume(local.substr(0, 3).c_str()))
        return false;
    const auto path = join_file(local, relative);
    if (path.size() > 32760)
        return false;
    // Open incrementally so neither an intermediate junction nor a redirected
    // Downloads directory can cause enumeration on another device.
    // Share checks ignore attributes-only handles. List access participates,
    // preventing directory moves even before the first byte is staged.
    std::vector<Handle> pins;
    for (size_t end = 3;;) {
        const auto name = path.substr(0, end);
        Handle h(CreateFileW(
            name.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr));
        FILE_ATTRIBUTE_TAG_INFO attrs{};
        if (!h || !GetFileInformationByHandleEx(h.value, FileAttributeTagInfo, &attrs, sizeof(attrs)) ||
            !(attrs.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (attrs.FileAttributes & unavailable) ||
            (name.size() > local.size() && (attrs.FileAttributes & private_entry)))
            return false;
        pins.push_back(std::move(h));
        if (end == wstring::npos || path.size() == 3)
            break;
        if (pins.size() > 128)
            return false;
        end = path.find(L'\\', end + 1);
    }
    wstring actual(32768, L'\0');
    const auto n = GetFinalPathNameByHandleW(pins.back().value, actual.data(), DWORD(actual.size()),
                                             FILE_NAME_NORMALIZED);
    if (!n || n >= actual.size() || !actual.starts_with(L"\\\\?\\") ||
        !same_local_path(actual.c_str() + 4, path.c_str()))
        return false;
    held = std::move(pins);
    absolute = path;
    return true;
}

bool FileFolder::scan(FileListing& result, const std::function<bool()>& current) const {
    WIN32_FIND_DATAW info{};
    if (absolute.empty() || !current())
        return false;
    auto raw = FindFirstFileExW(join_file(absolute, L"*").c_str(), FindExInfoBasic, &info,
                                FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (raw == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    std::unique_ptr<void, decltype(&FindClose)> search(raw, FindClose);
    do {
        if (!current())
            return false;
        if (info.dwFileAttributes & (unavailable | private_entry) || !safe_name(info.cFileName))
            continue;
        if (result.rows.size() == folder_limit) {
            result.more = true;
            return true;
        }
        const bool dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY;
        result.rows.push_back({info.cFileName, dir,
                               (uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow,
                               filetime(info.ftLastWriteTime)});
    } while (FindNextFileW(raw, &info));
    return GetLastError() == ERROR_NO_MORE_FILES;
}

bool FileFolder::create(const wstring& name, const std::function<bool()>& current) const {
    return !absolute.empty() && safe_name(name) && current() &&
           CreateDirectoryW(join_file(absolute, name).c_str(), nullptr);
}

std::shared_ptr<Transfer> FileFolder::read(const wstring& name, bool remote) const {
    if (absolute.empty() || !safe_name(name))
        return {};
    auto path = join_file(absolute, name);
    if (remote && (GetFileAttributesW(path.c_str()) & private_entry))
        return {};
    auto item = Transfer::send_file(path, true);
    if (!item || (remote && (!item->single_link() || item->name != utf8(name))))
        return {};
    return item;
}

bool FileFolder::prepare(Transfer& incoming, wstring& saved_as) const {
    const auto name = wide(incoming.name);
    if (absolute.empty() || incoming.clipboard || !safe_name(name))
        return false;
    DWORD flags{};
    if (!GetVolumeInformationW(absolute.substr(0, 3).c_str(), nullptr, 0, nullptr, nullptr, &flags, nullptr,
                               0) ||
        !(flags & FILE_NAMED_STREAMS))
        return false;
    std::filesystem::path file(name);
    for (int index = 1; index <= 100; ++index) {
        saved_as = name;
        if (index > 1) {
            auto stem = file.stem().wstring();
            auto suffix = L" (" + std::to_wstring(index) + L")" + file.extension().wstring();
            while (!stem.empty() && utf8(stem + suffix).size() > 192) {
                const auto last = stem.back();
                stem.pop_back();
                if (last >= 0xdc00 && last <= 0xdfff && !stem.empty())
                    stem.pop_back();
            }
            if (stem.empty())
                return false;
            saved_as = stem + suffix;
        }
        const auto path = join_file(absolute, saved_as);
        if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES)
            return GetLastError() == ERROR_FILE_NOT_FOUND && incoming.accept(path, true);
    }
    return false;
}
} // namespace nl::win

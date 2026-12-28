#include "clipboard_cache.hpp"

namespace nl::win {
namespace {
namespace fs = std::filesystem;
constexpr uint64_t cache_limit = 4ull * file_limit;
constexpr size_t batch_limit = 128;

// The caller supplies the fixed application cache, never a clipboard path.
// Reject alternate roots and junctions, and deny directory moves while in use.
Handle directory(const fs::path& path) {
    Handle h(CreateFileW(path.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    FILE_ATTRIBUTE_TAG_INFO info{};
    wchar_t full[MAX_PATH + 5]{};
    auto n = h ? GetFinalPathNameByHandleW(h.value, full, static_cast<DWORD>(std::size(full)), FILE_NAME_NORMALIZED) : 0;
    if (!n || n >= std::size(full) || !wstring_view(full).starts_with(L"\\\\?\\") ||
        !same_local_path(full + 4, path.c_str()) ||
        !GetFileInformationByHandleEx(h.value, FileAttributeTagInfo, &info, sizeof(info)) ||
        !(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        return Handle{};
    return h;
}

bool valid_root(const fs::path& root) {
    return root.is_absolute() && root.filename() == L"NestLink-Clipboard" &&
           root.root_name().wstring().size() == 2 && root.native().size() < MAX_PATH &&
           GetDriveTypeW(root.root_path().c_str()) == DRIVE_FIXED;
}

fs::path index_path(const fs::path& path) {
    return path / (L".nestlink-" + path.filename().wstring().substr(3) + L".index");
}

// A private index distinguishes our batches from other directories. Never
// join an untrusted index entry to a path. Only compare flat directory entries.
string index_contents(const fs::path& path) {
    Handle index(CreateFileW(index_path(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                             FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!index || !GetFileInformationByHandleEx(index.value, FileAttributeTagInfo, &info, sizeof(info)) ||
        (info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
        return {};
    string contents(8192, '\0');
    DWORD read{};
    if (!ReadFile(index.value, contents.data(), static_cast<DWORD>(contents.size()), &read, nullptr) ||
        read >= contents.size())
        return {};
    contents.resize(read);
    return contents.starts_with("NestLink clipboard 1\n") ? contents : string{};
}

// A newly closed file or its directory may still be briefly in use. Share
// one retry budget across the entire cache sweep or canceled batch.
struct Cleanup {
    const Clock::time_point limit = Clock::now() + 30ms;

    bool remove(auto op, const wchar_t* name) const {
        while (!op(name)) {
            const auto error = GetLastError();
            if (error != ERROR_SHARING_VIOLATION || Clock::now() >= limit)
                return error == ERROR_FILE_NOT_FOUND;
            std::this_thread::sleep_for(1ms);
        }
        return true;
    }
};

struct Cached {
    fs::path path;
    fs::file_time_type stamp;
    uint64_t size{};
    std::vector<fs::path> files;

    bool remove(const Cleanup& cleanup) const {
        auto hold = directory(path);
        if (!hold || index_contents(path).empty())
            return false;
        for (const auto& file : files)
            if (!cleanup.remove(DeleteFileW, file.c_str()))
                return false;
        if (!cleanup.remove(DeleteFileW, index_path(path).c_str()))
            return false;
        hold.reset();
        // Unrelated files, links and subdirectories are always left alone.
        cleanup.remove(RemoveDirectoryW, path.c_str());
        return true;
    }
};

// Keep published paths usable after disconnect. Expire only previously
// indexed batches. Under pressure keep the newest and all recent copies.
bool room(const fs::path& root, int bytes = -1) {
    const Cleanup cleanup;
    std::vector<Cached> batches;
    const auto now = fs::file_time_type::clock::now();
    uint64_t used{};
    for (const auto& entry : fs::directory_iterator(root)) {
        const auto name = utf8(entry.path().filename().wstring());
        if (!name.starts_with("NL-") || !hex_id(string_view(name).substr(3), 32))
            continue;
        auto hold = directory(entry.path());
        if (!hold)
            continue;
        auto index = index_contents(entry.path());
        if (index.empty())
            continue;
        Cached batch{entry.path(), entry.last_write_time()};
        for (const auto& file : fs::directory_iterator(entry.path())) {
            auto flags = GetFileAttributesW(file.path().c_str());
            if (flags == INVALID_FILE_ATTRIBUTES || (flags & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
                continue;
            auto leaf = utf8(file.path().filename().wstring());
            const bool partial = leaf.size() == 47 && leaf.starts_with(".nestlink-") && leaf.ends_with(".part") &&
                                 hex_id(string_view(leaf).substr(10, 32), 32);
            if (leaf.empty() || (!partial && index.find("\n" + leaf + "\n") == string::npos))
                continue;
            std::error_code ec;
            const auto length = file.file_size(ec);
            if (!ec) {
                batch.size += length;
                batch.files.push_back(file.path());
            }
        }
        hold.reset();
        if (batch.stamp < now - 24h && batch.remove(cleanup))
            continue;
        used += batch.size;
        batches.push_back(std::move(batch));
    }
    if (bytes < 0)
        return true;
    std::sort(batches.begin(), batches.end(), [](const Cached& a, const Cached& b) { return a.stamp < b.stamp; });
    size_t remaining = batches.size();
    auto full = [&] { return remaining >= batch_limit || used + bytes > cache_limit; };
    for (size_t i = 0; full() && i + 1 < batches.size() && batches[i].stamp < now - 10min; ++i)
        if (batches[i].remove(cleanup)) {
            used -= batches[i].size;
            --remaining;
        }
    ULARGE_INTEGER free{};
    return !full() && GetDiskFreeSpaceExW(root.c_str(), &free, nullptr, nullptr) &&
           free.QuadPart >= uint64_t(bytes) + 16 * 1024 * 1024;
}
} // namespace

void clean_clipboard_cache(const fs::path& root) {
    if (valid_root(root))
        if (auto base = directory(root))
            room(root);
}

bool ClipboardStage::create(const fs::path& root, const std::vector<std::shared_ptr<Transfer>>& files, int bytes) {
    if (!valid_root(root) || (!CreateDirectoryW(root.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS))
        return false;
    base = directory(root);
    if (!base || !room(root, bytes))
        return false;
    auto next = root / (L"NL-" + random_name());
    if (!CreateDirectoryW(next.c_str(), nullptr))
        return false;
    path = next;
    folder = directory(path);
    if (!folder)
        return false;
    string contents = "NestLink clipboard 1\n";
    for (const auto& file : files) {
        auto full = (path / wide(file->name)).wstring();
        if (full.size() >= MAX_PATH || std::any_of(content.files.begin(), content.files.end(),
                [&](const auto& p) { return !_wcsicmp(p.c_str(), full.c_str()); }))
            return false;
        content.files.push_back(std::move(full));
        contents += file->name + "\n";
    }
    Handle out(CreateFileW(index_path(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_HIDDEN, nullptr));
    if (!out)
        return false;
    indexed = true;
    DWORD written{};
    return WriteFile(out.value, contents.data(), static_cast<DWORD>(contents.size()), &written, nullptr) &&
           written == contents.size();
}

ClipboardStage::~ClipboardStage() {
    if (published || path.empty())
        return;
    const Cleanup cleanup;
    bool clean = true;
    for (size_t i = 0; i < complete; ++i)
        clean &= cleanup.remove(DeleteFileW, content.files[i].c_str());
    // Keep blocked content indexed for normal quota checks and expiry.
    if (indexed && (!clean || !cleanup.remove(DeleteFileW, index_path(path).c_str())))
        return;
    folder.reset();
    cleanup.remove(RemoveDirectoryW, path.c_str());
}
} // namespace nl::win

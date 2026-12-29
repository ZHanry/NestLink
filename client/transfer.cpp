
#include "transfer.hpp"
#include <cstring>
#include <filesystem>
#include <new>

namespace nl::win {
bool valid_file_name(string_view name) {
    if (name.empty() || name.size() > 192 || name.front() == ' ' || name.back() == ' ' ||
        name.back() == '.' || name.find_first_of("\\/:*?\"<>|") != string_view::npos ||
        std::any_of(name.begin(), name.end(), [](unsigned char c) { return c < 32 || c == 127; }))
        return false;
    const auto decoded = wide(name);
    if (decoded.empty() || std::any_of(decoded.begin(), decoded.end(), [](wchar_t ch) {
            return (ch >= 0x200b && ch <= 0x200f) || (ch >= 0x2028 && ch <= 0x202e) ||
                   (ch >= 0x2060 && ch <= 0x206f) || ch == 0xfeff;
        }))
        return false;
    auto bare = decoded.substr(0, decoded.find(L'.'));
    while (!bare.empty() && bare.back() == L' ')
        bare.pop_back();
    CharUpperBuffW(bare.data(), static_cast<DWORD>(bare.size()));
    return bare != L"CONIN$" && bare != L"CONOUT$" && bare != L"CON" && bare != L"PRN" && bare != L"AUX" && bare != L"NUL" &&
           !(bare.size() == 4 && (bare.starts_with(L"COM") || bare.starts_with(L"LPT")) &&
             (iswdigit(bare[3]) || wstring_view(L"\u00b9\u00b2\u00b3").find(bare[3]) != wstring_view::npos));
}

namespace {
bool selected_file(const wstring& path) {
    return path.size() >= 4 && iswalpha(path[0]) && path[1] == L':' && path[2] == L'\\' &&
           path.find(L':', 2) == wstring::npos && path.find(L'\0') == wstring::npos &&
           valid_file_name(utf8(std::filesystem::path(path).filename().wstring()));
}

// A clipboard can be populated by another app. Never let it trigger a
// network login, a directory traversal or downloads of cloud placeholders.
bool local_file(const wstring& path) {
    if (path.size() >= 32767 || path.find(L'/') != wstring::npos)
        return false;
    auto drive = GetDriveTypeW(path.substr(0, 3).c_str());
    if (drive != DRIVE_FIXED && drive != DRIVE_REMOVABLE)
        return false;
    size_t start = 3;
    for (;;) {
        const auto end = path.find(L'\\', start);
        const auto part = path.substr(start, end - start);
        if (part.empty() || part.back() == L'.' || part.back() == L' ')
            return false;
        const auto attrs = GetFileAttributesW(path.substr(0, end).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES ||
            (attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE |
                     FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)))
            return false;
        if (end == wstring::npos)
            return !(attrs & FILE_ATTRIBUTE_DIRECTORY);
        if (!(attrs & FILE_ATTRIBUTE_DIRECTORY))
            return false;
        start = end + 1;
    }
}

bool mark_internet(const wstring& path) {
    Handle zone(CreateFileW((path + L":Zone.Identifier").c_str(), GENERIC_WRITE, FILE_SHARE_DELETE, nullptr,
                            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!zone)
        return false;
    constexpr char data[] = "[ZoneTransfer]\r\nZoneId=3\r\n";
    DWORD count{};
    return WriteFile(zone.value, data, sizeof(data) - 1, &count, nullptr) && count == sizeof(data) - 1 &&
           FlushFileBuffers(zone.value);
}

// Keep the original file locked until the download is marked and published.
// Closing it before renaming allows another opener to block the final move.
bool publish(HANDLE file, const wstring& partial, const wstring& destination,
             const std::function<bool()>& allowed) {
    if (destination.size() > 32767 || !FlushFileBuffers(file) || !mark_internet(partial))
        return false;
    const DWORD length = static_cast<DWORD>(destination.size() * sizeof(wchar_t));
    const DWORD bytes = static_cast<DWORD>(sizeof(FILE_RENAME_INFO)) + length;
    auto buffer = std::make_unique<std::byte[]>(bytes);
    auto* info = new (buffer.get()) FILE_RENAME_INFO{};
    info->ReplaceIfExists = FALSE;
    info->FileNameLength = length;
    std::memcpy(info->FileName, destination.data(), length);
    return (!allowed || allowed()) && SetFileInformationByHandle(file, FileRenameInfo, info, bytes);
}
} // namespace

bool same_local_path(const wchar_t* resolved, const wchar_t* supplied) {
    if (!_wcsicmp(resolved, supplied))
        return true;
    // Expand 8.3 names without following a junction to a different path.
    wstring expanded(32768, L'\0');
    const auto n = GetLongPathNameW(supplied, expanded.data(), static_cast<DWORD>(expanded.size()));
    return n && n < expanded.size() && !_wcsicmp(resolved, expanded.c_str());
}

Transfer::~Transfer() {
    if (file && !partial.empty()) {
        FILE_DISPOSITION_INFO discard{TRUE};
        if (SetFileInformationByHandle(file.value, FileDispositionInfo, &discard, sizeof(discard)))
            partial.clear();
    }
    file.reset();
    if (!partial.empty())
        DeleteFileW(partial.c_str());
    SecureZeroMemory(text.data(), text.size());
    for (auto& [at, block] : blocks)
        SecureZeroMemory(block.data(), block.size());
}

std::shared_ptr<Transfer> Transfer::offer(const Json& j) {
    auto result = std::make_shared<Transfer>();
    result->id = str(j, "id");
    result->clipboard = str(j, "type") == "text";
    result->name = str(j, "name");
    result->size = number(j, "size");
    if (!hex_id(result->id) || result->size < 0 ||
        (result->clipboard
             ? result->size == 0 || result->size > text_limit
             : str(j, "type") != "file" || !valid_file_name(result->name) || result->size > file_limit))
        return {};
    result->incoming = true;
    result->deadline = Clock::now() + 90s;
    return result;
}

std::shared_ptr<Transfer> Transfer::send_file(const wstring& path, bool automatic) {
    if (!selected_file(path) || (automatic && !local_file(path)))
        return {};
    auto result = std::make_shared<Transfer>();
    const auto sharing = automatic ? FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE : FILE_SHARE_READ;
    const auto flags = FILE_FLAG_SEQUENTIAL_SCAN |
                       (automatic ? FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL : 0);
    result->file = Handle(CreateFileW(path.c_str(), GENERIC_READ, sharing, nullptr, OPEN_EXISTING, flags, nullptr));
    LARGE_INTEGER length{};
    if (!result->file || GetFileType(result->file.value) != FILE_TYPE_DISK ||
        !GetFileSizeEx(result->file.value, &length) || length.QuadPart < 0 || length.QuadPart > file_limit)
        return {};
    result->id = utf8(random_name()).substr(0, 16);
    if (automatic) {
        // Keep the same handle (and hence the same file identity) without
        // denying local saves, moves or deletes. Recheck before committing.
        auto& info = result->original.emplace();
        if (!GetFileInformationByHandleEx(result->file.value, FileBasicInfo, &info, sizeof(info)) ||
            (info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY |
                                    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN |
                                    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)))
            return {};
        wstring resolved(32768, L'\0');
        auto chars = GetFinalPathNameByHandleW(result->file.value, resolved.data(),
                                                static_cast<DWORD>(resolved.size()), FILE_NAME_NORMALIZED);
        if (!chars || chars >= resolved.size() || !resolved.starts_with(L"\\\\?\\") ||
            !same_local_path(resolved.c_str() + 4, path.c_str()))
            return {};
        result->name = utf8(std::filesystem::path(resolved.c_str() + 4).filename().wstring());
        if (!valid_file_name(result->name))
            return {};
    } else
        result->name = utf8(std::filesystem::path(path).filename().wstring());
    result->size = static_cast<int>(length.QuadPart);
    result->deadline = Clock::now() + 90s;
    return result;
}

bool Transfer::settled() const {
    if (!original)
        return true;
    // Last-write time may not be final while a writer is still open.
    Handle quiet(ReOpenFile(file.value, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0));
    return quiet && unchanged();
}

bool Transfer::single_link() const {
    FILE_STANDARD_INFO info{};
    return file && GetFileInformationByHandleEx(file.value, FileStandardInfo, &info, sizeof(info)) &&
           info.NumberOfLinks == 1 && !info.DeletePending;
}

bool Transfer::unchanged() const {
    if (!original)
        return true;
    FILE_STANDARD_INFO status{};
    FILE_BASIC_INFO current{};
    return GetFileInformationByHandleEx(file.value, FileStandardInfo, &status, sizeof(status)) &&
           !status.DeletePending && status.EndOfFile.QuadPart == size &&
           GetFileInformationByHandleEx(file.value, FileBasicInfo, &current, sizeof(current)) &&
           original->LastWriteTime.QuadPart == current.LastWriteTime.QuadPart &&
           original->ChangeTime.QuadPart == current.ChangeTime.QuadPart;
}

std::shared_ptr<Transfer> Transfer::send_text(string content) {
    if (content.empty() || content.size() > text_limit || content.find('\0') != string::npos ||
        wide(content).empty())
        return {};
    auto result = std::make_shared<Transfer>();
    result->id = utf8(random_name()).substr(0, 16);
    result->size = static_cast<int>(content.size());
    result->clipboard = true;
    result->text = std::move(content);
    result->deadline = Clock::now() + 90s;
    return result;
}

Json Transfer::description() const {
    return {{"kind", "offer"},
            {"type", clipboard ? "text" : "file"},
            {"name", name},
            {"size", size},
            {"id", id}};
}

bool Transfer::accept(const wstring& path, bool defer_publish) {
    if (!incoming || opened || Clock::now() >= deadline)
        return false;
    if (!clipboard) {
        if (!selected_file(path) || GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)
            return false;
        auto tmp = path.substr(0, path.find_last_of(L'\\') + 1) + L".nestlink-" + random_name() + L".part";
        file = Handle(CreateFileW(tmp.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                                  FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!file)
            return false;
        partial = std::move(tmp);
        destination = path;
        if (defer_publish) {
            // The worker holds the parent directories without delete sharing.
            wchar_t actual[32768];
            auto n = GetFinalPathNameByHandleW(file.value, actual, DWORD(std::size(actual)),
                                               FILE_NAME_NORMALIZED);
            if (!n || n >= std::size(actual) || !wstring_view(actual).starts_with(L"\\\\?\\") ||
                !same_local_path(actual + 4, partial.c_str()) || !single_link())
                return false;
            staged = true;
        }
    }
    opened = true;
    deadline = Clock::now() + 30s;
    return true;
}

bool Transfer::advance(const std::function<bool(string)>& send) {
    if (!unchanged())
        return false;
    // Bound the in-flight window to 128 KiB even for large files and slow disks.
    while ((offset < size && offset - confirmed < 4 * static_cast<int>(chunk)) || (!size && !empty_sent)) {
        int count = std::min(size - offset, static_cast<int>(chunk));
        string data(count, 0);
        if (clipboard)
            data = text.substr(offset, count);
        else if (count) {
            DWORD n{};
            if (!ReadFile(file.value, data.data(), count, &n, nullptr) || n != static_cast<DWORD>(count))
                return false;
        }
        string packet = "B" + id;
        for (int shift : {24, 16, 8, 0})
            packet.push_back(static_cast<char>((offset >> shift) & 255));
        packet += data;
        blocks.emplace(offset, packet);
        if (!send(std::move(packet)))
            return false;
        offset += count;
        if (!count)
            empty_sent = true;
    }
    return true;
}

bool Transfer::reply(int received, const std::function<bool(string)>& send) {
    if (incoming || complete || Clock::now() >= deadline)
        return false;
    if (!opened) {
        if (received != -1)
            return false;
        opened = true;
    } else {
        if (received > offset || received < 0 || (received != size && received % chunk))
            return false;
        if (size && received <= confirmed)
            return true;
        confirmed = received;
        complete = confirmed == size;
        while (!blocks.empty() && (complete || blocks.begin()->first < confirmed))
            blocks.erase(blocks.begin());
    }
    deadline = Clock::now() + 30s;
    retry_at = Clock::now() + 3s;
    return advance(send);
}

bool Transfer::retry(Clock::time_point now, const std::function<bool(string)>& send) {
    if (incoming || complete || retry_at == Clock::time_point{} || now < retry_at)
        return true;
    // One direct retry per stalled window. The receiver de-duplicates offsets.
    retry_at = {};
    for (auto& [at, block] : blocks)
        if (!send(block))
            return false;
    return true;
}

int Transfer::receive(string_view data) {
    if (!incoming || !opened || done() || Clock::now() >= deadline || data.size() < 4)
        return -1;
    uint32_t position = 0;
    for (unsigned char c : data.substr(0, 4))
        position = (position << 8) | c;
    data.remove_prefix(4);
    if (position > static_cast<unsigned>(size) || (position == static_cast<unsigned>(size) && size) ||
        position % chunk || position >= offset + 4 * chunk ||
        data.size() != std::min<size_t>(size - position, chunk))
        return -1;
    int at = static_cast<int>(position);
    if (at < offset)
        return offset;
    blocks.try_emplace(at, data);
    while (!blocks.empty() && blocks.begin()->first == offset) {
        if (!append(blocks.begin()->second))
            return -1;
        blocks.erase(blocks.begin());
    }
    return offset;
}

bool Transfer::append(string_view data) {
    if (clipboard)
        text.append(data);
    else if (!data.empty()) {
        DWORD count{};
        if (!WriteFile(file.value, data.data(), static_cast<DWORD>(data.size()), &count, nullptr) ||
            count != data.size())
            return false;
    }
    offset += static_cast<int>(data.size());
    deadline = Clock::now() + 30s;
    empty_sent = true;
    if (offset == size) {
        if (clipboard) {
            if (text.find('\0') != string::npos || wide(text).empty())
                return false;
        } else if (!staged) {
            if (!publish(file.value, partial, destination, {}))
                return false;
            partial.clear();
            file.reset();
        }
        complete = true;
    }
    return true;
}

bool Transfer::commit(const std::function<bool()>& allowed) {
    if (!staged || !complete || !allowed || !allowed() || !single_link() ||
        !publish(file.value, partial, destination, allowed))
        return false;
    partial.clear();
    file.reset();
    staged = false;
    return true;
}
} // namespace nl::win

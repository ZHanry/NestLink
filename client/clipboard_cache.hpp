#pragma once
#include "clipboard.hpp"

namespace nl::win {
// One flat directory per incoming batch, kept only after a successful publication.
// Pending Transfer objects own the unfinished .part files.
struct ClipboardStage {
    Handle base, folder;
    std::filesystem::path path;
    ClipboardContent content;
    size_t complete{};
    bool published{}, indexed{};
    bool create(const std::filesystem::path& root, const std::vector<std::shared_ptr<Transfer>>& files, int bytes);
    ~ClipboardStage();
};

void clean_clipboard_cache(const std::filesystem::path& root);
} // namespace nl::win

#pragma once
#include "clipboard.hpp"

namespace nl::win {
// Clipboard images cross the network as PNG pixels only. Neither a source
// application's native handles nor a peer's encoded file go on the clipboard.
inline constexpr size_t max_clipboard_bitmap = 64 * 1024 * 1024;
string clipboard_png(string_view data, bool dib);
string clipboard_dib(string_view png);
} // namespace nl::win

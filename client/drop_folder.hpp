#pragma once
#include "platform.hpp"

struct IShellItem;

namespace nl::win {
// A COM-initialized worker resolves a single physical screen point. Failure
// always means no destination, never the empty Downloads-relative path.
wstring drop_folder(POINT physical);
wstring drop_folder_path(IShellItem* item);
} // namespace nl::win

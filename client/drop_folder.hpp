#pragma once
#include "platform.hpp"

struct IShellItem;

namespace nl::win {
// Keep "hit an item" distinct from "could not identify the control".
// Files and virtual items have no folder path but still cover the desktop.
enum class DropHit { unknown, background, item };

constexpr DropHit combine_hits(DropHit a, DropHit b) {
    if (a == DropHit::item || b == DropHit::item)
        return DropHit::item;
    return a == DropHit::background || b == DropHit::background ? DropHit::background : DropHit::unknown;
}

// The caller verifies the Explorer shell view and topmost physical hit.
DropHit desktop_hit(HWND view, HWND hit, POINT physical);

// A COM-initialized worker resolves a single physical screen point. Failure
// always means no destination, never the empty Downloads-relative path.
wstring drop_folder(POINT physical);
wstring drop_folder_path(IShellItem* item);
} // namespace nl::win

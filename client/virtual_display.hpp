#pragma once
#include "display.hpp"
#include "display_topology.hpp"

namespace nl::win {
struct VirtualAdapter {
    wstring instance, path;

    explicit operator bool() const { return !instance.empty() && !path.empty(); }
};

VirtualAdapter virtual_adapter();
bool matches_adapter(const LUID& adapter, const wstring& instance);

class SuperScreen {
    display::SystemCcd ccd;
    display::Exclusive layout{ccd};
    VirtualAdapter adapter;
    Handle device;
    display::Target target{};
    wstring path;
    bool added{};
    bool command(bool attach);
    std::optional<std::vector<display::Target>> connected();
    bool sole_target(const display::Target& id) const;
    bool remove();

public:
    bool active() const { return layout.armed() && added; }

    bool pending() const { return layout.armed() || added; }

    bool exclusive();
    bool start(const std::function<bool()>& cancelled, const std::function<bool(const wstring&)>& journal);
    bool stop();
    bool recover(wstring_view identity);
};
} // namespace nl::win

#pragma once
#include "display.hpp"
#include "display_topology.hpp"

namespace nl::win {
struct VirtualAdapter {
    wstring instance, path;

    explicit operator bool() const { return !instance.empty() && !path.empty(); }
};

VirtualAdapter virtual_adapter();
std::optional<bool> matches_adapter(const LUID& adapter, const wstring& instance);
uint64_t monitor_arrival(const wstring& path);

enum class Ownership { gone, ours, shared, foreign, unknown };

inline Ownership owner_of(const std::vector<VirtualMark>& seen, const VirtualMark& mark, bool present) {
    if (seen.empty())
        return present ? Ownership::unknown : Ownership::gone;
    bool unsure = !mark.arrival;
    for (const auto& s : seen) {
        if (mark.arrival && s == mark)
            return seen.size() == 1 ? Ownership::ours : Ownership::shared;
        unsure = unsure || s.path.empty() || !s.arrival;
    }
    return unsure ? Ownership::unknown : Ownership::foreign;
}

class SuperScreen {
    display::SystemCcd ccd;
    display::Exclusive layout{ccd};
    VirtualAdapter adapter;
    Handle device;
    display::Target target{};
    VirtualMark mark;
    bool added{}, removing{};
    std::optional<bool> command(bool attach);
    std::optional<std::vector<display::Target>> connected();
    bool remove();

public:
    bool active() const { return layout.armed() && added; }

    bool pending() const { return layout.armed() || added; }

    bool exclusive();
    bool start(const std::function<bool()>& cancelled,
               const std::function<bool(const VirtualMark&)>& journal,
               const std::function<void()>& cover = {});
    bool stop(const std::function<void()>& cover = {});
    Ownership owner();
    Ownership adopt(const VirtualMark& saved);
};
} // namespace nl::win

#pragma once
#include "display.hpp"
#include <map>
#include <set>

namespace nl::win {
// Windows keeps the endpoint mute state and per-display DPI across process
// exits. Record only values the session actually changes, before mutation.
struct ChangesPort {
    virtual ~ChangesPort() = default;
    virtual std::optional<std::map<wstring, bool>> audio() = 0;
    virtual bool mute(const wstring& id, bool value) = 0;
    virtual std::vector<Output> outputs() = 0;
    virtual bool mode(const Output&, Resolution) = 0;
    virtual bool scale(const Output&, int) = 0;
    virtual bool save(const Json& state) = 0;
};

class SessionChanges {
    struct Previous {
        Resolution initial{}, applied{};
        int dpi{}, set_dpi{};
    };

    ChangesPort& port;
    std::map<wstring, Previous> edits;
    std::set<wstring> muted, observed;
    wstring virtual_id;

    bool save() const;
    bool restore(const wstring& id);

public:
    explicit SessionChanges(ChangesPort& io)
        : port(io) {}

    bool load(const Json&);

    bool empty() const { return edits.empty() && muted.empty() && virtual_id.empty(); }

    bool modified() const { return !edits.empty(); }

    const wstring& attached() const { return virtual_id; }

    bool attached(wstring id) {
        virtual_id = std::move(id);
        return save();
    }

    bool silence();
    bool sound();
    bool change(const Output& target, const Json& choice);
    bool restore_displays(const wstring& only = {});
};
} // namespace nl::win

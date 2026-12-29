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
    virtual bool mode(const Output&, Resolution, int preferred_hz) = 0;
    virtual bool scale(const Output&, int) = 0;
    virtual bool save(const Json& state) = 0;
};

class SessionChanges {
    struct Previous {
        Resolution initial{}, applied{}, prior{};
        int dpi{}, set_dpi{}, prior_dpi{};
        int hz{}, applied_hz{}, prior_hz{}, missing_hz{};
    };

    enum class Result { done, partial, absent, failed };

    ChangesPort& port;
    std::map<wstring, Previous> edits;
    std::set<wstring> muted, observed, carried, last;
    bool mute_active{};
    VirtualMark virtual_id;

    bool save() const;
    Result restore(const wstring& id);

public:
    explicit SessionChanges(ChangesPort& io)
        : port(io) {}

    bool load(const Json&);

    bool empty() const { return edits.empty() && muted.empty() && virtual_id.empty(); }

    bool modified() const { return edits.size() > carried.size(); }

    bool deferred() const { return !carried.empty(); }

    bool pending_audio() const { return !muted.empty(); }

    const VirtualMark& attached() const { return virtual_id; }

    bool attached(VirtualMark id);
    bool detached();
    bool silence();
    bool sound();
    bool change(const Output& target, const Json& choice);
    bool restore_displays(const wstring& only = {});
    bool settle(bool force = false);
};
} // namespace nl::win

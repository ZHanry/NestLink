#pragma once
#include "media.hpp"

namespace nl::win {
// Everything the sign-in helper may do to Windows. Each action names the
// surface it was decided for, so the implementation can refuse a changed one.
struct SignInDesk {
    virtual ~SignInDesk() = default;
    virtual LoginSurface surface() = 0;
    // False keeps held keys and buttons for a later verified surface.
    virtual bool release(const LoginSurface& target) = 0;
    virtual bool apply(const Json& event, const LoginSurface& target) = 0;
    virtual bool capture(Picture& picture, int limit, bool force, bool cursor) = 0;
};

// Each successful probe, frame and input burst belongs to a single sign-in
// surface. A change requires a new probe and grant, even before frame one.
class SignInSession {
    SignInDesk& desk;
    Picture frame;
    LoginSurface bound;
    bool interrupted{};

    bool bound_to(const LoginSurface& now) const { return now.valid() && now == bound; }

public:
    struct Reply {
        string text; // Empty: input consumed, nothing to send.
        bool pixels{};
    };

    explicit SignInSession(SignInDesk& target)
        : desk(target) {}

    const Picture& picture() const { return frame; }

    Reply handle(const Json& request) {
        const auto kind = str(request, "kind");
        if (kind == "probe") {
            check(!frame.width, "capture");
            const auto now = desk.surface();
            // Not ready until every held key was released on this surface.
            bound = {};
            if (!sign_in_surface(now.kind))
                return {string(now.kind)};
            if (!now.valid() || !desk.release(now))
                return {"foreground"};
            bound = now;
            return {string(now.kind)};
        }
        if (input_event(request)) {
            if (!frame.width || interrupted)
                return {};
            // A press may dismiss the curtain while it is still animating.
            // Spend at most one press per grant on it and drop the rest.
            if (!bound_to(desk.surface()) || !desk.apply(request, bound) ||
                (bound.kind == "curtain" && flag(request, "down")))
                interrupted = true;
            return {};
        }
        const auto limit = number(request, "limit");
        check(kind == "frame" && limit >= 320 && limit <= 1280, "capture");
        if (interrupted || !bound_to(desk.surface()))
            return pause();
        bool changed{};
        try {
            changed =
                desk.capture(frame, limit, !frame.width || flag(request, "force"), flag(request, "cursor"));
        } catch (const Failure&) {
            if (bound_to(desk.surface()))
                throw;
            return pause();
        }
        if (!bound_to(desk.surface()))
            return pause();
        if (!changed)
            return {"same"};
        Json header{{"width", frame.width}, {"height", frame.height}, {"cursor", frame.cursor}};
        return {header.dump(), true};
    }

private:
    Reply pause() {
        frame = {};
        bound = {};
        interrupted = false;
        return {"wait"};
    }
};
} // namespace nl::win

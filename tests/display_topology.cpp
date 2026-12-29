#include "display_topology.hpp"
#include <cstdio>
using namespace nl::display;

static int failures;
#define CHECK(x)                                                                                           \
    do {                                                                                                   \
        if (!(x)) {                                                                                        \
            ++failures;                                                                                    \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #x);                                           \
        }                                                                                                  \
    } while (0)

const Target P{{1, 0}, 7}, Q{{1, 0}, 8}, V{{2, 0}, 7}; // P and V share a target id
const std::wstring N = L"virtual";
const Size S{2560, 1440};

void add(Config& c, Target t, LONG x, UINT32 w, UINT32 h, UINT32 group, bool on = true) {
    Path p{};
    p.sourceInfo.adapterId = p.targetInfo.adapterId = t.adapter;
    p.sourceInfo.id = group;
    p.targetInfo.id = t.id;
    p.targetInfo.targetAvailable = TRUE;
    p.targetInfo.rotation = DISPLAYCONFIG_ROTATION_IDENTITY;
    p.sourceInfo.modeInfoIdx = p.targetInfo.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
    if (on) {
        p.flags = DISPLAYCONFIG_PATH_ACTIVE | DISPLAYCONFIG_PATH_SUPPORT_VIRTUAL_MODE;
        p.sourceInfo.cloneGroupId = group;
        p.sourceInfo.sourceModeInfoIdx = static_cast<UINT32>(c.modes.size());
        Mode m{};
        m.infoType = DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE;
        m.adapterId = t.adapter;
        m.id = group;
        m.sourceMode.width = w;
        m.sourceMode.height = h;
        m.sourceMode.pixelFormat = DISPLAYCONFIG_PIXELFORMAT_32BPP;
        m.sourceMode.position.x = x;
        c.modes.push_back(m);
    }
    c.paths.push_back(p);
}

struct Fake : Ccd {
    Config now, all, database;
    LONG apply_error{}, restore_error{}, database_error{};
    bool ignore{}, race{}, saved{};
    int applies{};

    LONG query(UINT32 f, Config& out) override {
        out = (f & QDC_ALL_PATHS) ? all : now;
        if (race && (f & QDC_ALL_PATHS))
            add(now, Q, 5000, 800, 600, 5);
        return 0;
    }

    LONG set(Config c, UINT32 f) override {
        saved |= (f & (SDC_SAVE_TO_DATABASE | SDC_PATH_PERSIST_IF_REQUIRED)) != 0;
        if (f & SDC_VALIDATE)
            return 0;
        ++applies;
        if (!(f & SDC_USE_SUPPLIED_DISPLAY_CONFIG)) {
            if (!database_error)
                now = database;
            return database_error;
        }
        if (f & SDC_VIRTUAL_MODE_AWARE) {
            if (!restore_error)
                now = c;
            return restore_error;
        }
        if (!apply_error && !ignore)
            now = c;
        return apply_error;
    }

    std::wstring monitor(const Target& t) override {
        return t.id == V.id && t.adapter.LowPart == V.adapter.LowPart ? N : L"";
    }
};

enum Start { inactive, cloned, extended };

struct Case {
    Fake f;
    Config base;
    Exclusive x{f};

    explicit Case(Start s = inactive) {
        add(base, P, 0, 1920, 1080, 0);
        add(base, Q, 1920, 1280, 1024, 1);
        f.now = f.database = base;
        if (s == cloned)
            add(f.now, V, 0, 1920, 1080, 0);
        if (s == extended)
            add(f.now, V, 3200, 1920, 1080, 2);
        f.all = f.now;
        add(f.all, V, 0, 0, 0, 3, false); // alternative inactive source
    }

    Result go() { return x.activate(base, V, N, S); }

    bool original() { return signature(f.now) == signature(base); }
};

int main() {
    for (Start s : {inactive, cloned, extended}) {
        Case c(s);
        CHECK(c.go().error == Error::none);
        CHECK(c.f.now.paths.size() == 1 && is(c.f.now.paths[0], V));
        CHECK(c.go().error == Error::busy);
        CHECK(c.x.undo() == Undo::restored && c.original());
        CHECK(c.x.undo() == Undo::idle && !c.f.saved);
    }
    { // wrong adapter with the same target id, wrong monitor, unavailable
        Case c;
        CHECK(c.x.activate(c.base, P, N, S).error == Error::identity);
        CHECK(c.x.activate(c.base, V, L"other", S).error == Error::identity);
        Config out;
        CHECK(!plan(c.f.all, Target{{9, 0}, 7}, S, out));
        c.f.all.paths.back().targetInfo.targetAvailable = FALSE;
        CHECK(c.go().error == Error::missing && c.f.applies == 0);
    }
    { // a baseline that would leave physical displays dark
        Case c;
        Config bad;
        add(bad, V, 0, 1920, 1080, 0);
        CHECK(c.x.activate(bad, V, N, S).error == Error::baseline);
    }
    {
        Case c;
        c.f.race = true;
        CHECK(c.go().error == Error::race && c.f.applies == 0 && !c.x.armed());
    }
    { // API reports success but nothing changed
        Case c(extended);
        c.f.ignore = true;
        const auto r = c.go();
        CHECK(r.error == Error::verify && r.undo == Undo::restored && c.original());
    }
    {
        Case c(cloned);
        c.f.apply_error = ERROR_GEN_FAILURE;
        const auto r = c.go();
        CHECK(r.error == Error::rejected && r.code == ERROR_GEN_FAILURE);
        CHECK(r.undo == Undo::restored && c.original());
    }
    { // original monitor unplugged: saved layout is used
        Case c;
        CHECK(c.go().error == Error::none);
        c.f.restore_error = ERROR_INVALID_PARAMETER;
        c.f.database = {};
        add(c.f.database, Q, 0, 1280, 1024, 0);
        CHECK(c.x.undo() == Undo::recovered && is(c.f.now.paths[0], Q));
    }
    { // secure desktop: stays armed, later retry succeeds
        Case c;
        CHECK(c.go().error == Error::none);
        c.f.restore_error = c.f.database_error = ERROR_ACCESS_DENIED;
        CHECK(c.x.undo() == Undo::failed && c.x.armed());
        c.f.restore_error = 0;
        CHECK(c.x.undo() == Undo::restored && c.original());
    }
    { // local user changed the layout during the session
        Case c;
        CHECK(c.go().error == Error::none);
        c.f.now = {};
        add(c.f.now, P, 0, 1280, 720, 0);
        const auto chosen = signature(c.f.now);
        CHECK(c.x.undo() == Undo::superseded && signature(c.f.now) == chosen);
    }
    std::printf(failures ? "FAILED\n" : "OK\n");
    return failures != 0;
}

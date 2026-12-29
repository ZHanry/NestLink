#include "session_changes.hpp"
#include <cstdio>

using namespace nl;
using namespace nl::win;

namespace {
struct Fake final : ChangesPort {
    std::map<wstring, bool> endpoints{{L"speakers", false}, {L"headset", true}};
    std::vector<Output> items;
    Json stored;
    bool save_ok{true}, mode_ok{true}, volume_ok{true}, scale_ok{true};
    int volume_writes{}, mode_writes{}, dpi_writes{};

    Fake() {
        Output item;
        item.device = L"DISPLAY1";
        item.identity = L"monitor";
        item.info = {L"Primary", {1920, 1080}, 125};
        item.modes = {{1920, 1080}, {1280, 720}, {1600, 900}};
        item.scales = {100, 125, 150, 175};
        items.push_back(item);
        item.identity = L"another";
        item.device = L"DISPLAY2";
        items.push_back(item);
    }

    std::optional<std::map<wstring, bool>> audio() override { return endpoints; }

    bool mute(const wstring& name, bool enabled) override {
        check(!stored.is_null(), "mute before journal");
        ++volume_writes;
        if (volume_ok)
            endpoints.at(name) = enabled;
        return volume_ok;
    }

    std::vector<Output> outputs() override { return items; }

    bool mode(const Output& target, Resolution size) override {
        check(!stored.is_null(), "mode before journal");
        ++mode_writes;
        if (mode_ok)
            for (auto& item : items)
                if (target.identity == item.identity)
                    item.info.size = size;
        return mode_ok;
    }

    bool scale(const Output& target, int value) override {
        check(!stored.is_null(), "scale before journal");
        ++dpi_writes;
        if (scale_ok)
            for (auto& item : items)
                if (target.identity == item.identity)
                    item.info.scale = value;
        return scale_ok;
    }

    bool save(const Json& data) override {
        if (save_ok)
            stored = data;
        return save_ok;
    }
};

const Json mode{{"option", "mode"}, {"width", 1280}, {"height", 720}};
const Json scale{{"option", "scale"}, {"scale", 150}};

void audio() {
    Fake io;
    SessionChanges lease(io);
    check(lease.silence() && io.volume_writes == 1 && io.endpoints[L"speakers"], "mute active");
    check(lease.silence() && io.volume_writes == 1, "idempotence");
    io.endpoints.emplace(L"HDMI", false);
    check(lease.silence() && io.endpoints[L"HDMI"], "new endpoint");
    io.endpoints[L"speakers"] = false;
    check(!lease.silence() && !io.endpoints[L"speakers"] && !io.endpoints[L"HDMI"] &&
              io.endpoints[L"headset"] && lease.empty(),
          "local unmute wins");
    check(lease.silence(), "mute again");
    io.endpoints.erase(L"HDMI");
    check(!lease.sound() && !io.endpoints[L"speakers"] && !io.stored.is_null(), "unplugged endpoint");
    io.endpoints.emplace(L"HDMI", true);
    check(lease.sound() && !io.endpoints[L"HDMI"] && io.stored.is_null(), "reattached endpoint");
    io.volume_ok = false;
    check(!lease.silence() && io.stored.is_null(), "failed mute rollback");
    io.endpoints.clear();
    check(!lease.silence(), "no active endpoint");
}

void restore() {
    Fake io;
    const auto baseline = io.items;
    {
        SessionChanges changes(io);
        check(changes.silence() && changes.change(io.items[0], mode) && changes.change(io.items[0], scale),
              "apply mode and scale");
        check(changes.change(io.items[0], {{"option", "mode"}, {"width", 1600}, {"height", 900}}) &&
                  changes.change(io.items[1], scale) && changes.attached(L"virtual-instance"),
              "second mode");
        check(io.items[0].info.size == Resolution{1600, 900} && io.items[1].info.scale == 150, "readback");
        // Simulate loss of both session processes, leaving the last durable record.
    }
    SessionChanges recovery(io);
    check(recovery.load(parse(io.stored.dump())) && recovery.attached() == L"virtual-instance",
          "journal round trip");
    check(recovery.attached({}) && recovery.restore_displays(L"another") && recovery.modified() &&
              io.items[1] == baseline[1] && io.items[0].info.scale == 150,
          "per-display rollback");
    std::swap(io.items[0], io.items[1]);
    check(recovery.restore_displays() && recovery.sound() && io.items[1] == baseline[0] &&
              io.stored.is_null() && recovery.empty(),
          "restore across reordering");
    int writes = io.mode_writes;
    check(recovery.restore_displays() && io.mode_writes == writes, "double restore");
}

void failures() {
    Fake io;
    SessionChanges lease(io);
    io.save_ok = false;
    check(!lease.change(io.items[0], mode) && !lease.change(io.items[1], scale) && !lease.silence() &&
              !io.dpi_writes && !io.mode_writes && !io.volume_writes,
          "failed journal changed host");
    io.save_ok = true;
    io.mode_ok = false;
    check(!lease.change(io.items[0], mode) && lease.empty(), "driver rejected mode");
    io.mode_ok = true;
    check(lease.change(io.items[0], mode) && lease.change(io.items[0], scale), "setup");
    io.items[0].identity = L"replacement";
    check(!lease.restore_displays() && io.mode_writes == 2 && io.dpi_writes == 1, "replacement monitor");
    io.items[0].identity = L"monitor";
    io.items[0].info.scale = 175;
    io.mode_ok = false;
    check(!lease.restore_displays() && !io.stored.is_null(), "keep failed restore for retry");
    io.mode_ok = true;
    check(lease.restore_displays() && io.items[0].info.scale == 175 &&
              io.items[0].info.size == Resolution{1920, 1080},
          "external DPI change wins");
    check(!lease.load({{"audio", Json::array({"ok", 4})}, {"displays", Json::array()}}) && lease.empty(),
          "malformed journal");
}
} // namespace

int main() {
    try {
        audio();
        restore();
        failures();
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}

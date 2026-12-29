#include "session_changes.hpp"
#include "virtual_display.hpp"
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
    bool relative{}, reject_after_change{}, disconnect_on_mute{};
    int delayed_reads{}, audio_failures{}, rate_cap{1000};
    Json before_write;

    Fake() {
        Output item;
        item.device = L"DISPLAY1";
        item.hz = 144;
        item.identity = L"monitor";
        item.info = {L"Primary", {1920, 1080}, 125};
        item.modes = {{1920, 1080}, {1280, 720}, {1600, 900}};
        item.scales = {100, 125, 150, 175};
        items.push_back(item);
        item.identity = L"another";
        item.device = L"DISPLAY2";
        items.push_back(item);
    }

    std::optional<std::map<wstring, bool>> audio() override {
        if (audio_failures > 0) {
            --audio_failures;
            return {};
        }
        return endpoints;
    }

    bool mute(const wstring& name, bool enabled) override {
        check(!stored.is_null(), "mute before journal");
        ++volume_writes;
        if (enabled && std::exchange(disconnect_on_mute, false)) {
            endpoints.erase(name);
            return false;
        }
        if (volume_ok)
            endpoints.at(name) = enabled;
        return volume_ok;
    }

    std::vector<Output> outputs() override {
        if (delayed_reads > 0) {
            --delayed_reads;
            return {};
        }
        return items;
    }

    bool mode(const Output& target, Resolution size, int preferred_hz) override {
        check(!stored.is_null(), "mode before journal");
        ++mode_writes;
        if (mode_ok) {
            before_write = stored;
            for (auto& item : items)
                if (target.identity == item.identity) {
                    if (relative)
                        item.info.scale += size.width < item.info.size.width ? -25 : 25;
                    item.info.size = size;
                    item.hz =
                        preferred_hz && preferred_hz <= rate_cap && size.width != 1280 ? preferred_hz : 60;
                }
        }
        return mode_ok && !std::exchange(reject_after_change, false);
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
    io.audio_failures = 1;
    check(lease.silence() && io.volume_writes == 1 && io.endpoints[L"speakers"],
          "transient enumeration error cancelled mute");
    io.audio_failures = 32;
    check(!lease.silence() && lease.pending_audio(), "do not silently report mute on sustained failure");
    io.audio_failures = 0;
    check(lease.sound() && !io.endpoints[L"speakers"] && lease.silence(), "resume mixer");
    io.endpoints[L"speakers"] = false;
    check(!lease.silence() && io.stored.is_null(), "local unmute cleared single-endpoint journal");
    check(lease.silence(), "mute after local override");
    io.endpoints.emplace(L"HDMI", false);
    check(lease.silence() && io.endpoints[L"HDMI"], "new endpoint");
    io.endpoints[L"speakers"] = false;
    check(!lease.silence() && !io.endpoints[L"speakers"] && !io.endpoints[L"HDMI"] &&
              io.endpoints[L"headset"] && lease.empty(),
          "local unmute wins");
    check(lease.silence(), "mute again");
    io.endpoints.erase(L"HDMI");
    check(lease.sound() && lease.pending_audio() && !io.endpoints[L"speakers"] && !io.stored.is_null(),
          "unplugged endpoint");
    io.endpoints.emplace(L"HDMI", true);
    check(lease.sound() && !io.endpoints[L"HDMI"] && io.stored.is_null(), "reattached endpoint");
    io.volume_ok = false;
    check(!lease.silence() && io.stored.is_null(), "failed mute rollback");
    io.endpoints.clear();
    check(!lease.silence(), "no active endpoint");
    io.volume_ok = true;
    io.endpoints = {{L"HDMI", false}};
    check(lease.silence(), "arm HDMI mute");
    io.endpoints.clear();
    check(lease.silence() && lease.silence(), "display change cancelled mute");
    io.endpoints.emplace(L"HDMI", false);
    check(lease.silence() && io.endpoints.at(L"HDMI"), "returning output stayed audible");
    io.endpoints.at(L"HDMI") = false;
    check(!lease.silence() && lease.empty(), "local unmute ignored after reconnect");
    io.endpoints = {{L"HDMI", false}, {L"speakers", false}};
    check(lease.silence(), "arm two outputs");
    io.endpoints.erase(L"HDMI");
    check(lease.silence(), "one output left");
    io.endpoints.emplace(L"HDMI", false);
    io.disconnect_on_mute = true;
    check(lease.silence() && !io.endpoints.contains(L"HDMI") && io.endpoints.at(L"speakers"),
          "device disappeared during mute");
    io.endpoints.emplace(L"HDMI", false);
    check(lease.silence() && io.endpoints.at(L"HDMI") && io.endpoints.at(L"speakers"),
          "returning output mistaken for local unmute");
    io.endpoints.clear();
    check(lease.silence() && lease.sound() && lease.pending_audio(), "mute off while absent");
    check(!lease.silence(), "absent output armed a new request");
    io.endpoints = {{L"HDMI", true}, {L"speakers", true}};
    check(lease.sound() && !io.endpoints.at(L"HDMI") && !io.endpoints.at(L"speakers") && lease.empty(),
          "late restore");
}

void restore() {
    Fake io;
    const auto baseline = io.items;
    {
        SessionChanges changes(io);
        check(changes.silence() && changes.change(io.items[0], mode) && changes.change(io.items[0], scale),
              "apply mode and scale");
        check(changes.change(io.items[0], {{"option", "mode"}, {"width", 1600}, {"height", 900}}) &&
                  changes.change(io.items[1], scale) && changes.attached({L"virtual-instance", 71}),
              "second mode");
        check(io.items[0].info.size == Resolution{1600, 900} && io.items[1].info.scale == 150, "readback");
        // Simulate loss of both session processes, leaving the last durable record.
    }
    SessionChanges recovery(io);
    check(recovery.load(parse(io.stored.dump())) &&
              recovery.attached() == VirtualMark{L"virtual-instance", 71},
          "journal round trip");
    check(recovery.detached() && recovery.restore_displays(L"another") && recovery.deferred() &&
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
    check(lease.restore_displays() && lease.deferred() && io.mode_writes == 2 && io.dpi_writes == 1,
          "replacement monitor");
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

void deferred() {
    Fake io;
    {
        SessionChanges dead(io);
        check(dead.change(io.items[0], mode) && dead.silence(), "change");
    }
    const auto unplugged = io.items[0];
    io.items.erase(io.items.begin());
    io.endpoints.erase(L"speakers");
    SessionChanges next(io);
    check(next.load(io.stored) && next.restore_displays() && next.deferred() && next.sound() &&
              next.pending_audio(),
          "absent defers");
    io.endpoints.emplace(L"dock", false);
    check(next.change(io.items[0], mode) && next.silence() && next.modified(), "others usable");
    io.items.push_back(unplugged);
    io.endpoints.emplace(L"speakers", true);
    check(!next.change(io.items.back(), scale), "carried baseline not rebased");
    check(next.settle() && io.items.back().info.size == Resolution{1920, 1080} && next.sound() &&
              !io.endpoints[L"speakers"] && !io.endpoints[L"dock"],
          "restored");
    check(io.items[0].info.size == Resolution{1280, 720}, "live edit untouched");
    io.items.clear();
    check(!next.restore_displays() && !io.stored.is_null(), "empty scan is not absence");
}

void both_orders() {
    for (bool mode_first : {true, false}) {
        Fake io;
        io.relative = true;
        SessionChanges s(io);
        check(s.change(io.items[0], mode_first ? mode : scale) &&
                  s.change(io.items[0], mode_first ? scale : mode),
              "mode and DPI edits");
        check(s.restore_displays(), "restore mode and DPI");
        check(io.items[0].info.size == Resolution{1920, 1080} && io.items[0].info.scale == 125,
              "original mode and scale");
    }
    Fake io;
    SessionChanges s(io);
    io.reject_after_change = true;
    check(!s.change(io.items[0], mode) && io.items[0].info.size == Resolution{1920, 1080} && s.empty(),
          "rejected setter had side effects");
    io.delayed_reads = 2;
    check(s.change(io.items[0], mode), "asynchronous mode");
    const auto prior = io.items;
    check(s.change(io.items[0], {{"option", "mode"}, {"width", 1600}, {"height", 900}}), "second edit");
    io.items = prior;
    SessionChanges restart(io);
    check(restart.load(io.before_write) && restart.restore_displays() &&
              io.items[0].info.size == Resolution{1920, 1080},
          "interrupted second edit");
}

void refresh_rate() {
    const Json full{{"option", "mode"}, {"width", 1920}, {"height", 1080}};
    Fake io;
    SessionChanges s(io);
    check(s.change(io.items[0], mode) && io.items[0].hz == 60, "lower mode capped at 60 Hz");
    check(s.change(io.items[0], full) && io.items[0].hz == 144 && s.restore_displays(),
          "manual return to full resolution should prefer original rate");
    check(s.change(io.items[0], mode) && s.change(io.items[0], scale), "prepare rate restore");
    const auto pending = parse(io.stored.dump());
    SessionChanges crash(io);
    check(crash.load(pending) && crash.restore_displays() && io.items[0].hz == 144 &&
              io.items[0].info.scale == 125 && io.stored.is_null(),
          "restore full mode after crash");
    // The OS may already have reset the resolution without resetting Hz.
    io.items[0].hz = 60;
    io.stored = pending;
    SessionChanges size_only(io);
    check(size_only.load(pending) && size_only.restore_displays() && io.items[0].hz == 144,
          "resolution restored without refresh");
    io.items[0].hz = 120;
    io.stored = pending;
    SessionChanges user(io);
    check(user.load(pending) && user.restore_displays() && io.items[0].hz == 120,
          "preserve local rate override");
    io.items[0].hz = 144;
    SessionChanges unsupported(io);
    io.rate_cap = 60;
    check(unsupported.change(io.items[0], mode) && unsupported.change(io.items[0], scale) &&
              !unsupported.restore_displays() && io.items[0].info.size == Resolution{1920, 1080} &&
              io.items[0].info.scale == 125 && io.items[0].hz == 60 && io.stored.is_null(),
          "unavailable original rate must still restore resolution and DPI and report partial");
    const int writes = io.mode_writes;
    check(unsupported.restore_displays() && io.mode_writes == writes, "no endless rate retry");
    io.items[0].hz = 59;
    SessionChanges fractional(io);
    check(fractional.change(io.items[0], mode), "59.94 Hz display");
    io.items[0].info.size = {1920, 1080};
    check(fractional.restore_displays() && io.items[0].hz == 60 && io.mode_writes == writes + 1,
          "Windows 59 / 60 rounding");
}

void partial_retry() {
    Fake io;
    SessionChanges s(io);
    io.rate_cap = 60;
    check(s.change(io.items[0], mode) && s.change(io.items[0], scale), "prepare partial retry");
    io.scale_ok = false;
    check(!s.restore_displays() && s.deferred() && io.items[0].info.size == Resolution{1920, 1080} &&
              io.items[0].hz == 60,
          "DPI restore pending with missing original refresh rate");
    auto writes = io.mode_writes;
    io.scale_ok = true;
    SessionChanges retry(io);
    check(retry.load(parse(io.stored.dump())) && !retry.restore_displays() && retry.empty() &&
              io.items[0].info.scale == 125 && io.items[0].hz == 60 && io.mode_writes == writes,
          "DPI retry erased the partial refresh rate result");
}

void ownership() {
    const VirtualMark mine{L"vd", 100};
    check(owner_of({}, mine, false) == Ownership::gone, "gone");
    check(owner_of({}, mine, true) == Ownership::unknown, "CCD/PnP disagree");
    check(owner_of({{L"vd", 100}}, mine, true) == Ownership::ours, "ours");
    check(owner_of({{L"vd", 101}}, mine, true) == Ownership::foreign, "same path, recreated");
    check(owner_of({{L"vd", 100}, {L"x", 5}}, mine, true) == Ownership::shared, "ambiguous");
    check(owner_of({{L"vd", 0}}, mine, true) == Ownership::unknown, "no stamp");
    Fake io;
    SessionChanges s(io);
    io.items[0].identity = mine.identity();
    check(s.attached(mine) && s.change(io.items[0], scale), "virtual edits");
    auto bad = io.stored;
    bad.erase("arrival");
    SessionChanges reloaded(io);
    check(!reloaded.load(bad) && reloaded.empty(), "path without lifetime");
    check(reloaded.load(io.stored) && reloaded.restore_displays() && reloaded.settle(true) &&
              io.items[0].info.scale == 150,
          "do not write to an unconfirmed virtual monitor");
    check(reloaded.detached() && reloaded.empty() && io.stored.is_null(),
          "virtual edits end with the monitor");
}
} // namespace

int main() {
    try {
        audio();
        partial_retry();
        restore();
        failures();
        deferred();
        both_orders();
        refresh_rate();
        ownership();
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}

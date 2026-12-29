#include "display.hpp"
#include "settings.hpp"
#include <cstdio>

using namespace nl;
using namespace nl::win;

int main() {
    try {
        check(displayed_frame(7, 10, 7) && displayed_frame(7, 10, 10) && !displayed_frame(7, 10, 6) &&
                  !displayed_frame(7, 10, 11) && !displayed_frame(0, 10, 0) && !displayed_frame(7, 6, 7),
              "stale, absent or unsent display frame accepted for input");
        ScaleRange relative{-2, 0, 3};
        check(relative.percent() == 150 && relative.relative(100) == -2 && relative.relative(225) == 3 &&
                  !relative.relative(250) && !relative.relative(112),
              "DPI bounds");
        check(!ScaleRange{1, 1, 1}.valid() && !ScaleRange{-12, 0, 1}.valid() &&
                  !ScaleRange{-2, 4, 3}.valid() && !ScaleRange{INT_MIN, 0, INT_MAX}.valid(),
              "unknown packet layout");
        Output main;
        main.area = {0, 0, 1920, 1080};
        main.info = {L"显示器 A", {1920, 1080}, 125};
        main.hz = 144;
        main.device = L"local-gdi";
        main.identity = L"private-panel-A";
        main.modes = {{1920, 1080}, {1280, 720}};
        main.scales = {100, 125, 150};
        auto left = main;
        left.area = {-1920, -180, 0, 900};
        left.identity = L"private-panel-B";
        left.device = L"device-b";
        left.info.name = L"DELL";
        auto swap = left;
        swap.identity = L"private-panel-C";
        const std::vector<Output> old{main, left, swap};
        check(follow_output(old, 1, {swap, main, left}) == 2 && follow_output(old, 1, {main, swap}) == 0 &&
                  left != swap,
              "hotplug identity");
        auto unnamed = left;
        unnamed.identity.clear();
        check(follow_output(old, 1, {main, unnamed}) == 1 &&
                  follow_output({main, unnamed}, 1, {main, left}) == 1 &&
                  follow_output(old, 1, {main, unnamed, left}) == 2,
              "temporary CCD identity loss");
        auto remapped = left;
        ++remapped.source;
        check(!left.same_source(remapped) && !left.same_source(swap), "stale display mode reuse");
        auto packet = display_list(old, 1, 17, 73);
        check(packet.dump().find("private-panel") == string::npos &&
                  packet.dump().find("device-b") == string::npos &&
                  packet.dump().find("144") == string::npos,
              "local identifiers exposed");
        auto list = DisplayList::parse(packet);
        check(list && list->revision == 17 && list->monitors[1] == left.info &&
                  list->scales == left.scales && list->modes == left.modes,
              "display packet");
        auto maximum = main;
        maximum.info.name.assign(64, L'屏');
        maximum.modes.clear();
        for (int i = 0; i < 96; ++i)
            maximum.modes.push_back({32768 - i, 32768 - i});
        maximum.scales.assign(scale_steps.begin(), scale_steps.end());
        const auto full = display_list(std::vector<Output>(16, maximum), 15, INT_MAX, INT_MAX);
        check(full.dump().size() + 1 < max_text && DisplayList::parse(full).has_value(),
              "maximal display catalog");
        packet["scales"].push_back(800);
        check(!DisplayList::parse(packet), "invalid DPI");
        packet["scales"] = Json::array();
        packet["count"] = 4;
        check(!DisplayList::parse(packet), "display count");
        auto request = [&](Json cmd) { return setting_request(cmd, main.modes, main.scales); };
        check(request({{"option", "mode"}, {"width", 1280}, {"height", 720}}) &&
                  !request({{"option", "mode"}, {"width", 1920}, {"height", 720}}) &&
                  request({{"option", "scale"}, {"scale", 125}}) &&
                  !request({{"option", "scale"}, {"scale", 175}}) &&
                  !request({{"option", "scale"}, {"scale", 125.4}}) &&
                  !request({{"option", "shade"}, {"value", 1}}) && !request({{"option", "unknown"}}),
              "invalid combinations");
        auto allowed = request({{"option", "super"}, {"value", true}, {"device", "not-local"}});
        check(allowed && !allowed->contains("device") && flag(*allowed, "value"), "driver path injection");
        for (int i = 0; i < 64; ++i) {
            check(can_configure(i & 1, i & 2, i & 4, i & 8, i & 16, i & 32 ? "0123456789abcdef" : "") ==
                      (i == 47),
                  "settings permission matrix");
        }
        for (int bits = 0; bits < 8; ++bits) {
            SessionSettings state;
            state.shade = bits & 1;
            state.mute = bits & 2;
            state.lock = bits & 4;
            check(SessionSettings::read(state.message()) == state, "independent switches");
            if (state.shade) {
                for (auto issue : {"unverified", "exposed"}) {
                    state.cover = issue;
                    check(SessionSettings::read(state.message()) == state, "privacy warning");
                }
            }
        }
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        auto real = scan_outputs(true); // inventory only, no OS settings changed
        if (!real.empty()) {
            check(scan_outputs(true, real) == real, "periodic display mode reuse");
            auto sample = display_list(real, 0, 1, 1);
            check(DisplayList::parse(sample).has_value() && sample.dump().size() < max_text, "inventory");
            for (const auto& item : real)
                std::printf("Display %dx%d, %d Hz, effective DPI %d%%, %zu modes, %zu scales\n",
                            item.info.size.width, item.info.size.height, item.hz, item.info.scale,
                            item.modes.size(), item.scales.size());
        }
        return 0;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "%s\n", ex.what());
        return 1;
    }
}

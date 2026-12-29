#include "../client/pointer.hpp"
#include <iostream>
using namespace nl;
using namespace nl::win;

static bool near_pixels(const std::vector<uint32_t>& a, const std::vector<uint32_t>& b) {
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        for (int k = 0; k < 32; k += 8)
            if (std::abs(int(a[i] >> k & 255) - int(b[i] >> k & 255)) > 1)
                return false;
    return true;
}

int main() {
    try {
        // Monochrome: black, white and inverted pixels.
        std::vector<BYTE> and_bits(128, 0xff), xor_bits(128, 0);
        and_bits[2 * 4] &= ~0x20; // (2,2) black
        and_bits[4 * 4] &= ~0x08; // (4,4) white
        xor_bits[4 * 4] |= 0x08;
        for (int y = 0; y < 32; ++y)
            xor_bits[y * 4 + 2] |= 0x80; // x = 16 inverted
        UniqueCursor mono(CreateCursor(nullptr, 16, 9, 32, 32, and_bits.data(), xor_bits.data()));
        auto state = read_pointer(mono.get(), 96, 1920);
        auto at = [&](int x, int y) { return state.image.bgra[size_t(y) * state.image.width + x]; };
        check(state.shape == pointer_custom && state.image.x == 16 && state.image.y == 9, "mono hotspot");
        check(at(2, 2) == 0xff000000 && at(4, 4) == 0xffffffff && at(16, 10) == 0xff000000 &&
                  at(15, 10) == 0xffffffff && at(17, 10) == 0xffffffff && at(13, 10) == 0,
              "mono and XOR pixels");

        // Color without alpha uses the AND mask.
        check(pointer_pixels({0, 0xffffff, 0xffffff}, {0x0000ff, 0, 0xffffff}, 3, 1) ==
                  std::vector<uint32_t>{0xff0000ff, 0xffffffff, 0xff000000},
              "masked color");

        // Alpha pixels and hotspot survive the whole wire path.
        PointerImage art{48, 40, 7, 31, 1, 96, 1920, std::vector<uint32_t>(48 * 40)};
        for (int y = 4; y < 36; ++y)
            for (int x = 6; x < 30; ++x)
                art.bgra[size_t(y) * 48 + x] = uint32_t(64 + x * 6) << 24 | x * 8 << 16 | y * 6 << 8 | 90;
        auto app = make_cursor(art, {48, 40});
        state = read_pointer(app.get(), 96, 1920);
        const auto message = Json::parse(pointer_message(state, 1).dump());
        const auto parsed = PointerImage::parse(message);
        check(parsed && *parsed == state.image && near_pixels(parsed->bgra, art.bgra), "wire round trip");
        RemotePointer remote;
        check(remote.update(message), "accept custom");
        const auto shown = read_pointer(remote.icon(96, 1920), 96, 1920);
        check(shown.image.x == 7 && shown.image.y == 31 && near_pixels(shown.image.bgra, art.bgra),
              "native cursor");

        // A blank cursor is hidden and leaves a visible local dot.
        std::fill(and_bits.begin(), and_bits.end(), BYTE(0xff));
        std::fill(xor_bits.begin(), xor_bits.end(), BYTE(0));
        UniqueCursor blank(CreateCursor(nullptr, 0, 0, 32, 32, and_bits.data(), xor_bits.data()));
        const auto hidden = read_pointer(blank.get(), 96, 1920);
        check(hidden.shape == pointer_hidden && remote.update(pointer_message(hidden, 0)) &&
                  read_pointer(remote.icon(96, 1920), 96, 1920).image.width == 5,
              "hidden pointer");
        check(remote.update({{"kind", "pointer"}, {"shape", 7}}) &&
                  remote.icon(96, 1920) == LoadCursorW(nullptr, IDC_SIZEWE),
              "known cursor");
        remote.reset();
        check(remote.icon(96, 1920) == LoadCursorW(nullptr, IDC_ARROW), "reset");

        // DPI and geometric scaling.
        auto edge = [](int size, int scale, int dpi, unsigned viewer, int content) {
            return PointerImage{size, size, 0, 0, scale, dpi, 1920, {}}.present(viewer, content).cx;
        };
        check(edge(32, 1, 96, 96, 960) == 32 && edge(32, 1, 96, 144, 960) == 48 &&
                  edge(64, 1, 192, 96, 960) == 32 && edge(32, 1, 192, 96, 960) == 32 &&
                  edge(100, 2, 96, 96, 960) == 100,
              "cursor scale");

        // Incompressible art is reduced to the message budget.
        PointerImage noise{128, 128, 127, 127, 1, 96, 1920, std::vector<uint32_t>(128 * 128)};
        uint32_t seed = 1;
        for (auto& p : noise.bgra)
            p = 0xff000000 | ((seed = seed * 1664525 + 1013904223) >> 8);
        state = read_pointer(make_cursor(noise, {128, 128}).get(), 96, 1920);
        check(state.image.width == 32 && state.image.scale == 4 && state.image.x == 31 &&
                  pointer_message(state, 15).dump().size() < 16 * 1024,
              "bounded message");

        // Malformed updates.
        auto rejects = [&](const char* key, Json value) {
            auto bad = message;
            bad[key] = std::move(value);
            check(!PointerImage::parse(bad), key);
        };
        rejects("w", 0);
        rejects("w", 129);
        rejects("h", 41);
        rejects("x", 48);
        rejects("y", -1);
        rejects("scale", 3);
        rejects("dpi", 0);
        rejects("span", 0);
        rejects("data", 5);
        rejects("data", "");
        rejects("data", "/w==");
        rejects("data", string(max_pointer_text + 4, 'A'));

        // One repeat, a persistent forced send and bounded traffic.
        PointerFeed feed;
        const auto t = Clock::now();
        check(feed.due(1, 0, false, t), "first state");
        feed.sent(1, 0, t);
        check(!feed.due(1, 0, false, t + 100ms) && feed.due(1, 0, false, t + 250ms), "repeat");
        feed.sent(1, 0, t + 250ms);
        check(!feed.due(1, 0, false, t + 9s) && feed.due(1, 0, true, t + 9s) &&
                  feed.due(1, 0, false, t + 9s),
              "forced state waits for a send");
        PointerFeed busy;
        size_t bytes = 0;
        uint64_t revision = 0;
        for (int i = 0; i < 600; ++i)
            if (busy.due(++revision, 15000, false, t + i * 16ms)) {
                busy.sent(revision, 15000, t + i * 16ms);
                bytes += 15000;
            }
        check(bytes <= 48 * 1024 + 32 * 1024 * 10 && busy.due(++revision, 0, false, t + 9600ms),
              "traffic limit");

        // Replacing cursors must not leak handles.
        const auto user = GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS);
        const auto gdi = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        for (int i = 0; i < 1000; ++i) {
            remote.update(i % 2 ? message : pointer_message(hidden, 0));
            remote.icon(96 + i % 3 * 48, 1920);
        }
        remote.reset();
        check(GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS) <= user + 4 &&
                  GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS) <= gdi + 4,
              "handle leak");
        std::cout << "pointer ok\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

#pragma once
#include "video.hpp"
#include <emmintrin.h>

namespace nl::win::color {
// SSE2 is guaranteed by the Windows x64 target. All rows use unaligned
// loads, with a scalar tail for even widths not divisible by eight.
// Two signed 16-bit weights for _mm_madd_epi16, repeated for every 32-bit lane.
inline __m128i weights(int low, int high) {
    return _mm_set1_epi32(int((unsigned(high) << 16) | (unsigned(low) & 0xffff)));
}

// Limited-range BT.601, NV12 chroma sampled from each 2x2 block.
// The scalar tail handles the last w % 8 pixels and defines the exact result.
inline void nv12(const Picture& picture, BYTE* y) {
    unsigned w = picture.width, h = picture.height;
    auto uv = y + w * h;

    // Each pixel splits into 16-bit pairs: (blue, red) and (green, ignored alpha).
    struct Pixels {
        __m128i br, ga;
    };

    const auto low = _mm_set1_epi16(255);
    auto load = [&](const BYTE* p) {
        auto c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        return Pixels{_mm_and_si128(c, low), _mm_srli_epi16(c, 8)};
    };
    auto sum = [](Pixels c, __m128i br, __m128i ga, __m128i bias) {
        return _mm_add_epi32(_mm_add_epi32(_mm_madd_epi16(c.br, br), _mm_madd_epi16(c.ga, ga)), bias);
    };
    // Adding the output offset before the shift keeps every sum positive.
    const auto luma_br = weights(25, 66), luma_ga = weights(129, 0);
    const auto luma_bias = _mm_set1_epi32(128 + (16 << 8));
    auto light = [&](Pixels a, Pixels b) {
        return _mm_packs_epi32(_mm_srli_epi32(sum(a, luma_br, luma_ga, luma_bias), 8),
                               _mm_srli_epi32(sum(b, luma_br, luma_ga, luma_bias), 8));
    };
    const auto u_br = weights(112, -38), u_ga = weights(-74, 0);
    const auto v_br = weights(-18, 112), v_ga = weights(-94, 0);
    const auto chroma_bias = _mm_set1_epi32(512 + (128 << 10));
    // Add two rows, then neighbouring pixels: eight columns become four sums.
    auto block = [](__m128i p0, __m128i p1, __m128i q0, __m128i q1) {
        auto a = _mm_castsi128_ps(_mm_add_epi16(p0, q0)), b = _mm_castsi128_ps(_mm_add_epi16(p1, q1));
        return _mm_add_epi16(_mm_castps_si128(_mm_shuffle_ps(a, b, _MM_SHUFFLE(2, 0, 2, 0))),
                             _mm_castps_si128(_mm_shuffle_ps(a, b, _MM_SHUFFLE(3, 1, 3, 1))));
    };
    for (unsigned row = 0; row < h; row += 2) {
        auto p = picture.bgra.data() + row * w * 4;
        unsigned x = 0;
        for (; x + 8 <= w; x += 8, p += 32) {
            const BYTE* q = p + w * 4;
            auto p0 = load(p), p1 = load(p + 16), q0 = load(q), q1 = load(q + 16);
            auto lines = _mm_packus_epi16(light(p0, p1), light(q0, q1));
            _mm_storel_epi64(reinterpret_cast<__m128i*>(y + x), lines);
            _mm_storel_epi64(reinterpret_cast<__m128i*>(y + x + w), _mm_unpackhi_epi64(lines, lines));
            Pixels c{block(p0.br, p1.br, q0.br, q1.br), block(p0.ga, p1.ga, q0.ga, q1.ga)};
            auto u = _mm_srli_epi32(sum(c, u_br, u_ga, chroma_bias), 10);
            auto v = _mm_srli_epi32(sum(c, v_br, v_ga, chroma_bias), 10);
            auto pairs = _mm_or_si128(u, _mm_slli_epi32(v, 16));
            _mm_storel_epi64(reinterpret_cast<__m128i*>(uv + x), _mm_packus_epi16(pairs, pairs));
        }
        for (; x < w; x += 2, p += 8) {
            auto luma = [](const BYTE* rgb) {
                return static_cast<BYTE>(((66 * rgb[2] + 129 * rgb[1] + 25 * rgb[0] + 128) >> 8) + 16);
            };
            const BYTE* q = p + w * 4;
            y[x] = luma(p);
            y[x + 1] = luma(p + 4);
            y[x + w] = luma(q);
            y[x + w + 1] = luma(q + 4);
            int r = p[2] + p[6] + q[2] + q[6];
            int g = p[1] + p[5] + q[1] + q[5];
            int b = p[0] + p[4] + q[0] + q[4];
            uv[x] = static_cast<BYTE>(((-38 * r - 74 * g + 112 * b + 512) >> 10) + 128);
            uv[x + 1] = static_cast<BYTE>(((112 * r - 94 * g - 18 * b + 512) >> 10) + 128);
        }
        y += w * 2;
        uv += w;
    }
}

// Writes w * h * 4 bytes to pixel.
inline void bgra(const BYTE* y, unsigned stride, unsigned rows, unsigned w, unsigned h, BYTE* pixel) {
    auto uv = y + stride * rows;
    const auto zero = _mm_setzero_si128(), one = _mm_set1_epi16(1), opaque = _mm_set1_epi16(255);
    const auto luma_offset = _mm_set1_epi16(16), chroma_offset = _mm_set1_epi16(128);
    const auto luma = weights(298, 128); // the second weight is the rounding term
    const auto blue = weights(516, 0), green = weights(-100, -208), red = weights(0, 409);
    auto load = [&](const BYTE* p) {
        return _mm_unpacklo_epi8(_mm_loadl_epi64(reinterpret_cast<const __m128i*>(p)), zero);
    };
    for (unsigned row = 0; row < h; ++row) {
        unsigned x = 0;
        for (; x + 8 <= w; x += 8, pixel += 32) {
            auto light = _mm_sub_epi16(load(y + x), luma_offset);
            auto left = _mm_madd_epi16(_mm_unpacklo_epi16(light, one), luma);
            auto right = _mm_madd_epi16(_mm_unpackhi_epi16(light, one), luma);
            auto color = _mm_sub_epi16(load(uv + x), chroma_offset); // four (u, v) pairs
            auto channel = [&](__m128i weight) {
                auto c = _mm_madd_epi16(color, weight);
                return _mm_packs_epi32(_mm_srai_epi32(_mm_add_epi32(left, _mm_unpacklo_epi32(c, c)), 8),
                                       _mm_srai_epi32(_mm_add_epi32(right, _mm_unpackhi_epi32(c, c)), 8));
            };
            // packus clamps to 0..255 exactly like the scalar path.
            auto br = _mm_packus_epi16(channel(blue), channel(red));
            auto ga = _mm_packus_epi16(channel(green), opaque);
            auto bg = _mm_unpacklo_epi8(br, ga), ra = _mm_unpackhi_epi8(br, ga);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(pixel), _mm_unpacklo_epi16(bg, ra));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(pixel + 16), _mm_unpackhi_epi16(bg, ra));
        }
        for (; x < w; x += 2) {
            int u = uv[x] - 128, v = uv[x + 1] - 128;
            for (unsigned i = 0; i < 2; ++i, pixel += 4) {
                int l = 298 * (y[x + i] - 16) + 128;
                pixel[0] = static_cast<BYTE>(std::clamp((l + 516 * u) >> 8, 0, 255));
                pixel[1] = static_cast<BYTE>(std::clamp((l - 100 * u - 208 * v) >> 8, 0, 255));
                pixel[2] = static_cast<BYTE>(std::clamp((l + 409 * v) >> 8, 0, 255));
                pixel[3] = 255;
            }
        }
        y += stride;
        if (row % 2)
            uv += stride;
    }
}

inline Picture bgra(const BYTE* y, unsigned stride, unsigned rows, unsigned w, unsigned h) {
    Picture frame{w, h, std::vector<BYTE>(size_t(w) * h * 4)};
    bgra(y, stride, rows, w, h, frame.bgra.data());
    return frame;
}
} // namespace nl::win::color

#pragma once
#include "video.hpp"
#include <d3d11.h>
#include <d2d1_1.h>

namespace nl::win {
// Scale to the video budget before reading pixels back from the GPU. This
// class takes textures, not outputs, so it can also run on synthetic frames.
enum class CaptureResult { fallback, unchanged, updated };

inline SIZE capture_size(int width, int height, int limit) {
    const int scale = std::max({width, height, limit});
    return {std::max(2, MulDiv(width, limit, scale) & ~1), std::max(2, MulDiv(height, limit, scale) & ~1)};
}

class TextureReader {
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    ComPtr<ID3D11Texture2D> input, output, staging;
    ComPtr<ID2D1DeviceContext> scale;
    ComPtr<ID2D1Bitmap1> source;
    UINT width{}, height{}, scaled_width{}, scaled_height{};

    bool prepare(ID3D11Device* gpu, UINT w, UINT h, UINT sw, UINT sh);

public:
    CaptureResult read(ID3D11Texture2D* texture, Picture& picture, int limit, bool force);
};
} // namespace nl::win

#pragma once
#include "video.hpp"
#include <d3d11.h>
#include <d2d1_1.h>
#include <cmath>

namespace nl::win {
// Scale to the video budget before reading pixels back from the GPU. This
// class takes textures, not outputs, so it can also run on synthetic frames.
enum class CaptureResult { fallback, unchanged, updated };

inline SIZE capture_size(int width, int height, int limit) {
    // Respect the decoder's total pixel budget on square, portrait and 4:3 desktops too.
    limit = std::clamp(limit, 2, int(max_video_edge));
    const int pixels = limit <= 1920 ? 1920*1080 : limit <= 2560 ? 2560*1440 : int(max_video_pixels);
    const int scale = std::max({width, height, limit});
    int w = std::max(2, MulDiv(width, limit, scale) & ~1);
    int h = std::max(2, MulDiv(height, limit, scale) & ~1);
    if (w * h > pixels) {
        const auto factor = std::sqrt(double(pixels) / (w * h));
        w = int(w * factor) & ~1;
        h = int(h * factor) & ~1;
    }
    // Only on an already scaled desktop, leave room for up to six
    // replicated columns without exceeding the decoder's total pixel cap.
    if ((w < width || h < height) && padded_width(w) * unsigned(h) > max_video_pixels)
        w &= ~7;
    return {w, h};
}

// Convert the captured GPU surface directly to the encoder's limited-range
// NV12 format. WARP, unsupported adapters and rotated outputs keep the BGRA path.
class VideoProcessor {
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    ComPtr<ID3D11VideoDevice> video;
    ComPtr<ID3D11VideoContext> commands;
    ComPtr<ID3D11VideoProcessorEnumerator> formats;
    ComPtr<ID3D11VideoProcessor> processor;
    ComPtr<ID3D11Texture2D> input_frame, output, staging;
    ComPtr<ID3D11VideoProcessorInputView> reusable;
    ComPtr<ID3D11VideoProcessorOutputView> target;
    UINT width{}, height{}, scaled_width{}, scaled_height{};

    bool prepare(ID3D11Device* gpu, UINT w, UINT h, UINT sw, UINT sh);

public:
    CaptureResult read(ID3D11Texture2D* texture, Picture& picture, int limit, bool force);
};

class TextureReader {
    VideoProcessor processor;
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    ComPtr<ID3D11Texture2D> input, output, staging;
    ComPtr<ID2D1DeviceContext> scale;
    ComPtr<ID2D1Bitmap1> source;
    UINT width{}, height{}, scaled_width{}, scaled_height{};

    bool prepare(ID3D11Device* gpu, UINT w, UINT h, UINT sw, UINT sh);

public:
    CaptureResult read(ID3D11Texture2D* texture, Picture& picture, int limit, bool force);
    CaptureResult video(ID3D11Texture2D* texture, Picture& picture, int limit, bool force);
};
} // namespace nl::win

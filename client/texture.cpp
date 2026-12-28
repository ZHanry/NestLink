#include "texture.hpp"

namespace nl::win {
namespace {
CaptureResult read_pixels(ID3D11DeviceContext* context, ID3D11Texture2D* staging, Picture& picture,
                          UINT width, UINT height, bool nv12, bool force) {
    auto& pixels = nv12 ? picture.nv12 : picture.bgra;
    const size_t pitch = nv12 ? width : size_t(width) * 4;
    const size_t rows = nv12 ? size_t(height) * 3 / 2 : height;
    const size_t bytes = pitch * rows;
    force |= picture.width != width || picture.height != height || pixels.size() != bytes;
    pixels.reserve(bytes);
    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(context->Map(staging, 0, D3D11_MAP_READ, 0, &mapped)))
        return CaptureResult::fallback;
    if (mapped.RowPitch < pitch) {
        context->Unmap(staging, 0);
        return CaptureResult::fallback;
    }
    pixels.resize(bytes);
    auto p = static_cast<const BYTE*>(mapped.pData);
    auto q = pixels.data();
    bool changed = force;
    for (size_t y = 0; y < rows; ++y, p += mapped.RowPitch, q += pitch) {
        if (!changed && memcmp(p, q, pitch) != 0)
            changed = true;
        if (changed)
            memcpy(q, p, pitch);
    }
    context->Unmap(staging, 0);
    picture.width = width;
    picture.height = height;
    (nv12 ? picture.bgra : picture.nv12).clear();
    return changed ? CaptureResult::updated : CaptureResult::unchanged;
}
} // namespace

bool VideoProcessor::prepare(ID3D11Device* gpu, UINT w, UINT h, UINT sw, UINT sh) {
    if (gpu == device.Get() && width == w && height == h && scaled_width == sw && scaled_height == sh)
        return target != nullptr;
    *this = {};
    device = gpu;
    width = w;
    height = h;
    scaled_width = sw;
    scaled_height = sh;
    device->GetImmediateContext(&context);
    if (FAILED(device.As(&video)) || FAILED(context.As(&commands)))
        return false;
    D3D11_VIDEO_PROCESSOR_CONTENT_DESC content{};
    content.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
    content.InputWidth = w;
    content.InputHeight = h;
    content.OutputWidth = sw;
    content.OutputHeight = sh;
    content.InputFrameRate = content.OutputFrameRate = {60, 1};
    content.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;
    UINT in{}, out{};
    if (FAILED(video->CreateVideoProcessorEnumerator(&content, &formats)) ||
        FAILED(formats->CheckVideoProcessorFormat(DXGI_FORMAT_B8G8R8A8_UNORM, &in)) ||
        !(in & D3D11_VIDEO_PROCESSOR_FORMAT_SUPPORT_INPUT) ||
        FAILED(formats->CheckVideoProcessorFormat(DXGI_FORMAT_NV12, &out)) ||
        !(out & D3D11_VIDEO_PROCESSOR_FORMAT_SUPPORT_OUTPUT) ||
        FAILED(video->CreateVideoProcessor(formats.Get(), 0, &processor)))
        return false;
    CD3D11_TEXTURE2D_DESC desc(DXGI_FORMAT_NV12, sw, sh, 1, 1, D3D11_BIND_RENDER_TARGET);
    if (FAILED(device->CreateTexture2D(&desc, nullptr, &output)))
        return false;
    desc.BindFlags = 0;
    desc.Usage = D3D11_USAGE_STAGING;
    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    if (FAILED(device->CreateTexture2D(&desc, nullptr, &staging)))
        return false;
    D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC view{};
    view.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
    if (FAILED(video->CreateVideoProcessorOutputView(output.Get(), formats.Get(), &view, &target)))
        return false;
    const RECT source{0, 0, LONG(w), LONG(h)}, dest{0, 0, LONG(sw), LONG(sh)};
    auto vp = processor.Get();
    commands->VideoProcessorSetStreamFrameFormat(vp, 0, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);
    commands->VideoProcessorSetStreamAutoProcessingMode(vp, 0, FALSE);
    commands->VideoProcessorSetStreamSourceRect(vp, 0, TRUE, &source);
    commands->VideoProcessorSetStreamDestRect(vp, 0, TRUE, &dest);
    commands->VideoProcessorSetOutputTargetRect(vp, TRUE, &dest);
    D3D11_VIDEO_PROCESSOR_COLOR_SPACE rgb{}, yuv{};
    rgb.Nominal_Range = D3D11_VIDEO_PROCESSOR_NOMINAL_RANGE_0_255;
    yuv.Nominal_Range = D3D11_VIDEO_PROCESSOR_NOMINAL_RANGE_16_235;
    yuv.YCbCr_Matrix = 0; // BT.601, matching color::nv12
    commands->VideoProcessorSetStreamColorSpace(vp, 0, &rgb);
    commands->VideoProcessorSetOutputColorSpace(vp, &yuv);
    return true;
}

CaptureResult VideoProcessor::read(ID3D11Texture2D* texture, Picture& picture, int limit, bool force) {
    D3D11_TEXTURE2D_DESC desc{};
    texture->GetDesc(&desc);
    if (desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM || desc.SampleDesc.Count != 1 ||
        desc.MipLevels != 1 || desc.ArraySize != 1)
        return CaptureResult::fallback;
    ComPtr<ID3D11Device> gpu;
    texture->GetDevice(&gpu);
    const auto size = capture_size(desc.Width, desc.Height, limit);
    if (!prepare(gpu.Get(), desc.Width, desc.Height, size.cx, size.cy))
        return CaptureResult::fallback;
    D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC view{};
    view.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
    ComPtr<ID3D11VideoProcessorInputView> input;
    // Some DXGI drivers expose a shader-only duplication surface, which
    // cannot be a processor input. Reuse one compatible texture in that case.
    if (!reusable && FAILED(video->CreateVideoProcessorInputView(texture, formats.Get(), &view, &input))) {
        CD3D11_TEXTURE2D_DESC copy(desc.Format, desc.Width, desc.Height, 1, 1, 0);
        if (FAILED(device->CreateTexture2D(&copy, nullptr, &input_frame)) ||
            FAILED(video->CreateVideoProcessorInputView(input_frame.Get(), formats.Get(), &view, &reusable))) {
            target.Reset();
            return CaptureResult::fallback;
        }
    }
    if (reusable) {
        context->CopyResource(input_frame.Get(), texture);
        input = reusable;
    }
    D3D11_VIDEO_PROCESSOR_STREAM stream{};
    stream.Enable = TRUE;
    stream.pInputSurface = input.Get();
    if (FAILED(commands->VideoProcessorBlt(processor.Get(), target.Get(), 0, 1, &stream))) {
        target.Reset();
        return CaptureResult::fallback;
    }
    context->CopyResource(staging.Get(), output.Get());
    return read_pixels(context.Get(), staging.Get(), picture, scaled_width, scaled_height, true, force);
}

CaptureResult TextureReader::video(ID3D11Texture2D* texture, Picture& picture, int limit, bool force) {
    const auto result = processor.read(texture, picture, limit, force);
    return result != CaptureResult::fallback ? result : read(texture, picture, limit, force);
}

bool TextureReader::prepare(ID3D11Device* gpu, UINT w, UINT h, UINT sw, UINT sh) {
    if (gpu == device.Get() && width == w && height == h && scaled_width == sw && scaled_height == sh)
        return true;
    *this = {};
    device = gpu;
    device->GetImmediateContext(&context);
    D3D11_TEXTURE2D_DESC desc{};
    desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    desc.MipLevels = desc.ArraySize = desc.SampleDesc.Count = 1;
    desc.Width = sw;
    desc.Height = sh;
    desc.Usage = D3D11_USAGE_STAGING;
    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    if (FAILED(device->CreateTexture2D(&desc, nullptr, &staging)))
        return false;
    if (sw != w || sh != h) {
        ComPtr<IDXGIDevice> dxgi;
        ComPtr<ID2D1Device> graphics;
        if (FAILED(device.As(&dxgi)) || FAILED(D2D1CreateDevice(dxgi.Get(), nullptr, &graphics)) ||
            FAILED(graphics->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &scale)))
            return false;
        scale->SetUnitMode(D2D1_UNIT_MODE_PIXELS);
        desc.Usage = D3D11_USAGE_DEFAULT;
        desc.CPUAccessFlags = 0;
        auto bitmap = [&](bool target, ComPtr<ID3D11Texture2D>& buffer, ComPtr<ID2D1Bitmap1>& image) {
            desc.BindFlags = target ? D3D11_BIND_RENDER_TARGET : D3D11_BIND_SHADER_RESOURCE;
            const auto mode = target ? D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW
                                     : D2D1_BITMAP_OPTIONS_NONE;
            auto properties =
                D2D1::BitmapProperties1(mode, D2D1::PixelFormat(desc.Format, D2D1_ALPHA_MODE_IGNORE));
            ComPtr<IDXGISurface> surface;
            return SUCCEEDED(device->CreateTexture2D(&desc, nullptr, &buffer)) &&
                   SUCCEEDED(buffer.As(&surface)) &&
                   SUCCEEDED(scale->CreateBitmapFromDxgiSurface(surface.Get(), &properties, &image));
        };
        ComPtr<ID2D1Bitmap1> target;
        if (!bitmap(true, output, target))
            return false;
        scale->SetTarget(target.Get());
        desc.Width = w;
        desc.Height = h;
        if (!bitmap(false, input, source))
            return false;
    }
    width = w;
    height = h;
    scaled_width = sw;
    scaled_height = sh;
    return true;
}

CaptureResult TextureReader::read(ID3D11Texture2D* texture, Picture& picture, int limit, bool force) {
    D3D11_TEXTURE2D_DESC desc{};
    texture->GetDesc(&desc);
    if (desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM || desc.SampleDesc.Count != 1 || desc.MipLevels != 1 ||
        desc.ArraySize != 1)
        return CaptureResult::fallback;
    ComPtr<ID3D11Device> gpu;
    texture->GetDevice(&gpu);
    const auto size = capture_size(desc.Width, desc.Height, limit);
    if (!prepare(gpu.Get(), desc.Width, desc.Height, size.cx, size.cy))
        return CaptureResult::fallback;
    if (scale) {
        // The acquired duplication texture need not be shader-readable.
        context->CopyResource(input.Get(), texture);
        scale->BeginDraw();
        auto bounds = D2D1::RectF(0, 0, float(scaled_width), float(scaled_height));
        scale->DrawBitmap(source.Get(), &bounds, 1.f, D2D1_INTERPOLATION_MODE_LINEAR, nullptr, nullptr);
        if (FAILED(scale->EndDraw()))
            return CaptureResult::fallback;
        texture = output.Get();
    }
    context->CopyResource(staging.Get(), texture);
    return read_pixels(context.Get(), staging.Get(), picture, scaled_width, scaled_height, false, force);
}
} // namespace nl::win

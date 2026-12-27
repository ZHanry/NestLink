#include "texture.hpp"

namespace nl::win {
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
    const size_t pitch = size_t(scaled_width) * 4;
    const size_t bytes = pitch * scaled_height;
    force |=
        picture.width != scaled_width || picture.height != scaled_height || picture.bgra.size() != bytes;
    // Do not change the previous frame on a failed map. It is still used
    // for duplicate detection by the GDI fallback.
    picture.bgra.reserve(bytes);
    D3D11_MAPPED_SUBRESOURCE mapped{};
    if (FAILED(context->Map(staging.Get(), 0, D3D11_MAP_READ, 0, &mapped)))
        return CaptureResult::fallback;
    picture.bgra.resize(bytes);
    auto p = static_cast<const BYTE*>(mapped.pData);
    auto q = picture.bgra.data();
    bool changed = force;
    for (UINT y = 0; y < scaled_height; ++y, p += mapped.RowPitch, q += pitch) {
        if (!changed && memcmp(p, q, pitch) != 0)
            changed = true;
        if (changed)
            memcpy(q, p, pitch);
    }
    context->Unmap(staging.Get(), 0);
    picture.width = scaled_width;
    picture.height = scaled_height;
    return changed ? CaptureResult::updated : CaptureResult::unchanged;
}
} // namespace nl::win

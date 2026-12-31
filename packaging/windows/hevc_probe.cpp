#include "video.hpp"
#include <shlwapi.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Management.Deployment.h>

using namespace nl::win;

// 仅在原用户上下文注册已由安装程序核验的离线包。不降级、不结束占用组件的程序。
static int install_extension() {
    using namespace winrt::Windows::Management::Deployment;
    try {
        winrt::init_apartment();
        auto path = executable();
        path.resize(path.find_last_of(L'\\') + 1);
        path += L"HEVC.appxbundle";
        wchar_t url[4096]{};
        DWORD length = static_cast<DWORD>(std::size(url));
        if (UrlCreateFromPathW(path.c_str(), url, &length, 0) != S_OK)
            return 2;
        winrt::Windows::Foundation::Uri uri(url);
        auto result = PackageManager().AddPackageAsync(uri, nullptr, DeploymentOptions::None).get();
        return result.ExtendedErrorCode();
    } catch (const winrt::hresult_error& e) {
        return e.code();
    } catch (...) {
        return 2;
    }
}

// 640 × 360 的蓝色 HEVC Main 关键帧。解码检查不依赖目标设备是否也有编码器。
// ffmpeg -f lavfi -i color=c=0x2050e0:s=640x360:r=30 -frames:v 1 -pix_fmt yuv420p
//        -c:v libx265 -x265-params info=0:bframes=0:repeat-headers=1 -f hevc sample.hevc
int main(int argc, char** argv) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (argc == 2 && std::string_view(argv[1]) == "--install")
        return install_extension();
    if (argc != 1)
        return 2;
    static constexpr char blue[] =
        "\x00\x00\x00\x01\x40\x01\x0c\x01\xff\xff\x01\x60\x00\x00\x03\x00"
        "\x90\x00\x00\x03\x00\x00\x03\x00\x3f\x92\x80\x90\x00\x00\x00\x01"
        "\x42\x01\x01\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03"
        "\x00\x3f\xa0\x05\x02\x01\x69\x65\x92\xa4\x93\x2b\xc0\x5a\x02\x00"
        "\x00\x03\x00\x02\x00\x00\x03\x00\x3c\x10\x00\x00\x00\x01\x44\x01"
        "\xc1\x72\xb4\x22\x40\x00\x00\x01\x28\x01\xaf\x08\x60\xf9\xee\x97"
        "\x7f\xf5\xeb\x7e\xec\x32\x7e\x0d\x56\xea\x1f\xaf\x8e\x57\x76\x00"
        "\x20\xa0\x0b\x52\xb4\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00"
        "\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03"
        "\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00"
        "\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00"
        "\x03\x00\x00\x03\x00\x00\x07\xcc";
    Com com;
    if (FAILED(com.result))
        return 2;
    try {
        VideoDecoder decoder;
        const VideoFrame frame{.serial = 1, .width = 640, .height = 360, .coded_width = 640,
                               .key = true, .data = {blue, sizeof(blue) - 1}};
        auto picture = decoder.decode(frame);
        if (picture.width != 640 || picture.height != 360 || picture.bgra.size() != 640 * 360 * 4)
            return 1;
        const auto* pixel = &picture.bgra[(180 * 640 + 320) * 4];
        return pixel[0] > 170 && pixel[1] < 140 && pixel[2] < 95 ? 0 : 1;
    } catch (const std::exception&) {
        return 1;
    }
}

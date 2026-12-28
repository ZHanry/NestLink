#pragma once
#include "video.hpp"
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>

namespace nl::win::test {
// Windows Server runners often do not have the optional HEVC extension.
// Check the OS registry independently so a broken product probe cannot
// turn a failed round trip on a supported machine into a passing skip.
struct HevcSupport {
    bool hardware{}, software{}, decoder{};

    HevcSupport() {
        hr(MFStartup(MF_VERSION, MFSTARTUP_LITE), "MFStartup");

        struct Shutdown {
            ~Shutdown() { MFShutdown(); }
        } shutdown;

        const auto registered = [](bool encode, bool gpu) {
            MFT_REGISTER_TYPE_INFO raw{MFMediaType_Video, MFVideoFormat_NV12};
            MFT_REGISTER_TYPE_INFO hevc{MFMediaType_Video, MFVideoFormat_HEVC};
            IMFActivate** list{};
            UINT count{};
            const UINT flags =
                gpu ? MFT_ENUM_FLAG_HARDWARE
                    : MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_ASYNCMFT;
            hr(MFTEnumEx(encode ? MFT_CATEGORY_VIDEO_ENCODER : MFT_CATEGORY_VIDEO_DECODER,
                         flags | MFT_ENUM_FLAG_SORTANDFILTER, encode ? &raw : &hevc,
                         encode ? &hevc : nullptr, &list, &count),
               "HEVC enumeration");
            for (UINT i = 0; i < count; ++i)
                list[i]->Release();
            CoTaskMemFree(list);
            return count > 0;
        };
        hardware = registered(true, true);
        software = registered(true, false);
        decoder = registered(false, false);
    }

    bool available() const { return (hardware || software) && decoder; }
};
} // namespace nl::win::test

#include "video.hpp"
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mftransform.h>
#include <codecapi.h>
#include <wmcodecdsp.h>

namespace nl::win {
void video_wait_until(Clock::time_point deadline) {
    auto remaining = deadline - Clock::now();
    if (remaining <= Clock::duration::zero())
        return;
    thread_local Handle timer(CreateWaitableTimerExW(
        nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_MODIFY_STATE | SYNCHRONIZE));
    LARGE_INTEGER delay{};
    using Ticks = std::chrono::duration<int64_t, std::ratio<1, 10000000>>;
    delay.QuadPart = -std::max<int64_t>(1, std::chrono::duration_cast<Ticks>(remaining).count());
    if (!timer || !SetWaitableTimer(timer.value, &delay, 0, nullptr, nullptr, FALSE) ||
        WaitForSingleObject(timer.value, 60) != WAIT_OBJECT_0)
        std::this_thread::sleep_until(deadline);
}

namespace {
constexpr int64_t duration = 10'000'000 / 30;
constexpr size_t header = 11;
constexpr DWORD max_buffer = 32 * 1024 * 1024;

void media(HRESULT result, const char* operation) {
    if (FAILED(result))
        throw Failure(string(operation) + " " + std::to_string(result));
}

bool dimensions(unsigned w, unsigned h) {
    return w >= 2 && h >= 2 && !(w % 2) && !(h % 2) && w <= 2560 && h <= 2560 && w * h <= 2560 * 1440;
}

struct Foundation {
    Foundation() { media(MFStartup(MF_VERSION, MFSTARTUP_LITE), "MFStartup"); }

    ~Foundation() { MFShutdown(); }
};

ComPtr<IMFMediaType> format(const GUID& subtype, unsigned width, unsigned height) {
    ComPtr<IMFMediaType> type;
    media(MFCreateMediaType(&type), "media type");
    media(type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video), "video type");
    media(type->SetGUID(MF_MT_SUBTYPE, subtype), "subtype");
    media(MFSetAttributeSize(type.Get(), MF_MT_FRAME_SIZE, width, height), "frame size");
    media(MFSetAttributeRatio(type.Get(), MF_MT_FRAME_RATE, 30, 1), "rate");
    media(MFSetAttributeRatio(type.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1), "aspect");
    media(type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive), "progressive");
    return type;
}

ComPtr<IMFSample> sample(DWORD bytes, DWORD alignment = 0) {
    check(bytes && bytes <= max_buffer, "frame");
    ComPtr<IMFSample> result;
    ComPtr<IMFMediaBuffer> buffer;
    media(MFCreateSample(&result), "sample");
    media(MFCreateAlignedMemoryBuffer(bytes, alignment > 1 ? alignment - 1 : 0, &buffer), "buffer");
    media(result->AddBuffer(buffer.Get()), "attach buffer");
    return result;
}

struct Buffer {
    ComPtr<IMFMediaBuffer> buffer;
    BYTE* data{};
    DWORD size{}, capacity{};

    explicit Buffer(IMFSample* source) {
        media(source->ConvertToContiguousBuffer(&buffer), "contiguous");
        media(buffer->Lock(&data, &capacity, &size), "map");
    }

    ~Buffer() { buffer->Unlock(); }
};

// Limited-range BT.601, NV12 chroma sampled from each 2x2 block.
void nv12(const Picture& picture, BYTE* y) {
    unsigned w = picture.width, h = picture.height;
    auto uv = y + w * h;
    for (unsigned row = 0; row < h; row += 2) {
        auto p = picture.bgra.data() + row * w * 4;
        for (unsigned x = 0; x < w; x += 2, p += 8) {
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

Picture bgra(const BYTE* y, unsigned stride, unsigned rows, unsigned w, unsigned h) {
    Picture frame{w, h, std::vector<BYTE>(size_t(w) * h * 4)};
    auto uv = y + stride * rows;
    auto pixel = frame.bgra.data();
    for (unsigned row = 0; row < h; ++row) {
        for (unsigned x = 0; x < w; x += 2) {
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
    return frame;
}

struct Transform {
    Foundation platform;
    ComPtr<IMFTransform> codec;
    ComPtr<ICodecAPI> settings;
    ComPtr<IMFActivate> activation;
    ComPtr<IMFMediaEventGenerator> events;
    unsigned width, height;
    int64_t time{};
    int needs{}, available{};

    Transform(unsigned w, unsigned h)
        : width(w)
        , height(h) {}

    ~Transform() {
        if (codec) {
            codec->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
            codec->ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
        }
        if (activation)
            activation->ShutdownObject();
    }

    bool set(const GUID& key, unsigned value, bool boolean = false) const {
        if (!settings)
            return false;
        VARIANT option{};
        if (boolean) {
            option.vt = VT_BOOL;
            option.boolVal = value ? VARIANT_TRUE : VARIANT_FALSE;
        } else {
            option.vt = VT_UI4;
            option.ulVal = value;
        }
        return SUCCEEDED(settings->SetValue(&key, &option));
    }

    void low_delay() {
        ComPtr<IMFAttributes> attributes;
        if (SUCCEEDED(codec->GetAttributes(&attributes))) {
            if (MFGetAttributeUINT32(attributes.Get(), MF_TRANSFORM_ASYNC, 0)) {
                media(attributes->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE), "async");
                media(codec.As(&events), "events");
            }
            attributes->SetUINT32(MF_LOW_LATENCY, TRUE);
        }
        codec.As(&settings);
        set(CODECAPI_AVLowLatencyMode, 1, true);
    }

    void start() {
        media(codec->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0), "begin");
        media(codec->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0), "start");
    }

    void wait_for(int& credit) {
        if (!events)
            return;
        auto end = Clock::now() + 650ms;
        while (!credit) {
            check(Clock::now() < end, "hardware codec timeout");
            ComPtr<IMFMediaEvent> event;
            auto result = events->GetEvent(MF_EVENT_FLAG_NO_WAIT, &event);
            if (result == MF_E_NO_EVENTS_AVAILABLE) {
                video_wait_until(Clock::now() + 1ms);
                continue;
            }
            media(result, "media event");
            MediaEventType type{};
            HRESULT status{};
            media(event->GetStatus(&status), "status");
            media(status, "hardware");
            media(event->GetType(&type), "event type");
            if (type == METransformNeedInput)
                ++needs;
            else if (type == METransformHaveOutput)
                ++available;
            else if (type == MEError)
                throw Failure("hardware");
        }
        --credit;
    }

    void input(IMFSample* data, bool key) {
        wait_for(needs);
        if (key)
            data->SetUINT32(MFSampleExtension_CleanPoint, TRUE);
        media(data->SetSampleTime(time), "timestamp");
        media(data->SetSampleDuration(duration), "duration");
        media(codec->ProcessInput(0, data, 0), "input");
        time += duration;
    }

    ComPtr<IMFSample> output(DWORD minimum, bool decoding) {
        for (int i = 0; i < 3; ++i) {
            wait_for(available);
            MFT_OUTPUT_STREAM_INFO info{};
            media(codec->GetOutputStreamInfo(0, &info), "stream info");
            ComPtr<IMFSample> result;
            if (!(info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES))
                result = sample(std::max(minimum, info.cbSize), info.cbAlignment);
            MFT_OUTPUT_DATA_BUFFER item{};
            item.pSample = result.Get();
            DWORD status{};
            auto error = codec->ProcessOutput(0, 1, &item, &status);
            if (item.pEvents)
                item.pEvents->Release();
            if (!result && item.pSample)
                result.Attach(item.pSample);
            if (decoding && error == MF_E_TRANSFORM_STREAM_CHANGE) {
                decoder_output();
                continue;
            }
            media(error, decoding ? "decode" : "encode");
            check(result && !(item.dwStatus & MFT_OUTPUT_DATA_BUFFER_INCOMPLETE), "frame");
            return result;
        }
        throw Failure("codec");
    }

    unsigned stride{}, rows{};

    void decoder_output() {
        for (DWORD i = 0; i < 16; ++i) {
            ComPtr<IMFMediaType> out;
            media(codec->GetOutputAvailableType(0, i, &out), "output type");
            GUID id{};
            media(out->GetGUID(MF_MT_SUBTYPE, &id), "decoded subtype");
            if (id != MFVideoFormat_NV12)
                continue;
            unsigned w{}, h{};
            media(MFGetAttributeSize(out.Get(), MF_MT_FRAME_SIZE, &w, &h), "decoded size");
            check(w >= width && w <= width + 15 && h >= height && h <= height + 15, "frame");
            stride = MFGetAttributeUINT32(out.Get(), MF_MT_DEFAULT_STRIDE, w);
            rows = h;
            check(stride >= w && stride <= 4096 && !(stride % 2), "frame");
            media(codec->SetOutputType(0, out.Get(), 0), "decoder output");
            return;
        }
        throw Failure("codec");
    }
};

struct Encoders {
    IMFActivate** list{};
    UINT count{};

    Encoders() {
        MFT_REGISTER_TYPE_INFO input{MFMediaType_Video, MFVideoFormat_NV12};
        MFT_REGISTER_TYPE_INFO output{MFMediaType_Video, MFVideoFormat_H264};
        MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER, &input,
                  &output, &list, &count);
    }

    ~Encoders() {
        for (UINT i = 0; i < count; ++i)
            list[i]->Release();
        CoTaskMemFree(list);
    }
};

// Media Foundation and WebCodecs both consume Annex B. Parameter sets in each
// keyframe allow a decoder to start after a switch without any old samples.
struct Units {
    bool sps{}, pps{}, idr{}, delta{};
    size_t padding = string_view::npos;

    explicit Units(string_view data) {
        constexpr string_view mark("\0\0\1", 3);
        for (auto pos = data.find(mark); pos != string_view::npos; pos = data.find(mark, pos + 1)) {
            if (pos + 3 >= data.size())
                break;
            auto kind = data[pos + 3] & 31;
            if (kind == 12 && padding == string_view::npos)
                padding = pos && !data[pos - 1] ? pos - 1 : pos;
            else if (kind != 12)
                padding = string_view::npos;
            switch (kind) {
                case 7:
                    sps = true;
                    break;
                case 8:
                    pps = true;
                    break;
                case 5:
                    idr = true;
                    break;
                case 1:
                    delta = true;
                    break;
            }
        }
    }

    bool key() const { return idr && sps && pps; }
};
} // namespace

std::optional<VideoFrame> VideoFrame::parse(string_view packet) {
    if (!packet.starts_with('V') || packet.size() <= header || packet.size() > max_frame)
        return {};
    auto p = reinterpret_cast<const BYTE*>(packet.data());
    unsigned serial = (unsigned(p[1]) << 24) | (p[2] << 16) | (p[3] << 8) | p[4];
    unsigned w = 256u * p[7] + p[8], h = 256u * p[9] + p[10];
    if (!serial || serial > INT_MAX || p[5] >= 16 || p[6] > 3 || !dimensions(w, h))
        return {};
    auto data = packet.substr(header);
    Units units(data);
    bool key = (p[6] & 1) != 0;
    if (key ? !units.key() : !units.delta || units.idr || units.sps || units.pps)
        return {};
    return VideoFrame{int(serial), p[5], w, h, key, bool(p[6] & 2), data};
}

void FramePacing::observe(int network_ms, int ack_ms, Clock::time_point now) {
    if (network_ms <= 0 || ack_ms <= 0)
        return;
    const int sample = std::clamp(std::min(network_ms, ack_ms), 1, 2500);
    baseline = !baseline || sample < baseline ? sample : (baseline * 15 + sample + 8) / 16;
    // A sustained increase above the path RTT is queuing, not propagation.
    const int extra = ack_ms - baseline;
    pressure = extra > 180 ? std::min(pressure + 1, 5) : std::max(0, pressure - 1);
    stable = extra < 80 ? std::min(90, stable + 1) : 0;
    if (now < next_change)
        return;
    const int ceiling = baseline > 400 ? 1280 : baseline > 150 ? 1600 : 1920;
    const unsigned max_rate = baseline > 400 ? 1600000 : baseline > 150 ? 3500000 : 9000000;
    if (pressure >= 4) {
        bitrate = std::max(400000u, std::min(max_rate, bitrate) / 2);
        limit = std::max(800, std::min(ceiling, limit) - 240);
    } else if (limit > ceiling || bitrate > max_rate) {
        limit = std::min(ceiling, limit);
        bitrate = std::min(max_rate, bitrate);
    } else if (stable >= 90 && (limit < ceiling || bitrate < max_rate)) {
        limit = std::min(ceiling, limit + 240);
        bitrate = std::min(max_rate, bitrate * 3 / 2);
    } else {
        return;
    }
    next_change = now + 3s;
    pressure = stable = 0;
}

struct VideoEncoder::Impl : Transform {
    unsigned samples{}, fast{}, slow{}, target{};

    Impl(unsigned w, unsigned h, IMFActivate* hardware, unsigned bitrate)
        : Transform(w, h)
        , target(bitrate) {
        if (hardware) {
            activation = hardware;
            media(hardware->ActivateObject(IID_PPV_ARGS(&codec)), "hardware encoder");
        } else {
            media(CoCreateInstance(CLSID_CMSH264EncoderMFT, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_PPV_ARGS(&codec)),
                  "encoder");
        }
        low_delay();
        auto compressed = format(MFVideoFormat_H264, width, height);
        auto raw = format(MFVideoFormat_NV12, width, height);
        media(compressed->SetUINT32(MF_MT_AVG_BITRATE, bitrate), "bitrate");
        media(compressed->SetUINT32(MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base), "profile");
        if (!set(CODECAPI_AVEncCommonRateControlMode, eAVEncCommonRateControlMode_LowDelayVBR))
            set(CODECAPI_AVEncCommonRateControlMode, eAVEncCommonRateControlMode_CBR);
        set(CODECAPI_AVEncCommonRealTime, 1, true);
        set(CODECAPI_AVEncCommonQualityVsSpeed, 25);
        set(CODECAPI_AVEncMPVDefaultBPictureCount, 0);
        set(CODECAPI_AVEncMPVGOPSize, 90);
        media(codec->SetOutputType(0, compressed.Get(), 0), "encoder output");
        media(codec->SetInputType(0, raw.Get(), 0), "encoder input");
        start();
    }

    string encode(const Picture& picture, int serial, int monitor, bool force) {
        auto bytes = width * height * 3 / 2;
        auto data = sample(bytes);
        {
            Buffer memory(data.Get());
            check(memory.capacity >= bytes, "frame");
            nv12(picture, memory.data);
            media(memory.buffer->SetCurrentLength(bytes), "size");
        }
        if (force && time != 0)
            set(CODECAPI_AVEncVideoForceKeyFrame, 1);
        input(data.Get(), false);
        auto encoded = output(width * height, false);
        Buffer output(encoded.Get());
        check(output.size > 0 && output.size + header + 41 <= max_frame, "frame");
        string_view unit(reinterpret_cast<char*>(output.data), output.size);
        Units units(unit);
        bool key = units.key();
        check(key || (!force && units.delta && !units.idr && !units.sps && !units.pps), "keyframe");
        string packet{'V',
                      char(serial >> 24),
                      char(serial >> 16),
                      char(serial >> 8),
                      char(serial),
                      char(monitor),
                      char((key ? 1 : 0) | (activation ? 2 : 0)),
                      char(width >> 8),
                      char(width),
                      char(height >> 8),
                      char(height)};
        // Some hardware encoders pad every access unit to a constant bitrate.
        // Only omit trailing filler_data NALs. They carry no video information.
        packet.append(unit.substr(0, units.padding));
        return packet;
    }
};

VideoEncoder::VideoEncoder(bool software_only)
    : software(software_only) {}

VideoEncoder::~VideoEncoder() = default;

string VideoEncoder::encode(const Picture& picture, int serial, int monitor, bool force, unsigned cap) {
    check(serial > 0 && monitor >= 0 && monitor < 16 && dimensions(picture.width, picture.height) &&
              picture.bgra.size() == size_t(picture.width) * picture.height * 4,
          "frame");
    auto w = picture.width, h = picture.height;
    const auto rate = std::min(std::clamp(w * h * 4, 650000u, 9000000u), std::max(cap, 400000u));
    if (impl &&
        (impl->width != w || impl->height != h || impl->target != rate || (software && impl->activation)))
        impl.reset();
    // GPU drivers can take seconds to activate on a cold machine. Prepare the
    // transform in the MTA without copying any pixels or holding up the first
    // software frame. Only one encoder ever processes a given frame.
    if (!software && impl && !impl->activation && !warming.valid()) {
        try {
            warming = std::async(std::launch::async, [w, h, rate]() -> std::unique_ptr<Impl> {
                Com apartment;
                if (FAILED(apartment.result))
                    return {};
                Foundation mf;
                Encoders hardware;
                for (UINT i = 0; i < hardware.count; ++i) {
                    try {
                        return std::make_unique<Impl>(w, h, hardware.list[i], rate);
                    } catch (const Failure&) {
                    }
                }
                return {};
            });
        } catch (const std::system_error&) {
            software = true;
        }
    }
    // Compare predictive frames at the same resolution. Skip transform setup
    // and IDRs so a cold driver or one expensive keyframe cannot decide this.
    constexpr unsigned baseline = 6;
    if (warming.valid() && impl && impl->samples >= baseline &&
        warming.wait_for(0ms) == std::future_status::ready) {
        try {
            auto ready = warming.get();
            if (!ready)
                software = true;
            else if (ready->width == w && ready->height == h && ready->target == rate) {
                ready->fast = impl->fast;
                impl = std::move(ready);
                force = true;
            }
        } catch (const std::exception&) {
            software = true;
        }
    }
    if (impl) {
        try {
            auto start = Clock::now();
            auto packet = impl->encode(picture, serial, monitor, force);
            if (!software && !(packet[6] & 1)) {
                auto elapsed = Clock::now() - start;
                if (!impl->activation && impl->samples < baseline) {
                    ++impl->samples;
                    impl->fast += elapsed < 20ms;
                } else if (impl->activation && impl->fast >= baseline - 1) {
                    // Leave room for capture in the 33 ms budget. Require a
                    // sustained miss, then switch once on a new software IDR.
                    impl->slow += elapsed > 28ms;
                    if (++impl->samples == 32) {
                        software = impl->slow >= 24;
                        impl->samples = impl->slow = 0;
                    }
                }
            }
            return packet;
        } catch (const Failure&) {
            // A disappearing GPU or driver error starts a fresh software IDR.
            if (impl->activation)
                software = true;
            impl.reset();
        }
    }
    impl = std::make_unique<Impl>(w, h, nullptr, rate);
    return impl->encode(picture, serial, monitor, true);
}

struct VideoDecoder::Impl : Transform {
    int last{}, screen{};

    Impl()
        : Transform(0, 0) {
        media(
            CoCreateInstance(CLSID_CMSH264DecoderMFT, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&codec)),
            "decoder");
        low_delay();
    }

    void configure(const VideoFrame& frame) {
        screen = frame.monitor;
        width = frame.width;
        height = frame.height;
        auto compressed = format(MFVideoFormat_H264, width, height);
        media(codec->SetInputType(0, compressed.Get(), 0), "decoder input");
        decoder_output();
        start();
    }

    Picture decode(const VideoFrame& frame) {
        // Delimit this sample for decoders that would otherwise hold back the
        // first decoded picture until another frame arrives on a static desktop.
        static constexpr string_view delimiter("\0\0\0\1\x09\xf0", 6);
        auto data = sample(static_cast<DWORD>(frame.data.size() + delimiter.size()));
        {
            Buffer memory(data.Get());
            check(memory.capacity >= frame.data.size() + delimiter.size(), "frame");
            memcpy(memory.data, frame.data.data(), frame.data.size());
            memcpy(memory.data + frame.data.size(), delimiter.data(), delimiter.size());
            media(memory.buffer->SetCurrentLength(static_cast<DWORD>(frame.data.size() + delimiter.size())),
                  "size");
        }
        input(data.Get(), frame.key);
        auto decoded = output(width * height * 3 / 2, true);
        Buffer memory(decoded.Get());
        check(memory.size >= stride * rows * 3 / 2, "frame");
        last = frame.serial;
        return bgra(memory.data, stride, rows, width, height);
    }
};

VideoDecoder::VideoDecoder()
    : impl(std::make_unique<Impl>()) {}

VideoDecoder::~VideoDecoder() = default;

Picture VideoDecoder::decode(const VideoFrame& frame) {
    if (frame.key) {
        if (impl->width && (frame.width != impl->width || frame.height != impl->height ||
                            frame.monitor != impl->screen || frame.serial != impl->last + 1))
            impl = std::make_unique<Impl>();
        if (!impl->width)
            impl->configure(frame);
    } else
        check(frame.serial == impl->last + 1 && frame.monitor == impl->screen &&
                  frame.width == impl->width && frame.height == impl->height,
              "keyframe");
    return impl->decode(frame);
}
} // namespace nl::win

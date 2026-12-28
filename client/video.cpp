#include "video.hpp"
#include "color.hpp"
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
constexpr size_t header = 11;
constexpr DWORD max_buffer = 32 * 1024 * 1024;

void media(HRESULT result, const char* operation) {
    if (FAILED(result))
        throw Failure(string(operation) + " " + std::to_string(result));
}

bool dimensions(unsigned w, unsigned h) {
    return w >= 2 && h >= 2 && !(w % 2) && !(h % 2) && w <= max_video_edge && h <= max_video_edge && w * h <= max_video_pixels;
}

struct Foundation {
    Foundation() { media(MFStartup(MF_VERSION, MFSTARTUP_LITE), "MFStartup"); }

    ~Foundation() { MFShutdown(); }
};

ComPtr<IMFMediaType> format(const GUID& subtype, unsigned width, unsigned height, int fps = 30) {
    ComPtr<IMFMediaType> type;
    media(MFCreateMediaType(&type), "media type");
    media(type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video), "video type");
    media(type->SetGUID(MF_MT_SUBTYPE, subtype), "subtype");
    media(MFSetAttributeSize(type.Get(), MF_MT_FRAME_SIZE, width, height), "frame size");
    media(MFSetAttributeRatio(type.Get(), MF_MT_FRAME_RATE, fps, 1), "rate");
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

struct Transform {
    Foundation platform;
    ComPtr<IMFTransform> codec;
    ComPtr<ICodecAPI> settings;
    ComPtr<IMFActivate> activation;
    ComPtr<IMFMediaEventGenerator> events;
    unsigned width, height;
    int64_t time{}, duration{10'000'000 / 30};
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
        int polls = 0;
        for (int i = 0; i < 9; ++i) {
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
            // Synchronous decoders can briefly report NEED_MORE_INPUT on a
            // cold keyframe. Re-poll for up to 63 ms on startup and 15 ms
            // thereafter, without submitting any duplicate sample.
            if (decoding && !events && polls < (time == duration ? 6 : 4) &&
                error == MF_E_TRANSFORM_NEED_MORE_INPUT) {
                video_wait_until(Clock::now() + std::chrono::milliseconds(1 << polls++));
                continue;
            }
            media(error, decoding ? "decode" : "encode");
            check(result && !(item.dwStatus & MFT_OUTPUT_DATA_BUFFER_INCOMPLETE), "frame");
            LONGLONG stamp{};
            if (polls && SUCCEEDED(result->GetSampleTime(&stamp)))
                check(stamp == time - duration, "late frame");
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
            check(w >= width && w <= width + 63 && h >= height && h <= height + 63 && !(h % 2), "frame");
            // HEVC MFTs can align the coded surface to a 64-pixel boundary.
            // Only accept the wider surface for the exact visible rectangle.
            if (w > width + 15 || h > height + 15) {
                MFVideoArea crop{};
                UINT32 length{};
                media(out->GetBlob(MF_MT_MINIMUM_DISPLAY_APERTURE, reinterpret_cast<BYTE*>(&crop),
                                   sizeof(crop), &length), "aperture");
                check(length == sizeof(crop) && !crop.OffsetX.value && !crop.OffsetX.fract &&
                          !crop.OffsetY.value && !crop.OffsetY.fract &&
                          crop.Area.cx == LONG(width) && crop.Area.cy == LONG(height), "frame");
            }
            stride = MFGetAttributeUINT32(out.Get(), MF_MT_DEFAULT_STRIDE, w);
            rows = h;
            check(stride >= w && stride <= 4096 && !(stride % 2), "frame");
            media(codec->SetOutputType(0, out.Get(), 0), "decoder output");
            return;
        }
        throw Failure("codec");
    }
};

struct Transforms {
    IMFActivate** list{};
    UINT count{};

    explicit Transforms(bool hevc, bool encode = true) {
        MFT_REGISTER_TYPE_INFO raw{MFMediaType_Video, MFVideoFormat_NV12};
        MFT_REGISTER_TYPE_INFO compressed{MFMediaType_Video, hevc ? MFVideoFormat_HEVC : MFVideoFormat_H264};
        const UINT flags = encode ? MFT_ENUM_FLAG_HARDWARE
                                  : MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_ASYNCMFT;
        MFTEnumEx(encode ? MFT_CATEGORY_VIDEO_ENCODER : MFT_CATEGORY_VIDEO_DECODER,
                  flags | MFT_ENUM_FLAG_SORTANDFILTER, encode ? &raw : &compressed,
                  encode ? &compressed : nullptr, &list, &count);
    }

    ~Transforms() {
        for (UINT i = 0; i < count; ++i)
            list[i]->Release();
        CoTaskMemFree(list);
    }
};

// Media Foundation and WebCodecs both consume Annex B. Parameter sets in each
// keyframe allow a decoder to start after a switch without any old samples.
struct Units {
    bool vps{}, sps{}, pps{}, idr{}, delta{}, invalid{};
    size_t padding = string_view::npos;

    explicit Units(string_view data, bool hevc) {
        constexpr string_view mark("\0\0\1", 3);
        for (auto pos = data.find(mark); pos != string_view::npos; pos = data.find(mark, pos + 3)) {
            if (pos + (hevc ? 4 : 3) >= data.size() || (data[pos + 3] & 0x80) ||
                (hevc && !(data[pos + 4] & 7))) {
                invalid = true;
                break;
            }
            const int kind = hevc ? (data[pos + 3] >> 1) & 63 : data[pos + 3] & 31;
            if (kind == (hevc ? 38 : 12)) {
                if (padding == string_view::npos)
                    padding = pos && !data[pos - 1] ? pos - 1 : pos;
                continue;
            }
            padding = string_view::npos;
            if (hevc) {
                vps |= kind == 32;
                sps |= kind == 33;
                pps |= kind == 34;
                idr |= kind == 19 || kind == 20;
                delta |= kind <= 9;
            } else {
                sps |= kind == 7;
                pps |= kind == 8;
                idr |= kind == 5;
                delta |= kind == 1;
            }
        }
        invalid |= hevc && idr && !vps;
    }

    bool key() const { return !invalid && idr && sps && pps && !delta; }
    bool predictive() const { return !invalid && delta && !idr && !sps && !pps && !vps; }
};
} // namespace

std::optional<VideoFrame> VideoFrame::parse(string_view packet) {
    if (!packet.starts_with('V') || packet.size() <= header || packet.size() > max_frame)
        return {};
    auto p = reinterpret_cast<const BYTE*>(packet.data());
    unsigned serial = (unsigned(p[1]) << 24) | (p[2] << 16) | (p[3] << 8) | p[4];
    unsigned w = 256u * p[7] + p[8], h = 256u * p[9] + p[10];
    if (!serial || serial > INT_MAX || p[5] >= 16 || p[6] > 7 || !dimensions(w, h))
        return {};
    auto data = packet.substr(header);
    const bool hevc = (p[6] & 4) != 0;
    Units units(data, hevc);
    const bool key = (p[6] & 1) != 0;
    if (key ? !units.key() : !units.predictive())
        return {};
    return VideoFrame{int(serial), p[5], w, h, key, bool(p[6] & 2), hevc, data};
}

void FramePacing::start(int network_ms, Clock::time_point now) {
    // Use the handshake sample before queuing a large IDR. Don't put the
    // first real ACK into a cooldown or assume missing telemetry means loss.
    if (network_ms > 0) {
        observe(network_ms, network_ms, now);
        cap = baseline > 55 ? 30 : 144;
    }
}

void FramePacing::slow(Clock::time_point now) {
    stable_since = {};
    if (now < next_change)
        return;
    bitrate = std::max(400000u, budget() / 2);
    // Pace first. A new resolution also needs a new reference picture.
    if (bitrate <= 2500000)
        limit = std::max(800, limit - 240);
    cap = bitrate <= 2000000 ? 20 : 30;
    next_change = now + 2s;
    congested_since = {};
}

void FramePacing::observe(int network_ms, int ack_ms, Clock::time_point now) {
    if (network_ms <= 0 || ack_ms <= 0)
        return;
    // Estimate propagation from the minimum in a moving pair of windows.
    // A heartbeat delayed by the same queue must not grow the ACK window.
    const int sample = std::clamp(std::min(network_ms, ack_ms), 1, 2500);
    if (!baseline || now - measured >= 5s) {
        baseline = std::min(minimum, sample);
        minimum = sample;
        measured = now;
    }
    minimum = std::min(minimum, sample);
    baseline = std::min(baseline, sample);
    const int ceiling = baseline > 400 ? 1280 : baseline > 150 ? 1600 : baseline > 55 ? 1920 : int(max_video_edge);
    const unsigned max_rate = baseline > 400 ? 1600000 : baseline > 150 ? 3500000
                                         : baseline > 55 ? 9000000 : 30000000;
    limit = std::min(limit, ceiling);
    bitrate = std::min(bitrate, max_rate);
    const int extra = ack_ms - baseline;
    if (now - last_sample > 1s)
        stable_since = {};
    last_sample = now;
    // Sustained pressure, including sparse bursts of delayed ACKs, counts
    // in wall time. A single retransmission doesn't erase recovery progress.
    if (extra >= 100) {
        if (congested_since == Clock::time_point{})
            congested_since = now;
        if (now - congested_since >= 180ms)
            slow(now);
        return;
    }
    congested_since = {};
    if (extra <= 60 && stable_since == Clock::time_point{})
        stable_since = now;
    if (now < next_change || stable_since == Clock::time_point{} || now - stable_since < 3s)
        return;
    if (bitrate >= std::min(max_rate, unsigned(mbps) * 1000000u) / 3)
        limit = std::min(ceiling, limit + 320);
    bitrate = std::min(max_rate, bitrate * 3 / 2);
    cap = bitrate >= 3500000 ? 144 : 30;
    stable_since = {};
    next_change = now + 1s;
}

struct VideoEncoder::Impl : Transform {
    static constexpr unsigned baseline = 6;
    unsigned samples{}, slow{}, target{};
    int fps;
    bool hevc, peak_set{};
    std::array<Clock::duration, baseline> software_times{};
    Clock::duration budget{};

    Impl(unsigned w, unsigned h, IMFActivate* hardware, unsigned bitrate, int rate, bool h265 = false)
        : Transform(w, h)
        , target(bitrate)
        , fps(rate)
        , hevc(h265) {
        duration = 10'000'000 / fps;
        if (hardware) {
            activation = hardware;
            media(hardware->ActivateObject(IID_PPV_ARGS(&codec)), "hardware encoder");
        } else {
            media(CoCreateInstance(CLSID_CMSH264EncoderMFT, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_PPV_ARGS(&codec)),
                  "encoder");
        }
        low_delay();
        auto compressed = format(hevc ? MFVideoFormat_HEVC : MFVideoFormat_H264, width, height, fps);
        auto raw = format(MFVideoFormat_NV12, width, height, fps);
        media(compressed->SetUINT32(MF_MT_AVG_BITRATE, bitrate), "bitrate");
        media(compressed->SetUINT32(MF_MT_MPEG2_PROFILE, hevc ? UINT(eAVEncH265VProfile_Main_420_8)
                                                              : UINT(eAVEncH264VProfile_High)), "profile");
        if (!set(CODECAPI_AVEncCommonRateControlMode, eAVEncCommonRateControlMode_LowDelayVBR))
            set(CODECAPI_AVEncCommonRateControlMode, eAVEncCommonRateControlMode_CBR);
        set(CODECAPI_AVEncCommonRealTime, 1, true);
        set(CODECAPI_AVEncCommonQualityVsSpeed, 25);
        set(CODECAPI_AVEncMPVDefaultBPictureCount, 0);
        // A large periodic IDR can block the ordered link for seconds on
        // a lossy path. Viewers request immediate repairs independently.
        if (!set(CODECAPI_AVEncMPVGOPSize, fps * 120))
            set(CODECAPI_AVEncMPVGOPSize, fps * 30);
        media(codec->SetOutputType(0, compressed.Get(), 0), "encoder output");
        media(codec->SetInputType(0, raw.Get(), 0), "encoder input");
        // Some MFTs derive a peak three times the declared average. Set
        // both limits after type negotiation, before the first sample.
        peak_set = set(CODECAPI_AVEncCommonMaxBitRate, bitrate);
        set(CODECAPI_AVEncCommonMeanBitRate, bitrate);
        start();
    }

    bool retune(unsigned rate) {
        if (rate == target)
            return true;
        // Never request a mean above the current peak. Recreate the
        // transform if a driver rejects either runtime adjustment.
        if (peak_set && rate > target && !set(CODECAPI_AVEncCommonMaxBitRate, rate))
            return false;
        if (!set(CODECAPI_AVEncCommonMeanBitRate, rate))
            return false;
        if (peak_set && rate < target && !set(CODECAPI_AVEncCommonMaxBitRate, rate))
            return false;
        target = rate;
        return true;
    }

    string encode(const Picture& picture, int serial, int monitor, bool force) {
        auto bytes = width * height * 3 / 2;
        auto data = sample(bytes);
        {
            Buffer memory(data.Get());
            check(memory.capacity >= bytes, "frame");
            if (picture.nv12.empty())
                color::nv12(picture, memory.data);
            else
                memcpy(memory.data, picture.nv12.data(), bytes);
            media(memory.buffer->SetCurrentLength(bytes), "size");
        }
        if (force && time != 0)
            set(CODECAPI_AVEncVideoForceKeyFrame, 1);
        input(data.Get(), false);
        auto encoded = output(width * height, false);
        Buffer output(encoded.Get());
        check(output.size > 0 && output.size + header + 41 <= max_frame, "frame");
        string_view unit(reinterpret_cast<char*>(output.data), output.size);
        Units units(unit, hevc);
        bool key = units.key();
        check(key || (!force && units.predictive()), "keyframe");
        string packet{'V',
                      char(serial >> 24),
                      char(serial >> 16),
                      char(serial >> 8),
                      char(serial),
                      char(monitor),
                      char((key ? 1 : 0) | (activation ? 2 : 0) | (hevc ? 4 : 0)),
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

string VideoEncoder::encode(const Picture& picture, int serial, int monitor, bool force, unsigned cap, int fps, bool allow_hevc) {
    check(serial > 0 && monitor >= 0 && monitor < 16 && dimensions(picture.width, picture.height) &&
              (picture.nv12.empty() ? picture.bgra.size() == size_t(picture.width) * picture.height * 4
                                    : picture.nv12.size() == size_t(picture.width) * picture.height * 3 / 2)
              && fps > 0 && fps <= 144,
          "frame");
    const bool hevc = allow_hevc && !hevc_failed && !software;
    auto w = picture.width, h = picture.height;
    // The selected rate is a ceiling. A still desktop and small sources
    // do not need to fill the link, even at a high refresh rate.
    const auto rate = std::clamp(std::min(cap, w * h * 20u), 400000u, 30000000u);
    if (impl && (impl->width != w || impl->height != h || impl->fps != fps ||
                 (impl->activation && (impl->hevc != hevc || software)) || !impl->retune(rate)))
        impl.reset();
    // GPU drivers can take seconds to activate on a cold machine. Prepare the
    // transform in the MTA without copying any pixels or holding up the first
    // software frame. Only one encoder ever processes a given frame.
    if (!software && impl && !impl->activation && !warming.valid()) {
        try {
            warming_hevc = hevc;
            warming = std::async(std::launch::async, [w, h, rate, fps, hevc]() -> std::unique_ptr<Impl> {
                Com apartment;
                if (FAILED(apartment.result))
                    return {};
                Foundation mf;
                Transforms hardware(hevc);
                for (UINT i = 0; i < hardware.count; ++i) {
                    try {
                        return std::make_unique<Impl>(w, h, hardware.list[i], rate, fps, hevc);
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
    constexpr unsigned baseline = Impl::baseline;
    if (warming.valid() && impl && impl->samples >= baseline &&
        warming.wait_for(0ms) == std::future_status::ready) {
        try {
            auto ready = warming.get();
            if (!ready) {
                if (warming_hevc)
                    hevc_failed = true;
                else
                    software = true;
            } else if (ready->width == w && ready->height == h && ready->hevc == hevc &&
                       ready->fps == fps && ready->retune(rate)) {
                auto& times = impl->software_times;
                std::sort(times.begin(), times.end());
                const auto typical = (times[baseline / 2 - 1] + times[baseline / 2]) / 2;
                ready->budget = std::max<Clock::duration>(24ms, typical + typical / 4);
                impl = std::move(ready);
                force = true;
            }
        } catch (const std::exception&) {
            if (warming_hevc)
                hevc_failed = true;
            else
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
                    impl->software_times[impl->samples++] = elapsed;
                } else if (impl->activation) {
                    // Only switch back when hardware consistently misses the
                    // capture budget and measured software was actually faster.
                    impl->slow += elapsed > impl->budget;
                    if (++impl->samples == 16) {
                        if (impl->slow >= 12) {
                            if (impl->hevc)
                                hevc_failed = true;
                            else
                                software = true;
                        }
                        impl->samples = impl->slow = 0;
                    }
                }
            }
            return packet;
        } catch (const Failure&) {
            // A disappearing GPU or driver error starts a fresh software IDR.
            if (impl->hevc)
                hevc_failed = true;
            else if (impl->activation)
                software = true;
            impl.reset();
        }
    }
    impl = std::make_unique<Impl>(w, h, nullptr, rate, fps);
    return impl->encode(picture, serial, monitor, true);
}

struct VideoDecoder::Impl : Transform {
    int last{}, screen{};

    bool hevc;
    explicit Impl(bool h265 = false)
        : Transform(0, 0)
        , hevc(h265) {
        if (hevc) {
            // The optional Windows HEVC extension is registered per user.
            Transforms decoders(true, false);
            for (UINT i = 0; i < decoders.count; ++i)
                if (SUCCEEDED(decoders.list[i]->ActivateObject(IID_PPV_ARGS(&codec)))) {
                    activation = decoders.list[i];
                    break;
                }
            check(bool(codec), "HEVC decoder");
        } else {
            media(CoCreateInstance(CLSID_CMSH264DecoderMFT, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_PPV_ARGS(&codec)), "decoder");
        }
        low_delay();
    }

    void configure(const VideoFrame& frame) {
        screen = frame.monitor;
        width = frame.width;
        height = frame.height;
        auto compressed = format(hevc ? MFVideoFormat_HEVC : MFVideoFormat_H264, width, height);
        media(codec->SetInputType(0, compressed.Get(), 0), "decoder input");
        decoder_output();
        start();
    }

    Picture decode(const VideoFrame& frame, Picture destination) {
        // Delimit this sample for decoders that would otherwise hold back the
        // first decoded picture until another frame arrives on a static desktop.
        const auto delimiter = hevc ? string_view("\0\0\0\1\x46\x01\x50", 7)
                                    : string_view("\0\0\0\1\x09\xf0", 6);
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
        destination.nv12.clear();
        destination.width = width;
        destination.height = height;
        destination.bgra.resize(size_t(width) * height * 4);
        color::bgra(memory.data, stride, rows, width, height, destination.bgra.data());
        return destination;
    }
};

bool VideoDecoder::supports_hevc() {
    try {
        Impl test(true);
        VideoFrame probe{};
        probe.width = 1920;
        probe.height = 1080;
        test.configure(probe);
        return true;
    } catch (const Failure&) {
        return false;
    }
}

VideoDecoder::VideoDecoder()
    : impl(std::make_unique<Impl>()) {}

VideoDecoder::~VideoDecoder() = default;

Picture VideoDecoder::decode(const VideoFrame& frame, Picture destination) {
    if (frame.key) {
        if (impl->hevc != frame.hevc ||
            (impl->width && (frame.width != impl->width || frame.height != impl->height ||
                             frame.monitor != impl->screen || frame.serial != impl->last + 1)))
            impl = std::make_unique<Impl>(frame.hevc);
        if (!impl->width)
            impl->configure(frame);
    } else
        check(frame.hevc == impl->hevc && frame.serial == impl->last + 1 && frame.monitor == impl->screen &&
                  frame.width == impl->width && frame.height == impl->height,
              "keyframe");
    return impl->decode(frame, std::move(destination));
}
} // namespace nl::win

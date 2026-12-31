#include "video.hpp"
#include "color.hpp"
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mftransform.h>
#include <codecapi.h>
#include <strmif.h>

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
    Clock::time_point warmup{};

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
        warmup = Clock::now() + 4s;
    }

    void wait_for(int& credit) {
        if (!events)
            return;
        const auto end = warmup != Clock::time_point{} ? warmup : Clock::now() + 650ms;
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
            warmup = {};
            if (decoding && SUCCEEDED(result->GetSampleTime(&stamp)))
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
    // Enumeration itself requires a live Media Foundation environment.
    Foundation platform;
    IMFActivate** list{};
    UINT count{};

    explicit Transforms(bool encode, bool hardware = false) {
        MFT_REGISTER_TYPE_INFO raw{MFMediaType_Video, MFVideoFormat_NV12};
        MFT_REGISTER_TYPE_INFO compressed{MFMediaType_Video, MFVideoFormat_HEVC};
        const UINT flags = hardware
                               ? MFT_ENUM_FLAG_HARDWARE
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

    explicit Units(string_view data) {
        constexpr string_view mark("\0\0\1", 3);
        for (auto pos = data.find(mark); pos != string_view::npos; pos = data.find(mark, pos + 3)) {
            if (pos + 4 >= data.size() || (data[pos + 3] & 0x80) || !(data[pos + 4] & 7)) {
                invalid = true;
                break;
            }
            const int kind = (data[pos + 3] >> 1) & 63;
            if (kind == 38) {
                if (padding == string_view::npos)
                    padding = pos && !data[pos - 1] ? pos - 1 : pos;
                continue;
            }
            padding = string_view::npos;
            vps |= kind == 32;
            sps |= kind == 33;
            pps |= kind == 34;
            idr |= kind == 19 || kind == 20;
            delta |= kind <= 9;
        }
    }

    bool key() const { return !invalid && idr && vps && sps && pps && !delta; }
    bool predictive() const { return !invalid && delta && !idr && !sps && !pps && !vps; }
};
} // namespace

std::optional<VideoFrame> VideoFrame::parse(string_view packet) {
    if (!packet.starts_with('V') || packet.size() <= header || packet.size() > max_frame)
        return {};
    auto p = reinterpret_cast<const BYTE*>(packet.data());
    unsigned serial = (unsigned(p[1]) << 24) | (p[2] << 16) | (p[3] << 8) | p[4];
    unsigned w = 256u * p[7] + p[8], h = 256u * p[9] + p[10];
    const bool padded = (p[6] & 16) != 0;
    const unsigned coded = padded ? padded_width(w) : w;
    if (!serial || serial > INT_MAX || p[5] >= 16 || (p[6] & 0xe4) != 4 || !dimensions(w, h) ||
        (padded && (!(p[6] & 2) || coded == w || !dimensions(coded, h))))
        return {};
    auto data = packet.substr(header);
    Units units(data);
    const bool key = (p[6] & 1) != 0;
    if (key ? !units.key() : !units.predictive())
        return {};
    return VideoFrame{int(serial), p[5], w, h, coded, key, bool(p[6] & 2), bool(p[6] & 8), data};
}

void FramePacing::start(int network_ms, Clock::time_point now) {
    if (network_ms <= 0)
        return;
    baseline = minimum = std::clamp(network_ms, 1, 2500);
    measured = now;
    // An opening guess for the wire only. It is not evidence of a weak link.
    rate = baseline > 400 ? 1600000u : baseline > 150 ? 3500000u : baseline > 55 ? 9000000u : max_rate;
}

// Another path (direct to relay) has its own propagation time and capacity.
void FramePacing::reroute(int network_ms, Clock::time_point now) {
    FramePacing fresh;
    fresh.requested = requested;
    fresh.mbps = mbps;
    fresh.codec_limit = codec_limit;
    *this = fresh;
    start(network_ms, now);
}

void FramePacing::follow(unsigned value, bool network) {
    rate = std::clamp(value, min_rate, max_rate);
    constrained = network && limited();
    full = 0;
}

void FramePacing::grow(unsigned value) {
    rate = std::min(value, quality());
    if (!limited())
        constrained = false;
}

// No acknowledgement at all: nothing was measured, so halve and wait.
void FramePacing::slow(Clock::time_point now, bool network) {
    stable_since = {};
    if (now < next_change)
        return;
    follow(budget() / 2, network);
    next_change = now + 1s;
}

void FramePacing::passed(Clock::time_point acked) {
    freed = std::max<Clock::time_point>(freed, acked - std::chrono::milliseconds(baseline));
}

void FramePacing::observe(int network_ms, Clock::time_point sent, Clock::time_point acked,
                          size_t bytes, bool viewer_bound, int viewer_ms) {
    if (network_ms <= 0 || acked <= sent || !bytes)
        return;
    // Decode, presentation and UI queue time run on the viewer's clock.
    // Subtract only its bounded duration from bandwidth samples. Keep at
    // least the propagation time, and use real ACKs for stalls and grants.
    if (viewer_ms > 0) {
        const auto floor = std::chrono::milliseconds(baseline ? std::min(network_ms, baseline) : network_ms);
        const auto held = std::chrono::milliseconds(std::min(150, viewer_ms));
        acked -= std::clamp<Clock::duration>(acked - sent - floor, Clock::duration::zero(), held);
    }
    const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(acked - sent).count();
    const int sample = int(std::clamp<int64_t>(std::min<int64_t>(network_ms, took), 1, 2500));
    if (!baseline || acked - measured >= 5s) {
        baseline = std::min(minimum, sample);
        minimum = sample;
        measured = acked;
    }
    minimum = std::min(minimum, sample);
    baseline = std::min(baseline, sample);

    // Model the ordered link as a queue. `wait` was spent behind earlier
    // frames, `service` on this one. Only the first is congestion.
    const auto begin = std::max(sent, freed);
    const Clock::duration wait = begin - sent;
    const Clock::duration service =
        std::max<Clock::duration>(acked - std::chrono::milliseconds(baseline) - begin, 1ms);
    passed(acked);
    const auto bits = [](size_t size, Clock::duration time) {
        const auto us = std::chrono::duration_cast<std::chrono::microseconds>(time).count();
        return unsigned(std::min<uint64_t>(uint64_t(size) * 8000000 / uint64_t(us), 1000000000));
    };
    const auto carried = bits(bytes, service);
    const bool sized = bytes >= 8192, network = !viewer_bound;

    if (acked - last_sample > 1s)
        stable_since = {};
    if (acked - last_sample > 5s)
        long_sample = 0;
    last_sample = acked;

    // A frame this slow measures the link by itself. Require two in a row,
    // so one retransmission can't collapse the estimate.
    if (sized && service >= 100ms) {
        if (long_sample)
            follow(std::max(long_sample, carried) / 10 * 9, network);
        else if (limited() && carried / 10 * 9 > budget())
            grow(carried / 10 * 9);
        long_sample = carried;
        congested_since = {};
        stable_since = {};
        return;
    }
    if (sized)
        long_sample = 0;

    // A standing queue: what left it meanwhile is the real capacity.
    if (wait >= 100ms) {
        stable_since = {};
        if (congested_since == Clock::time_point{}) {
            congested_since = acked;
            congested_bytes = 0;
            return;
        }
        congested_bytes += bytes;
        if (acked - congested_since >= 180ms) {
            follow(std::min(budget(), bits(congested_bytes, acked - congested_since) / 5 * 4), network);
            congested_since = acked;
            congested_bytes = 0;
        }
        return;
    }
    congested_since = {};
    if (stable_since == Clock::time_point{})
        stable_since = acked;

    // Grow only while the pace really holds frames back.
    if (!limited() || wire(bytes) <= interval()) {
        full = 0;
        return;
    }
    if (wait > Clock::duration::zero() && carried < budget() / 10 * 9) {
        // The pipe is full below the tier, without a long queue.
        if (++full >= 3)
            constrained = network;
        return;
    }
    full = 0;
    if (sized && wait == Clock::duration::zero() && carried / 2 > budget())
        grow(budget() * 2);
    else if (wait <= 60ms && acked >= next_change && acked - stable_since >= 1s &&
             carried >= budget() / 10 * 9) {
        grow(budget() / 4 * 5);
        next_change = acked + std::max<Clock::duration>(250ms, std::chrono::milliseconds(baseline));
    }
}

namespace {
// A BGRA source was converted directly into the tightly packed prefix
// of dst. Work backwards so expanding rows cannot overwrite unread data.
// Repeat the last Y sample and the last interleaved U,V pair separately.
void pad_nv12(const BYTE* src, BYTE* dst, unsigned visible, unsigned width, unsigned height) {
    for (unsigned row = height * 3 / 2; row-- > 0;) {
        auto out = dst + size_t(row) * width;
        memmove(out, src + size_t(row) * visible, visible);
        const unsigned step = row < height ? 1 : 2;
        for (unsigned x = visible; x < width; ++x)
            out[x] = out[x - step];
    }
}
} // namespace

struct VideoEncoder::Impl : Transform {
    const unsigned visible;
    unsigned target;
    int fps;
    bool hardware, peak_set{}, bounded{};
    unsigned ceiling{};
    UINT index{}, delivered{};

    Impl(unsigned w, unsigned coded, unsigned h, IMFActivate* candidate, bool gpu, unsigned bitrate,
         int rate, unsigned bound)
        : Transform(coded, h)
        , visible(w)
        , target(bitrate)
        , fps(rate)
        , hardware(gpu)
        , ceiling(bound) {
        duration = 10'000'000 / fps;
        activation = candidate;
        media(activation->ActivateObject(IID_PPV_ARGS(&codec)), "HEVC encoder");
        low_delay();
        auto compressed = format(MFVideoFormat_HEVC, width, height, fps);
        auto raw = format(MFVideoFormat_NV12, width, height, fps);
        media(compressed->SetUINT32(MF_MT_AVG_BITRATE, bitrate), "bitrate");
        media(compressed->SetUINT32(MF_MT_MPEG2_PROFILE, eAVEncH265VProfile_Main_420_8), "profile");
        if (!set(CODECAPI_AVEncCommonRateControlMode, eAVEncCommonRateControlMode_LowDelayVBR))
            set(CODECAPI_AVEncCommonRateControlMode, eAVEncCommonRateControlMode_CBR);
        set(CODECAPI_AVEncCommonRealTime, 1, true);
        set(CODECAPI_AVEncCommonQualityVsSpeed, 25);
        set(CODECAPI_AVEncMPVDefaultBPictureCount, 0);
        bounded = bound && set(CODECAPI_AVEncVideoMaxQP, bound);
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
            const auto* src = picture.nv12.empty() ? memory.data : picture.nv12.data();
            if (picture.nv12.empty())
                color::nv12(picture, memory.data);
            if (visible != width)
                pad_nv12(src, memory.data, visible, width, height);
            else if (src != memory.data)
                memcpy(memory.data, src, bytes);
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
        check(key || (!force && units.predictive()), "keyframe");
        string packet{'V',
                      char(serial >> 24),
                      char(serial >> 16),
                      char(serial >> 8),
                      char(serial),
                      char(monitor),
                      char((key ? 1 : 0) | (hardware ? 2 : 0) | 4 | (picture.cursor ? 8 : 0) |
                           (visible != width ? 16 : 0)),
                      char(visible >> 8),
                      char(visible),
                      char(height >> 8),
                      char(height)};
        // Some hardware encoders pad every access unit to a constant bitrate.
        // Only omit trailing filler_data NALs. They carry no video information.
        packet.append(unit.substr(0, units.padding));
        return packet;
    }
};

VideoEncoder::VideoEncoder(bool software_only, bool pad)
    : software_only(software_only)
    , edge_padding(pad) {}

VideoEncoder::~VideoEncoder() = default;

bool VideoEncoder::sharpens() const {
    return boost_available && impl && impl->hardware;
}

string VideoEncoder::encode(const Picture& picture, int serial, int monitor, bool force, unsigned cap,
                            int fps, bool detail, unsigned ceiling) {
    check(serial > 0 && monitor >= 0 && monitor < 16 && dimensions(picture.width, picture.height) &&
              (picture.nv12.empty() ? picture.bgra.size() == size_t(picture.width) * picture.height * 4
                                    : picture.nv12.size() == size_t(picture.width) * picture.height * 3 / 2)
              && fps > 0 && fps <= 144,
          "frame");
    auto w = picture.width, h = picture.height;
    // MFTs size a frame from the nominal rate even after a long pause.
    // Scale by FPS to keep the same one-picture allowance at 60 and 144 Hz.
    // The next ordinary sample restores the motion rate. Never enlarge
    // the packet or traffic limit for high refresh rates.
    const auto normal = std::clamp(std::min(cap, w * h * 20u), 400000u, 30000000u);
    // Target about 1–1.4 MB for detail. Impl::encode enforces the same
    // hard encoded size as on every frame, including driver headers.
    const auto allowance = w * h > 2560u * 1440u ? 1400000u : 1000000u;
    const auto peak = std::min(unsigned(fps) * allowance, (w * h / 3u) * unsigned(std::max(60, fps)));
    boosted = detail && boost_available && !software_only && normal == 30000000u && peak > normal;
    if (!ceiling_available)
        ceiling = 0;
    if (impl && (impl->visible != w || impl->height != h || impl->fps != fps || impl->ceiling != ceiling))
        impl.reset();
    if (impl) {
        if (!impl->hardware)
            boosted = false;
        if (!impl->retune(boosted ? peak : normal)) {
            // A transform without runtime rate changes must not be rebuilt
            // twice for every pause. Fall back to the ordinary rate.
            if (boosted || impl->target > 30000000u)
                boost_available = boosted = false;
            impl.reset();
        }
    }
    if (impl) {
        try {
            auto packet = impl->encode(picture, serial, monitor, force);
            if (++impl->delivered >= 30)
                faults[impl->hardware][impl->index] = 0;
            return packet;
        } catch (const Failure&) {
            if (boosted)
                boost_available = boosted = false;
            else if (impl->bounded) {
                // Retry at the same dimensions before treating an oversized
                // picture or an unsupported QP control as a driver failure.
                ceiling_available = false;
                ceiling = 0;
            } else
                ++faults[impl->hardware][impl->index];
            impl.reset();
        }
    }

    // Activation alone does not prove that a driver can encode this size
    // and rate. Try each HEVC transform through its first self-contained IDR.
    bool found = false;
    for (bool hardware : {true, false}) {
        if (hardware && software_only)
            continue;
        const unsigned coded = hardware && edge_padding ? padded_width(w) : w;
        if (!dimensions(coded, h)) {
            found = true; // preserve the full picture on a software transform if possible
            continue;
        }
        Transforms encoders(true, hardware);
        auto& attempts = faults[hardware];
        if (encoders.count > attempts.size())
            attempts.resize(encoders.count);
        for (UINT i = 0; i < encoders.count; ++i) {
            if (attempts[i] >= 3)
                continue;
            found = true;
            // A detailed IDR can exceed the message budget on noisy desktops.
            // Retry this driver at the normal rate before changing modes.
            unsigned bound = ceiling;
            for (;;) {
                boosted &= hardware;
                try {
                    auto candidate = std::make_unique<Impl>(w, coded, h, encoders.list[i], hardware,
                                                            boosted ? peak : normal, fps, bound);
                    auto packet = candidate->encode(picture, serial, monitor, true);
                    candidate->index = i;
                    impl = std::move(candidate);
                    if (bound != ceiling)
                        ceiling_available = false;
                    return packet;
                } catch (const Failure&) {
                    if (boosted)
                        boost_available = boosted = false;
                    else if (bound)
                        bound = 0;
                    else
                        break;
                }
            }
        }
    }
    throw Failure(found ? "hevc_mode" : "hevc_encoder");
}

namespace {
struct Decoder : Transform {
    int last{}, screen{};
    unsigned visible{};

    explicit Decoder(IMFActivate* candidate)
        : Transform(0, 0) {
        activation = candidate;
        media(activation->ActivateObject(IID_PPV_ARGS(&codec)), "HEVC decoder");
        low_delay();
    }

    void configure(const VideoFrame& frame) {
        screen = frame.monitor;
        width = frame.coded_width;
        visible = frame.width;
        height = frame.height;
        auto compressed = format(MFVideoFormat_HEVC, width, height);
        media(codec->SetInputType(0, compressed.Get(), 0), "decoder input");
        decoder_output();
        start();
    }

    Picture decode(const VideoFrame& frame, Picture destination) {
        // Delimit this sample for decoders that would otherwise hold back the
        // first decoded picture until another frame arrives on a static desktop.
        constexpr string_view delimiter("\0\0\0\1\x46\x01\x50", 7);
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
        destination.cursor = frame.cursor;
        destination.nv12.clear();
        destination.width = visible;
        destination.height = height;
        destination.bgra.resize(size_t(visible) * height * 4);
        color::bgra(memory.data, stride, rows, visible, height, destination.bgra.data());
        return destination;
    }
};

} // namespace

struct VideoDecoder::Impl {
    // The Windows HEVC extension is registered per user. Do not cache a
    // failed probe across sessions. The viewer can retry after installation.
    Transforms decoders{false};
    std::unique_ptr<Decoder> active;
    UINT index{};

    Impl() { activate(); }

    void activate() {
        active.reset();
        while (index < decoders.count) {
            try {
                active = std::make_unique<Decoder>(decoders.list[index]);
                return;
            } catch (const Failure&) {
                ++index;
            }
        }
        throw Failure("hevc_decoder");
    }
};

VideoDecoder::VideoDecoder()
    : impl(std::make_unique<Impl>()) {}

VideoDecoder::~VideoDecoder() = default;

Picture VideoDecoder::decode(const VideoFrame& frame, Picture destination) {
    const auto* decoder = impl->active.get();
    if (!frame.key) {
        check(decoder && frame.serial == decoder->last + 1 && frame.monitor == decoder->screen &&
                  frame.width == decoder->visible && frame.coded_width == decoder->width &&
                  frame.height == decoder->height,
              "keyframe");
    } else {
        if (!decoder ||
            (decoder->width && (frame.width != decoder->visible || frame.coded_width != decoder->width ||
                                frame.height != decoder->height || frame.monitor != decoder->screen ||
                                frame.serial != decoder->last + 1)))
            impl = std::make_unique<Impl>();
        // A registered decoder may activate but reject this profile or
        // resolution. Give other HEVC transforms the very same IDR.
        while (!impl->active->width) {
            try {
                impl->active->configure(frame);
                return impl->active->decode(frame, std::move(destination));
            } catch (const Failure&) {
                ++impl->index;
                impl->activate();
            }
        }
    }
    return impl->active->decode(frame, std::move(destination));
}
} // namespace nl::win

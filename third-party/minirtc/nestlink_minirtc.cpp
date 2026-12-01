/* SPDX-License-Identifier: LGPL-3.0-only */
#include "nestlink_minirtc.h"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include "minirtc_connection.h"
#include "datachannel_connection.h"
#include "ice_utils.h"
#include <libyuv/convert_from_argb.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <tuple>

using namespace minirtc;
using nlohmann::json;
namespace {
constexpr size_t max_description = 256 * 1024, max_file_chunk = 65536;
constexpr size_t max_queue = 32 * 1024 * 1024;
const std::set<std::string> allowed_streams = {
    "nestlink-control-v1", "nestlink-file-read-v1", "nestlink-file-write-v1",
    "nestlink-clipboard-read-v1", "nestlink-clipboard-write-v1"
};
struct Event {
    nl_rtc_event header{};
    std::vector<uint8_t> payload;
};
bool identifier(const std::string& s) {
    return !s.empty() && s.size() <= 128 &&
        s.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.") == std::string::npos;
}

struct BrowserEndpoint {
    std::array<uint8_t, 16> ip{};
    int family{};
    unsigned component{}, port{};
    bool relay{};
    std::string transport, tcp_role, relay_base, relay_port;
    bool operator==(const BrowserEndpoint& other) const {
        return std::tie(ip, family, component, port, relay, transport, tcp_role, relay_base, relay_port) ==
               std::tie(other.ip, other.family, other.component, other.port, other.relay,
                        other.transport, other.tcp_role, other.relay_base, other.relay_port);
    }
};

bool number(const std::string& value, unsigned& result) {
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, result);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

std::optional<BrowserEndpoint> browser_endpoint(const std::string& line) {
    // RFC 8839. Foundation, priority and the distinction between host and
    // reflexive discovery are not attributes of the physical ICE socket.
    std::istringstream fields(line);
    BrowserEndpoint out;
    std::string foundation, component, priority, address, port, typ, kind;
    unsigned preference{};
    if (!(fields >> foundation >> component >> out.transport >> priority >> address >> port >> typ >> kind)
        || typ != "typ" || !number(priority, preference)
        || !number(component, out.component) || !out.component || out.component > 256
        || !number(port, out.port) || !out.port || out.port > 65535) return {};
    if (inet_pton(AF_INET, address.c_str(), out.ip.data()) == 1) out.family = AF_INET;
    else if (inet_pton(AF_INET6, address.c_str(), out.ip.data()) == 1) out.family = AF_INET6;
    else return {};
    if (kind == "relay") out.relay = true;
    else if (kind != "host" && kind != "srflx" && kind != "prflx") return {};
    if (out.transport == "UDP") out.transport = "udp";
    if (out.transport == "TCP") out.transport = "tcp";
    if (out.transport != "tcp" && out.transport != "udp") return {};
    for (std::string key, value; fields >> key;) {
        if (!(fields >> value)) return {};
        if (key == "tcptype") {
            if (!out.tcp_role.empty() || (value != "active" && value != "passive" && value != "so")) return {};
            out.tcp_role = value;
        } else if (out.relay && key == "raddr") {
            if (!out.relay_base.empty()) return {};
            out.relay_base = value;
        } else if (out.relay && key == "rport") {
            if (!out.relay_port.empty()) return {};
            out.relay_port = value;
        }
    }
    if ((out.transport == "tcp") != !out.tcp_role.empty()) return {};
    return out;
}

using BrowserPair = std::pair<BrowserEndpoint, BrowserEndpoint>;
std::optional<BrowserPair> browser_pair(const std::string& local, const std::string& remote) {
    auto here = browser_endpoint(local), there = browser_endpoint(remote);
    if (!here || !there) return {};
    return BrowserPair{std::move(*here), std::move(*there)};
}
}

struct nl_rtc_peer {
    ConnectionInfo info{};
    MediaStreamIds streams;
    bool browser{}, offerer{}, started{}, description_applied{}, receive_video{}, receive_audio{};
    std::mutex lock;
    std::deque<Event> queue;
    size_t pending{};
    bool failed{}, closing{};
    std::unique_ptr<ConnectionInterface> engine;
    std::string local_candidate, remote_candidate;
    std::mutex route_lock;
    std::optional<BrowserPair> pinned, reported;
    bool route_lost{};
    bool same_route() {
        if (local_candidate.empty()) return true;
        std::string local, remote;
        const bool selected = browser
            ? static_cast<DataChannelConnection*>(engine.get())->NestLinkSelectedPair(local, remote)
            : static_cast<MiniRtcConnection*>(engine.get())->NestLinkSelectedPair(local, remote);
        std::lock_guard guard(route_lock);
        if (route_lost) return false;
        const bool exact = local == local_candidate && remote == remote_candidate;
        if (selected && exact && (!browser || pinned)) return true;
        if (selected && browser && pinned && browser_pair(local, remote) == pinned) {
            local_candidate = std::move(local);
            remote_candidate = std::move(remote);
            return true;
        }
        route_lost = true;
        return false;
    }

    int signal(const std::string& payload) {
        if (payload.size() > max_description) return -1;
        if (browser) {
            const auto message = json::parse(payload);
            if (message.value("type", std::string{}) == "selected_pair") {
                const auto selected = browser_pair(message.at("local").get<std::string>(),
                                                   message.at("remote").get<std::string>());
                std::lock_guard guard(route_lock);
                if (pinned && selected != pinned) route_lost = true;
                if (selected && selected == reported) return 0;
                reported = selected;
                return emit(NL_SIGNAL, {}, payload.data(), payload.size());
            }
        }
        return emit(NL_SIGNAL, {}, payload.data(), payload.size());
    }
    ~nl_rtc_peer() {
        { std::lock_guard guard(lock); closing = true; }
        if (engine) { engine->ReleaseAllIceTransmission(); engine.reset(); }
    }

    // Worker callbacks retain no memory owned by their caller.
    int emit(uint32_t kind, std::string_view label, const void* data, size_t size,
             uint32_t width = 0, uint32_t height = 0) noexcept {
        try {
            std::lock_guard guard(lock);
            if (closing || failed) return -1;
            if (!data || !size || size > max_queue || label.size() >= 64) return -1;
            if (pending + size > max_queue || queue.size() >= 512) {
                // Loss of a reliable business frame must retire the generation.
                if (kind == NL_VIDEO_NV12 || kind == NL_AUDIO_PCM || kind == NL_STATS) return 0;
                failed = true;
                return -1;
            }
            Event e;
            e.header.kind = kind; e.header.bytes = static_cast<uint32_t>(size);
            e.header.width = width; e.header.height = height;
            if (!label.empty()) std::memcpy(e.header.source, label.data(), label.size());
            const auto* bytes = static_cast<const uint8_t*>(data);
            e.payload.assign(bytes, bytes + size);
            queue.emplace_back(std::move(e));
            pending += size;
            return 0;
        } catch (...) { std::lock_guard guard(lock); failed = true; return -1; }
    }
    IceWorkMsg message(IceWorkMsg::Type type) const {
        IceWorkMsg m{}; m.type = type; m.user_id = info.user_id;
        m.remote_user_id = info.remote_user_id; m.transmission_id = info.transmission_id;
        return m;
    }
};

uint32_t nl_rtc_abi(void) { return 1; }

nl_rtc_peer* nl_rtc_open(const uint8_t* bytes, size_t size) {
    try {
        if (!bytes || !size || size > max_description) return nullptr;
        static const bool logging_ready = MiniRtcConfigureLogging(MiniRtcLogOff, nullptr, nullptr) == 0;
        if (!logging_ready) return nullptr;
        auto j = json::parse(bytes, bytes + size);
        auto peer = std::make_unique<nl_rtc_peer>();
        auto& p = *peer;
        p.info.user_id = j.at("local_id").get<std::string>();
        p.info.remote_user_id = j.at("remote_id").get<std::string>();
        p.info.transmission_id = j.at("session_id").get<std::string>();
        if (!identifier(p.info.user_id) || !identifier(p.info.remote_user_id) ||
            !identifier(p.info.transmission_id) || p.info.user_id == p.info.remote_user_id) return nullptr;
        const auto kind = j.at("endpoint").get<std::string>();
        if (kind != "browser" && kind != "native") return nullptr;
        p.browser = kind == "browser"; p.offerer = j.at("offerer").get<bool>();
        if (p.browser && !p.offerer) return nullptr;
        IceServerConfiguration ice;
        if (!ParseIceServerConfiguration(j.at("ice"), ice)) return nullptr;
        p.info.ice_config = std::move(ice);
        const int policy = j.at("turn_mode").get<int>();
        if (policy < 0 || policy > 3) return nullptr;
        p.info.turn_mode = static_cast<MiniRtcTurnMode>(policy);
        p.info.enable_srtp = true;
        p.info.trickle_ice = j.value("trickle", true);
        p.info.video_content_type = MiniRtcVideoContentType::ScreenContent;
        p.info.video_codec = p.browser && j.value("prefer_av1", false)
            ? MiniRtcVideoCodec::AV1 : MiniRtcVideoCodec::H264;
        p.info.video_quality = MiniRtcVideoQualityMedium;
        p.info.video_degradation_preference = MiniRtcVideoDegradationPreference::Balanced;
        p.info.video_frame_rate = j.at("fps").get<int>();
        if (p.info.video_frame_rate <= 0 || p.info.video_frame_rate > 60) return nullptr;
        p.info.hardware_acceleration = true;
        if (j.at("send_video").get<bool>()) p.streams.video.emplace_back("screen");
        if (j.at("send_audio").get<bool>()) p.streams.audio.emplace_back("audio");
        p.receive_video = j.at("receive_video").get<bool>();
        p.receive_audio = j.at("receive_audio").get<bool>();
        for (const auto& value : j.at("channels")) {
            auto channel = value.get<std::string>();
            if (!allowed_streams.count(channel) || !p.streams.data.emplace(channel, true).second) return nullptr;
        }
        if (!p.streams.data.count("nestlink-control-v1")) return nullptr;

        ConnectionCallbacks cb{};
        cb.user_data = &p;
        cb.on_receive_data_buffer = [](const char* data, size_t len, const char*, size_t,
                                       const char* label, size_t n, void* context) {
            auto& self = *static_cast<nl_rtc_peer*>(context);
            if (!label || n >= 64 || len > max_file_chunk) return;
            const std::string_view source(label, n);
            for (const auto& entry : self.streams.data) {
                if (source == entry.first) { self.emit(NL_DATA, source, data, len); return; }
            }
        };
        if (p.receive_video) cb.on_receive_video_frame = [](const MiniRtcVideoFrame* frame,
                const char*, size_t, const char*, size_t, void* context) {
            if (!frame || !frame->width || !frame->height || frame->width > 4096 || frame->height > 4096 ||
                (frame->width | frame->height) % 2 || frame->size != size_t(frame->width) * frame->height * 3 / 2) return;
            static_cast<nl_rtc_peer*>(context)->emit(NL_VIDEO_NV12, {}, frame->data, frame->size,
                                                      frame->width, frame->height);
        };
        if (p.receive_audio) cb.on_receive_audio_buffer = [](const char* data, size_t len,
                const char*, size_t, const char*, size_t, void* context) {
            if (len <= 65536) static_cast<nl_rtc_peer*>(context)->emit(NL_AUDIO_PCM, {}, data, len);
        };
        cb.on_connection_status = [](MiniRtcConnectionStatus state, const char*, size_t, void* context) {
            const uint8_t value = static_cast<uint8_t>(state);
            static_cast<nl_rtc_peer*>(context)->emit(NL_STATE, {}, &value, 1);
        };
        cb.on_net_status_report = [](const char*, size_t, MiniRtcTraversalMode mode,
                     const MiniRtcNetTrafficStats* stats, const char*, size_t, void* context) {
            if (!stats) return;
            try {
                const auto report = json{{"route", int(mode)}, {"rtt_ms", stats->rtt_ms},
                    {"srtp", stats->srtp_active}, {"received_bps", stats->total_inbound_stats.bitrate},
                    {"loss_fraction", stats->total_inbound_stats.loss_rate}}.dump();
                static_cast<nl_rtc_peer*>(context)->emit(NL_STATS, {}, report.data(), report.size());
            } catch (...) { /* Sampling failure does not affect the session. */ }
        };
        cb.on_selected_route = [owner = &p](bool relay) {
            const auto report = relay ? "{\"route\":1}" : "{\"route\":0}";
            owner->emit(NL_STATS, {}, report, std::strlen(report));
        };
        auto outbound = std::make_shared<CallbackSignalSender>([owner = &p](const std::string& payload) {
            try { return owner->signal(payload); } catch (...) { return -1; }
        });
        auto clock = std::make_shared<SystemClock>();
        if (p.browser) p.engine = std::make_unique<DataChannelConnection>(clock, outbound, p.info, p.streams, cb);
        else p.engine = std::make_unique<MiniRtcConnection>(clock, outbound, p.info, p.streams, cb);
        if (p.engine->Init() != 0) return nullptr;
        return peer.release();
    } catch (...) { return nullptr; }
}

int nl_rtc_start(nl_rtc_peer* p) {
    try {
        if (!p || p->started) return -1;
        p->started = true;
        if (p->offerer) p->engine->ProcessIceWorkMsg(p->message(IceWorkMsg::Type::UserJoinTransmission));
        return 0;
    } catch (...) { return -1; }
}

int nl_rtc_remote(nl_rtc_peer* p, const uint8_t* bytes, size_t size) {
    try {
        if (!p || !p->started || !bytes || !size || size > max_description) return -1;
        auto j = json::parse(bytes, bytes + size);
        const auto type = j.at("type").get<std::string>();
        if (type == "authorize_pair") {
            if (!p->description_applied || !p->local_candidate.empty()) return -1;
            p->local_candidate = j.at("local").get<std::string>();
            p->remote_candidate = j.at("remote").get<std::string>();
            if (p->browser) {
                std::lock_guard guard(p->route_lock);
                p->pinned = browser_pair(p->local_candidate, p->remote_candidate);
            }
            if (p->local_candidate.empty() || p->remote_candidate.empty() || !p->same_route()) return -1;
        } else if (type == "answer" || type == "offer") {
            if (p->description_applied || (type == "answer") != p->offerer) return -1;
            auto m = p->message(p->offerer ? IceWorkMsg::Type::Answer : IceWorkMsg::Type::Offer);
            m.remote_sdp = j.at("sdp").get<std::string>();
            const auto fp = j.at("fingerprint").get<std::string>();
            if (fp.size() != 95 || m.remote_sdp.find('\0') != std::string::npos) return -1;
            // NestLink verifies every signed SDP fingerprint. All DTLS associations
            // must use the same device-bound peer certificate on this generation.
            size_t count = 0;
            std::istringstream lines(m.remote_sdp);
            for (std::string line; std::getline(lines, line);) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.rfind("a=fingerprint:", 0) != 0) continue;
                if (line != "a=fingerprint:sha-256 " + fp) return -1;
                ++count;
            }
            if (!count || (!p->browser && !ParseAudioDataSrtpCapability(m.remote_sdp).value_or(false))) return -1;
            p->engine->ProcessIceWorkMsg(m);
            p->description_applied = true;
        } else if (type == "candidate") {
            auto m = p->message(p->browser ? IceWorkMsg::Type::NewCandidateMid : IceWorkMsg::Type::NewCandidate);
            m.candidate = j.at("candidate").get<std::string>();
            m.new_candidate = m.candidate;
            m.mid = j.at("mid").get<std::string>();
            m.candidate_ufrag = j.at("ufrag").get<std::string>();
            p->engine->ProcessIceWorkMsg(m);
        } else return -1;
        return 0;
    } catch (...) { return -1; }
}

int nl_rtc_poll(nl_rtc_peer* p, nl_rtc_event* e, uint8_t* dst, size_t cap) {
    if (!p || !e) return -1;
    try { if (!p->same_route()) return NL_RTC_ROUTE_CHANGED; } catch (...) { return -1; }
    std::lock_guard guard(p->lock);
    if (p->failed || p->closing) return -1;
    if (p->queue.empty()) return 0;
    auto& front = p->queue.front(); *e = front.header;
    if (!dst || cap < front.payload.size()) return 2;
    std::memcpy(dst, front.payload.data(), front.payload.size());
    p->pending -= front.payload.size(); p->queue.pop_front();
    return 1;
}

int nl_rtc_send(nl_rtc_peer* p, const char* label, const uint8_t* data, size_t size) {
    try {
        if (!p || !label || !data || !size || size > max_file_chunk || !p->streams.data.count(label)) return -1;
        if (!p->same_route()) return NL_RTC_ROUTE_CHANGED;
        return p->engine->SendReliableDataFrame(reinterpret_cast<const char*>(data), size, label);
    } catch (...) { return -1; }
}
int nl_rtc_video(nl_rtc_peer* p, uint32_t w, uint32_t h, const uint8_t* data, size_t size) {
    try {
        if (!p || p->streams.video.empty() || !data || !w || !h || (w | h) % 2 ||
            w > 4096 || h > 4096 || size != size_t(w) * h * 3 / 2) return -1;
        if (!p->same_route()) return NL_RTC_ROUTE_CHANGED;
        MiniRtcVideoFrame frame{};
        frame.width = w; frame.height = h; frame.data = reinterpret_cast<const char*>(data); frame.size = size;
        return p->engine->SendVideoFrame(&frame, "screen");
    } catch (...) { return -1; }
}
int nl_rtc_video_bgra(nl_rtc_peer* p, uint32_t w, uint32_t h, const uint8_t* data, size_t size) {
    try {
        if (!p || p->streams.video.empty() || !w || !h || !data || w > 4096 || h > 4096 ||
            (w | h) % 2 || size != size_t(w) * h * 4) return -1;
        const size_t y_size = size_t(w) * h;
        std::vector<uint8_t> nv12(y_size + y_size / 2);
        const int width = static_cast<int>(w), height = static_cast<int>(h);
        if (libyuv::ARGBToNV12(data, width * 4, nv12.data(), width,
                nv12.data() + y_size, width, width, height)) return -1;
        return nl_rtc_video(p, w, h, nv12.data(), nv12.size());
    } catch (...) { return -1; }
}
int nl_rtc_keyframe(nl_rtc_peer* p) {
    try { return p && !p->streams.video.empty() ? p->engine->RequestAllVideoKeyFrames() : -1; }
    catch (...) { return -1; }
}
int nl_rtc_video_settings(nl_rtc_peer* p, int quality, int fps, int preference) {
    try {
        if (!p || p->streams.video.empty() || quality < 0 || quality > 2 ||
            fps <= 0 || fps > 60 || preference < 0 || preference > 2) return -1;
        return p->engine->UpdateVideoSettings(static_cast<MiniRtcVideoQuality>(quality), fps,
            static_cast<MiniRtcVideoDegradationPreference>(preference));
    } catch (...) { return -1; }
}
int nl_rtc_audio(nl_rtc_peer* p, const uint8_t* data, size_t size) {
    try {
        if (!p || p->streams.audio.empty() || !data || size != 960) return -1;
        if (!p->same_route()) return NL_RTC_ROUTE_CHANGED;
        MiniRtcAudioFrame frame{}; frame.data = reinterpret_cast<const char*>(data); frame.size = size;
        return p->engine->SendAudioFrame(&frame, "audio");
    } catch (...) { return -1; }
}
void nl_rtc_close(nl_rtc_peer* p) { delete p; }

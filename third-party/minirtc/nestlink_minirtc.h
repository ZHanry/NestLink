/* SPDX-License-Identifier: LGPL-3.0-only */
#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
#ifdef NL_RTC_BUILD
#define NL_RTC __declspec(dllexport)
#else
#define NL_RTC __declspec(dllimport)
#endif
#else
#define NL_RTC __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C" {
#endif

typedef struct nl_rtc_peer nl_rtc_peer;
/* Poll and media/data sends return -2 once the authorized physical ICE pair
 * is lost or changes. This is terminal for this peer connection. */
enum nl_rtc_result { NL_RTC_ROUTE_CHANGED = -2 };
enum nl_rtc_event_kind { NL_SIGNAL = 1, NL_STATE, NL_DATA, NL_VIDEO_NV12, NL_AUDIO_PCM, NL_STATS };
typedef struct nl_rtc_event {
    uint32_t kind, width, height;
    uint32_t bytes;
    char source[64];
} nl_rtc_event;

NL_RTC uint32_t nl_rtc_abi(void);
/* All operations on a handle use one owner thread. The library makes no WSS or
 * account login. The caller supplies a trusted per-session ICE configuration.
 * Untrusted peer signals must never be passed to this interface directly. */
NL_RTC nl_rtc_peer* nl_rtc_open(const uint8_t* configuration, size_t length);
NL_RTC int nl_rtc_start(nl_rtc_peer*);
NL_RTC int nl_rtc_remote(nl_rtc_peer*, const uint8_t* verified_signal, size_t length);
/* 1 = event consumed, 2 = buffer too small (metadata contains required size),
 * 0 = queue empty, -1 = terminal transport error, -2 = bound route lost. */
NL_RTC int nl_rtc_poll(nl_rtc_peer*, nl_rtc_event*, uint8_t* dst, size_t capacity);
NL_RTC int nl_rtc_send(nl_rtc_peer*, const char* registered_source,
                        const uint8_t* bytes, size_t length);
NL_RTC int nl_rtc_video(nl_rtc_peer*, uint32_t width, uint32_t height,
                         const uint8_t* packed_nv12, size_t length);
NL_RTC int nl_rtc_video_bgra(nl_rtc_peer*, uint32_t width, uint32_t height,
                             const uint8_t* packed_bgra, size_t length);
NL_RTC int nl_rtc_keyframe(nl_rtc_peer*);
NL_RTC int nl_rtc_video_settings(nl_rtc_peer*, int quality, int fps, int preference);
NL_RTC int nl_rtc_audio(nl_rtc_peer*, const uint8_t* mono_s16le_48khz, size_t length);
NL_RTC void nl_rtc_close(nl_rtc_peer*);
#ifdef __cplusplus
}
#endif

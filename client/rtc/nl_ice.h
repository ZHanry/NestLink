// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdint.h>

// Borrow one already authenticated IPv4 binding. The original owner keeps
// the kernel socket alive until the final RTC reference releases it. These
// are process-local values. No handle or callback is a signaling field.
typedef struct nl_ice_socket {
    uintptr_t handle;
    uint32_t peer_ipv4; // network order
    uint16_t peer_port; // host order
    int (*acquire)(struct nl_ice_socket*);
    void (*release)(struct nl_ice_socket*);
} nl_ice_socket;

// Private C ABI between NestLink and its pinned Windows data channel library.
// The port is only used locally to cross-check the candidate from this socket.
typedef struct nl_ice_report {
    int port, pinned, complete;
    int checks, sent, to_mapped, unreachable, denied;
    int first_ms, last_ms;
    int datagrams, other_port, unknown, rejected, check_from_stun;
    int requests, responses, succeeded, same_exit;
} nl_ice_report;

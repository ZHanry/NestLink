// SPDX-License-Identifier: MPL-2.0
#pragma once

// Private C ABI between NestLink and its pinned Windows data channel library.
// The port is only used locally to cross-check the candidate from this socket.
typedef struct nl_ice_report {
    int port, pinned, complete;
    int checks, sent, to_mapped, unreachable, denied;
    int first_ms, last_ms;
    int datagrams, other_port, unknown, rejected, check_from_stun;
    int requests, responses, succeeded, same_exit;
} nl_ice_report;

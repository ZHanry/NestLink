// SPDX-License-Identifier: MPL-2.0
// Part of our libjuice build. Called on the agent's own locked poll path.
// No address, packet content, credential or wall-clock timestamp leaves it.
#include "agent.h"
#include "udp.h"
#include <windows.h>


int nl_ice_peer(const nl_ice_socket* held, const addr_record_t* address) {
    const struct sockaddr_in* ip = (const struct sockaddr_in*)&address->addr;
    return address->socktype == SOCK_DGRAM && address->addr.ss_family == AF_INET &&
           ip->sin_addr.s_addr == held->peer_ipv4 && ntohs(ip->sin_port) == held->peer_port;
}

int nl_ice_pin(juice_agent_t* agent, socket_t sock, int family) {
    const unsigned index = agent->config.bind_interface;
    agent->report.port = udp_get_port(sock);
    if (agent->config.bound_socket) {
        struct sockaddr_in address = {0};
        int n = sizeof(address);
        struct in_addr expected = {0};
        DWORD actual = 0;
        int size = sizeof(actual);
        if (family != AF_INET || !index || !agent->config.bind_address ||
            inet_pton(AF_INET, agent->config.bind_address, &expected) != 1 ||
            getsockname(sock, (struct sockaddr*)&address, &n) || address.sin_family != AF_INET ||
            address.sin_addr.s_addr != expected.s_addr ||
            ntohs(address.sin_port) != agent->config.local_port_range_begin ||
            getsockopt(sock, IPPROTO_IP, IP_UNICAST_IF, (char*)&actual, &size) || actual != index)
            return -1;
        agent->report.pinned = 1;
        return 0;
    }
    if (!index)
        return 0;
    if (!agent->config.bind_address || (family != AF_INET && family != AF_INET6))
        return -1;
    const int level = family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6;
    const int option = family == AF_INET ? IP_UNICAST_IF : IPV6_UNICAST_IF;
    // Winsock takes the IPv4 index in network byte order, but returns host order.
    DWORD value = family == AF_INET ? htonl(index) : index, observed = 0;
    int size = sizeof(observed);
    if (setsockopt(sock, level, option, (const char*)&value, sizeof(value)) ||
        getsockopt(sock, level, option, (char*)&observed, &size) || observed != index)
        return -1;
    agent->report.pinned = 1;
    return 0;
}

void nl_ice_datagram(juice_agent_t* agent, const addr_record_t* src) {
    nl_ice_report* r = &agent->report;
    // The controlling side can finish nomination before the controlled
    // side's triggered check arrives. Count that last authenticated request.
    if (agent->state == JUICE_STATE_COMPLETED && r->requests && r->responses) {
        r->complete = 1;
        return;
    }
    if (r->datagrams >= 4096)
        return;
    for (int i = 0; i < agent->entries_count; ++i) {
        const agent_stun_entry_t* entry = &agent->entries[i];
        if (entry->type == AGENT_STUN_ENTRY_TYPE_SERVER && addr_record_is_equal(&entry->record, src, true))
            return;
    }
    ++r->datagrams;
    int same_ip = 0;
    for (int i = 0; i < agent->remote.candidates_count; ++i) {
        const ice_candidate_t* c = &agent->remote.candidates[i];
        if (c->type == ICE_CANDIDATE_TYPE_PEER_REFLEXIVE)
            continue; // Only compare to candidates advertised by the peer so far.
        if (addr_record_is_equal(&c->resolved, src, true))
            return;
        if (addr_record_is_equal(&c->resolved, src, false))
            same_ip = 1;
    }
    if (same_ip)
        ++r->other_port;
    else
        ++r->unknown;
}

// Called only for an unauthenticated Binding success that matched a live
// peer-check transaction. The ICE agent still rejects it. A reply from our
// configured mapping server must not count as peer traffic or connectivity.
void nl_ice_server_reply(juice_agent_t* agent, const agent_stun_entry_t* entry, const addr_record_t* src) {
    if (agent->report.complete || agent->report.check_from_stun || !entry->pair ||
        entry->state != AGENT_STUN_ENTRY_STATE_PENDING || entry->transaction_id_expired ||
        entry->pair->remote->type != ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE ||
        addr_record_is_equal(&entry->record, src, true))
        return;
    for (int i = 0; i < agent->entries_count; ++i) {
        const agent_stun_entry_t* server = &agent->entries[i];
        if (server->type == AGENT_STUN_ENTRY_TYPE_SERVER &&
            addr_record_is_equal(&server->record, src, true)) {
            agent->report.check_from_stun = 1;
            return;
        }
    }
}

void nl_ice_check(juice_agent_t* agent, const agent_stun_entry_t* entry, int result) {
    nl_ice_report* r = &agent->report;
    if (r->checks >= 4096)
        return;
    const ULONGLONG elapsed = GetTickCount64() - agent->created_ms;
    r->last_ms = (int)(elapsed < 60000 ? elapsed : 60000);
    if (r->checks++ == 0)
        r->first_ms = r->last_ms;
    if (result >= 0) {
        ++r->sent;
        if (entry->pair && entry->pair->remote->type == ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE)
            ++r->to_mapped;
    } else if (result == -WSAENETUNREACH || result == -WSAEHOSTUNREACH || result == -WSAEADDRNOTAVAIL)
        ++r->unreachable;
    else if (result == -WSAEACCES)
        ++r->denied;
}

int juice_get_ice_report(juice_agent_t* agent, nl_ice_report* report) {
    if (!agent || !report || !agent->conn_impl)
        return -1;
    conn_lock(agent);
    *report = agent->report;
    report->same_exit = -1;
    for (int a = 0; a < agent->local.candidates_count; ++a) {
        const ice_candidate_t* local = &agent->local.candidates[a];
        if (local->type != ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE)
            continue;
        for (int b = 0; b < agent->remote.candidates_count; ++b) {
            const ice_candidate_t* remote = &agent->remote.candidates[b];
            if (remote->type != ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE)
                continue;
            if (addr_record_is_equal(&local->resolved, &remote->resolved, false))
                report->same_exit = 1;
            else if (report->same_exit < 0)
                report->same_exit = 0;
        }
    }
    conn_unlock(agent);
    return 0;
}

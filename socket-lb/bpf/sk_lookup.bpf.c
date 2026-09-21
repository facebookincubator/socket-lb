/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
//
// BPF_PROG_TYPE_SK_LOOKUP program for wildcard VIP support.
//
// Intercepts the kernel's socket lookup when no matching socket is found
// for an incoming TCP packet. If the destination IP matches a registered
// wildcard VIP (exact /128 or CIDR /N), the program redirects the packet
// to a sentinel listening socket via bpf_sk_assign().
//
// If that socket is part of a SO_REUSEPORT group, the kernel will
// subsequently run the SK_REUSEPORT BPF program (sklb_process_pkt in
// takeover.bpf.c) to select the actual worker socket.
//
// ┌─────────────────────────────────────────────────────────────────┐
// │                      SK_LOOKUP flow                            │
// │                                                                │
// │  packet dest IP                                                │
// │       │                                                        │
// │       ├── IPv4 ──► sentinel_skmap[dest_ip] ──► bpf_sk_assign   │
// │       │            (direct lookup, no LPM)                     │
// │       │                                                        │
// │       └── IPv6 ──► vip_lpm[dest_ip] ──► rep_key                │
// │                    (LPM trie: /128 or /N)    │                 │
// │                                              ▼                 │
// │                              sentinel_skmap[rep_key]           │
// │                                              │                 │
// │                                              ▼                 │
// │                                        bpf_sk_assign           │
// └─────────────────────────────────────────────────────────────────┘

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/socket.h>
#include <linux/types.h>
#include <stdbool.h>

#include <bpf/bpf_helpers.h>
#include "sk_lookup_maps.h"
#include "sk_lookup_structs.h"

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_INET6
#define AF_INET6 10
#endif

// ── SK_LOOKUP-only maps ─────────────────────────────────────────────────
// These are NOT shared with takeover.bpf.c (SK_REUSEPORT). Only the
// vip_lpm trie (defined in sk_lookup_maps.h) is shared between programs.

// Sentinel SOCKHASH — pure socket storage keyed by representative IP.
// bpf_sk_assign() needs PTR_TO_SOCKET from a socket-type map; the LPM
// trie returns PTR_TO_MAP_VALUE which the verifier rejects.
struct {
  __uint(type, BPF_MAP_TYPE_SOCKHASH);
  __type(key, struct sk_lookup_key);
  __type(value, __u32);
  __uint(max_entries, MAX_VIPS);
} sentinel_skmap SEC(".maps");

// Per-CPU stats for SK_LOOKUP events
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct sk_lookup_stats);
  __uint(max_entries, 1);
} sklookup_stats SEC(".maps");

SEC("sk_lookup")
int sk_lookup_wildcard(struct bpf_sk_lookup* ctx) {
  // Only handle TCP — UDP/QUIC deferred due to sendmsg complications
  if (ctx->protocol != IPPROTO_TCP) {
    return SK_PASS;
  }

  __u32 stats_key = 0;
  struct sk_lookup_stats* stats =
      bpf_map_lookup_elem(&sklookup_stats, &stats_key);
  if (!stats) {
    return SK_PASS;
  }

  struct bpf_sock* sk = NULL;

  if (ctx->family == AF_INET) {
    // IPv4: direct sentinel_skmap lookup. No CIDR support for IPv4, so the
    // LPM trie indirection would just map the VIP to itself — skip it.
    struct sk_lookup_key key = {};
    key.vip_addr = ctx->local_ip4;
    sk = bpf_map_lookup_elem(&sentinel_skmap, &key);
  } else if (ctx->family == AF_INET6) {
    // IPv6: LPM trie lookup for both exact /128 and CIDR /N.
    // Longest prefix match wins automatically (/128 over shorter prefixes).
    // Read all ctx fields before invoking helpers — some kernels reject
    // ctx->local_ip6[] loads after helper-driven register changes.
    struct vip_lpm_key lpm_key = {
        .prefixlen = 128,
        .addr6 =
            {
                ctx->local_ip6[0],
                ctx->local_ip6[1],
                ctx->local_ip6[2],
                ctx->local_ip6[3],
            },
    };

    struct vip_lpm_value* lpm_val = bpf_map_lookup_elem(&vip_lpm, &lpm_key);
    if (lpm_val) {
      sk = bpf_map_lookup_elem(&sentinel_skmap, &lpm_val->representative_key);
      // Track CIDR redirects: if representative differs from destination,
      // this was a CIDR match (not an exact /128 wildcard).
      if (sk &&
          !ip6_equal(lpm_val->representative_key.vip6_addr, lpm_key.addr6)) {
        stats->cidr_redirected += 1;
      }
    }
  } else {
    return SK_PASS;
  }

  if (!sk) {
    stats->packets_missed += 1;
    return SK_PASS;
  }

  // Assign this socket to handle the connection.
  // If the socket is in a SO_REUSEPORT group, the kernel will run the
  // SK_REUSEPORT program afterward to select the specific worker socket.
  long err = bpf_sk_assign(ctx, sk, 0);
  bpf_sk_release(sk);

  if (err == 0) {
    stats->packets_redirected += 1;
  } else {
    stats->assign_errors += 1;
  }

  // Always return SK_PASS — even on error, don't drop the packet.
  // The kernel will fall back to its normal lookup behavior.
  return SK_PASS;
}

char _license[] SEC("license") = "GPL";
int _version SEC("version") = 1;

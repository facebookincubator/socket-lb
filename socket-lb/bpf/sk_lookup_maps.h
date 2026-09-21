/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include "sk_lookup_structs.h"
#include "takeover_consts.h"

// ── Unified LPM trie for IPv6 wildcard VIP matching ─────────────────────
//
// LPM trie for IPv6 wildcard VIP matching — handles both exact and CIDR:
//
//   /128 entries  →  exact wildcard VIPs  (representative_key = VIP IP)
//   /N   entries  →  CIDR VIPs           (representative_key = alias)
//
// Priority is automatic: /128 always wins over shorter prefixes.
//
// IPv4 wildcard VIPs bypass the LPM trie entirely — SK_LOOKUP looks up
// sentinel_skmap directly using the destination IP. This avoids the
// complexity of encoding IPv4 in the LPM key for no benefit (IPv4 CIDR
// is not supported). If IPv4 CIDR is ever needed, add IPv4 entries here.

// ── Inline helpers for IPv4/IPv6 address operations ─────────────────────
//
// Used by both sk_lookup.bpf.c and takeover.bpf.c. Word-by-word comparison
// avoids known eBPF/clang issues with __builtin_memcmp.

// Compare two IPv4/IPv6 addresses stored as __be32[4].
static __always_inline bool ip6_equal(const __be32 a[4], const __be32 b[4]) {
  return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

// Copy an IPv4/IPv6 address stored as __be32[4].
static __always_inline void ip6_copy(__be32 dst[4], const __be32 src[4]) {
  dst[0] = src[0];
  dst[1] = src[1];
  dst[2] = src[2];
  dst[3] = src[3];
}

// ── LPM trie structs and map ────────────────────────────────────────────

// LPM trie key: {prefixlen, IPv4/IPv6 address}.
struct vip_lpm_key {
  __u32 prefixlen;
  union {
    __be32 addr; // IPv4: first 4 bytes, rest zeros
    __be32 addr6[4]; // IPv6: all 16 bytes
  };
};

// LPM trie value: representative IP for sentinel_skmap + takeover_vips.
// For exact wildcard VIPs the representative equals the VIP itself.
struct vip_lpm_value {
  struct sk_lookup_key representative_key;
};

// IPv6 LPM trie: destination IP → representative key.
// BPF_F_NO_PREALLOC is required by the kernel for LPM trie maps.
//
// Only used for IPv6 — IPv4 wildcard VIPs bypass the trie and look up
// sentinel_skmap directly. Shared between sk_lookup.bpf.c and
// takeover.bpf.c via bpffs pinning.
struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __type(key, struct vip_lpm_key);
  __type(value, struct vip_lpm_value);
  __uint(max_entries, MAX_VIPS + MAX_CIDR_VIPS);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} vip_lpm SEC(".maps");

/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

// struct the represents vip's address and port
struct saddr {
  union {
    __be32 vip_addr;
    __be32 vip6_addr[4]; /* 16 bytes */
  };
  __u16 port;
};

// key for the outer-map vip
struct takeover_vip_key {
  struct saddr saddr;
  __u8 proto;
  __u8 process_id; // NOTE: it's value is typically {0, 1}
};

// key for the vip priority map
struct vip_key {
  struct saddr saddr;
  __u8 proto;
};

// stats for keeping track of events
struct stats {
  __u64 packets_dropped;
  __u64 unknown_dest;
  __u64 packets_processed;
  __u64 packets_skipped;
  __u64 udp_unknown_vip;
  __u64 unknown_protocol;
  __u64 error_counts;
  __u64 numa_fallback;
  __u64 fallback_route_attempt;
  __u64 fallback_route_success;
};

// Stats for wildcard port=0 fallback in SK_REUSEPORT.
// Kept in a separate map to avoid changing the size of the pinned
// takeover_stats map (which would break rolling restarts).
struct wildcard_stats {
  __u64 wildcard_port_fallback;
  __u64 cidr_reuseport_fallback;
};

struct stable_rt_stats {
  __u64 packets_processed;
  __u64 kernel_fallback;
  __u64 err_packet_type;
  __u64 fallback_generic_udp;
};

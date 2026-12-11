/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include "takeover_consts.h"
#include "takeover_structs.h"

// map representing 'array' of reuse_port (per VIP)
struct {
  __uint(type, BPF_MAP_TYPE_REUSEPORT_SOCKARRAY);
  // NOTE: the size (of fd) needs to be used consistently everywhere
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, MAX_REUSE_PORT_PER_VIP);
} soreuse_array SEC(".maps");

// map maintaining number of vips
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct takeover_vip_key);
  __type(value, __u32);
  __uint(max_entries, MAX_VIPS);
} vip_size_map SEC(".maps");

// Number of sockets eligible for hash-based routing for each VIP/process.
// Missing, zero, or out-of-range values fail open to vip_size_map. This map is
// separate so vip_size_map continues to describe every routable socket,
// including workers that only serve established QUIC/stable-routing flows.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct takeover_vip_key);
  __type(value, __u32);
  __uint(max_entries, MAX_VIPS);
} vip_active_cnt SEC(".maps");

// This is a map-in-map with mapping from vip-key to reuse-array
// This map needs be a pinned map.
struct {
  __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
  __type(key, struct takeover_vip_key);
  __uint(max_entries, MAX_VIPS);
  __array(
      values,
      struct {
        __uint(type, BPF_MAP_TYPE_REUSEPORT_SOCKARRAY);
        __type(key, __u32);
        __type(value, __u64);
        __uint(max_entries, 256);
      });

} takeover_vips SEC(".maps");

// maps a vip-key to the priority for that vip
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(key_size, sizeof(struct vip_key));
  __uint(value_size, sizeof(__u32));
  __uint(max_entries, MAX_VIPS);
} vip_priority SEC(".maps");

// map to disambiguate quic specific vips from generic udp vips
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct saddr);
  __type(value, __u8);
  __uint(max_entries, MAX_VIPS);
} udp_vip_info SEC(".maps");

// map to denote destination process id for pckts to given UDP vips
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, struct saddr);
  __type(value, __u8); // typically 0 or 1
  __uint(max_entries, MAX_VIPS);
} udp_proc_info SEC(".maps");

// per-cpu map containing counters for relevant events
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct stats);
  __uint(max_entries, STATS_SIZE);
} takeover_stats SEC(".maps");

// per-cpu map containing counters for stable routing
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct stable_rt_stats);
  __uint(max_entries, STATS_SIZE);
} to_stats_srt SEC(".maps");

// per-cpu map containing counters for wildcard port=0 fallback
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, struct wildcard_stats);
  __uint(max_entries, STATS_SIZE);
} wildcard_stats SEC(".maps");

// -- maps for NUMA aware routing of packets --//

// array with info about num of CPUs per NUMA node
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, MAX_NUMA_NODES);
} numa_cpu_count SEC(".maps");

// array of CPU-Id (per numa domain)
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, MAX_CPU_COUNT);
} cpu_list SEC(".maps");

// mapping from each numa node to CPUs in that node
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
  __type(key, __u32); // numa id
  __uint(max_entries, MAX_NUMA_NODES);
  __array(
      values,
      struct {
        __uint(type, BPF_MAP_TYPE_ARRAY);
        __type(key, __u32);
        __type(value, __u32);
        __uint(max_entries, 1024);
      });

} cpus_per_numa SEC(".maps");

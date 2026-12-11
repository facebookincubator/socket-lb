/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/socket.h>
#include <linux/tcp.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <stdbool.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "sk_lookup_maps.h"
#include "takeover_consts.h"
#include "takeover_maps.h"
#include "takeover_structs.h"

#ifndef offsetof
#define offsetof(TYPE, MEMBER) ((size_t)&((TYPE*)0)->MEMBER)
#endif

#ifndef member_size
#define member_size(TYPE, MEMBER) sizeof(((TYPE*)0)->MEMBER)
#endif

#ifndef bpf_printk
#define bpf_printk(fmt, ...)                                   \
  ({                                                           \
    char ____fmt[] = fmt;                                      \
    bpf_trace_printk(____fmt, sizeof(____fmt), ##__VA_ARGS__); \
  })
#endif

struct quic_long_header {
  __u8 flags;
  __u32 version;
  // Dest Conn Id Len (8 bits)
  __u8 conn_id_len;
  // conn-id len between 0 and 255 bytes in length.
  // For routing, we require a minimum of 'QUIC_MIN_CONNID_LEN'
  // and do not read beyond that. If it is not of enough len, fallback to
  // routing based on 5-tuple hash
  __u8 dst_connection_id[QUIC_MIN_CONNID_LEN];
} __attribute__((__packed__));

struct quic_short_header {
  __u8 flags;
  __u8 connection_id[QUIC_MIN_CONNID_LEN];
} __attribute__((__packed__));

struct stable_routing_header {
  __u8 connection_id[STABLE_RT_LEN];
} __attribute__((__packed__));

/**
 * Parses udphdr data to look for Quic's connection-id within the QUIC packets
 * for both the 'Long-header' as well as 'Short-header' packet types.
 * Applications using this routing mode must encode the process and worker
 * fields in the connection ID layout handled below.
 */
__attribute__((__always_inline__)) static inline int parse_quic(
    struct sk_reuseport_md* reuse_md,
    struct udphdr* data,
    void* data_end,
    __u8* process_id,
    __u8* worker_id) {
  // change to uint8_t* pointer before doing byte arithmetic
  // NOTE: data_ptr points to the beginning of packet's transport header (udp)
  __u8* data_ptr = (__u8*)data;
  __u8* pkt_type;
  // first try loading it as 'short_header' (since it is 10x more frequent)
  // In any packet type, the first octet will tell us about the packet type.
  struct quic_short_header short_header;
  struct quic_long_header long_header;
  struct quic_short_header* short_header_ptr;
  // first try optimistically checking if the sk buffer is contiguous enough
  if ((void*)(data_ptr + sizeof(struct udphdr) +
              sizeof(struct quic_short_header)) > data_end) {
    // not contiguous enough. Try loading the bytes
    if (bpf_skb_load_bytes(
            reuse_md,
            sizeof(struct udphdr),
            &short_header,
            sizeof(struct quic_short_header))) {
      return FURTHER_PROCESSING;
    }
    short_header_ptr = &short_header;
    pkt_type = &short_header.flags;
  } else {
    pkt_type = data_ptr + sizeof(struct udphdr);
    short_header_ptr = (struct quic_short_header*)pkt_type;
  }

  // the position of conn id varies depending on whether the packet has a
  // long-header or short-header.
  // Once we compute the offset of conn id, just read fixed length,
  // since it is only concerned about the first 32 bits in Dest Conn Id
  __u8* connId = NULL;
  if ((*pkt_type & QUIC_LONG_HEADER) == QUIC_LONG_HEADER) {
    // QUIC packet of type: long header
    if ((*pkt_type & QUIC_PACKET_TYPE_MASK) < QUIC_HANDSHAKE) {
      // for client initial and 0rtt packet - fall back to route as a
      // 'generic-udp' packet since the connection-id is not server-chosen.
      return FURTHER_PROCESSING;
    }
    // Handshake and retry packets: try loading enough bytes to read conn-id
    // upto len 'QUIC_MIN_CONNID_LEN'
    struct quic_long_header* long_header_ptr;
    // check if the the bytes we need is in a contiguous memory first
    if ((void*)(data_ptr + sizeof(struct udphdr) +
                sizeof(struct quic_long_header)) > data_end) {
      // not enough for long header. Copy these bytes.
      if (bpf_skb_load_bytes(
              reuse_md,
              sizeof(struct udphdr),
              &long_header,
              sizeof(struct quic_long_header))) {
        return FURTHER_PROCESSING;
      }
      long_header_ptr = &long_header;
    } else {
      long_header_ptr =
          (struct quic_long_header*)(data_ptr + sizeof(struct udphdr));
    }
    // this byte is the conn id length of dest conn id (chosen by server)
    if ((long_header_ptr->conn_id_len) < QUIC_MIN_CONNID_LEN) {
      // conn id is not long enough
      return FURTHER_PROCESSING;
    }
    connId = long_header_ptr->dst_connection_id;
  } else {
    // short header packet: already loaded
    connId = short_header_ptr->connection_id;
  }
  // connId schema: first two bits contain the right version info
  __u8 connIdVersion = (connId[0] >> 6);
  if (connIdVersion == QUIC_CONNID_VERSION_V1) {
    // extract worker-id: 18 - 23 bits    24 - 25 bits
    *worker_id = (connId[2] << 2) | (connId[3] >> 6);
    // extract process-id: 26th bit
    *process_id = (0x20 & connId[3]) >> 5;
    return SUCCESS;
  } else if (connIdVersion == QUIC_CONNID_VERSION_V2) {
    *worker_id = connId[4];
    // extract process-id: 40th bit
    *process_id = (0x80 & connId[5]) >> 7;
    return SUCCESS;
  }
  return FURTHER_PROCESSING;
}

__attribute__((__always_inline__)) static inline int parse_udp_stable_rt_hdr(
    struct sk_reuseport_md* reuse_md,
    struct udphdr* data,
    void* data_end,
    struct stable_rt_stats* stats,
    __u8* process_id,
    __u8* worker_id) {
  __u8* data_ptr = (__u8*)data;
  __u8* pkt_type;

  struct stable_routing_header stable_rt_hdr;
  struct stable_routing_header* stable_rt_hdr_ptr;

  if ((void*)(data_ptr + sizeof(struct udphdr) +
              sizeof(struct stable_routing_header)) > data_end) {
    // not contiguous enough. Try loading the bytes
    if (bpf_skb_load_bytes(
            reuse_md,
            sizeof(struct udphdr),
            &stable_rt_hdr,
            sizeof(struct stable_routing_header))) {
      return FURTHER_PROCESSING;
    }
    stable_rt_hdr_ptr = &stable_rt_hdr;
    pkt_type = &stable_rt_hdr.connection_id[0];
  } else {
    pkt_type = data_ptr + sizeof(struct udphdr);
    stable_rt_hdr_ptr = (struct stable_routing_header*)pkt_type;
  }
  __u8* connId = NULL;
  //
  if ((*pkt_type) == STABLE_ROUTING_HEADER) {
    // packet with stable routing header
    connId = stable_rt_hdr_ptr->connection_id;
  }
  if (!connId) {
    // stats err_packet_type;
    stats->err_packet_type += 1;
    return FURTHER_PROCESSING;
  }
  __be32 server_id = (connId[1] << 16) | (connId[2] << 8) | (connId[3]);
  // Server id is 0 before connection-id is returned from the server
  // fallback to generic udp routing
  if (server_id == 0) {
    return FURTHER_PROCESSING;
  }
  // same as connIdV2
  *worker_id = connId[4];
  *process_id = (0x80 & connId[5]) >> 7;
  return SUCCESS;
}

/**
 * Given vip-key, selects the reuse-port to route to.
 * Protocol agnostic.
 */
__attribute__((__always_inline__)) static inline int select_reuseport(
    struct sk_reuseport_md* reuse_md,
    struct takeover_vip_key* takeover_vip_key,
    bool index_from_hash,
    __u64* index,
    __u32* flags,
    struct stats* stats) {
  __u32* reuseport_array;
  __u32* num_socks = bpf_map_lookup_elem(&vip_size_map, takeover_vip_key);
  if (!num_socks || *num_socks == 0) {
    stats->error_counts += 1;
    return -1;
  }
  if (!flags || !reuse_md || !takeover_vip_key) {
    stats->error_counts += 1;
    return -1;
  }
  if (!index) {
    stats->error_counts += 1;
    return -1;
  }
  if (index_from_hash) {
    __u32 num_active_socks = *num_socks;
    __u32* configured_active_socks =
        bpf_map_lookup_elem(&vip_active_cnt, takeover_vip_key);
    if (configured_active_socks && *configured_active_socks > 0 &&
        *configured_active_socks <= *num_socks) {
      num_active_socks = *configured_active_socks;
    }
#if CPU_AWARE_ROUTING
    __u32 numanode = DEFAULT_NUMA_NODE;
#if NUMA_AWARE_ROUTING
    numanode = bpf_get_numa_node_id();
#endif
    __u32* cpu_count = bpf_map_lookup_elem(&numa_cpu_count, &numanode);
    if (!cpu_count || *cpu_count == 0) {
      stats->numa_fallback += 1;
      goto fallback;
    }
    __u32* cpu_array = bpf_map_lookup_elem(&cpus_per_numa, &numanode);
    if (!cpu_array) {
      stats->numa_fallback += 1;
      goto fallback;
    }
    // consistently pick the same CPU for a flow
    __u32 cpu_index = reuse_md->hash % *cpu_count;
    __u32* cpu_id = bpf_map_lookup_elem(cpu_array, &cpu_index);
    if (!cpu_id) {
      stats->numa_fallback += 1;
      goto fallback;
    }

    if (*cpu_id >= *num_socks) {
      stats->error_counts += 1;
      goto fallback;
    }
    if (*cpu_id >= num_active_socks) {
      goto fallback;
    }
    // NOTE: the number of CPUs should match the number of entries in the
    // so-reuse-array to avoid fallback to 5-tuple based hashing
    *index = *cpu_id;
    goto cont;
#else
    goto fallback;
#endif
  fallback:
    *index = reuse_md->hash % num_active_socks;
  } else {
    if (*index >= *num_socks) {
      stats->error_counts += 1;
      return -1;
    }
  }
cont:;
  reuseport_array = bpf_map_lookup_elem(&takeover_vips, takeover_vip_key);
  if (!reuseport_array) {
    stats->error_counts += 1;
    stats->unknown_dest += 1;
    return -1;
  }
  return bpf_sk_select_reuseport(reuse_md, reuseport_array, index, *flags);
}

/**
 * Helper function to select reuseport for generic-udp vip
 */
__attribute__((__always_inline__)) static inline int process_generic_udp(
    struct sk_reuseport_md* reuse_md,
    struct takeover_vip_key* vip_key,
    __u32* flags,
    struct stats* stats) {
  __u64 index;
  __u8* process_id = bpf_map_lookup_elem(&udp_proc_info, &vip_key->saddr);
  if (!process_id) {
    // this case should be extremenly rare, and can lead to
    // disruption. let the kernel route by it's default mechanism and
    // pick a socket
    stats->packets_skipped += 1;
    stats->unknown_dest += 1;
    return SK_PASS;
  }
  vip_key->process_id = *process_id;
  bool index_from_hash = true;
  int err = select_reuseport(
      reuse_md, vip_key, index_from_hash, &index, flags, stats);
  if (err == SUCCESS) {
    stats->packets_processed += 1;
  } else {
    // retry with the takenover process id
    vip_key->process_id = (*process_id) == ACCEPTING_PROCESS
        ? TAKENOVER_PROCESS
        : ACCEPTING_PROCESS;
    stats->fallback_route_attempt += 1;
    err = select_reuseport(
        reuse_md, vip_key, index_from_hash, &index, flags, stats);
    if (err == SUCCESS) {
      stats->fallback_route_success += 1;
    }
  }
  return err;
}

/**
 * Try select_reuseport with ACCEPTING, then fall back to TAKENOVER.
 * Returns SUCCESS if either succeeds, -1 otherwise.
 */
__attribute__((__always_inline__)) static inline int try_select_with_fallback(
    struct sk_reuseport_md* reuse_md,
    struct takeover_vip_key* key,
    __u64* index,
    __u32* flags,
    struct stats* stats) {
  bool index_from_hash = true;
  key->process_id = ACCEPTING_PROCESS;
  if (select_reuseport(reuse_md, key, index_from_hash, index, flags, stats) ==
      SUCCESS) {
    stats->packets_processed += 1;
    return SUCCESS;
  }
  key->process_id = TAKENOVER_PROCESS;
  stats->fallback_route_attempt += 1;
  if (select_reuseport(reuse_md, key, index_from_hash, index, flags, stats) ==
      SUCCESS) {
    stats->fallback_route_success += 1;
    return SUCCESS;
  }
  return -1;
}

SEC("sk_reuseport")
int sklb_process_pkt(struct sk_reuseport_md* reuse_md) {
  __u64 index;
  __u32 flags = 0;
  bool index_from_hash = true;
  void *data, *data_end;
  data = reuse_md->data;
  data_end = reuse_md->data_end;

  __u32 stats_key = GENERIC_STATS_INDEX;
  struct stats* stats;
  struct stable_rt_stats* udp_stable_rt_stats;

  stats = bpf_map_lookup_elem(&takeover_stats, &stats_key);
  if (!stats) {
    return SK_DROP;
  }
  udp_stable_rt_stats = bpf_map_lookup_elem(&to_stats_srt, &stats_key);
  if (!udp_stable_rt_stats) {
    return SK_DROP;
  }

  // first construct the vip key by reading the data
  struct takeover_vip_key key = {};
  struct saddr* saddr = &key.saddr;

  if (reuse_md->eth_protocol == BE_ETH_P_IP) {
    /* loads *len* bytes from *offset*
     * from the packet associated to *skb*, into the *dest* buffer
     */
    if (bpf_skb_load_bytes_relative(
            reuse_md,
            offsetof(struct iphdr, daddr) /* offset */,
            &saddr->vip_addr /* dest */,
            sizeof(saddr->vip_addr) /* len bytes */,
            BPF_HDR_START_NET /* start offset */)) {
      return SK_DROP;
    }
  } else {
    if (bpf_skb_load_bytes_relative(
            reuse_md,
            offsetof(struct ipv6hdr, daddr) /* offset */,
            saddr->vip6_addr /* dest */,
            member_size(struct ipv6hdr, daddr) /* len bytes */,
            BPF_HDR_START_NET /* start offset */)) {
      return SK_DROP;
    }
  }

  if (reuse_md->ip_protocol == IPPROTO_TCP) {
    struct tcphdr* th = data;

    if ((void*)(th + 1) > data_end) {
      stats->packets_dropped += 1;
      return SK_DROP;
    }

    saddr->port = th->dest; // NOTE: this in network order
    key.proto = IPPROTO_TCP;

    // Try with actual destination port (ACCEPTING, then TAKENOVER)
    if (try_select_with_fallback(reuse_md, &key, &index, &flags, stats) ==
        SUCCESS) {
      return SK_PASS;
    }

    // Wildcard VIP fallback: retry with port=0. Wildcard VIPs are
    // registered in takeover_vips with port=0 as a special key so that
    // SK_REUSEPORT can route traffic arriving on arbitrary ports.
    saddr->port = 0;
    if (try_select_with_fallback(reuse_md, &key, &index, &flags, stats) ==
        SUCCESS) {
      __u32 wk = 0;
      struct wildcard_stats* ws = bpf_map_lookup_elem(&wildcard_stats, &wk);
      if (ws) {
        ws->wildcard_port_fallback += 1;
      }
      return SK_PASS;
    }

    // CIDR VIP fallback: LPM trie lookup to find the representative IP,
    // then retry with substituted IP.
    //
    // The vip_lpm trie is shared with sk_lookup.bpf.c via bpffs pinning.
    // Both programs do independent lookups — no cross-program data flow.
    //
    // Intentionally IPv6-only — matches the userspace check in
    // SkLookupBpfAdapter::addWildcardVip() which rejects CIDR prefixes
    // for IPv4 addresses. If IPv4 CIDR support is added later, extend
    // this block with an IPv4 branch.
    //
    // Lookup precedence (across all stages):
    //   exact IP + port  >  exact IP + wildcard port
    //   > CIDR + port  >  CIDR + wildcard port  >  drop
    //
    //  ┌─────────────────────────────────────────────────────────┐
    //  │ SK_REUSEPORT CIDR fallback                             │
    //  │                                                        │
    //  │  vip_lpm ──► LPM match? ──► substitute IP              │
    //  │  (LPM_TRIE)       │         with representative        │
    //  │                   │              │                      │
    //  │                no │        ┌─────┴─────┐               │
    //  │                   ▼        ▼           ▼               │
    //  │                SK_PASS  {rep,port}  {rep,port=0}       │
    //  │                         takeover_vips lookup            │
    //  │                              │                         │
    //  │                         all miss ──► SK_DROP           │
    //  └─────────────────────────────────────────────────────────┘
    if (reuse_md->eth_protocol == BE_ETH_P_IPV6) {
      struct vip_lpm_key lpm_key = {.prefixlen = 128};
      ip6_copy(lpm_key.addr6, saddr->vip6_addr);

      struct vip_lpm_value* lpm_val = bpf_map_lookup_elem(&vip_lpm, &lpm_key);
      if (lpm_val) {
        if (!ip6_equal(
                lpm_val->representative_key.vip6_addr, saddr->vip6_addr)) {
          // Substitute dest IP with representative IP
          ip6_copy(saddr->vip6_addr, lpm_val->representative_key.vip6_addr);

          // Try {representative_ip, actual_port}
          saddr->port = th->dest;
          if (try_select_with_fallback(reuse_md, &key, &index, &flags, stats) ==
              SUCCESS) {
            goto cidr_reuseport_hit;
          }

          // Try {representative_ip, port=0} (wildcard port)
          saddr->port = 0;
          if (try_select_with_fallback(reuse_md, &key, &index, &flags, stats) ==
              SUCCESS) {
            goto cidr_reuseport_hit;
          }
        }

        // LPM match but no worker selected. This IP belongs to a
        // registered wildcard/CIDR VIP but the destination port has no
        // takeover_vips entry and wildcard_port is not enabled. Drop to
        // prevent the sentinel socket from accepting on an unregistered
        // port.
        stats->packets_dropped += 1;
        return SK_DROP;
      }
    }

    return SK_PASS;

  cidr_reuseport_hit:;
    __u32 cidr_wk = 0;
    struct wildcard_stats* cidr_ws =
        bpf_map_lookup_elem(&wildcard_stats, &cidr_wk);
    if (cidr_ws) {
      cidr_ws->cidr_reuseport_fallback += 1;
    }
    return SK_PASS;
  } else if (reuse_md->ip_protocol == IPPROTO_UDP) {
    struct udphdr* uh = data;
    if ((void*)(uh + 1) > data_end) {
      stats->packets_dropped += 1;
      return SK_DROP;
    }

    saddr->port = uh->dest;
    key.proto = IPPROTO_UDP;
    __u8* udp_vip_type = bpf_map_lookup_elem(&udp_vip_info, saddr);
    if (!udp_vip_type) {
      // unknown vip type. Fallback to kernel's default behavior
      stats->packets_skipped += 1;
      stats->udp_unknown_vip += 1;
      return SK_PASS;
    }

    if (*udp_vip_type == VIP_QUIC) {
      __u8 worker_id;
      if (parse_quic(reuse_md, uh, data_end, &key.process_id, &worker_id) ==
          FURTHER_PROCESSING) {
        // we can't find the 'worker_id' in the conn-id - treat as generic udp
        process_generic_udp(reuse_md, &key, &flags, stats);
        return SK_PASS;
      }
      // TODO counter to observe routing w/ worker_id is a 'hit' in userspace
      index = worker_id;
      int err = select_reuseport(
          reuse_md, &key, false /* index_from_hash */, &index, &flags, stats);

      if (err == SUCCESS) {
        stats->packets_processed += 1;
      }
      return SK_PASS;
    } else if (*udp_vip_type == VIP_UDP) {
      // this is a generic udp_vip. Pick the accepting process based on what
      // user space program indicated
      process_generic_udp(reuse_md, &key, &flags, stats);
      // TODO action based on return type (for now let kernel handle it)
      return SK_PASS;
    } else if (*udp_vip_type == VIP_UDP_STABLE_ROUTING) {
      // stable routing udp vip. Pick the process/worker based on connection id
      __u8 worker_id;
      if (parse_udp_stable_rt_hdr(
              reuse_md,
              uh,
              data_end,
              udp_stable_rt_stats,
              &key.process_id,
              &worker_id) == FURTHER_PROCESSING) {
        // we can't find the 'worker_id' in the conn-id - treat as generic udp
        udp_stable_rt_stats->fallback_generic_udp += 1;
        process_generic_udp(reuse_md, &key, &flags, stats);
        return SK_PASS;
      }
      index = worker_id;
      int err = select_reuseport(
          reuse_md, &key, false /* index_from_hash */, &index, &flags, stats);
      if (err == SUCCESS) {
        stats->packets_processed += 1;
        udp_stable_rt_stats->packets_processed += 1;
      } else {
        udp_stable_rt_stats->kernel_fallback += 1;
      }
      return SK_PASS;
    } else {
      // unknown udp vip type
      stats->packets_skipped += 1;
      stats->udp_unknown_vip += 1;
      return SK_PASS;
    }
  } else {
    // neither udp nor tcp. Pass the packet to kernel
    stats->packets_skipped += 1;
    stats->unknown_protocol += 1;
    return SK_PASS;
  }
  // TODO we now pass all packets to kernel. Later, change to SK_DROP on error
  return SK_PASS;
}

// GPL is required for bpf_printk (for debugging purpose).
char _license[] SEC("license") = "GPL";
// to be able to load from buffer libbpf requires version to be specified
// so lets set up dummy one
int _version SEC("version") = 1;

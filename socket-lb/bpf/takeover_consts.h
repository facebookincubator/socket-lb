/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

// size of entries in the vip-map
#define MAX_VIPS 1024 * 80

// max CIDR VIP entries in the LPM trie (number of prefixes, not addresses)
#define MAX_CIDR_VIPS 1024

// size of number of entries in stats map
#define STATS_SIZE 1

// position in stats map where we are store generic counters.
#define GENERIC_STATS_INDEX 0

// IDs to disambiguate two running processes
#define ACCEPTING_PROCESS 0
#define TAKENOVER_PROCESS 1

// VIP type
#define VIP_TCP 0
#define VIP_QUIC 1
// generic udp vip
#define VIP_UDP 2
// udp stable routing
#define VIP_UDP_STABLE_ROUTING 3

// flag which indicates that this is ipv6 address
#define SRC_F_IPV6 (1 << 0)

#define NO_FLAGS 0

#ifndef MAX_REUSE_PORT_PER_VIP
#define MAX_REUSE_PORT_PER_VIP 256
#endif

// max possible number of NUMA nodes supported (typically it's 1 or 2)
#define MAX_NUMA_NODES 8

// total # of CPUs
#define MAX_CPU_COUNT 1024

// Take CPU topology into consideration while picking a socket.
// NOTE: this should be enabled only if threads owning sockets
// in userspace are pinned to CPU cores.
#ifndef CPU_AWARE_ROUTING
#define CPU_AWARE_ROUTING 1
#endif

// takes numa node into consideration while picking a socket
// NOTE: this is effective only if CPU_AWARE_ROUTING is enabled
#ifndef NUMA_AWARE_ROUTING
#define NUMA_AWARE_ROUTING 0
#endif

#define DEFAULT_NUMA_NODE 0

// functions could return ether DROP, PASS, or we need to further
// process a packet to figure out what to do with it
#define FURTHER_PROCESSING -1
// to make the code and behavior is consistent, define SUCCESS
#define SUCCESS 0

// Useful to avoid calling htons() for each packet. This is ETH_P_IPV6 and
// ETH_P_IP in BE format
#define BE_ETH_P_IP 8
#define BE_ETH_P_IPV6 56710

// With this we can change aggressiveness of the packet drop behavior by the bpf
// program. Useful to experiment on this behavior with a compile time flag
#ifndef DROP_ON_ERROR
#define RETURN_VAL SK_PASS
#else
#define RETURN_VAL SK_DROP
#endif

// QUIC invariants from draft-ietf-quic-transport-24
//   (https://tools.ietf.org/html/draft-ietf-quic-transport-24)
// and draft-ietf-quic-invariants-07
//   (https://tools.ietf.org/html/draft-ietf-quic-invariants-07)
#define QUIC_LONG_HEADER 0x80
#define QUIC_SHORT_HEADER 0x00

// 0x52 is 0b01010010. Six MSB bits encode the stable-routing UDP packet
// type and two LSB bits encode the connection ID version
// Thus range of first byte for stable udp type is 0x50 - 0x53
#define STABLE_ROUTING_HEADER 0x52

// Long header packet types (with alignment of 8-bits for packet-type)
#define QUIC_CLIENT_INITIAL 0x00
#define QUIC_0RTT 0x10
#define QUIC_HANDSHAKE 0x20
#define QUIC_RETRY 0x30
#define QUIC_PACKET_TYPE_MASK 0x30

// Implementation specific constants:
// Require connection id to be of minimum length
#ifndef QUIC_MIN_CONNID_LEN
#define QUIC_MIN_CONNID_LEN 8
#endif
#define STABLE_RT_LEN 8
// explicitly version the connection id
#ifndef QUIC_CONNID_VERSION_V1
#define QUIC_CONNID_VERSION_V1 0x1
#endif
#ifndef QUIC_CONNID_VERSION_V2
#define QUIC_CONNID_VERSION_V2 0x2
#endif

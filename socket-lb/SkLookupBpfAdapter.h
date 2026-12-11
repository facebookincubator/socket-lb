/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <folly/IPAddress.h>
#include <folly/SocketAddress.h>
#include <cstdint>
#include <memory>
#include <string>

#include "katran/lib/BpfAdapter.h"
#include "socket-lb/ErrorTypes.h"
#include "socket-lb/SocketTakeoverTypes.h"

namespace sklb {

/**
 * Userspace adapter for the SK_LOOKUP BPF program.
 *
 * Manages the lifecycle of a BPF_PROG_TYPE_SK_LOOKUP program that steers
 * TCP packets destined for wildcard VIPs (any-port, any-IP-in-CIDR, or both)
 * to a sentinel socket via bpf_sk_assign().
 *
 * A wildcard VIP is defined by TWO orthogonal axes:
 *   IP matching:   exact or CIDR (/N, IPv6 only)
 *   Port matching: specific port or port=0  — encoded in takeover_vips
 *
 *   ┌──────────────────────┬──────────────────┬─────────────────────────┐
 *   │ State                │ sentinel_skmap   │ vip_lpm (IPv6 only)     │
 *   ├──────────────────────┼──────────────────┼─────────────────────────┤
 *   │ IPv4 wildcard port   │ VIP → sentinel   │ (none, direct lookup)   │
 *   │ IPv6 wildcard port   │ VIP → sentinel   │ /128 (rep=self)         │
 *   │ IPv6 CIDR + port     │ rep → sentinel   │ /N   (rep=R)            │
 *   │ IPv6 CIDR + wc port  │ rep → sentinel   │ /N   (rep=R)            │
 *   └──────────────────────┴──────────────────┴─────────────────────────┘
 */
class SkLookupBpfAdapter {
 public:
  explicit SkLookupBpfAdapter();
  ~SkLookupBpfAdapter();

  /**
   * Load the SK_LOOKUP BPF program, attach it to the current network
   * namespace, and pin maps to bpffs for cross-process sharing.
   */
  TakeoverMaybe<folly::Unit> initialize(
      const std::string& modeSuffix = kDefaultModeSuffix.toString(),
      const std::string& bpfDir = kDefaultBpfDir.toString()) noexcept;

  bool isInitialized() const noexcept;

  /**
   * Register a wildcard VIP (exact IP, any-port).
   *
   * For IPv4: inserts a sentinel socket into the SOCKHASH (direct lookup).
   * For IPv6: also inserts a /128 LPM entry (representative = self).
   * Convenience overload for addWildcardVip(network, prefixLen, rep, fd).
   */
  TakeoverMaybe<folly::Unit> addWildcardVip(
      const folly::SocketAddress& vipAddr,
      int socketFd) noexcept;

  /**
   * Register a wildcard VIP (exact or CIDR).
   *
   * Inserts an LPM entry mapping {network/prefixLen} to representativeAddr,
   * and a sentinel socket into the SOCKHASH keyed by representativeAddr.
   *
   * For exact wildcard VIPs: prefixLen=128, representativeAddr=network.
   * For CIDR VIPs: prefixLen<128, representativeAddr=configured alias.
   *
   * Ordering: the representative VIP's takeover_vips entries must be
   * programmed BEFORE calling this method.
   */
  TakeoverMaybe<folly::Unit> addWildcardVip(
      const folly::IPAddress& network,
      uint8_t prefixLen,
      const folly::IPAddress& representativeAddr,
      int socketFd) noexcept;

  /**
   * Remove a wildcard VIP from the LPM trie and SOCKHASH.
   */
  TakeoverMaybe<folly::Unit> removeWildcardVip(
      const folly::SocketAddress& vipAddr) noexcept;

  /**
   * Remove a wildcard VIP (exact or CIDR) from the LPM trie and SOCKHASH.
   */
  TakeoverMaybe<folly::Unit> removeWildcardVip(
      const folly::IPAddress& network,
      uint8_t prefixLen,
      const folly::IPAddress& representativeAddr) noexcept;

  /**
   * Read per-CPU stats and aggregate them.
   */
  TakeoverMaybe<sk_lookup_stats> getStats() noexcept;

  // Disallow copy and move
  SkLookupBpfAdapter(const SkLookupBpfAdapter&) = delete;
  SkLookupBpfAdapter& operator=(const SkLookupBpfAdapter&) = delete;
  SkLookupBpfAdapter(SkLookupBpfAdapter&&) = delete;
  SkLookupBpfAdapter& operator=(SkLookupBpfAdapter&&) = delete;

 private:
  TakeoverMaybe<folly::Unit> attachToNetns() noexcept;
  struct sk_lookup_key makeKey(const folly::SocketAddress& addr) const;
  struct sk_lookup_key makeKey(const folly::IPAddress& addr) const;

  std::unique_ptr<::katran::BpfAdapter> adapter_;
  int bpfProgFd_{-1};
  int bpfLinkFd_{-1};
  bool initialized_{false};
  int numCpus_{-1};
  std::string bpfDir_;
  bool pinMaps_;
};

} // namespace sklb

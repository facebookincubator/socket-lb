/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include <folly/io/async/AsyncSocket.h>
#include <algorithm>
#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "socket-lb/ErrorTypes.h"
#include "socket-lb/SocketTakeoverBpfAdapter.h"
#include "socket-lb/SocketTakeoverTypes.h"

namespace sklb {

/**
 * Class that provides an API for application to interact with SoReuseArray
 * based implementation
 */
class SoReuseArrayHandler {
 public:
  explicit SoReuseArrayHandler();

  virtual ~SoReuseArrayHandler();

  /**
   * Initialize bpf handler - including all the setup and initialization of
   * bpf programs and data structures.
   *
   * @param numaAware: if true, initializes mapping of numa -> CPUs
   */
  TakeoverMaybe<folly::Unit> initialize(
      bool numaAware = false,
      const std::string& modeSuffix = kDefaultModeSuffix.toString(),
      const std::string& bpfDir = kDefaultBpfDir.toString()) noexcept;

  /**
   * Checks if bpf handler has been initialized (including setup of bpf programs
   * and data structures)
   */
  bool isInitialized() noexcept;
  /**
   * Register FDs (SoReuseArray) for a VIP for takeover using BPF program
   * of type SO_REUSE_ARRAY
   */
  TakeoverMaybe<folly::Unit> registerSoReuseArraySocks(
      const VipAddress& address,
      std::vector<uint64_t> sockets) noexcept;

  /**
   * Starts accepting traffic for the given vip
   */
  TakeoverMaybe<folly::Unit> startAccepting(const VipAddress& address) noexcept;

  /**
   * Starts accepting traffic for given list of vips
   */
  TakeoverMaybe<folly::Unit> startAccepting(
      std::vector<VipAddress>& addresses) noexcept;

  /**
   * Limit new-flow routing for every current-process VIP to the socket-index
   * prefix [0, activeSocketCount). Existing explicit worker routing continues
   * to use the full registered socket array.
   */
  TakeoverMaybe<folly::Unit> setActiveSocketCount(
      uint32_t activeSocketCount) noexcept;
  /**
   * Look up the *existing* accepting process-id the given udp vip.
   */
  TakeoverMaybe<uint8_t> lookupAcceptingProcessForUdpVip(
      const VipAddress& address);

  /**
   * Cleans TCP vips that the new process has successfully takenover
   * from the pinned bpf maps
   * TODO: in the constructor / shutdown path
   */
  TakeoverMaybe<folly::Unit> cleanupTakenOverTCPVips() noexcept;

  /**
   * A variant of cleanupTakenOverTCPVipsBatch that uses bpf batch ops if
   * supported

   */
  TakeoverMaybe<folly::Unit> cleanupTakenOverTCPVipsBatch() noexcept;

  /**
   * Set mapping of numa-node to CPU-Id to be used for routing by the bpf
   * program.
   * NOTE: this must be set before the bpfHandler is initialized.
   */
  void setNumaMapping(std::map<uint32_t, std::vector<uint32_t>> numaMapping) {
    numaMapping_ = std::move(numaMapping);
    bpfAdapter_.setNumaMapping(numaMapping_);
  }

  /**
   * Cleans vips that the new process has takenover from the pinned bpf maps
   * NOTE: This removes so-reuse-array fd from the bpf lookup table used for
   * forwarding of packets. So ensure that these sockets are no longer needed
   * before calling this method.
   */
  TakeoverMaybe<folly::Unit> cleanupUDPVips() noexcept;

  /**
   * Mark a VIP as wildcard. During routeTrafficToNewProcess(), wildcard VIPs
   * get an additional port=0 entry in takeover_vips so that SK_REUSEPORT
   * can route traffic arriving on arbitrary ports.
   */
  void markWildcardPort(const VipAddress& addr);

  /**
   *  A variant of cleanupUDPVips() that use bpf batch operations if supported
   */
  TakeoverMaybe<folly::Unit> cleanupUDPVipsBatch() noexcept;

  /**
   * Returns takeover_stats obtained from the bpf map for stats in the bpf
   * program attached to each socket groups.
   * NOTE: these stats represent an snapshot of counters
   */
  TakeoverMaybe<takeover_stats> getStats() noexcept {
    return bpfAdapter_.getStats();
  }

  /**
   * Returns stats obtained from the bpf map for stable_rt_stats in the bpf
   * program attached to each socket groups.
   * NOTE: these stats represent an snapshot of counters
   */
  TakeoverMaybe<stable_rt_stats> getStableRoutingStats() noexcept {
    return bpfAdapter_.getStableRoutingStats();
  }

  /**
   * Returns wildcard port=0 fallback stats.
   */
  TakeoverMaybe<wildcard_stats> getWildcardStats() noexcept {
    return bpfAdapter_.getWildcardStats();
  }

  /**
   *  Get the priorities attached to the given vips.
   */
  folly::F14FastMap<VipAddress, TakeoverMaybe<uint32_t>, VipAddressHasher>
  getVipPriorities(const std::vector<VipAddress>& vipAddresses) noexcept;

  /**
   * Sets the priorities of the given vips.
   */
  TakeoverMaybe<folly::Unit> setVipPriorities(
      const std::vector<VipAddress>& vipAddresses,
      uint32_t priority) noexcept;

  // Disallow copy
  SoReuseArrayHandler(const SoReuseArrayHandler&) = delete;
  SoReuseArrayHandler operator=(const SoReuseArrayHandler&) = delete;

 private:
  // start routing traffic for the given vip to new 'acceptingProcessId'
  TakeoverMaybe<folly::Unit> routeTrafficToNewProcess(
      const VipAddress& address,
      uint8_t acceptingProcessId,
      uint8_t takenOverProcessId);

  // start routing traffic for given vips to
  TakeoverMaybe<folly::Unit> routeTrafficToNewProcess(
      const std::vector<vip_process_info>& vips);

  /**
   * Store taken-over sockets so that we can 'undo' the takeover if the
   * new process fails (for e.g. crashes on startup)
   */
  TakeoverMaybe<folly::Unit> persistTakenoverTcpSocks(
      struct takeover_vip_key vipKey,
      int numSockets,
      uint8_t takenOverProcessId);

  TakeoverMaybe<folly::Unit> persistTakenoverTcpSocks(
      const std::vector<std::pair<vip_socket_info, uint8_t>>& tcpVips);
  /**
   * Helper method to configure udp specific setups before starting to
   * accept traffic on the new process.
   */
  TakeoverMaybe<folly::Unit> startAcceptingOnUdpVip(
      const VipAddress& vipAddress,
      uint8_t acceptingProcessId);
  /**
   * A variant of startAcceptingOnUdpVip that uses bpf batch ops
   */
  TakeoverMaybe<folly::Unit> startAcceptingOnUdpVips(
      std::vector<vip_process_info>& acceptingProcessIdForVip);

  /**
   * Update the process-id for the given udp vip where new packets will be
   * routed to.
   */
  TakeoverMaybe<folly::Unit> updateAcceptingProcessForUdpVip(
      const struct saddr& udpVipKey,
      uint8_t acceptingProcessId);
  /**
   * A variant of updateAcceptingProcessForUdpVip that uses bpf batch ops
   */
  TakeoverMaybe<folly::Unit> updateAcceptingProcessForUdpVips(
      const std::vector<vip_process_info>& vips);

  /**
   * Helper method to extract vip saddr from VipAddress
   */
  struct saddr extractVipSaddr(const VipAddress& vipAddress);

  /**
   * If vipAddress is a wildcard VIP, insert a port=0 entry in takeover_vips
   * pointing to the same REUSEPORT_SOCKARRAY. Also persists the old entry
   * for rollback. No-op if the VIP is not marked as wildcard.
   */
  TakeoverMaybe<folly::Unit> insertWildcardPort0Entry(
      const VipAddress& vipAddress,
      const struct takeover_vip_key& vipKey,
      int soReuseArrayFd,
      int numSockets,
      uint8_t takenOverProcessId);

  void recordCurrentProcessVip(
      const struct takeover_vip_key& vipKey,
      int numSockets);

  TakeoverMaybe<folly::Unit> clearActiveSocketCounts() noexcept;

  // interface for bpf related operations
  SocketTakeoverBpfAdapter bpfAdapter_;
  // map of vip to active so-reuse-array (bpf map fd)
  std::map<VipAddress, uint32_t> socketMap_;
  // list of takenover vips to so-reuse-array (presumably added by old process)
  std::vector<takeover_vip_key> takenOverSockets_;
  std::map<VipAddress, std::vector<uint64_t>> socketFdMap_;
  std::mutex vipMutex_;
  std::map<uint32_t, std::vector<uint32_t>> numaMapping_;
  // VIPs marked as wildcard. These get port=0 entries in takeover_vips.
  std::set<VipAddress> wildcardPortVips_;
  struct TakeoverVipKeyLess {
    bool operator()(
        const struct takeover_vip_key& lhs,
        const struct takeover_vip_key& rhs) const noexcept {
      if (!std::ranges::equal(lhs.saddr.vip6_addr, rhs.saddr.vip6_addr)) {
        return std::ranges::lexicographical_compare(
            lhs.saddr.vip6_addr, rhs.saddr.vip6_addr);
      }
      if (lhs.saddr.port != rhs.saddr.port) {
        return lhs.saddr.port < rhs.saddr.port;
      }
      if (lhs.protocol != rhs.protocol) {
        return lhs.protocol < rhs.protocol;
      }
      return lhs.process_id < rhs.process_id;
    }
  };
  std::map<struct takeover_vip_key, uint32_t, TakeoverVipKeyLess>
      currentProcessVips_;
};

} // namespace sklb

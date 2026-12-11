/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include <folly/SocketAddress.h>
#include <folly/String.h>
#include <folly/Try.h>
#include <folly/io/async/AsyncSocket.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "katran/lib/BpfAdapter.h"
#include "socket-lb/ErrorTypes.h"
#include "socket-lb/SocketTakeoverTypes.h"

namespace ebpf {
class BPFModule;
}

namespace sklb {

constexpr int kMaxSoReuseArraySize = 256;
constexpr int kMapNoFlags = 0;

/**
 * Class that interfaces with the BPF layer.
 * NOTE: this class is not thread safe.
 */
class SocketTakeoverBpfAdapter {
 public:
  explicit SocketTakeoverBpfAdapter();

  virtual ~SocketTakeoverBpfAdapter();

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
  bool isInitialized() const noexcept;

  /**
   * Insert key for the vip that is taking over
   * The provided vip starts receving packets immediately after this call
   */
  TakeoverMaybe<folly::Unit> insertInVipMap(
      const struct takeover_vip_key& vipKey,
      int soReuseMapFd,
      int numSockets) noexcept;

  /**
   * A variant of insertInVipMap that inserts key for vips that are taking over
   * using batch operations
   */
  TakeoverMaybe<folly::Unit> insertInVipMap(
      const std::vector<vip_socket_info>& vips_info) noexcept;

  /**
   * Limit hash-based routing for a VIP/process to the socket-index prefix
   * [0, activeSocketCount). Explicit worker routing remains bounded by the
   * total socket count in vip_size_map.
   */
  TakeoverMaybe<folly::Unit> setActiveSocketCount(
      const struct takeover_vip_key& vipKey,
      uint32_t activeSocketCount) noexcept;

  /**
   * Remove the active socket override for a VIP/process. Missing active state
   * makes the BPF program fail open to the total socket count.
   */
  TakeoverMaybe<folly::Unit> clearActiveSocketCount(
      const struct takeover_vip_key& vipKey) noexcept;

  /**
   * Inserts 'type' of a udp vip to disambiguate generic UDP vs QUIC vip in
   * bpf side
   */
  TakeoverMaybe<folly::Unit> updateUdpVipInfo(
      const VipAddress& udpAddress,
      const struct saddr& udpVipKey);

  /**
   * Udpates the process-id for new packets for the given vip to be routed to.
   */
  TakeoverMaybe<folly::Unit> updateAcceptingProcessForUdpVip(
      const struct saddr& udpVipKey,
      uint8_t acceptingProcessId);
  /**
   * A variant of updateAcceptingProcessForUdpVip using bpf batch operations
   */
  TakeoverMaybe<folly::Unit> updateAcceptingProcessForUdpVips(
      const std::vector<struct saddr>& udpVipKeys,
      const std::vector<uint8_t>& acceptingProcessIds);

  /**
   * Look up the *existing* accepting process-id the given udp vip.
   */
  TakeoverMaybe<uint8_t> lookupAcceptingProcessForUdpVip(
      const struct saddr& udpVipKey);

  /**
   * helper function to creat BPF map w/ specified size and flag.
   * returns fd of newly created map on success, -1 on failure.
   */
  TakeoverMaybe<int> createSoReuseArray(int flags = kMapNoFlags) noexcept;

  /**
   * Insert given list of listening socket fd into so-reuse array referred by
   * innerMapFd.
   * Supports both TCP and UDP sockets
   */
  TakeoverMaybe<folly::Unit> insertToSoReuseArray(
      int innerMapFd,
      std::vector<uint64_t>& sockets) noexcept;

  /**
   * Get fd of the so-resue-array for the given vip if it exists
   */
  TakeoverMaybe<int> lookupSoReuseArrayFd(
      const struct takeover_vip_key& vipKey) noexcept;

  /**
   * Removes entry for the given vip key from the takeover_vips maps
   */
  TakeoverMaybe<folly::Unit> removeVip(
      const struct takeover_vip_key& vipKey) noexcept;

  /**
   * Removes entries for the given vip keys from the takeover_vips maps
   */
  TakeoverMaybe<folly::Unit> removeVips(
      const std::vector<struct takeover_vip_key>& vipKeys) noexcept;

  /**
   * Returns takeover_stats obtained from the bpf map for stats in the bpf
   * program attached to each socket groups.
   * NOTE: these stats represent an snapshot of counters
   */
  TakeoverMaybe<takeover_stats> getStats() noexcept;

  /**
   * Returns stable routing obtained from the bpf map for stable_rt_stats in the
   * bpf program attached to each socket groups. NOTE: these stats represent an
   * snapshot of counters
   */
  TakeoverMaybe<stable_rt_stats> getStableRoutingStats() noexcept;

  /**
   * Returns wildcard port=0 fallback stats from the wildcard_stats map.
   */
  TakeoverMaybe<wildcard_stats> getWildcardStats() noexcept;

  /**
   * Returns the priorities of the vips passed in.
   */
  folly::F14FastMap<vip_key, TakeoverMaybe<uint32_t>, vip_key_hasher>
  getVipPriorities(const std::vector<vip_key>& vipKeys) noexcept;

  /**
   * Sets the priority of the given vips.
   */
  TakeoverMaybe<folly::Unit> setVipPriorities(
      const std::vector<vip_key>& vipKeys,
      uint32_t priority) noexcept;

  /**
   * Set mapping of numa-node to CPU-Id to be used for routing by the bpf
   * program.
   * NOTE: this must be set before the bpf program is initialized.
   */
  void setNumaMapping(std::map<uint32_t, std::vector<uint32_t>> numaMapping) {
    numaMapping_ = numaMapping;
  }

  /**
   * Attaches the bpf program to given list of sockets
   */
  TakeoverMaybe<folly::Unit> attachBpfProg(
      std::vector<uint64_t>& sockets) noexcept;

  /**
   * Returns true if bpf batch operations are enabled
   */
  bool isBpfBatchingEnabled();

  /**
   * Shared BPF utility functions used by both SocketTakeoverBpfAdapter
   * and SkLookupBpfAdapter.
   */

  /**
   * Pin a BPF map FD to the given bpffs path.
   */
  static TakeoverMaybe<folly::Unit> pinBpfMap(
      int fd,
      const char* path) noexcept;

  /**
   * Get FD of a BPF map pinned at the given path.
   */
  static TakeoverMaybe<int> getPinnedMapFd(
      const std::string& pathToPinFile) noexcept;

  struct PinnedMapPaths {
    std::string canonical;
    std::string legacy;
  };

  static PinnedMapPaths getPinnedMapPaths(
      std::string_view bpfDir,
      std::string_view pinnedFile,
      std::string_view modeSuffix);

  // Disallow copy
  SocketTakeoverBpfAdapter(SocketTakeoverBpfAdapter const&) = delete;
  SocketTakeoverBpfAdapter& operator=(SocketTakeoverBpfAdapter const&) = delete;

 private:
  /**
   * helper method to load bpf program using katran's utility functions
   */
  TakeoverMaybe<folly::Unit> loadUsingKatran(
      const std::string& modeSuffix) noexcept;

  /**
   * unload the soreuse-array bpf program
   */
  TakeoverMaybe<folly::Unit> unload() noexcept;

  TakeoverMaybe<folly::Unit> detachAndUnload() noexcept;

  /**
   * Given a map name, searches for a matching bpf map and returns the first
   * one it finds.
   * There's no expectation of any kind of ordering at which it looks for the
   * map.
   * NOTE: This is not a good fit to employ in a shared environment where
   * there's a possibility of other maps with the same name.
   */
  TakeoverMaybe<int> tryFindMapByName(const std::string& mapName) noexcept;

  /**
   * Remove pin ebpf object from path.
   */
  TakeoverMaybe<folly::Unit> removePinnedBpfMap(const char* path) noexcept;

  /**
   * Helper method to initialize Numa mapping
   */
  TakeoverMaybe<folly::Unit> initCpuPerNumaMapping() noexcept;

  /**
   * Create a map (of type Array) for CPU-ID per NUMA domain
   */
  TakeoverMaybe<int> createCpuIdArray(int flags = kMapNoFlags) noexcept;

  /**
   * Inserts mapping from each numa node to CPUs in that node
   */
  TakeoverMaybe<folly::Unit> insertIntoCpuArray(
      int mapFd,
      const std::vector<uint32_t>& cpuIds) noexcept;

  enum class PinnedMapSource : uint8_t {
    NONE,
    CANONICAL,
    LEGACY,
    LEGACY_UNPINNED,
    MAP_NAME,
  };

  TakeoverMaybe<PinnedMapSource> tryLoadPinnedMap(
      const std::string& path,
      const std::string& fallbackPath,
      const std::string& mapName) noexcept;

  void setPinnedMapPaths(const std::string& modeSuffix);

  /*
   *  Detects if BPF batch operations are supported by underlying kernel
   */
  TakeoverMaybe<folly::Unit> enableBatchOpsIfSupported() noexcept;

  // helpful to keep track of internal state w.r.t. soreuse-array bpf program
  enum class HandlerState : uint8_t {
    INIT = 0,
    LOADED = 1,
    ATTACHED = 2,
    UNKNOWN_ERROR = 255
  };

  static const char* toString(HandlerState reason) {
    switch (reason) {
      case HandlerState::INIT:
        return "INIT";
      case HandlerState::LOADED:
        return "LOADED";
      case HandlerState::ATTACHED:
        return "ATTACHED";
      case HandlerState::UNKNOWN_ERROR:
        return "UNKNOWN_ERROR";
      default:
        throw std::runtime_error("Undefined HandlerState");
    }
  }

  inline bool isErrorState(HandlerState state) const noexcept {
    return state == HandlerState::UNKNOWN_ERROR;
  }

  HandlerState getHandlerState() const noexcept {
    return state_;
  }
  bool already(HandlerState checkState, HandlerState currentState) noexcept;
  void setHandlerState(HandlerState newState) noexcept;

  const std::string bpfProgName_{"takeover_hdlr"};
  int bpfFd_{-1};
  HandlerState state_{HandlerState::INIT};
  std::vector<int> bpfAttachedFds_;
  bool isInitialized_{false};
  int numCpus_{-1};
  /**
   * bpf adapter for used for loading the bpf program
   */
  std::unique_ptr<::katran::BpfAdapter> adapter_;
  std::map<uint32_t, std::vector<uint32_t>> numaMapping_;
  // specifies whether or not to pin the BPF map
  bool pinMaps_;
  // specifies whether to look for the map name a host level
  bool findMapsByName_;

  struct PinnedMap {
    std::string name;
    std::string path;
    std::string fallbackPath;
    PinnedMapSource source{PinnedMapSource::NONE};
  };
  std::vector<PinnedMap> pinnedMaps_;

  std::string bpfDir_;
  bool bpfBatchOpsEnabled_{false};
};

} // namespace sklb

/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SocketTakeoverBpfAdapter.h"
#include "socket-lb/SocketTakeoverTypes.h"
#include "socket-lb/flags.h"
#include "socket-lb/takeover.skel.h"

#include <folly/String.h>
#include <glog/logging.h>
#include <array>
#include <limits>
#include <string>
#include <utility>

namespace {
#ifndef SO_ATTACH_REUSEPORT_EBPF
constexpr int kSOReusePortEbpf = 52;
#else
constexpr int kSOReusePortEbpf = SO_ATTACH_REUSEPORT_EBPF;
#endif

#ifndef ENOTSUPP
#define ENOTSUPP 524
#endif

constexpr int NO_FLAGS = 0;
constexpr int kMaxCpuCount = 1024;

const std::string kTakeoverVipMapName = "takeover_vips";
const std::string kStatsMapName = "takeover_stats";
const std::string kStableRoutingStatsMapName = "to_stats_srt";
const std::string kWildcardStatsMapName = "wildcard_stats";
const std::string kVipSizeMapName = "vip_size_map";
const std::string kVipActiveSizeMapName = "vip_active_cnt";
const std::string kVipPriorityMapName = "vip_priority";
const std::string kUdpVipInfoMapName = "udp_vip_info";
const std::string kAcceptingUdpProcessMapName = "udp_proc_info";

// maps for NUMA aware routing of packets
const std::string kNumaCpuCountMapName = "numa_cpu_count";
const std::string kNumaCpuListMapName = "cpu_list";
const std::string kCpusPerNumaMapName = "cpus_per_numa";

const std::string kTakeoverVipsPinnedFile = "takeover_vips";
const std::string kStatsPinnedFile = "takeover_stats";
const std::string kStableRoutingStatsPinnedFile = "to_stats_srt";
const std::string kUdpProcInfoPinnedFile = "takeover_udp_proc_info";
const std::string kVipSizePinnedFile = "takeover_vip_size_map";
const std::string kVipActiveSizePinnedFile = "takeover_vip_active_size_map";
const std::string kVipPriorityPinnedFile = "vip_priority";

// Shared with SkLookupBpfAdapter — same pinned path so whichever
// program loads first creates the map and the other reuses it.
const std::string kVipLpmMapName = "vip_lpm";
const std::string kVipLpmPinnedFile = "sk_lookup_vip_lpm";

using ErrorCode = sklb::TakeoverError::Code;
} // namespace

namespace sklb {

SocketTakeoverBpfAdapter::SocketTakeoverBpfAdapter()
    : pinMaps_(!FLAGS_sklb_dont_pin_bpf_maps),
      findMapsByName_(FLAGS_sklb_find_bpf_maps_by_name) {}

SocketTakeoverBpfAdapter::~SocketTakeoverBpfAdapter() {
  if (bpfFd_ < 0) {
    return;
  }
  detachAndUnload();
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::initialize(
    bool numaAware,
    const std::string& modeSuffix,
    const std::string& bpfDir) noexcept {
  // extract out the bpf initialization steps into user driven method call
  // (as opposed to from constructor) to avoid these steps where it is
  // unnecessary / unwanted (e.g. unit tests)
  if (isInitialized()) {
    return TAKEOVER_ERROR(
        ErrorCode::INITIALIZATION_ERROR,
        fmt::format("Bpf prog {} has already been loaded", bpfProgName_));
  }
  bpfDir_ = bpfDir;
  adapter_ = std::make_unique<katran::BpfAdapter>(FLAGS_set_rlimit_memlock);
  auto res = loadUsingKatran(modeSuffix);
  if (res.hasError()) {
    return res;
  }
  if (numaAware) {
    res = initCpuPerNumaMapping();
    if (res.hasError()) {
      // bad but it's okay to continue without NUMA. It's only for optimization.
      LOG(ERROR) << "Error while initializing NUMA to CPU mapping, error: "
                 << res.error().msg();
    }
  }
  isInitialized_ = true;
  if (FLAGS_sklb_enable_bpf_batch_ops) {
    auto ret = enableBatchOpsIfSupported();
    if (ret.hasError()) {
      return ret;
    }
  }
  VLOG(1) << "Bpf batch ops are "
          << (bpfBatchOpsEnabled_ ? "enabled" : "disabled");
  return noError();
}

bool SocketTakeoverBpfAdapter::isInitialized() const noexcept {
  return isInitialized_;
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::insertInVipMap(
    const struct takeover_vip_key& vipKey,
    int soReuseMapFd,
    int numSockets) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  auto clearResult = clearActiveSocketCount(vipKey);
  if (clearResult.hasError()) {
    return clearResult;
  }
  // first update in the map that keeps track of num of sockets per vip
  auto vipSizeMapFd = adapter_->getMapFdByName(kVipSizeMapName);
  if (bpf_map_update_elem(vipSizeMapFd, &vipKey, &numSockets, NO_FLAGS)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to add vipKey to the map: ",
        kVipSizeMapName,
        " error:",
        folly::errnoStr(errno));
  }
  VLOG(3) << fmt::format(
      "Updated vip_size_map to: {}, pid: {}",
      numSockets,
      (uint32_t)vipKey.process_id);

  auto vipMapFd = adapter_->getMapFdByName(kTakeoverVipMapName);
  if (bpf_map_update_elem(vipMapFd, &vipKey, &soReuseMapFd, NO_FLAGS)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to add vipKey to the takeover_vips with fd:",
        soReuseMapFd,
        " error:",
        folly::errnoStr(errno));
  }
  VLOG(3) << fmt::format(
      "added soReuseMapFd: {} to takeover_vips", soReuseMapFd);
  return noError();
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::insertInVipMap(
    const std::vector<vip_socket_info>& vips_info) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  if (vips_info.empty()) {
    return noError();
  }
  if (vips_info.size() > std::numeric_limits<__u32>::max()) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT, "Too many VIPs for a BPF batch update");
  }

  __u32 count = static_cast<__u32>(vips_info.size());
  std::vector<uint32_t> soReuseFds;
  std::vector<uint32_t> numSockets;
  std::vector<takeover_vip_key> vipKeys;
  soReuseFds.reserve(vips_info.size());
  numSockets.reserve(vips_info.size());
  vipKeys.reserve(vips_info.size());

  for (const auto& vip_info : vips_info) {
    soReuseFds.push_back(vip_info.soReuseMapFd);
    numSockets.push_back(vip_info.numSockets);
    vipKeys.push_back(vip_info.vip_key);
  }

  // Clear every key before failing so one bad key cannot leave stale
  // overrides on the rest. A cleared key routes over all sockets (fail open).
  TakeoverMaybe<folly::Unit> clearResult = noError();
  for (const auto& vipKey : vipKeys) {
    auto result = clearActiveSocketCount(vipKey);
    if (result.hasError() && !clearResult.hasError()) {
      clearResult = std::move(result);
    }
  }
  if (clearResult.hasError()) {
    return clearResult;
  }

  DECLARE_LIBBPF_OPTS(bpf_map_batch_opts, opts, .elem_flags = 0, .flags = 0, );
  auto vipSizeMapFd = adapter_->getMapFdByName(kVipSizeMapName);
  if (bpf_map_update_batch(
          vipSizeMapFd, vipKeys.data(), numSockets.data(), &count, &opts)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to add vipKeys to the map: ",
        kVipSizeMapName,
        " error:",
        folly::errnoStr(errno));
  }
  if (count != vips_info.size()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to add vipKeys to the map: ",
        kVipSizeMapName,
        " error:",
        fmt::format(
            "could not insert all entries, expected: {}, actual: {}",
            vips_info.size(),
            count));
  }
  VLOG(3) << fmt::format(
      "Inserted in vipSizeMap: {}, count: {}", vipSizeMapFd, count);

  count = static_cast<__u32>(vips_info.size());
  auto vipMapFd = adapter_->getMapFdByName(kTakeoverVipMapName);
  if (bpf_map_update_batch(
          vipMapFd, vipKeys.data(), soReuseFds.data(), &count, &opts)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to add vipKeys to the takeover_vips",
        " error:",
        folly::errnoStr(errno));
  }
  if (count != vips_info.size()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to add vipKeys to the takeover_vips",
        " error:",
        fmt::format(
            "could not insert all entries, expected: {}, actual: {}",
            vips_info.size(),
            count));
  }
  VLOG(3) << fmt::format("Inserted in vipMap: {}, count: {}", vipMapFd, count);
  return noError();
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::setActiveSocketCount(
    const struct takeover_vip_key& vipKey,
    uint32_t activeSocketCount) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  if (activeSocketCount == 0) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT,
        "Active socket count must be greater than zero");
  }
  auto mapFd = adapter_->getMapFdByName(kVipActiveSizeMapName);
  if (bpf_map_update_elem(mapFd, &vipKey, &activeSocketCount, NO_FLAGS)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to update the active socket count, map_fd=",
        mapFd,
        " error:",
        folly::errnoStr(errno));
  }
  return noError();
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::clearActiveSocketCount(
    const struct takeover_vip_key& vipKey) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  auto mapFd = adapter_->getMapFdByName(kVipActiveSizeMapName);
  if (bpf_map_delete_elem(mapFd, &vipKey) && errno != ENOENT) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to clear the active socket count, map_fd=",
        mapFd,
        " error:",
        folly::errnoStr(errno));
  }
  return noError();
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::updateUdpVipInfo(
    const VipAddress& udpAddress,
    const struct saddr& udpVipKey) {
  CHECK(udpAddress.protocol != VipAddress::VipType::TCP);
  auto mapFd = adapter_->getMapFdByName(kUdpVipInfoMapName);
  uint8_t type = static_cast<uint8_t>(udpAddress.protocol);
  if (bpf_map_update_elem(mapFd, &udpVipKey, &type, NO_FLAGS)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to update the udp_vip_info map, map_fd=",
        mapFd,
        " error:",
        folly::errnoStr(errno));
  } else {
    VLOG(3) << fmt::format(
        "Successfully updated udp-vip type for {}", udpAddress.describe());
  }
  return noError();
}

TakeoverMaybe<folly::Unit>
SocketTakeoverBpfAdapter::updateAcceptingProcessForUdpVip(
    const struct saddr& udpVipKey,
    uint8_t acceptingProcessId) {
  auto mapFd = adapter_->getMapFdByName(kAcceptingUdpProcessMapName);
  if (bpf_map_update_elem(mapFd, &udpVipKey, &acceptingProcessId, NO_FLAGS)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to update the udp_proc_info map, map_fd=",
        mapFd,
        " error:",
        folly::errnoStr(errno));
  } else {
    VLOG(2) << fmt::format(
        "Successfully updated accepting pid for udp vip, accepting pid: {}",
        (uint32_t)acceptingProcessId);
  }
  return noError();
}

TakeoverMaybe<folly::Unit>
SocketTakeoverBpfAdapter::updateAcceptingProcessForUdpVips(
    const std::vector<struct saddr>& udpVipKeys,
    const std::vector<uint8_t>& acceptingProcessIds) {
  if (udpVipKeys.size() != acceptingProcessIds.size()) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT,
        "UDP VIP and accepting-process vectors must have the same size");
  }
  if (udpVipKeys.empty()) {
    return noError();
  }
  if (udpVipKeys.size() > std::numeric_limits<__u32>::max()) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT,
        "Too many UDP VIPs for a BPF batch update");
  }

  __u32 count = static_cast<__u32>(udpVipKeys.size());
  DECLARE_LIBBPF_OPTS(bpf_map_batch_opts, opts, .elem_flags = 0, .flags = 0, );
  auto mapFd = adapter_->getMapFdByName(kAcceptingUdpProcessMapName);
  if (bpf_map_update_batch(
          mapFd,
          udpVipKeys.data(),
          acceptingProcessIds.data(),
          &count,
          &opts)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to update the udp_proc_info map, map_fd=",
        mapFd,
        " error:",
        folly::errnoStr(errno));
  }
  if (count != udpVipKeys.size()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to update the udp_proc_info map, map_fd=",
        mapFd,
        " error:",
        fmt::format(
            "could not insert all entries, expected: {}, actual: {}",
            udpVipKeys.size(),
            count));
  }
  VLOG(2) << fmt::format(
      "Successfully updated accepting pid for {} udp vips", udpVipKeys.size());
  return noError();
}

TakeoverMaybe<uint8_t>
SocketTakeoverBpfAdapter::lookupAcceptingProcessForUdpVip(
    const struct saddr& udpVipKey) {
  auto mapFd = adapter_->getMapFdByName(kAcceptingUdpProcessMapName);
  uint8_t processId = 0;
  if (bpf_map_lookup_elem(mapFd, &udpVipKey, &processId)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Failed to lookup existing process-id udp_vip_info map with fd: ",
        mapFd,
        " error:",
        folly::errnoStr(errno));
  }
  VLOG(3) << fmt::format("Found existing processId: {}", processId);
  return processId;
}

TakeoverMaybe<folly::Unit>
SocketTakeoverBpfAdapter::enableBatchOpsIfSupported() noexcept {
  // try a batch lookup operation to see if batch ops are supported
  // specifically try batch lookup on takeover_vips because, only newer kernels
  // support batch ops on BPF_MAP_TYPE_HASH_OF_MAPS
  constexpr __u32 kProbeBatchSize = 2;
  auto vipMapFd = adapter_->getMapFdByName(kTakeoverVipMapName);
  std::array<uint32_t, kProbeBatchSize> soReuseMapIds{};

  takeover_vip_key nextBatchKey = {};
  __u32 count = kProbeBatchSize;
  std::array<takeover_vip_key, kProbeBatchSize> keys{};
  DECLARE_LIBBPF_OPTS(bpf_map_batch_opts, opts, .elem_flags = 0, .flags = 0, );
  if (bpf_map_lookup_batch(
          vipMapFd,
          nullptr,
          &nextBatchKey,
          keys.data(),
          soReuseMapIds.data(),
          &count,
          &opts)) {
    if (errno == ENOTSUPP) {
      bpfBatchOpsEnabled_ = false;
      return noError();
    }
    // ENOENT is returned if batch ops is supported but key not found
    // (takeover_vips map could be empty)
    if (errno != ENOENT) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_UPDATE_ERROR,
          "Failed to lookup vip-key in the takeover_vips with fd: ",
          vipMapFd,
          " error:",
          folly::errnoStr(errno));
    }
  }
  bpfBatchOpsEnabled_ = true;
  return noError();
}

TakeoverMaybe<int> SocketTakeoverBpfAdapter::createSoReuseArray(
    int flags) noexcept {
  LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = (__u32)flags);
  int tokenFd = -1;
  SCOPE_EXIT {
    if (tokenFd >= 0) {
      close(tokenFd);
    }
  };
  const auto* tokenPath = std::getenv("LIBBPF_BPF_TOKEN_PATH");
  if (tokenPath) {
    LOG(INFO) << "BPF_TOKEN_PATH: " << tokenPath;
    const int bpffsFd = open(tokenPath, O_DIRECTORY | O_RDWR | O_CLOEXEC);
    LOG(INFO) << "bpffs_fd: " << bpffsFd;
    if (bpffsFd < 0) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_CREATE_ERROR,
          "failed to open BPF_TOKEN_PATH: ",
          tokenPath,
          " error:",
          folly::errnoStr(errno));
    }
    tokenFd = bpf_token_create(bpffsFd, nullptr);
    const int tokenErrno = errno;
    close(bpffsFd);
    LOG(INFO) << "token_fd: " << tokenFd;
    if (tokenFd < 0) {
      errno = tokenErrno;
      return TAKEOVER_ERROR(
          ErrorCode::BPF_CREATE_ERROR,
          "failed to create BPF token from ",
          tokenPath,
          ": ",
          folly::errnoStr(errno));
    }
    opts.token_fd = tokenFd;
    opts.map_flags |= BPF_F_TOKEN_FD;
  }
  int fd = bpf_map_create(
      BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
      nullptr /* name */,
      sizeof(__u32),
      sizeof(__u64),
      // Map-in-map prototypes must use the same maximum entry count as the
      // inner maps referenced by the BPF program.
      kMaxSoReuseArraySize,
      &opts);
  if (fd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_CREATE_ERROR,
        "failed to create BPF_MAP_TYPE_REUSEPORT_SOCKARRAY",
        " error:",
        folly::errnoStr(errno));
  }
  return fd;
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::insertToSoReuseArray(
    int innerMapFd,
    std::vector<uint64_t>& sockets) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  // NOTE: the order of insertion can matter (for e.g. QUIC)
  // where the index on the inner map can correspond to the 'worker-id'
  for (auto i = 0; i < sockets.size(); i++) {
    if (bpf_map_update_elem(innerMapFd, &i, &(sockets[i]), NO_FLAGS)) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_UPDATE_ERROR,
          "Failed to add socket-fd to inner map with fd: ",
          innerMapFd,
          " error:",
          folly::errnoStr(errno));
    }
    VLOG(3) << fmt::format(
        "successfully added socket-fd: {} to inner map with fd: {}",
        sockets[i],
        innerMapFd);
  }
  return noError();
}

TakeoverMaybe<int> SocketTakeoverBpfAdapter::lookupSoReuseArrayFd(
    const struct takeover_vip_key& vipKey) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  auto vipMapFd = adapter_->getMapFdByName(kTakeoverVipMapName);
  uint32_t soReuseMapId = 0;
  if (bpf_map_lookup_elem(vipMapFd, &vipKey, &soReuseMapId)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Failed to lookup inner map fd in the takeover_vips with fd: ",
        vipMapFd,
        " error:",
        folly::errnoStr(errno));
  }
  VLOG(3) << fmt::format("Found existing soReuseMapId: {}", soReuseMapId);
  int fd = bpf_map_get_fd_by_id(soReuseMapId);
  if (fd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Failed to lookup map fd of inner-map in the takeover_vips with id: ",
        soReuseMapId,
        " error:",
        folly::errnoStr(errno));
  }
  return fd;
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::removeVip(
    const struct takeover_vip_key& vipKey) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  auto vipMapFd = adapter_->getMapFdByName(kTakeoverVipMapName);
  if (bpf_map_delete_elem(vipMapFd, &vipKey)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to delete vip-key in the takeover_vips with fd: ",
        vipMapFd,
        " error:",
        folly::errnoStr(errno));
  }
  return clearActiveSocketCount(vipKey);
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::removeVips(
    const std::vector<struct takeover_vip_key>& vipKeys) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  if (vipKeys.empty()) {
    return noError();
  }
  if (vipKeys.size() > std::numeric_limits<__u32>::max()) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT, "Too many VIPs for a BPF batch deletion");
  }
  __u32 count = static_cast<__u32>(vipKeys.size());
  DECLARE_LIBBPF_OPTS(bpf_map_batch_opts, opts, .elem_flags = 0, .flags = 0, );
  auto vipMapFd = adapter_->getMapFdByName(kTakeoverVipMapName);
  if (bpf_map_delete_batch(vipMapFd, vipKeys.data(), &count, &opts)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to delete vip-key in the takeover_vips with fd: ",
        vipMapFd,
        " error:",
        folly::errnoStr(errno));
  }
  // The VIPs are already gone from takeover_vips: clear every override and
  // report the first failure rather than stopping at it.
  TakeoverMaybe<folly::Unit> clearResult = noError();
  for (const auto& vipKey : vipKeys) {
    auto result = clearActiveSocketCount(vipKey);
    if (result.hasError() && !clearResult.hasError()) {
      clearResult = std::move(result);
    }
  }
  return clearResult;
}

TakeoverMaybe<SocketTakeoverBpfAdapter::PinnedMapSource>
SocketTakeoverBpfAdapter::tryLoadPinnedMap(
    const std::string& path,
    const std::string& fallbackPath,
    const std::string& mapName) noexcept {
  if (pinMaps_) {
    auto mapFd = getPinnedMapFd(path);
    if (!mapFd.hasError()) {
      LOG(INFO) << fmt::format(
          "SkLB using shared pinned map for {} with fd={}", mapName, *mapFd);
      adapter_->updateSharedMap(mapName, *mapFd);
      return PinnedMapSource::CANONICAL;
    }
    if (!fallbackPath.empty()) {
      mapFd = getPinnedMapFd(fallbackPath);
      if (!mapFd.hasError()) {
        auto pinResult = pinBpfMap(*mapFd, path.c_str());
        if (pinResult.hasError()) {
          LOG(ERROR) << "Failed to add canonical pin " << path
                     << " for legacy map " << fallbackPath << ": "
                     << pinResult.error().msg();
        } else {
          LOG(INFO) << fmt::format(
              "SkLB migrated legacy pinned map for {} from {} to {} with fd={}",
              mapName,
              fallbackPath,
              path,
              *mapFd);
        }
        adapter_->updateSharedMap(mapName, *mapFd);
        return pinResult.hasError() ? PinnedMapSource::LEGACY_UNPINNED
                                    : PinnedMapSource::LEGACY;
      }
    }
    LOG(WARNING) << "Failed to load pinned map: " << path
                 << ", error:" << mapFd.error().what();
  }
  // Host-wide name lookup is unsafe in shared environments and must be
  // explicitly enabled.
  if (findMapsByName_) {
    auto mapFd = tryFindMapByName(mapName);
    if (!mapFd.hasError()) {
      LOG(INFO) << fmt::format(
          "SkLB using shared map by name for {}, fd={}", mapName, *mapFd);
      adapter_->updateSharedMap(mapName, *mapFd);
      return PinnedMapSource::MAP_NAME;
    } else {
      LOG(ERROR) << "Failed to load map by name " << mapName
                 << ", error:" << mapFd.error().what();
    }
  }
  return PinnedMapSource::NONE;
}

TakeoverMaybe<int> SocketTakeoverBpfAdapter::tryFindMapByName(
    const std::string& mapName) noexcept {
  struct bpf_map_info mapInfo = {};
  uint32_t len = sizeof(mapInfo);
  uint32_t mapId = 0;
  while (bpf_map_get_next_id(mapId, &mapId) == 0) {
    int mapFd = bpf_map_get_fd_by_id(mapId);
    if (mapFd < 0) {
      VLOG(2) << "Failed to get map fd by id : " << folly::errnoStr(errno);
      continue;
    }
    if (bpf_obj_get_info_by_fd(mapFd, &mapInfo, &len) != 0) {
      VLOG(2) << "Failed to get map info by fd : " << folly::errnoStr(errno);
      close(mapFd);
      continue;
    }
    if (mapName == std::string(mapInfo.name)) {
      VLOG(2) << "Found bpf-map by name: " << mapName;
      return mapFd;
    }
    close(mapFd);
  }

  return TAKEOVER_ERROR(
      ErrorCode::BPF_OBJ_GET_ERROR, "Failed to find bpf-map: ", mapName);
}

SocketTakeoverBpfAdapter::PinnedMapPaths
SocketTakeoverBpfAdapter::getPinnedMapPaths(
    std::string_view bpfDir,
    std::string_view pinnedFile,
    std::string_view modeSuffix) {
  PinnedMapPaths paths{
      folly::to<std::string>(bpfDir, pinnedFile, modeSuffix), {}};
  // Only the historical default mode used unsuffixed pins. Custom suffixes
  // are distinct namespaces and must not fall back to the default maps.
  if (modeSuffix == kDefaultModeSuffix.toString()) {
    paths.legacy = folly::to<std::string>(bpfDir, pinnedFile);
  }
  return paths;
}

void SocketTakeoverBpfAdapter::setPinnedMapPaths(
    const std::string& modeSuffix) {
  auto addPinnedMap = [&](const std::string& name,
                          const std::string& pinnedFile) {
    auto paths = getPinnedMapPaths(bpfDir_, pinnedFile, modeSuffix);
    pinnedMaps_.push_back(
        PinnedMap{name, std::move(paths.canonical), std::move(paths.legacy)});
  };
  addPinnedMap(kTakeoverVipMapName, kTakeoverVipsPinnedFile);
  addPinnedMap(kAcceptingUdpProcessMapName, kUdpProcInfoPinnedFile);
  addPinnedMap(kVipSizeMapName, kVipSizePinnedFile);
  addPinnedMap(kVipActiveSizeMapName, kVipActiveSizePinnedFile);
  addPinnedMap(kVipPriorityMapName, kVipPriorityPinnedFile);
  addPinnedMap(kStatsMapName, kStatsPinnedFile);
  addPinnedMap(kStableRoutingStatsMapName, kStableRoutingStatsPinnedFile);
  // vip_lpm is shared with SkLookupBpfAdapter (SK_LOOKUP program).
  // Both programs need the same LPM trie so the CIDR fallback in
  // SK_REUSEPORT can look up the same entries that SK_LOOKUP uses.
  addPinnedMap(kVipLpmMapName, kVipLpmPinnedFile);
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::loadUsingKatran(
    const std::string& modeSuffix) noexcept {
  if (already(HandlerState::LOADED, getHandlerState())) {
    LOG(INFO) << fmt::format("Handler {} is already loaded", bpfProgName_);
    return noError();
  }
  // set paths for pinned maps
  setPinnedMapPaths(modeSuffix);

  for (auto& pinnedMap : pinnedMaps_) {
    auto source = tryLoadPinnedMap(
        pinnedMap.path, pinnedMap.fallbackPath, pinnedMap.name);
    if (source.hasError()) {
      return TAKEOVER_ERROR(source.error().code(), source.error().msg());
    }
    pinnedMap.source = *source;
    VLOG(3) << "checking map path " << pinnedMap.path;
  }

  // create a prototype 'inner map' before the 'outer map' gets initialized
  auto innerMapFd = createSoReuseArray();
  if (innerMapFd.hasError()) {
    LOG(ERROR) << "Failed to create inner map during initialization";
    return TAKEOVER_ERROR(
        innerMapFd.error().code(),
        "Failed to create inner map during initialization, error: ",
        innerMapFd.error().msg());
  }
  // close the prototype 'inner map' created once the program is loaded
  SCOPE_EXIT {
    if (innerMapFd.hasValue()) {
      close(innerMapFd.value());
    }
  };
  adapter_->setInnerMapPrototype(kTakeoverVipMapName, innerMapFd.value());

  // likewise for NUMA node to CPU mapping
  auto cpuArrayId = createCpuIdArray();
  if (cpuArrayId.hasError()) {
    LOG(ERROR) << "Failed to create inner map for CPUs during initialization";
    return TAKEOVER_ERROR(
        cpuArrayId.error().code(),
        "Failed to create inner map for CPUs during initialization, error: ",
        cpuArrayId.error().msg());
  }
  SCOPE_EXIT {
    if (cpuArrayId.hasValue()) {
      close(cpuArrayId.value());
    }
  };
  adapter_->setInnerMapPrototype(kCpusPerNumaMapName, cpuArrayId.value());

  // load the bpf program
  size_t progBytesSz;
  const void* progBytes = ::takeover_bpf__elf_bytes(&progBytesSz);
  if (progBytesSz > std::numeric_limits<int>::max()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_CREATE_ERROR, "Takeover BPF object is too large");
  }
  int err = adapter_->loadBpfProg(
      (const char*)progBytes,
      static_cast<int>(progBytesSz),
      BPF_PROG_TYPE_SK_REUSEPORT);

  if (err) {
    LOG(ERROR) << "Error while loading the takeover bpf program";
    return TAKEOVER_ERROR(
        ErrorCode::BPF_CREATE_ERROR,
        "Error while loading the takeover bpf program",
        " error:",
        folly::errnoStr(errno));
  }
  bpfFd_ = adapter_->getProgFdByName("sklb_process_pkt");
  if (bpfFd_ < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Can't find takeover bpf program in loaded program",
        " error:",
        folly::errnoStr(errno));
  }
  // sanity check here so that it's not necessary to check if these maps exist
  // on subsequent calls.
  auto maps = {
      kStatsMapName,
      kStableRoutingStatsMapName,
      kTakeoverVipMapName,
      kVipSizeMapName,
      kVipActiveSizeMapName,
      kAcceptingUdpProcessMapName,
      kUdpVipInfoMapName,
      kNumaCpuCountMapName,
      kNumaCpuListMapName,
      kCpusPerNumaMapName};
  for (auto& map : maps) {
    auto map_fd = adapter_->getMapFdByName(map);
    if (map_fd < 0) {
      LOG(ERROR) << "Can't find map with name: " << map;
      return TAKEOVER_ERROR(
          ErrorCode::BPF_OBJ_GET_ERROR, "Can't find map with name:", map);
    }
  }
  if (pinMaps_) {
    for (auto& pinnedMap : pinnedMaps_) {
      const bool retryLegacyPin =
          pinnedMap.source == PinnedMapSource::LEGACY_UNPINNED;
      if (pinnedMap.source == PinnedMapSource::NONE ||
          pinnedMap.source == PinnedMapSource::MAP_NAME || retryLegacyPin) {
        // The section of code that immediately follows is for debugging
        // purposes, in order to get a better understanding of whether there is
        // potentially a race condition in which a different process pinned the
        // map.
        auto pinnedMapFd = getPinnedMapFd(pinnedMap.path);
        if (!pinnedMapFd.hasError()) {
          struct bpf_map_info mapInfo = {};
          uint32_t mapLen = sizeof(mapInfo);
          if (bpf_obj_get_info_by_fd(*pinnedMapFd, &mapInfo, &mapLen) == 0) {
            LOG(ERROR) << "Map has been pinned by other process, map id: "
                       << mapInfo.id << ", map name: " << mapInfo.name;
          }
          // Don't need to keep referring to this map, so close the fd.
          close(*pinnedMapFd);
        }

        auto res = pinBpfMap(
            adapter_->getMapFdByName(pinnedMap.name), pinnedMap.path.c_str());
        if (res.hasError()) {
          if (retryLegacyPin) {
            LOG(ERROR) << "Failed to retry canonical pin " << pinnedMap.path
                       << " for legacy map " << pinnedMap.fallbackPath << ": "
                       << res.error().msg();
            continue;
          }
          return res;
        }
      }
    }
  }
  setHandlerState(HandlerState::LOADED);
  return noError();
}

bool SocketTakeoverBpfAdapter::isBpfBatchingEnabled() {
  return bpfBatchOpsEnabled_;
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::attachBpfProg(
    std::vector<uint64_t>& sockets) noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  if (sockets.size() == 0) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT,
        "Empty socket list provided to attach soreuse-array bpf program,");
  }
  // attaching one per socket group is sufficient
  const auto socketFdValue = sockets.front();
  if (socketFdValue > std::numeric_limits<int>::max()) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT, "Socket descriptor does not fit in int");
  }
  const int socketFd = static_cast<int>(socketFdValue);
  if (setsockopt(
          socketFd, SOL_SOCKET, kSOReusePortEbpf, &bpfFd_, sizeof(bpfFd_))) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_ATTACH_ERROR,
        "Failed attaching bpf program,",
        " error:",
        folly::errnoStr(errno));
  } else {
    VLOG(3) << fmt::format("attached bpf program to fd: {}", socketFd);
  }
  bpfAttachedFds_.push_back(socketFd);
  return noError();
}

TakeoverMaybe<folly::Unit>
SocketTakeoverBpfAdapter::detachAndUnload() noexcept {
  // NOTE: we explicitly do not detach the bpf program that are attached to
  // socket-fds. This is because this will detach so for *all* sockets in the
  // VIP:PORT class (including those in different process).
  // Also, This is not necessary since kernel will auto remove the bpf program
  // once the last socket fd is cleaned up (i.e. no leak).
  return unload();
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::unload() noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    LOG(INFO) << fmt::format("Bpf prog {} has not been loaded", bpfProgName_);
    return noError();
  }
  if (bpfFd_ > 0) {
    close(bpfFd_);
    bpfFd_ = -1;
  }
  setHandlerState(HandlerState::INIT);
  return noError();
}

TakeoverMaybe<int> SocketTakeoverBpfAdapter::getPinnedMapFd(
    const std::string& pathToPinFile) noexcept {
  if (pathToPinFile.empty()) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT, "Provided path to the pin file is empty");
  }
  auto fd = bpf_obj_get(pathToPinFile.c_str());
  if (int(fd) < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Unable to access the provided pin file at ",
        pathToPinFile,
        " error:",
        folly::errnoStr(errno));
  }
  return fd;
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::pinBpfMap(
    const int fd,
    const char* path) noexcept {
  const int ret = bpf_obj_pin(fd, path);
  if (ret) {
    // Verify that /sys/fs/bpf is mounted.
    // If it is not mounted run sudo  mount -t bpf bpffs /sys/fs/bpf
    auto errMsg = fmt::format(
        "bpf pin table: failed to pin fd {} to {}, ret = {}, {}",
        fd,
        path,
        ret,
        folly::errnoStr(errno));
    LOG(ERROR) << "You may need to mount bpf file system "
                  "(sudo mount -t bpf bpffs /sys/fs/bpf)";
    return TAKEOVER_ERROR(ErrorCode::BPF_UPDATE_ERROR, errMsg);
  }
  LOG(INFO) << fmt::format(
      "bpf pin table: successfully pinned fd {} to {}", fd, path);
  return noError();
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::removePinnedBpfMap(
    const char* path) noexcept {
  const int ret = std::remove(path);
  if (ret) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "bpf pin table: error removing pinned file at: ",
        path,
        folly::errnoStr(errno));
  }
  LOG(INFO) << fmt::format("bpf pin table: removed pinned file at {}", path);
  return noError();
}

/*
 * Partial ordering. Returns true if currentState is a superset of required.
 */
bool SocketTakeoverBpfAdapter::already(
    HandlerState checkState,
    HandlerState currentState) noexcept {
  if (currentState == HandlerState::UNKNOWN_ERROR) {
    // we dont know much about unknown errors
    LOG(ERROR) << "currentState=UNKNOWN_ERROR";
    return false;
  } else if (checkState == currentState) {
    // every known state is already itself.
    return true;
  } else if (!isErrorState(checkState) && !isErrorState(currentState)) {
    // non-error states are sequentially ordered,
    // therefore we can just compare
    return currentState > checkState;
  } else {
    return false;
  }
}

void SocketTakeoverBpfAdapter::setHandlerState(HandlerState newState) noexcept {
  VLOG(4) << fmt::format("setHandlerState: state={}", toString(newState));
  // TODO add validation for state transition if we add more states.
  state_ = newState;
}

TakeoverMaybe<int> SocketTakeoverBpfAdapter::createCpuIdArray(
    int flags) noexcept {
  LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = (__u32)flags);
  int fd = bpf_map_create(
      BPF_MAP_TYPE_ARRAY,
      nullptr /* name */,
      sizeof(__u32),
      sizeof(__u32),
      kMaxCpuCount,
      &opts);
  if (fd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_CREATE_ERROR,
        "failed to create BPF_MAP_TYPE_ARRAY",
        " for CpuIds, error:",
        folly::errnoStr(errno));
  }
  return fd;
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::insertIntoCpuArray(
    int innerMapFd,
    const std::vector<uint32_t>& cpuIds) noexcept {
  for (auto i = 0; i < cpuIds.size(); i++) {
    if (bpf_map_update_elem(innerMapFd, &i, &(cpuIds[i]), NO_FLAGS)) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_UPDATE_ERROR,
          "Failed to add cpu-id to inner map with fd: ",
          innerMapFd,
          " error:",
          folly::errnoStr(errno));
    }
    VLOG(3) << fmt::format(
        "successfully added cpu-id: {} to inner map with fd: {}",
        cpuIds[i],
        innerMapFd);
  }
  return noError();
}

TakeoverMaybe<folly::Unit>
SocketTakeoverBpfAdapter::initCpuPerNumaMapping() noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }
  if (numaMapping_.size() == 0) {
    LOG(ERROR) << "No numa mapping available. Returning";
    return noError();
  }

  // The caller supplies the CPU-to-NUMA mapping. Validate it before writing
  // it to the BPF maps.
  for (auto& cpusPerNuma : numaMapping_) {
    auto numanode = cpusPerNuma.first;
    auto& cpus = cpusPerNuma.second;
    if (cpus.size() > kMaxCpuCount) {
      return TAKEOVER_ERROR(
          ErrorCode::INVALID_ARGUMENT,
          "NUMA node has more CPUs than the BPF map supports");
    }
    uint32_t cpu_count = static_cast<uint32_t>(cpus.size());
    // update the count
    auto cpuCountMapFd = adapter_->getMapFdByName(kNumaCpuCountMapName);
    if (bpf_map_update_elem(cpuCountMapFd, &numanode, &cpu_count, NO_FLAGS)) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_UPDATE_ERROR,
          "Failed to update the numa_cpu_count map, map_fd=",
          cpuCountMapFd,
          " error:",
          folly::errnoStr(errno));
    }
    VLOG(3) << fmt::format(
        "[takeover] Inserted {} num of cpus in numa {}", cpu_count, numanode);
    // this is a lot of boiler plate code, to just create a map of numa to cpu
    // the outer map for local_addr -> map of tcp_configs
    auto numaMapFd = adapter_->getMapFdByName(kCpusPerNumaMapName);

    int innerMapId = -1;
    if (bpf_map_lookup_elem(numaMapFd, &numanode, &innerMapId)) {
      VLOG(3) << folly::to<std::string>(
          "No existing entry for numa-node=",
          numanode,
          " in numa_cpu_map with fd=",
          numaMapFd);
      auto innerFd = createCpuIdArray();
      if (innerFd.hasError()) {
        return TAKEOVER_ERROR(
            innerFd.error().code(),
            "Failed to create inner map for CPUs during initialization, error: ",
            innerFd.error().msg());
      }
      // after creating map_fd, the ref count is 1, and incremented after each
      // 'update' with 'map_fd' as value in outer bpf map-in-map. so close it
      SCOPE_EXIT {
        close(*innerFd);
      };

      // insert cpuArrayFd in the outermap with key = numanode
      if (bpf_map_update_elem(numaMapFd, &numanode, &(*innerFd), NO_FLAGS)) {
        return TAKEOVER_ERROR(
            ErrorCode::BPF_UPDATE_ERROR,
            "Failed to add inner cpu array to the numa_cpu_map with fd:",
            *innerFd,
            " error:",
            folly::errnoStr(errno));
      }
      VLOG(3) << fmt::format("added cpu-array: {} to numa_cpu_map", *innerFd);
      // finally insert cpu-id in the array
      auto res = insertIntoCpuArray(*innerFd, cpusPerNuma.second);
      if (res.hasError()) {
        return res;
      }
    } else {
      // This should rarely be called
      auto innerMapFd = bpf_map_get_fd_by_id(innerMapId);
      // after looking up fd of the inner map, its ref count is incremented
      // by 1 so the userspace needs to close it
      SCOPE_EXIT {
        close(innerMapFd);
      };
      // insert cpus in this inner map (array for cpu id)
      auto res = insertIntoCpuArray(innerMapFd, cpusPerNuma.second);
      if (res.hasError()) {
        return res;
      }
    }
  }
  return noError();
}

TakeoverMaybe<takeover_stats> SocketTakeoverBpfAdapter::getStats() noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }

  if (numCpus_ <= 0) {
    numCpus_ = adapter_->getPossibleCpus();
    if (numCpus_ <= 0) {
      LOG(ERROR) << "Can not figure out number of online cpus";
      return TAKEOVER_ERROR(
          ErrorCode::UNKNOWN_ERROR,
          fmt::format("Can not figure out number of online cpu"));
    }
  }
  struct takeover_stats stats = {};
  uint32_t key = 0;
  std::vector<takeover_stats> percpuStats(numCpus_);
  if (bpf_map_lookup_elem(
          adapter_->getMapFdByName(kStatsMapName), &key, percpuStats.data())) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Failed to lookup stats fd in the stats_map: ",
        " error:",
        folly::errnoStr(errno));
  }

  for (const auto& stat : percpuStats) {
    stats.packets_dropped += stat.packets_dropped;
    stats.unknown_dest += stat.unknown_dest;
    stats.packets_processed += stat.packets_processed;
    stats.packets_skipped += stat.packets_skipped;
    stats.udp_unknown_vip += stat.udp_unknown_vip;
    stats.unknown_protocol += stat.unknown_protocol;
    stats.error_counts += stat.error_counts;
    stats.numa_fallback += stat.numa_fallback;
    stats.fallback_route_attempt += stat.fallback_route_attempt;
    stats.fallback_route_success += stat.fallback_route_success;
  }
  return stats;
}

TakeoverMaybe<stable_rt_stats>
SocketTakeoverBpfAdapter::getStableRoutingStats() noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }

  if (numCpus_ <= 0) {
    numCpus_ = adapter_->getPossibleCpus();
    if (numCpus_ <= 0) {
      LOG(ERROR) << "Can not figure out number of online cpus";
      return TAKEOVER_ERROR(
          ErrorCode::UNKNOWN_ERROR,
          fmt::format("Can not figure out number of online cpu"));
    }
  }
  struct stable_rt_stats stats = {};
  uint32_t key = 0;
  std::vector<stable_rt_stats> percpuStats(numCpus_);

  if (bpf_map_lookup_elem(
          adapter_->getMapFdByName(kStableRoutingStatsMapName),
          &key,
          percpuStats.data())) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Failed to lookup stats fd in the stats_map: ",
        " error:",
        folly::errnoStr(errno));
  }
  for (const auto& stat : percpuStats) {
    stats.packets_processed += stat.packets_processed;
    stats.kernel_fallback += stat.kernel_fallback;
    stats.err_packet_type += stat.err_packet_type;
    stats.fallback_generic_udp += stat.fallback_generic_udp;
  }
  return stats;
}

TakeoverMaybe<wildcard_stats>
SocketTakeoverBpfAdapter::getWildcardStats() noexcept {
  if (!already(HandlerState::LOADED, getHandlerState())) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED,
        fmt::format("Bpf prog {} has not been loaded", bpfProgName_));
  }

  if (numCpus_ <= 0) {
    numCpus_ = adapter_->getPossibleCpus();
    if (numCpus_ <= 0) {
      return TAKEOVER_ERROR(
          ErrorCode::UNKNOWN_ERROR, "Can not figure out number of online cpus");
    }
  }
  struct wildcard_stats stats = {};
  uint32_t key = 0;
  std::vector<wildcard_stats> percpuStats(numCpus_);
  if (bpf_map_lookup_elem(
          adapter_->getMapFdByName(kWildcardStatsMapName),
          &key,
          percpuStats.data())) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Failed to lookup wildcard_stats, error: ",
        folly::errnoStr(errno));
  }
  for (const auto& stat : percpuStats) {
    stats.wildcard_port_fallback += stat.wildcard_port_fallback;
    stats.cidr_reuseport_fallback += stat.cidr_reuseport_fallback;
  }
  return stats;
}

folly::F14FastMap<vip_key, TakeoverMaybe<uint32_t>, vip_key_hasher>
SocketTakeoverBpfAdapter::getVipPriorities(
    const std::vector<vip_key>& vipKeys) noexcept {
  folly::F14FastMap<vip_key, TakeoverMaybe<uint32_t>, vip_key_hasher> result;
  int vipPriorityMapFd = adapter_->getMapFdByName(kVipPriorityMapName);
  if (bpfBatchOpsEnabled_) {
    constexpr uint32_t kBatchSize = 100;
    vip_key batchCursor = {};
    std::array<vip_key, kBatchSize> vipKeysArray{};
    std::array<uint32_t, kBatchSize> prioritiesArray{};
    DECLARE_LIBBPF_OPTS(
        bpf_map_batch_opts, opts, .elem_flags = 0, .flags = 0, );
    bool firstBatch = true;

    while (true) {
      uint32_t count = kBatchSize;
      const int err = bpf_map_lookup_batch(
          vipPriorityMapFd,
          firstBatch ? nullptr : &batchCursor,
          &batchCursor,
          vipKeysArray.data(),
          prioritiesArray.data(),
          &count,
          &opts);
      const int lookupErrno = err == 0 ? 0 : errno;

      if (err != 0 && lookupErrno != ENOENT) {
        const auto errorMessage = folly::errnoStr(lookupErrno);
        for (const auto& vipKey : vipKeys) {
          if (result.find(vipKey) == result.end()) {
            result.emplace(
                vipKey,
                TakeoverMaybe<uint32_t>(TAKEOVER_ERROR(
                    ErrorCode::BPF_OBJ_GET_ERROR,
                    "Failed to batch lookup priorities in the map: ",
                    kVipPriorityMapName,
                    " error:",
                    errorMessage)));
          }
        }
        break;
      }

      for (uint32_t i = 0; i < count; i++) {
        auto it = std::find(vipKeys.begin(), vipKeys.end(), vipKeysArray[i]);
        if (it != vipKeys.end()) {
          result.emplace(*it, prioritiesArray[i]);
        }
      }

      if (lookupErrno == ENOENT) {
        // We finished reading the map
        break;
      }
      firstBatch = false;
    }
  } else {
    for (const auto& vipKey : vipKeys) {
      uint32_t priority = 0;
      if (bpf_map_lookup_elem(vipPriorityMapFd, &vipKey, &priority)) {
        if (errno != ENOENT) {
          TakeoverMaybe<uint32_t> takeoverError =
              TakeoverMaybe<uint32_t>(TAKEOVER_ERROR(
                  ErrorCode::BPF_OBJ_GET_ERROR,
                  "Failed to lookup priority in the map: ",
                  kVipPriorityMapName,
                  " error:",
                  folly::errnoStr(errno)));
          result.emplace(vipKey, std::move(takeoverError));
        }
      } else {
        result.emplace(vipKey, priority);
      }
    }
  }

  return result;
}

TakeoverMaybe<folly::Unit> SocketTakeoverBpfAdapter::setVipPriorities(
    const std::vector<vip_key>& vipKeys,
    uint32_t priority) noexcept {
  if (vipKeys.empty()) {
    return noError();
  }
  if (vipKeys.size() > std::numeric_limits<uint32_t>::max()) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT,
        "Too many VIPs for a BPF batch priority update");
  }
  auto vipPriorityMapFd = adapter_->getMapFdByName(kVipPriorityMapName);
  uint32_t numSuccessfulInsertions = 0;
  if (bpfBatchOpsEnabled_) {
    uint32_t count = static_cast<uint32_t>(vipKeys.size());
    std::vector<uint32_t> priorities(vipKeys.size(), priority);

    DECLARE_LIBBPF_OPTS(
        bpf_map_batch_opts, opts, .elem_flags = 0, .flags = 0, );

    if (bpf_map_update_batch(
            vipPriorityMapFd,
            vipKeys.data(),
            priorities.data(),
            &count,
            &opts)) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_UPDATE_ERROR,
          "Failed to set vip priorities. error:",
          folly::errnoStr(errno));
    }
    numSuccessfulInsertions = count;
  } else {
    for (const auto& vipKey : vipKeys) {
      if (bpf_map_update_elem(vipPriorityMapFd, &vipKey, &priority, NO_FLAGS) ==
          0) {
        numSuccessfulInsertions++;
      }
    }
  }

  if (numSuccessfulInsertions != vipKeys.size()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to set vip priorities. error:",
        fmt::format(
            "could not set all vip priorities, expected: {}, actual: {}",
            vipKeys.size(),
            numSuccessfulInsertions));
  } else {
    return folly::Unit();
  }
}

} // namespace sklb

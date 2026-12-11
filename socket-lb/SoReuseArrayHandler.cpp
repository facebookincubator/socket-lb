/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SoReuseArrayHandler.h"
#include "socket-lb/SocketTakeoverTypes.h"

#include <glog/logging.h>

namespace sklb {
namespace {
constexpr uint8_t kAcceptingProcess = 0;
constexpr uint8_t kTakenoverProcess = 1;
using ErrorCode = sklb::TakeoverError::Code;
} // namespace

SoReuseArrayHandler::SoReuseArrayHandler() {}

SoReuseArrayHandler::~SoReuseArrayHandler() {
  // close all the open fds of so-reuse array
  for (auto entry : socketMap_) {
    close(entry.second);
  }
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::initialize(
    bool numaAware,
    const std::string& modeSuffix,
    const std::string& bpfDir) noexcept {
  std::lock_guard<std::mutex> guard(vipMutex_);
  bpfAdapter_.setNumaMapping(numaMapping_);
  return bpfAdapter_.initialize(numaAware, modeSuffix, bpfDir);
}

bool SoReuseArrayHandler::isInitialized() noexcept {
  std::lock_guard<std::mutex> guard(vipMutex_);
  return bpfAdapter_.isInitialized();
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::registerSoReuseArraySocks(
    const VipAddress& address,
    std::vector<uint64_t> sockets) noexcept {
  std::lock_guard<std::mutex> guard(vipMutex_);
  auto it = socketMap_.find(address);
  if (it != socketMap_.end()) {
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT,
        "Duplicate entry for the address:",
        address.describe());
  }
  if (address.protocol != VipAddress::VipType::TCP) {
    VLOG(4) << fmt::format(
        "Updating UDP vip type for address: {}", address.describe());
    struct saddr udpVipKey = extractVipSaddr(address);
    auto res = bpfAdapter_.updateUdpVipInfo(address, udpVipKey);
    if (res.hasError()) {
      return TAKEOVER_ERROR(
          res.error().code(),
          "Failed to update udp vip type for address: ",
          address.describe(),
          "error: ",
          res.error().msg());
    }
  }
  VLOG(3) << fmt::format(
      "Creating new inner map entry for address: {}", address.describe());
  auto innerMapFd = bpfAdapter_.createSoReuseArray();
  if (innerMapFd.hasError()) {
    return TAKEOVER_ERROR(
        innerMapFd.error().code(),
        "Failed to create inner map for src: ",
        address.describe(),
        innerMapFd.error().msg());
  }

  socketMap_.insert(std::make_pair(address, innerMapFd.value()));
  auto res = bpfAdapter_.insertToSoReuseArray(innerMapFd.value(), sockets);
  if (res.hasError()) {
    return TAKEOVER_ERROR(
        res.error().code(),
        "error registering sockets for addr:",
        address.describe(),
        ", error: ",
        res.error().msg());
  }
  socketFdMap_.insert(std::make_pair(address, std::move(sockets)));
  VLOG(3) << fmt::format(
      "created soreuseArray for address: {} with fd: {}",
      address.describe(),
      innerMapFd.value());
  return noError();
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::startAccepting(
    const VipAddress& vipAddress) noexcept {
  std::lock_guard<std::mutex> guard(vipMutex_);
  if (vipAddress.protocol == VipAddress::VipType::TCP ||
      vipAddress.protocol == VipAddress::VipType::UDP_STABLE_ROUTING) {
    return routeTrafficToNewProcess(
        vipAddress, kAcceptingProcess, kTakenoverProcess);
  } else {
    // UDP / QUIC
    struct saddr udpVipKey = extractVipSaddr(vipAddress);
    auto existingId = bpfAdapter_.lookupAcceptingProcessForUdpVip(udpVipKey);
    // if there's an existing entry for udp vip (i.e. not a 'cold start' case),
    // send new packets to 'new' process with id flipped
    uint8_t currProcessId = existingId ? *existingId : 0;
    uint8_t acceptingProcessId = (currProcessId == 0) ? 1 : 0;
    return startAcceptingOnUdpVip(vipAddress, acceptingProcessId);
  }
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::startAccepting(
    std::vector<VipAddress>& vipAddresses) noexcept {
  if (!bpfAdapter_.isBpfBatchingEnabled()) {
    // fallback to non batch updates
    for (auto& vip : vipAddresses) {
      auto res = startAccepting(vip);
      if (res.hasError()) {
        return res;
      }
    }
    return noError();
  }
  std::lock_guard<std::mutex> guard(vipMutex_);
  std::vector<vip_process_info> tcp_vips_info, udp_vips_info;

  for (auto i = 0; i < vipAddresses.size(); i++) {
    auto vipAddress = vipAddresses[i];
    if (vipAddress.protocol == VipAddress::VipType::TCP) {
      tcp_vips_info.push_back(
          vip_process_info{vipAddress, kAcceptingProcess, kTakenoverProcess});
    } else if (vipAddress.protocol == VipAddress::VipType::UDP_STABLE_ROUTING) {
      // Always use process 0 for udp stable routing, since we can continue
      // processing existing call from the new process
      udp_vips_info.push_back(
          vip_process_info{vipAddress, kAcceptingProcess, kTakenoverProcess});
    } else {
      // UDP / QUIC
      struct saddr udpVipKey = extractVipSaddr(vipAddress);
      auto existingId = bpfAdapter_.lookupAcceptingProcessForUdpVip(udpVipKey);
      // if there's an existing entry for udp vip (i.e. not a 'cold start'
      // case), send new packets to 'new' process with id flipped
      uint8_t currProcessId = existingId ? *existingId : 0;
      uint8_t acceptingProcessId = (currProcessId == 0) ? 1 : 0;
      udp_vips_info.push_back(
          vip_process_info{vipAddress, acceptingProcessId, currProcessId});
      VLOG(3) << fmt::format(
          "found accepting process id for vip {}: {}",
          vipAddress.describe(),
          currProcessId);
    }
  }
  if (tcp_vips_info.size() > 0) {
    auto res = routeTrafficToNewProcess(tcp_vips_info);
    if (res.hasError()) {
      LOG(ERROR) << res.error().msg();
      return res;
    }
  }
  if (udp_vips_info.size() > 0) {
    return startAcceptingOnUdpVips(udp_vips_info);
  }
  return noError();
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::startAcceptingOnUdpVip(
    const VipAddress& vipAddress,
    uint8_t acceptingProcessId) {
  CHECK(
      acceptingProcessId == kAcceptingProcess ||
      acceptingProcessId == kTakenoverProcess);
  CHECK(vipAddress.protocol != VipAddress::VipType::TCP);
  uint8_t takenOverProcessId = acceptingProcessId == 0 ? 1 : 0;
  return routeTrafficToNewProcess(
      vipAddress, acceptingProcessId, takenOverProcessId);
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::startAcceptingOnUdpVips(
    std::vector<vip_process_info>& acceptingProcessIdForVip) {
  for (auto i = 0; i < acceptingProcessIdForVip.size(); i++) {
    auto vip_info = &acceptingProcessIdForVip[i];
    CHECK(
        (*vip_info).acceptingProcessId == kAcceptingProcess ||
        (*vip_info).acceptingProcessId == kTakenoverProcess);
    CHECK((*vip_info).address.protocol != VipAddress::VipType::TCP);
    vip_info->takenOverProcessId = vip_info->acceptingProcessId == 0 ? 1 : 0;
  }
  return routeTrafficToNewProcess(acceptingProcessIdForVip);
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::routeTrafficToNewProcess(
    const VipAddress& vipAddress,
    uint8_t acceptingProcessId,
    uint8_t takenOverProcessId) {
  // update in the outer vip-map with the fd of the new so-reuse-array
  auto it = socketMap_.find(vipAddress);
  if (it == socketMap_.end()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "can't find soreuse entry for the given address: ",
        vipAddress.describe());
  }
  auto soReuseArrayFd = it->second;
  // convert addr to key in the outer vips-map
  struct takeover_vip_key vipKey = {};
  vipKey.saddr = extractVipSaddr(vipAddress);
  vipKey.protocol = vipAddress.protocol == VipAddress::VipType::TCP
      ? IPPROTO_TCP
      : IPPROTO_UDP;
  auto fdIter = socketFdMap_.find(vipAddress);
  CHECK(fdIter != socketFdMap_.end());
  const auto numSockets = static_cast<int>(fdIter->second.size());
  vipKey.process_id = acceptingProcessId;
  TakeoverMaybe<folly::Unit> res{folly::unit};
  if (vipAddress.protocol == VipAddress::VipType::TCP) {
    res = persistTakenoverTcpSocks(vipKey, numSockets, takenOverProcessId);
    if (res.hasError()) {
      // This is expected in the cold start case (or when new vip gets added)
      // since there is no existing entry for the vip. So Log and continue
      VLOG(3) << res.error().msg();
    }
  }
  res = bpfAdapter_.insertInVipMap(vipKey, soReuseArrayFd, numSockets);
  if (res.hasError()) {
    return TAKEOVER_ERROR(
        res.error().code(),
        "cannot insert fd of reuse array for the given address:",
        vipAddress.describe(),
        ", error: ",
        res.error().msg());
  }
  recordCurrentProcessVip(vipKey, numSockets);
  // For wildcard VIPs, also register with port=0 so SK_REUSEPORT can
  // route traffic arriving on arbitrary ports to the correct SOCKARRAY.
  res = insertWildcardPort0Entry(
      vipAddress, vipKey, soReuseArrayFd, numSockets, takenOverProcessId);
  if (res.hasError()) {
    return res;
  }
  res = bpfAdapter_.attachBpfProg(fdIter->second);
  if (res.hasError()) {
    return TAKEOVER_ERROR(
        res.error().code(),
        "cannot attach bpf program to addr: ",
        vipAddress.describe(),
        "error: ",
        res.error().msg());
  }
  // for udp sockets, manually redirect 'new' traffic to new process
  if (vipAddress.protocol != VipAddress::VipType::TCP) {
    res = updateAcceptingProcessForUdpVip(vipKey.saddr, acceptingProcessId);
    if (res.hasError()) {
      return res;
    }
    takenOverSockets_.push_back(vipKey);
  }
  VLOG(3) << fmt::format(
      "Successfully attached the bpf program to addr: {} num socks: {}",
      vipAddress.describe(),
      fdIter->second.size());
  return noError();
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::routeTrafficToNewProcess(
    const std::vector<vip_process_info>& vips) {
  std::vector<vip_socket_info> vips_info;
  std::vector<std::vector<uint64_t>> sockets;

  for (auto i = 0; i < vips.size(); i++) {
    auto vipAddress = vips[i].address;
    auto acceptingProcessId = vips[i].acceptingProcessId;
    auto it = socketMap_.find(vipAddress);
    if (it == socketMap_.end()) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_OBJ_GET_ERROR,
          "can't find soreuse entry for the given address: ",
          vipAddress.describe());
    }
    auto soReuseArrayFd = it->second;
    // convert addr to key in the outer vips-map
    struct takeover_vip_key vipKey = {};
    vipKey.saddr = extractVipSaddr(vipAddress);
    vipKey.protocol = vipAddress.protocol == VipAddress::VipType::TCP
        ? IPPROTO_TCP
        : IPPROTO_UDP;
    auto fdIter = socketFdMap_.find(vipAddress);
    CHECK(fdIter != socketFdMap_.end());
    auto numSockets = fdIter->second.size();
    vipKey.process_id = acceptingProcessId;
    sockets.push_back(fdIter->second);
    vips_info.push_back(
        vip_socket_info{
            vipKey,
            static_cast<int>(soReuseArrayFd),
            static_cast<int>(numSockets)});
  }
  auto res = bpfAdapter_.insertInVipMap(vips_info);
  if (res.hasError()) {
    return TAKEOVER_ERROR(
        res.error().code(),
        "cannot insert fd of reuse array, error:",
        res.error().msg());
  }
  for (const auto& vipInfo : vips_info) {
    recordCurrentProcessVip(vipInfo.vip_key, vipInfo.numSockets);
  }
  // Insert wildcard port=0 entries for any wildcard VIPs in the batch.
  for (size_t i = 0; i < vips.size(); i++) {
    auto insertRes = insertWildcardPort0Entry(
        vips[i].address,
        vips_info[i].vip_key,
        vips_info[i].soReuseMapFd,
        vips_info[i].numSockets,
        vips[i].takenOverProcessId);
    if (insertRes.hasError()) {
      return insertRes;
    }
  }
  for (auto i = 0; i < sockets.size(); i++) {
    // attach the bpf prog
    res = bpfAdapter_.attachBpfProg(sockets[i]);
    if (res.hasError()) {
      return TAKEOVER_ERROR(
          res.error().code(),
          "cannot attach bpf program, ",
          "error: ",
          res.error().msg());
    }
  }
  res = updateAcceptingProcessForUdpVips(vips);
  if (res.hasError()) {
    return res;
  }
  for (const auto& vip : vips_info) {
    if (vip.vip_key.protocol != IPPROTO_TCP) {
      takenOverSockets_.push_back(vip.vip_key);
    }
  }
  VLOG(3) << "Successfully attached the bpf program";
  return noError();
}

TakeoverMaybe<uint8_t> SoReuseArrayHandler::lookupAcceptingProcessForUdpVip(
    const VipAddress& address) {
  std::lock_guard<std::mutex> guard(vipMutex_);
  return bpfAdapter_.lookupAcceptingProcessForUdpVip(extractVipSaddr(address));
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::setActiveSocketCount(
    uint32_t activeSocketCount) noexcept {
  std::lock_guard<std::mutex> guard(vipMutex_);
  if (!bpfAdapter_.isInitialized()) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED, "Bpf program is not initialized");
  }
  if (activeSocketCount == 0) {
    auto rollbackResult = clearActiveSocketCounts();
    if (rollbackResult.hasError()) {
      return TAKEOVER_ERROR(
          rollbackResult.error().code(),
          "Active socket count is zero and restoring all sockets also failed: ",
          rollbackResult.error().msg());
    }
    return TAKEOVER_ERROR(
        ErrorCode::INVALID_ARGUMENT,
        "Active socket count must be greater than zero");
  }
  for (const auto& vipInfo : currentProcessVips_) {
    if (activeSocketCount > vipInfo.second) {
      auto rollbackResult = clearActiveSocketCounts();
      if (rollbackResult.hasError()) {
        return TAKEOVER_ERROR(
            rollbackResult.error().code(),
            "Active socket count exceeds a total socket count and restoring "
            "all sockets also failed: ",
            rollbackResult.error().msg());
      }
      return TAKEOVER_ERROR(
          ErrorCode::INVALID_ARGUMENT,
          "Active socket count ",
          activeSocketCount,
          " exceeds total socket count ",
          vipInfo.second);
    }
  }

  for (const auto& [vipKey, totalSocketCount] : currentProcessVips_) {
    TakeoverMaybe<folly::Unit> result{folly::unit};
    if (activeSocketCount == totalSocketCount) {
      result = bpfAdapter_.clearActiveSocketCount(vipKey);
    } else {
      result = bpfAdapter_.setActiveSocketCount(vipKey, activeSocketCount);
    }
    if (result.hasError()) {
      auto rollbackResult = clearActiveSocketCounts();
      if (rollbackResult.hasError()) {
        return TAKEOVER_ERROR(
            result.error().code(),
            "Failed to set active socket count (",
            result.error().msg(),
            ") and restoring all sockets also failed: ",
            rollbackResult.error().msg());
      }
      return TAKEOVER_ERROR(
          result.error().code(),
          "Failed to set active socket count; all overrides were cleared: ",
          result.error().msg());
    }
  }
  return noError();
}

TakeoverMaybe<folly::Unit>
SoReuseArrayHandler::clearActiveSocketCounts() noexcept {
  TakeoverMaybe<folly::Unit> firstError{folly::unit};
  for (const auto& vipInfo : currentProcessVips_) {
    auto result = bpfAdapter_.clearActiveSocketCount(vipInfo.first);
    if (result.hasError()) {
      LOG(ERROR) << "Failed to clear active socket count: "
                 << result.error().msg();
      if (!firstError.hasError()) {
        firstError = folly::makeUnexpected(result.error());
      }
    }
  }
  return firstError;
}

void SoReuseArrayHandler::recordCurrentProcessVip(
    const struct takeover_vip_key& vipKey,
    int numSockets) {
  if (numSockets <= 0) {
    // Nothing to partition. Leave the VIP untracked so setActiveSocketCount()
    // never writes an override for it, rather than aborting the process.
    LOG(ERROR) << "Not tracking VIP with " << numSockets
               << " sockets for active socket-count overrides";
    currentProcessVips_.erase(vipKey);
    return;
  }
  currentProcessVips_.insert_or_assign(
      vipKey, static_cast<uint32_t>(numSockets));
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::persistTakenoverTcpSocks(
    struct takeover_vip_key vipKey,
    int numSockets,
    uint8_t takenOverProcessId) {
  CHECK_EQ(vipKey.protocol, IPPROTO_TCP);
  // this copies existing entry for vip to another with flag 'takeoverProcessId'
  // so that we can undo new insertion (for example if the new process crashes)
  auto existingFd = bpfAdapter_.lookupSoReuseArrayFd(vipKey);
  if (!existingFd || *existingFd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "cannot lookup FD of existing soreuse-array, error: ",
        existingFd ? "" : existingFd.error().msg());
  }
  vipKey.process_id = takenOverProcessId;
  auto res = bpfAdapter_.insertInVipMap(vipKey, *existingFd, numSockets);
  if (res.hasError()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "can't insert fd of existing reuse array ",
        existingFd.value(),
        " of soreuse entry for the given address, error=",
        res.error().msg());
  }
  takenOverSockets_.push_back(vipKey);
  return noError();
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::updateAcceptingProcessForUdpVip(
    const struct saddr& udpVipKey,
    uint8_t acceptingProcessId) {
  // update the accepting process-id to this process (to route new packets)
  auto res = bpfAdapter_.updateAcceptingProcessForUdpVip(
      udpVipKey, acceptingProcessId);
  if (res.hasError()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "cannot update accepting process for udp vip; error=",
        res.error().msg());
  }
  return noError();
}

TakeoverMaybe<folly::Unit>
SoReuseArrayHandler::updateAcceptingProcessForUdpVips(
    const std::vector<vip_process_info>& vips) {
  // update the accepting process-id to this process (to route new packets)
  std::vector<struct saddr> udpVipKeys;
  std::vector<uint8_t> acceptingProcessIds;
  for (auto i = 0; i < vips.size(); i++) {
    auto vipAddress = vips[i].address;
    if (vipAddress.protocol != VipAddress::VipType::TCP) {
      udpVipKeys.push_back(extractVipSaddr(vipAddress));
      acceptingProcessIds.push_back(vips[i].acceptingProcessId);
      VLOG(1) << fmt::format(
          "array handler accepting proc id {} for {}",
          vips[i].acceptingProcessId,
          vipAddress.describe());
    }
  }
  if (!udpVipKeys.empty()) {
    auto res = bpfAdapter_.updateAcceptingProcessForUdpVips(
        udpVipKeys, acceptingProcessIds);
    if (res.hasError()) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_UPDATE_ERROR,
          "cannot update accepting process for udp vips; error=",
          res.error().msg());
    }
  }
  return noError();
}

struct saddr SoReuseArrayHandler::extractVipSaddr(
    const VipAddress& vipAddress) {
  struct saddr vipAddr = {};
  // change to network order here to avoid this per packet in bpf layer
  auto address = vipAddress.address;
  // change to network order here to avoid this per packet in bpf layer
  vipAddr.port = htons(address.getPort());
  if (address.getFamily() == AF_INET6) {
    auto daddr = address.getIPAddress().asV6().toByteArray();
    std::memcpy(vipAddr.vip6_addr, daddr.data(), daddr.size());
  } else {
    vipAddr.vip_addr = address.getIPAddress().asV4().toLong();
  }
  return vipAddr;
}

void SoReuseArrayHandler::markWildcardPort(const VipAddress& addr) {
  wildcardPortVips_.insert(addr);
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::insertWildcardPort0Entry(
    const VipAddress& vipAddress,
    const struct takeover_vip_key& vipKey,
    int soReuseArrayFd,
    int numSockets,
    uint8_t takenOverProcessId) {
  if (!wildcardPortVips_.count(vipAddress) ||
      vipAddress.protocol != VipAddress::VipType::TCP) {
    return noError();
  }
  auto wildcardKey = vipKey;
  wildcardKey.saddr.port = 0;
  // Persist old process's port=0 entry (if any) for rollback
  auto persistRes =
      persistTakenoverTcpSocks(wildcardKey, numSockets, takenOverProcessId);
  if (persistRes.hasError()) {
    VLOG(3) << persistRes.error().msg(); // Expected on cold start
  }
  wildcardKey.process_id = vipKey.process_id;
  auto res =
      bpfAdapter_.insertInVipMap(wildcardKey, soReuseArrayFd, numSockets);
  if (res.hasError()) {
    return TAKEOVER_ERROR(
        res.error().code(),
        "Failed to insert wildcard port=0 entry for ",
        vipAddress.describe(),
        ": ",
        res.error().msg());
  }
  recordCurrentProcessVip(wildcardKey, numSockets);
  return noError();
}

TakeoverMaybe<folly::Unit>
SoReuseArrayHandler::cleanupTakenOverTCPVips() noexcept {
  if (bpfAdapter_.isBpfBatchingEnabled()) {
    return cleanupTakenOverTCPVipsBatch();
  }
  std::lock_guard<std::mutex> guard(vipMutex_);
  // For TCP
  for (auto& vip : takenOverSockets_) {
    if (vip.protocol == IPPROTO_TCP) {
      CHECK_EQ(vip.process_id, kTakenoverProcess);
      auto res = bpfAdapter_.removeVip(vip);
      if (res.hasError()) {
        // this is error in cleaning up. Not worth crashing the process
        LOG(ERROR) << res.error().msg();
      }
    }
  }
  // The removed TCP keys identify the previous process (pid 1).
  // currentProcessVips_ intentionally retains this process's pid 0 keys,
  // including wildcard aliases, for subsequent active-count updates.
  // For UDP the cleanups should be done by the old process as part of shutdown
  // since they are still needed while the old process gracefully does shutdown
  // have been dropped by now
  return noError();
}

TakeoverMaybe<folly::Unit>
SoReuseArrayHandler::cleanupTakenOverTCPVipsBatch() noexcept {
  std::lock_guard<std::mutex> guard(vipMutex_);
  std::vector<struct takeover_vip_key> vipKeys;
  for (auto& vip : takenOverSockets_) {
    if (vip.protocol == IPPROTO_TCP) {
      CHECK_EQ(vip.process_id, kTakenoverProcess);
      vipKeys.push_back(vip);
    }
  }
  if (vipKeys.size() > 0) {
    auto res = bpfAdapter_.removeVips(vipKeys);
    if (res.hasError()) {
      // this is error in cleaning up. Not worth crashing the process
      LOG(ERROR) << res.error().msg();
    }
  }

  // The removed TCP keys identify the previous process (pid 1).
  // currentProcessVips_ intentionally retains this process's pid 0 keys,
  // including wildcard aliases, for subsequent active-count updates.

  // For UDP the cleanups should be done by the old process as part of
  // shutdown since they are still needed while the old process gracefully
  // does shutdown have been dropped by now
  return noError();
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::cleanupUDPVips() noexcept {
  if (bpfAdapter_.isBpfBatchingEnabled()) {
    return cleanupUDPVipsBatch();
  }
  std::lock_guard<std::mutex> guard(vipMutex_);
  for (auto& vip : takenOverSockets_) {
    // no need to do for TCP because:
    // * As the new process comes up, it moves existing entry for TCP into
    //    another with pid == kTakenoverProcess.
    // * Once the new process completes the takeover process, it cleans them
    //    via cleanupTakenOverTCPVips()
    //    i.e. for this TCP vip, there should only be ONE entry in the map
    if (vip.protocol == IPPROTO_TCP) {
      continue;
    }
    auto curPid = bpfAdapter_.lookupAcceptingProcessForUdpVip(vip.saddr);
    if (curPid.hasError()) {
      // this should not be happening. Indicates there's a problem in impl.
      // TODO increment metrics
      LOG(ERROR) << "Cannot find accepting process for UDP vip. Error: "
                 << curPid.error().msg();
      continue;
    }
    // make sure the pid is not the accepting one
    if (vip.process_id == *curPid) {
      // this should be rare but possible if a vip is deleted in the config
      // TODO increment metrics
      LOG(ERROR) << "Currently accepting process-id for UDP vip is same as the"
                 << " one being deleted.Verify this is intentional ";
      continue;
    }
    auto res = bpfAdapter_.removeVip(vip);
    if (res.hasError()) {
      // this is error in cleaning up. Not worth crashing the process
      LOG(ERROR) << res.error().msg();
    } else {
      currentProcessVips_.erase(vip);
    }
  }
  return noError();
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::cleanupUDPVipsBatch() noexcept {
  std::lock_guard<std::mutex> guard(vipMutex_);
  std::vector<struct takeover_vip_key> vipKeys;
  for (auto& vip : takenOverSockets_) {
    if (vip.protocol == IPPROTO_TCP) {
      continue;
    }
    auto curPid = bpfAdapter_.lookupAcceptingProcessForUdpVip(vip.saddr);
    if (curPid.hasError()) {
      // this should not be happening. Indicates there's a problem in impl.
      // TODO increment metrics
      LOG(ERROR) << "Cannot find accepting process for UDP vip. Error: "
                 << curPid.error().msg();
      continue;
    }
    if (vip.process_id == *curPid) {
      // this should be rare but possible if a vip is deleted in the config
      // TODO increment metrics
      LOG(ERROR) << "Currently accepting process-id for UDP vip is same as the"
                 << " one being deleted.Verify this is intentional ";
      continue;
    }
    vipKeys.push_back(vip);
  }
  if (vipKeys.size() > 0) {
    auto res = bpfAdapter_.removeVips(vipKeys);
    if (res.hasError()) {
      // this is error in cleaning up. Not worth crashing the process
      LOG(ERROR) << res.error().msg();
    } else {
      for (const auto& vipKey : vipKeys) {
        currentProcessVips_.erase(vipKey);
      }
    }
  }
  return noError();
}

folly::F14FastMap<VipAddress, TakeoverMaybe<uint32_t>, VipAddressHasher>
SoReuseArrayHandler::getVipPriorities(
    const std::vector<VipAddress>& vipAddresses) noexcept {
  std::vector<vip_key> vipKeys;
  for (const auto& vipAddress : vipAddresses) {
    vip_key vipKey = {};
    vipKey.saddr = extractVipSaddr(vipAddress);
    vipKey.protocol = vipAddress.protocol == VipAddress::VipType::TCP
        ? IPPROTO_TCP
        : IPPROTO_UDP;
    vipKeys.push_back(vipKey);
  }

  // vipPrioritiesRaw maps vip_key to TakeoverMaybe<uint32_t>. We instead
  // want a map from VipAddress to TakeoverMaybe<uint32_t>.
  auto vipPrioritiesRaw = bpfAdapter_.getVipPriorities(vipKeys);
  folly::F14FastMap<VipAddress, TakeoverMaybe<uint32_t>, VipAddressHasher>
      vipPrioritiesConverted;
  for (uint32_t i = 0; i < vipKeys.size(); i++) {
    if (vipPrioritiesRaw.contains(vipKeys[i])) {
      vipPrioritiesConverted.emplace(
          vipAddresses[i], std::move(vipPrioritiesRaw.at(vipKeys[i])));
    }
  }

  return vipPrioritiesConverted;
}

TakeoverMaybe<folly::Unit> SoReuseArrayHandler::setVipPriorities(
    const std::vector<VipAddress>& vipAddresses,
    uint32_t priority) noexcept {
  std::vector<vip_key> vipKeys;

  for (const auto& vipAddress : vipAddresses) {
    vip_key vipKey = {};
    vipKey.saddr = extractVipSaddr(vipAddress);
    vipKey.protocol = vipAddress.protocol == VipAddress::VipType::TCP
        ? IPPROTO_TCP
        : IPPROTO_UDP;
    vipKeys.push_back(vipKey);
  }

  return bpfAdapter_.setVipPriorities(vipKeys, priority);
}

} // namespace sklb

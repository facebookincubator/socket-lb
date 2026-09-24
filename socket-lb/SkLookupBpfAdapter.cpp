/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include "socket-lb/SkLookupBpfAdapter.h"
#include "socket-lb/SocketTakeoverBpfAdapter.h"
#include "socket-lb/flags.h"
#include "socket-lb/sk_lookup.skel.h"

#include <fcntl.h>
#include <folly/String.h>
#include <glog/logging.h>
#include <unistd.h>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

namespace {

// BPF map names — must match the SEC(".maps") names in sk_lookup.bpf.c
constexpr std::string_view kVipLpmMapName = "vip_lpm";
constexpr std::string_view kSentinelSkmapName = "sentinel_skmap";
constexpr std::string_view kSkLookupStatsMapName = "sklookup_stats";

// Pinned file names on bpffs
constexpr std::string_view kVipLpmPinnedFile = "sk_lookup_vip_lpm";
constexpr std::string_view kSentinelSkmapPinnedFile =
    "sk_lookup_sentinel_skmap";
constexpr std::string_view kSkLookupStatsPinnedFile = "sk_lookup_stats";

constexpr int NO_FLAGS = 0;

using ErrorCode = sklb::TakeoverError::Code;
} // namespace

namespace sklb {

SkLookupBpfAdapter::SkLookupBpfAdapter()
    : pinMaps_(!FLAGS_sklb_dont_pin_bpf_maps) {}

SkLookupBpfAdapter::~SkLookupBpfAdapter() {
  if (bpfLinkFd_ >= 0) {
    close(bpfLinkFd_);
    bpfLinkFd_ = -1;
  }
  if (bpfProgFd_ >= 0) {
    close(bpfProgFd_);
    bpfProgFd_ = -1;
  }
}

bool SkLookupBpfAdapter::isInitialized() const noexcept {
  return initialized_;
}

TakeoverMaybe<folly::Unit> SkLookupBpfAdapter::initialize(
    const std::string& modeSuffix,
    const std::string& bpfDir) noexcept {
  if (initialized_) {
    return TAKEOVER_ERROR(
        ErrorCode::INITIALIZATION_ERROR,
        "SK_LOOKUP BPF program has already been loaded");
  }

  bpfDir_ = bpfDir;
  adapter_ = std::make_unique<katran::BpfAdapter>(FLAGS_set_rlimit_memlock);

  // Try to reuse pinned maps from a previous process (rolling restart)
  bool vipLpmFromPin = false;
  bool sockmapFromPin = false;
  bool statsFromPin = false;

  if (pinMaps_) {
    enum class PinnedMapSource : uint8_t { NONE, CANONICAL, LEGACY };
    struct PinnedMapLookup {
      TakeoverMaybe<int> mapFd;
      SocketTakeoverBpfAdapter::PinnedMapPaths paths;
      PinnedMapSource source;
    };
    auto lookupPinnedMap = [&](std::string_view pinnedFile) {
      auto paths = SocketTakeoverBpfAdapter::getPinnedMapPaths(
          bpfDir_, pinnedFile, modeSuffix);
      auto mapFd = SocketTakeoverBpfAdapter::getPinnedMapFd(paths.canonical);
      auto source = PinnedMapSource::CANONICAL;
      if (mapFd.hasError() && !paths.legacy.empty()) {
        mapFd = SocketTakeoverBpfAdapter::getPinnedMapFd(paths.legacy);
        source = PinnedMapSource::LEGACY;
      }
      if (mapFd.hasError()) {
        source = PinnedMapSource::NONE;
      }
      return PinnedMapLookup{std::move(mapFd), std::move(paths), source};
    };
    auto migrateLegacyPin = [&](const PinnedMapLookup& lookup,
                                std::string_view name) {
      if (lookup.source != PinnedMapSource::LEGACY) {
        return true;
      }
      auto result = SocketTakeoverBpfAdapter::pinBpfMap(
          *lookup.mapFd, lookup.paths.canonical.c_str());
      if (result.hasError()) {
        LOG(ERROR) << "SK_LOOKUP: failed to add canonical pin "
                   << lookup.paths.canonical << " for legacy map "
                   << lookup.paths.legacy << ": " << result.error().msg();
        return false;
      }
      LOG(INFO) << "SK_LOOKUP: migrated legacy " << name << " pin from "
                << lookup.paths.legacy << " to " << lookup.paths.canonical;
      return true;
    };

    // Unified LPM trie
    auto vipLpmLookup = lookupPinnedMap(kVipLpmPinnedFile);
    if (!vipLpmLookup.mapFd.hasError()) {
      vipLpmFromPin = migrateLegacyPin(vipLpmLookup, kVipLpmMapName);
      LOG(INFO) << "SK_LOOKUP: using shared pinned vip_lpm, fd="
                << *vipLpmLookup.mapFd;
      adapter_->updateSharedMap(
          std::string(kVipLpmMapName), *vipLpmLookup.mapFd);
    }

    // Sentinel SOCKHASH
    auto sockmapLookup = lookupPinnedMap(kSentinelSkmapPinnedFile);
    if (!sockmapLookup.mapFd.hasError()) {
      sockmapFromPin = migrateLegacyPin(sockmapLookup, kSentinelSkmapName);
      LOG(INFO) << "SK_LOOKUP: using shared pinned sentinel_skmap, fd="
                << *sockmapLookup.mapFd;
      adapter_->updateSharedMap(
          std::string(kSentinelSkmapName), *sockmapLookup.mapFd);
    }

    // Stats
    auto statsLookup = lookupPinnedMap(kSkLookupStatsPinnedFile);
    if (!statsLookup.mapFd.hasError()) {
      struct bpf_map_info info = {};
      uint32_t infoLen = sizeof(info);
      if (bpf_obj_get_info_by_fd(*statsLookup.mapFd, &info, &infoLen) == 0 &&
          info.value_size == sizeof(struct sk_lookup_stats)) {
        statsFromPin = migrateLegacyPin(statsLookup, kSkLookupStatsMapName);
        LOG(INFO) << "SK_LOOKUP: using shared pinned stats map, fd="
                  << *statsLookup.mapFd;
        adapter_->updateSharedMap(
            std::string(kSkLookupStatsMapName), *statsLookup.mapFd);
      } else {
        LOG(WARNING) << "SK_LOOKUP: pinned stats map has value_size="
                     << info.value_size << " but expected "
                     << sizeof(struct sk_lookup_stats)
                     << "; creating fresh map (old stats will be lost)";
        close(*statsLookup.mapFd);
        // Unlink only the map that was validated. A legacy fallback is
        // independently validated before it can be reused.
        const auto& path = statsLookup.source == PinnedMapSource::LEGACY
            ? statsLookup.paths.legacy
            : statsLookup.paths.canonical;
        unlink(path.c_str());
      }
    }
  }

  // Load BPF program from embedded ELF
  size_t progBytesSz;
  const void* progBytes = ::sk_lookup_bpf__elf_bytes(&progBytesSz);
  if (progBytesSz > std::numeric_limits<int>::max()) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_CREATE_ERROR, "SK_LOOKUP BPF object is too large");
  }
  int err = adapter_->loadBpfProg(
      (const char*)progBytes,
      static_cast<int>(progBytesSz),
      BPF_PROG_TYPE_SK_LOOKUP);
  if (err) {
    LOG(ERROR) << "Error loading SK_LOOKUP BPF program";
    return TAKEOVER_ERROR(
        ErrorCode::BPF_CREATE_ERROR,
        "Failed to load SK_LOOKUP BPF program, error: ",
        folly::errnoStr(errno));
  }

  bpfProgFd_ = adapter_->getProgFdByName("sk_lookup_wildcard");
  if (bpfProgFd_ < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Cannot find sk_lookup_wildcard program in loaded BPF object, error: ",
        folly::errnoStr(errno));
  }

  // Validate maps exist
  auto vipLpmFd = adapter_->getMapFdByName(std::string(kVipLpmMapName));
  if (vipLpmFd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Cannot find vip_lpm in loaded BPF object");
  }
  auto sockmapFd = adapter_->getMapFdByName(std::string(kSentinelSkmapName));
  if (sockmapFd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Cannot find sentinel_skmap in loaded BPF object");
  }
  auto statsFd = adapter_->getMapFdByName(std::string(kSkLookupStatsMapName));
  if (statsFd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Cannot find sklookup_stats in loaded BPF object");
  }

  // Pin maps to bpffs (skip maps already loaded from pinned paths)
  if (pinMaps_) {
    auto pinMap = [&](int fd,
                      std::string_view pinnedFile,
                      bool fromPin,
                      const char* name) {
      if (!fromPin && fd >= 0) {
        auto path = folly::to<std::string>(bpfDir_, pinnedFile, modeSuffix);
        auto res = SocketTakeoverBpfAdapter::pinBpfMap(fd, path.c_str());
        if (res.hasError()) {
          LOG(WARNING) << "Failed to pin " << name << ": " << res.error().msg();
        }
      }
    };

    pinMap(vipLpmFd, kVipLpmPinnedFile, vipLpmFromPin, "vip_lpm");
    pinMap(
        sockmapFd, kSentinelSkmapPinnedFile, sockmapFromPin, "sentinel_skmap");
    pinMap(statsFd, kSkLookupStatsPinnedFile, statsFromPin, "sklookup_stats");
  }

  initialized_ = true;
  LOG(INFO) << "SK_LOOKUP BPF program loaded successfully";

  return attachToNetns();
}

TakeoverMaybe<folly::Unit> SkLookupBpfAdapter::attachToNetns() noexcept {
  if (!initialized_) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED, "SK_LOOKUP BPF program not initialized");
  }
  if (bpfLinkFd_ >= 0) {
    LOG(INFO) << "SK_LOOKUP BPF program already attached to netns";
    return noError();
  }

  int netnsFd = open("/proc/self/ns/net", O_RDONLY);
  if (netnsFd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_ATTACH_ERROR,
        "Failed to open /proc/self/ns/net, error: ",
        folly::errnoStr(errno));
  }
  SCOPE_EXIT {
    close(netnsFd);
  };

  LIBBPF_OPTS(bpf_link_create_opts, linkOpts);
  int linkFd = bpf_link_create(bpfProgFd_, netnsFd, BPF_SK_LOOKUP, &linkOpts);
  if (linkFd < 0) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_ATTACH_ERROR,
        "Failed to attach SK_LOOKUP BPF program to netns, error: ",
        folly::errnoStr(errno));
  }

  bpfLinkFd_ = linkFd;
  LOG(INFO) << "SK_LOOKUP BPF program attached to network namespace, link_fd="
            << linkFd;
  return noError();
}

struct sk_lookup_key SkLookupBpfAdapter::makeKey(
    const folly::SocketAddress& addr) const {
  return makeKey(addr.getIPAddress());
}

struct sk_lookup_key SkLookupBpfAdapter::makeKey(
    const folly::IPAddress& addr) const {
  struct sk_lookup_key key = {};
  if (addr.isV4()) {
    auto ip4 = addr.asV4();
    memcpy(&key.vip_addr, ip4.bytes(), 4);
  } else if (addr.isV6()) {
    auto ip6 = addr.asV6();
    memcpy(&key.vip6_addr, ip6.bytes(), 16);
  }
  return key;
}

// Backward-compatible overload: exact /128 VIP, representative = self
TakeoverMaybe<folly::Unit> SkLookupBpfAdapter::addWildcardVip(
    const folly::SocketAddress& vipAddr,
    int socketFd) noexcept {
  return addWildcardVip(
      vipAddr.getIPAddress(), 128, vipAddr.getIPAddress(), socketFd);
}

// Unified implementation: supports both exact (/128) and CIDR (/N) VIPs.
//
// IPv4 VIPs: only sentinel_skmap is updated (direct lookup in BPF).
// IPv6 VIPs: both sentinel_skmap and vip_lpm are updated.
//
// sentinel_skmap is always updated BEFORE vip_lpm to avoid a window
// where traffic is redirected but the sentinel isn't in the SOCKHASH.
TakeoverMaybe<folly::Unit> SkLookupBpfAdapter::addWildcardVip(
    const folly::IPAddress& network,
    uint8_t prefixLen,
    const folly::IPAddress& representativeAddr,
    int socketFd) noexcept {
  if (!initialized_) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED, "SK_LOOKUP BPF program not initialized");
  }

  if (prefixLen == 0 || prefixLen > 128) {
    return TAKEOVER_ERROR(
        ErrorCode::INITIALIZATION_ERROR,
        "Invalid prefix length ",
        std::to_string(prefixLen),
        " (must be 1-128)");
  }

  if (prefixLen < 128 && (!network.isV6() || !representativeAddr.isV6())) {
    return TAKEOVER_ERROR(
        ErrorCode::INITIALIZATION_ERROR, "CIDR VIP support is IPv6 only");
  }

  // Step 1: Insert sentinel socket into SOCKHASH keyed by representative IP.
  // For IPv4, this is the only map update — the BPF program looks up
  // sentinel_skmap directly without going through the LPM trie.
  auto repKey = makeKey(representativeAddr);
  auto sockmapFd = adapter_->getMapFdByName(std::string(kSentinelSkmapName));
  int fd = socketFd;
  if (bpf_map_update_elem(sockmapFd, &repKey, &fd, NO_FLAGS)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to add representative VIP ",
        representativeAddr.str(),
        " to sentinel_skmap, error: ",
        folly::errnoStr(errno));
  }

  // Step 2: Insert LPM trie entry (IPv6 only).
  // IPv4 wildcard VIPs don't use the LPM trie — SK_LOOKUP looks up
  // sentinel_skmap directly. The LPM trie is only needed for IPv6
  // where CIDR matching requires longest-prefix lookup.
  if (network.isV6()) {
    struct vip_lpm_key lpmKey = {};
    lpmKey.prefixlen = prefixLen;
    auto ip6 = network.asV6();
    memcpy(&lpmKey.addr6, ip6.bytes(), 16);

    struct vip_lpm_value lpmVal = {};
    lpmVal.representative_key = repKey;

    auto lpmFd = adapter_->getMapFdByName(std::string(kVipLpmMapName));
    if (bpf_map_update_elem(lpmFd, &lpmKey, &lpmVal, NO_FLAGS)) {
      // Roll back the sentinel SOCKHASH entry we inserted in step 1.
      bpf_map_delete_elem(sockmapFd, &repKey);
      return TAKEOVER_ERROR(
          ErrorCode::BPF_UPDATE_ERROR,
          "Failed to add VIP ",
          network.str(),
          "/",
          std::to_string(prefixLen),
          " to vip_lpm, error: ",
          folly::errnoStr(errno));
    }
  }

  LOG(INFO) << "SK_LOOKUP: registered wildcard VIP " << network.str() << "/"
            << static_cast<int>(prefixLen) << " -> representative "
            << representativeAddr.str() << " with sentinel fd=" << socketFd;
  return noError();
}

// Backward-compatible overload: remove exact /128 VIP
TakeoverMaybe<folly::Unit> SkLookupBpfAdapter::removeWildcardVip(
    const folly::SocketAddress& vipAddr) noexcept {
  return removeWildcardVip(vipAddr.getIPAddress(), 128, vipAddr.getIPAddress());
}

// Remove a wildcard VIP (exact or CIDR).
// Ordering: remove LPM entry first (IPv6 only), then SOCKHASH (reverse of add).
TakeoverMaybe<folly::Unit> SkLookupBpfAdapter::removeWildcardVip(
    const folly::IPAddress& network,
    uint8_t prefixLen,
    const folly::IPAddress& representativeAddr) noexcept {
  if (!initialized_) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED, "SK_LOOKUP BPF program not initialized");
  }

  // Remove LPM entry first to stop redirecting before removing sentinel.
  // IPv4 VIPs don't have LPM entries — skip.
  if (network.isV6()) {
    struct vip_lpm_key lpmKey = {};
    lpmKey.prefixlen = prefixLen;
    auto ip6 = network.asV6();
    memcpy(&lpmKey.addr6, ip6.bytes(), 16);

    auto lpmFd = adapter_->getMapFdByName(std::string(kVipLpmMapName));
    if (bpf_map_delete_elem(lpmFd, &lpmKey)) {
      return TAKEOVER_ERROR(
          ErrorCode::BPF_UPDATE_ERROR,
          "Failed to remove VIP ",
          network.str(),
          "/",
          std::to_string(prefixLen),
          " from vip_lpm, error: ",
          folly::errnoStr(errno));
    }
  }

  // Remove sentinel from SOCKHASH.
  auto repKey = makeKey(representativeAddr);
  auto sockmapFd = adapter_->getMapFdByName(std::string(kSentinelSkmapName));
  if (bpf_map_delete_elem(sockmapFd, &repKey)) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_UPDATE_ERROR,
        "Failed to remove representative VIP ",
        representativeAddr.str(),
        " from sentinel_skmap, error: ",
        folly::errnoStr(errno));
  }

  LOG(INFO) << "SK_LOOKUP: removed wildcard VIP " << network.str() << "/"
            << static_cast<int>(prefixLen);
  return noError();
}

TakeoverMaybe<sk_lookup_stats> SkLookupBpfAdapter::getStats() noexcept {
  if (!initialized_) {
    return TAKEOVER_ERROR(
        ErrorCode::NOT_INITIALIZED, "SK_LOOKUP BPF program not initialized");
  }

  if (numCpus_ <= 0) {
    numCpus_ = adapter_->getPossibleCpus();
    if (numCpus_ <= 0) {
      return TAKEOVER_ERROR(
          ErrorCode::UNKNOWN_ERROR, "Cannot determine number of online CPUs");
    }
  }

  struct sk_lookup_stats stats = {};
  uint32_t key = 0;
  std::vector<sk_lookup_stats> percpuStats(numCpus_);
  if (bpf_map_lookup_elem(
          adapter_->getMapFdByName(std::string(kSkLookupStatsMapName)),
          &key,
          percpuStats.data())) {
    return TAKEOVER_ERROR(
        ErrorCode::BPF_OBJ_GET_ERROR,
        "Failed to read SK_LOOKUP stats, error: ",
        folly::errnoStr(errno));
  }

  for (const auto& stat : percpuStats) {
    stats.packets_redirected += stat.packets_redirected;
    stats.packets_missed += stat.packets_missed;
    stats.assign_errors += stat.assign_errors;
    stats.cidr_redirected += stat.cidr_redirected;
  }
  return stats;
}

} // namespace sklb

/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include <string>
#include <vector>

#include <folly/ExceptionWrapper.h>
#include <folly/Function.h>
#include <folly/SocketAddress.h>
/**
 * Defines some commonly used types and constants for takeover
 */
namespace sklb {
namespace {
// 253 is taken from the SCM_MAX_FD macro in linux-kernel/include/net/scm.h
constexpr size_t kScmMaxNumFds = 253;
constexpr char kContByte = '!';
constexpr char kDoneByte = '.';
constexpr char kQuicVipBeginByte = '#';
constexpr char kQuicVipEndByte = '$';

constexpr uint8_t kTakeoverVersion2 = 2;

} // namespace

constexpr uint32_t kMaxTakeoverVips = 1024 * 8;

// max number of 'takeover-versions' that can be exchanged in initial handshake
constexpr uint8_t kMaxTakeoverVersions = 15;

constexpr folly::StringPiece kDefaultBpfDir = "/sys/fs/bpf/";
constexpr folly::StringPiece kDefaultModeSuffix = "_default";

/**
 * Callbacks on the takeover-server side
 */
class TakeoverCallback {
 public:
  virtual ~TakeoverCallback() {}

  /**
   * Invoked the takeover process is completed
   */
  virtual void takeoverComplete() noexcept = 0;

  /**
   * Invoked when a takeover error occurs. Fatal indicates that the
   * server cannot continue.
   */
  virtual void takeoverError(
      folly::exception_wrapper const& /*ex*/,
      bool /*fatal*/) noexcept {}

  /**
   * Invoked when takeover starts.
   * The method is defined with empty default implementation,
   * so it's not necessary to override it.
   */
  virtual void takeoverStarted() noexcept {}
};

/**
 * Abstraction for VIP that also disambiguates protocol typpe
 */
struct VipAddress {
  enum class VipType : uint8_t {
    TCP = 0,
    QUIC = 1,
    UDP = 2,
    UDP_STABLE_ROUTING = 3
  };

  VipAddress() = delete;
  VipAddress(folly::SocketAddress address, VipType protocol)
      : address(address), protocol(protocol) {}

  static std::string toString(VipAddress::VipType type) {
    switch (type) {
      case VipAddress::VipType::TCP:
        return "TCP";
      case VipAddress::VipType::QUIC:
        return "QUIC";
      case VipAddress::VipType::UDP:
        return "UDP";
      case VipAddress::VipType::UDP_STABLE_ROUTING:
        return "UDP_STABLE_ROUTING";
      default:
        return "UNKNOWN_TYPE";
    }
  }

  std::string describe() const {
    return fmt::format("{}, proto={}", address.describe(), toString(protocol));
  }

  bool operator==(const VipAddress& other) const {
    return address == other.address && protocol == other.protocol;
  }

  folly::SocketAddress address;
  VipType protocol;
};

class VipAddressHasher {
 public:
  uint64_t operator()(const VipAddress& vipAddress) const noexcept {
    uint64_t result = 0;
    result ^= vipAddress.address.hash();
    uint8_t protocolInt = (uint8_t)vipAddress.protocol;
    result ^= std::hash<uint8_t>()(protocolInt);
    return result;
  }
};

inline bool operator<(const VipAddress& lv, const VipAddress& rv) {
  if (lv.address < rv.address) {
    return true;
  }
  if (rv.address < lv.address) {
    return false;
  }
  return lv.protocol < rv.protocol;
}

inline std::ostream& operator<<(
    std::ostream& os,
    const VipAddress::VipType& type) {
  switch (type) {
    case VipAddress::VipType::TCP:
      os << "TCP";
      break;
    case VipAddress::VipType::QUIC:
      os << "QUIC";
      break;
    case VipAddress::VipType::UDP:
      os << "UDP";
      break;
    case VipAddress::VipType::UDP_STABLE_ROUTING:
      os << "UDP_STABLE_ROUTING";
      break;
    default:
      os << "Unknown Vip type.";
  }
  return os;
}

inline std::ostream& operator<<(std::ostream& os, const VipAddress& accAddr) {
  os << accAddr.address << "<" << accAddr.protocol << ">";
  return os;
}

// struct the represents vip's address and port
struct saddr {
  union {
    uint32_t vip_addr;
    uint32_t vip6_addr[4]; /* 16 bytes */
  };
  uint16_t port;
};

// key for the bpf map for looking up priority for a vip
struct vip_key {
  struct saddr saddr;
  uint8_t protocol;

  bool operator==(const vip_key& other) const {
    return memcmp(this, &other, sizeof(vip_key)) == 0;
  }
};

// key for the bpf map for looking up soreuse-array for a vip
struct takeover_vip_key {
  struct saddr saddr;
  uint8_t protocol;
  uint8_t process_id; // NOTE: it's value is typically {0, 1}
};

struct vip_socket_info {
  struct takeover_vip_key vip_key;
  int soReuseMapFd;
  int numSockets;
};

struct vip_process_info {
  VipAddress address;
  uint8_t acceptingProcessId;
  uint8_t takenOverProcessId;
};

// stats for keeping track of events in the bpf program.
// This must be kept in sync with corresponding struct in takeover_structs.h
struct takeover_stats {
  uint64_t packets_dropped;
  uint64_t unknown_dest;
  uint64_t packets_processed;
  uint64_t packets_skipped;
  uint64_t udp_unknown_vip;
  uint64_t unknown_protocol;
  uint64_t error_counts;
  uint64_t numa_fallback;
  uint64_t fallback_route_attempt;
  uint64_t fallback_route_success;
};

// Stats for wildcard port=0 fallback in SK_REUSEPORT.
// This must be kept in sync with corresponding struct in takeover_structs.h
struct wildcard_stats {
  uint64_t wildcard_port_fallback;
  uint64_t cidr_reuseport_fallback;
};

// This must be kept in sync with corresponding struct in takeover_structs.h
struct stable_rt_stats {
  uint64_t packets_processed;
  uint64_t kernel_fallback;
  uint64_t err_packet_type;
  uint64_t fallback_generic_udp;
};

// Key for the SK_LOOKUP wildcard VIP sockmap — IP address only, no port.
// This must be kept in sync with corresponding struct in sk_lookup_structs.h
struct sk_lookup_key {
  union {
    uint32_t vip_addr; // network byte order
    uint32_t vip6_addr[4]; // 16 bytes, network byte order
  };
};

// Stats for SK_LOOKUP BPF program events.
// This must be kept in sync with corresponding struct in sk_lookup_structs.h
struct sk_lookup_stats {
  uint64_t packets_redirected;
  uint64_t packets_missed;
  uint64_t assign_errors;
  uint64_t cidr_redirected;
};

// LPM trie key for IPv6 wildcard VIP matching (exact /128 and CIDR /N).
// IPv4 wildcard VIPs bypass the LPM trie (sentinel_skmap direct lookup).
// This must be kept in sync with corresponding struct in sk_lookup_maps.h
struct vip_lpm_key {
  uint32_t prefixlen;
  union {
    uint32_t addr; // IPv4: first 4 bytes, rest zeros
    uint32_t addr6[4]; // IPv6: all 16 bytes, network byte order
  };
};

// LPM trie value: representative IP for sentinel_skmap/takeover_vips lookup.
// This must be kept in sync with corresponding struct in sk_lookup_maps.h
struct vip_lpm_value {
  struct sk_lookup_key representative_key;
};

struct TakeoverSocketData {
  explicit TakeoverSocketData(
      int inSocket = -1,
      bool inTakenOver = false,
      TakeoverCallback* inCallback = nullptr)
      : socket(inSocket), takenOver(inTakenOver), callback(inCallback) {}

  explicit TakeoverSocketData(
      std::vector<int> socketsIn,
      bool inTakenOver = false,
      TakeoverCallback* inCallback = nullptr)
      : socket(-1),
        sockets(std::move(socketsIn)),
        takenOver(inTakenOver),
        callback(inCallback) {}

  int socket;
  // list of listening socket fds (typically from each worker) for a vip
  std::vector<int> sockets;
  bool takenOver;
  TakeoverCallback* callback;
};

enum class TAKEOVER_OPCODE : uint8_t {
  SUPPORTED_VERSIONS = 1,
  COMFIRMED_VERSION = 2,
  SOCKET_PAYLOAD = 3,
  CONFIRMATION_MESSAGE = 4,
  // Next 3 Opcodes are experimental
  SERVER_ID = 5,
  QUIC_TAKEOVER_PROTOCOL_VERSION = 6,
  GOING_AWAY = 7,

  UNKNOWN_OPCODE_RECEIVED = 8,
  // NOTE: this must always have the highest value
  NULL_OP = 9,
};

struct TakeoverConfig {
  bool numaAware = false;
  // Suffix appended to pinned BPF map filenames. Include a separator when
  // needed, for example "_blue". The default falls back to legacy unsuffixed
  // pins during migration. Set this to empty to keep using unsuffixed names.
  std::string modeSuffix = kDefaultModeSuffix.toString();
  std::string bpfDir = kDefaultBpfDir.toString();
  folly::Optional<uint32_t> priority = folly::none;
};

class SocketTakeoverException : public std::runtime_error {
 public:
  explicit SocketTakeoverException(const std::string& msg)
      : std::runtime_error(msg) {}
};

// So that we can use vip_key as a key in a map
class vip_key_hasher {
 public:
  uint64_t operator()(const vip_key& vipKey) const noexcept {
    uint64_t result = 0;
    for (uint32_t i = 0; i < 4; i++) {
      result ^= std::hash<uint32_t>()(vipKey.saddr.vip6_addr[i]);
    }
    result ^= std::hash<uint16_t>()(vipKey.saddr.port);
    result ^= std::hash<uint8_t>()(vipKey.protocol);
    return result;
  }
};

std::ostream& operator<<(std::ostream& os, TAKEOVER_OPCODE opcode);

/**
 * TakeoverQuicSocketMap is a map of quic vip address (key) to a pair of
 * udp sockets, the first of which is the listening socket for the vip and
 * second is the takeover handler socket for the vip on the old server.
 */
using TakeoverQuicSocketMap = std::map<
    folly::SocketAddress,
    std::pair<TakeoverSocketData, TakeoverSocketData>>;
using TakeoverSocketMap = std::map<folly::SocketAddress, TakeoverSocketData>;

} // namespace sklb

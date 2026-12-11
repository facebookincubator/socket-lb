/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include "socket-lb/TakeoverStats.h"
#include "socket-lb/TimeUtil.h"

#include "socket-lb/SkLookupBpfAdapter.h"
#include "socket-lb/SoReuseArrayHandler.h"
#include "socket-lb/SocketTakeover.h"
#include "socket-lb/SocketTakeoverClient.h"
#include "socket-lb/SocketTakeoverServer.h"
#include "socket-lb/SocketTakeoverTypes.h"

namespace sklb {

namespace {
constexpr const char* kTakeoverPath = "socket_lb";
constexpr const char* kTakeoverV2PathPrefix = "socket_lb_takeover_v2_";
// Note: only version 2 is allowed. This field is left to allow future changes
constexpr uint32_t kDefaultTakeoverVersion = 2;
} // namespace

/**
 * Singleton class that handles socket transfer.  There is an 'old process'
 * interface for registering transferrable sockets and starting the server,
 * and a 'new process' interface for receiving and confirming taken over sockets
 *
 * The class is not thread-safe and is intended to be accessed only in the
 * main thread.
 */
class ServerTakeover {
 public:
  /**
   * Access the singleton instance of this class.
   *
   * @param numaAware: if used with so-reuse-array mode of takeover, this
   * flag specifies whether to route packets in bpf program in numa aware
   * fashion. It's a no-op if not used with so-reuse-array.
   */
  static ServerTakeover* instance(bool numaAware = false);

  static ServerTakeover* createInstance(const TakeoverConfig& takeoverConfig);

  static TakeoverMaybe<ServerTakeover*> getInstance();

  explicit ServerTakeover(bool numaAware = false)
      : server_(kDefaultTakeoverVersion) {
    takeoverConfig_.numaAware = numaAware;
  }

  explicit ServerTakeover(const TakeoverConfig& takeoverConfig)
      : server_(kDefaultTakeoverVersion), takeoverConfig_(takeoverConfig) {}

  ~ServerTakeover() {}

  void setStatsCallback(std::unique_ptr<TakeoverStats> stats) {
    stats_ = std::move(stats);
  }

  /**
   * Register FDs of listening sockets for a VIP for takeover using BPF program
   * of type SO_REUSE_ARRAY
   * Support TCP, UDP and QUIC types
   * @param address: address of the vip and protocol (TCP, UDP or QUIC)
   * @param sockets: vector of listening sockets
   *                 (after calling bind() [+ listen() in case of TCP])
   */
  TakeoverMaybe<folly::Unit> registerSoReuseArraySockets(
      const VipAddress& address,
      std::vector<uint64_t> sockets) noexcept;

  /**
   * Starts accepting traffic for the given vip
   * This method should be called when the 'new' process is ready to accept
   * new requests
   * NOTE: registerSoReuseArraySocks() must be called for the given vip address
   * before calling this.
   * NOTE: If you wish to use sk-lb with priorities, please use the batch API
   * that takes a list of addresses instead.
   */
  TakeoverMaybe<folly::Unit> startAccepting(const VipAddress& address) noexcept;

  /**
   * Another variant of startAccepting which allows passing a list of vips to
   * accept traffic on. This method should be used when a process has a large
   * number of vips registered to sk-lb.
   */
  TakeoverMaybe<folly::Unit> startAccepting(
      std::vector<VipAddress>& addresses) noexcept;

  /**
   * Limit new-flow routing for all current-process SO_REUSEPORT VIPs to the
   * socket-index prefix [0, activeSocketCount).
   */
  TakeoverMaybe<folly::Unit> setActiveSocketCount(
      uint32_t activeSocketCount) noexcept;

  /**
   * Look up the *existing* accepting process-id the given udp vip.
   */
  TakeoverMaybe<uint8_t> lookupAcceptingProcessForUdpVip(
      const VipAddress& address);

  /**
   * Cleanup UDP vip entries for so-reuse-array that are not mapped for
   * accepting incoming traffic.
   * This is typically called during the shutdown.
   */
  TakeoverMaybe<folly::Unit> cleanupUDPVips() noexcept;

  /**
   * Register a wildcard VIP in the SK_LOOKUP BPF program.
   *
   * Inserts an LPM trie entry mapping {network/prefixLen} to
   * representativeAddr, and a sentinel socket keyed by representativeAddr.
   *
   *   Exact wildcard VIP:  prefixLen=128, representativeAddr = network
   *   CIDR wildcard VIP:   prefixLen<128, representativeAddr = alias
   *
   * This programs the SK_LOOKUP side only (IP matching + sentinel socket).
   * To complete the setup, the caller must ALSO:
   *   1. markVipAsWildcardPort() — so SK_REUSEPORT gets a port=0 entry
   *   2. startAccepting()    — commits the port=0 entry in takeover_vips
   *
   * @param network The VIP network address (exact IP or CIDR prefix)
   * @param prefixLen Prefix length (128 = exact, <128 = CIDR)
   * @param representativeAddr Representative IP for takeover_vips lookup
   * @param socketFd Sentinel socket FD in the same SO_REUSEPORT group
   */
  TakeoverMaybe<folly::Unit> registerWildcardVip(
      const folly::IPAddress& network,
      uint8_t prefixLen,
      const folly::IPAddress& representativeAddr,
      int socketFd) noexcept;

  /// Convenience overload: exact /128 wildcard VIP (representative = self).
  TakeoverMaybe<folly::Unit> registerWildcardVip(
      const folly::SocketAddress& vipIp,
      int socketFd) noexcept;

  /**
   * Remove a wildcard VIP (exact or CIDR) from the LPM trie and SOCKHASH.
   */
  TakeoverMaybe<folly::Unit> removeWildcardVip(
      const folly::IPAddress& network,
      uint8_t prefixLen,
      const folly::IPAddress& representativeAddr) noexcept;

  /// Convenience overload: remove exact /128 wildcard VIP.
  TakeoverMaybe<folly::Unit> removeWildcardVip(
      const folly::SocketAddress& vipIp) noexcept;

  /**
   * Mark a VIP as wildcard for SO_REUSEPORT routing.
   *
   * Must be called before startAccepting(). During startAccepting(),
   * wildcard VIPs get an additional port=0 entry in takeover_vips so
   * SK_REUSEPORT can route traffic on arbitrary ports.
   *
   * This is the SK_REUSEPORT side counterpart to registerWildcardVip()
   * (which programs the SK_LOOKUP side). Both are needed for a complete
   * wildcard VIP setup.
   */
  void markVipAsWildcardPort(const VipAddress& addr);

  /**
   * Set mapping of numa-node to CPU-Id to be used for routing by the bpf
   * program.
   * NOTE: this must be set before the bpfHandler is initialized.
   */
  void setNumaMapping(std::map<uint32_t, std::vector<uint32_t>> numaMapping) {
    numaMapping_ = numaMapping;
  }

  /**
   * Old process interface
   */

  /**
   * Register a transferrable socket, named by a local port or address.
   * Note: this API assumes the socket bound to "any" address [::] or [0.0.0.0]
   * If the socket fd is bound to a specific address, use the other
   * registerSocket API
   *
   * The callback's takeoverComplete method will be invoked when this process
   * receives confirmation of this socket's takeover.  May not be called if
   * the socket is never taken over.
   */
  TakeoverMaybe<folly::Unit>
  registerSocket(int port, int socket, TakeoverCallback* callback = nullptr);

  /**
   * Another variant of registerSocket that accepts SocketAddress and a bound
   * socket. returns error if socket fd is not bound to the SocketAddress
   * specified.
   */

  TakeoverMaybe<folly::Unit> registerSocket(
      const folly::SocketAddress& address,
      int socket,
      TakeoverCallback* callback = nullptr);

  /**
   * Registers a list of transferrable sockets per vip address,
   * This is relevant only if multiple sockets (each per worker) bind to the
   * vip address using SO_REUSEPORT option.
   *
   * The callback's takeoverComplete method will be invoked when this process
   * receives confirmation of this socket's takeover.  May not be called if
   * the socket is never taken over.
   *
   * NOTE: use this api only if you know what you are doing. Improper use
   * can cause leaks of sockets
   */
  void registerAllSocketsForTcpVip(
      const folly::SocketAddress& address,
      std::vector<int> sockets,
      TakeoverCallback* callback = nullptr);

  /**
   * Register a transferrable socket for quic vips.
   * Params:
   *   address:  address of the vip to register to be taken over by new process
   *   sockets:  vector of listening socket fds from each worker
   *   callback: The callback's takeoverComplete method will be invoked when
   *             this process receives confirmation of this socket's takeover.
   *             It may not be called if the socket is never taken over.
   */
  void registerQuicSocket(
      const folly::SocketAddress& address,
      std::vector<int> sockets,
      TakeoverCallback* callback = nullptr);
  /**
   * Register the takeover handler socket that a quic vip bound to the given
   * address is listening to. This socket is used by new process to forward
   * packets belonging to the old process.
   */
  void registerQuicTakeoverHandlerSocket(
      const folly::SocketAddress& address,
      int socket,
      TakeoverCallback* callback = nullptr);

  /**
   * Register server id of the quic server to pass it to the new server
   */
  void registerSelfQuicServerId(uint8_t quicServerId) noexcept {
    quicServerId_ = quicServerId;
  }

  /**
   * Register takeover version that the old quic server is using
   */
  void registerQuicTakeoverVersion(uint32_t quicTakeoverVersion) noexcept {
    quicTakeoverVersion_ = quicTakeoverVersion;
  }

  /**
   * Start the takeover server in the given event base.  The callback's
   * takeoverComplete interface will be invoked when the new process has
   * confirmed all taken over sockets.
   * Note: only version 2 is allowed. This field is left to allow future changes
   */
  void start(
      folly::EventBase* eventBase,
      TakeoverCallback* callback = nullptr,
      const char* path = kTakeoverPath,
      uint32_t version = kDefaultTakeoverVersion);

  /**
   * Periodically gathers stats from the sources, such as bpf map for stats
   * and publishes them.
   */
  void updateStatsPeriodically(folly::EventBase* eventBase);

  /**
   * New process interface
   */

  /**
   * Connects to the takeover unix domain socket and receives all available
   * sockets.  Returns true if at least one socket was retrieved, or false
   * otherwise.
   * Note: only version 2 is allowed. This field is left to allow future changes
   */
  bool takeoverAllSockets(
      std::chrono::milliseconds timeout,
      const char* path = kTakeoverPath,
      uint32_t version = kDefaultTakeoverVersion);

  /**
   * Retrieve the taken over socket bound to this port or address and marks
   * it as taken over.
   */
  int getSocket(int port);

  int getSocket(const folly::SocketAddress& address);

  /**
   * Retrieve all the taken over TCP sockets bound to this vip address and mark
   * the vip as taken over.
   * This API is relevant only if multiple sockets (each per worker) bind to the
   * vip address using SO_REUSEPORT option.
   */
  const std::vector<int>& getAllSocketsForTcpVip(
      const folly::SocketAddress& address) const noexcept;
  /**
   * Retrieve all the taken over Quic sockets bound to this vip address and mark
   * the vip as taken over.
   */
  const std::vector<int>& getAllSocketsForQuicVip(
      const folly::SocketAddress& address) const noexcept;

  /**
   * Retrieve the takeover handler socket that the quic vip bound to this
   * address is listening to and mark it as taken over.
   */
  int getQuicTakeoverHandlerSocket(const folly::SocketAddress& address);

  /**
   * Retrieve server id of the (old) quic server
   */
  uint8_t getTakenOverQuicServerId() const noexcept;

  /**
   * Get the takeover version that the old quic server is currently using.
   */
  uint32_t getQuicTakeoverVersion() const noexcept;

  /**
   * extract fds for TakeoverServer sockets
   */
  void extractTakeoverServerFd();

  /**
   * Notify the previous process about which sockets were successfully taken
   * over, and instruct him to initiate shutdown.
   */
  void confirmTakeover();

  /**
   * Return true if all the registered sockets were successfully
   * taken over by the client process, or no sockets registered.
   * Return false otherwise.
   */
  bool isEverythingTakenOver() const noexcept;

 private:
  ServerTakeover(const ServerTakeover&) = delete;
  ServerTakeover& operator=(const ServerTakeover&) = delete;

  // Helpful to keep track of version, path and address for each server
  struct ServerHandler : public TakeoverCallback {
    explicit ServerHandler(uint8_t version) : version_(version) {}

    const char* getPath() const noexcept {
      return path_.c_str();
    }

    const folly::SocketAddress& address() const noexcept {
      return address_;
    }

    // set path for both versions so that we can still each server can store
    // fd so both addresses
    void setPath(const char* appSuppliedPath) {
      path_ = folly::to<std::string>(kTakeoverV2PathPrefix, appSuppliedPath);
    }

    // TakeoverCallback methods:
    void takeoverComplete() noexcept override {
      if (takeoverServer_) {
        takeoverServer_->resetTakeoverSocket();
        takeoverServer_.reset();
      }
    }

    void takeoverError(folly::exception_wrapper const& ex, bool fatal) noexcept
        override {
      LOG(ERROR) << "Error during the unix socket takeover, fatal=" << fatal
                 << ", ex = " << ex.what();
    }

    int fd_{-1};
    uint8_t version_;
    folly::SocketAddress address_;
    SocketTakeoverServer::UniquePtr takeoverServer_;
    std::string path_;
  };

  /**
   * Start all takeover servers in the given event base.
   * The callback's takeoverComplete interface will be invoked when
   * the new process has confirmed all taken over sockets.
   */
  void startAllTakeoverServers(
      folly::EventBase* eventBase,
      TakeoverCallback* callback,
      const char* path);

  void insertQuicSocket(
      const folly::SocketAddress& address,
      TakeoverSocketData&& socketData,
      bool takeoverPort = false);

  void initServer(
      ServerHandler& server,
      folly::EventBase* eventBase,
      TakeoverCallback* callback,
      const char* path);

  // To support hotreload restarts, since we need to resue
  // the existing fds for unix sockets
  void dupTakeoverFds(ServerHandler& server);

  void setAddressFromPath(folly::SocketAddress& addr, const char* path) {
    std::string abstractPath(1, 0);
    abstractPath.append(path);
    addr.setFromPath(abstractPath);
  }

  ServerHandler server_;
  TakeoverSocketMap socketMap_;
  TakeoverQuicSocketMap quicSocketMap_;
  std::unique_ptr<SocketTakeoverClient> takeoverClient_;
  sklb::TimePoint takeoverStart_;
  uint32_t clientVersion_{2};
  uint8_t quicServerId_{0};
  uint32_t quicTakeoverVersion_{1};
  bool isTakeoverServerFdExtracted_{false};
  SoReuseArrayHandler bpfSoReuseHandler_;
  // Lazily initialize the SK_LOOKUP adapter on first use.
  TakeoverMaybe<folly::Unit> ensureSkLookupAdapter() noexcept;

  // SK_LOOKUP BPF adapter for wildcard VIP support.
  // Lazily initialized on first registerWildcardVip() call via
  // ensureSkLookupAdapter(). Accessed from main thread only.
  std::unique_ptr<SkLookupBpfAdapter> skLookupAdapter_;
  std::map<uint32_t, std::vector<uint32_t>> numaMapping_;

  TakeoverConfig takeoverConfig_;
  static ServerTakeover* sInstance_;

  std::unique_ptr<TakeoverStats> stats_;
};

} // namespace sklb

/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/ServerTakeover.h"
#include "socket-lb/FileLock.h"
#include "socket-lb/TakeoverStats.h"

#include <chrono>

#include "socket-lb/SocketTakeoverTypes.h"

using folly::EventBase;
using folly::SocketAddress;

namespace {
const std::chrono::milliseconds kConfirmationSendTimeout(500);
const std::string kFlockPath = "/var/run/takeover_flocks/takeover_flock";
const int kFlockTimeoutSeconds = 60;
constexpr int kTenSeconds = 10000; // sec in msec
} // namespace

namespace sklb {

ServerTakeover* ServerTakeover::sInstance_ = nullptr;

ServerTakeover* ServerTakeover::instance(bool numaAware) {
  if (sInstance_ == nullptr) {
    sInstance_ = new ServerTakeover(numaAware);
  }
  return sInstance_;
}

ServerTakeover* ServerTakeover::createInstance(
    const TakeoverConfig& takeoverConfig) {
  if (sInstance_ == nullptr) {
    sInstance_ = new ServerTakeover(takeoverConfig);
  }
  return sInstance_;
}

TakeoverMaybe<ServerTakeover*> ServerTakeover::getInstance() {
  if (sInstance_ == nullptr) {
    return TAKEOVER_ERROR(
        sklb::TakeoverError::Code::INITIALIZATION_ERROR,
        fmt::format(
            "ServerTakeover is not initialized"
            "Did you call createInstance() first?"));
  }
  return sInstance_;
}

TakeoverMaybe<folly::Unit> ServerTakeover::registerSoReuseArraySockets(
    const VipAddress& address,
    std::vector<uint64_t> sockets) noexcept {
  if (!bpfSoReuseHandler_.isInitialized()) {
    VLOG(2) << "[takeover] initializing bpf soreuse handler; NUMA size: "
            << numaMapping_.size();
    bpfSoReuseHandler_.setNumaMapping(numaMapping_);
    auto res = bpfSoReuseHandler_.initialize(
        takeoverConfig_.numaAware,
        takeoverConfig_.modeSuffix,
        takeoverConfig_.bpfDir);
    if (res.hasError()) {
      return res;
    }
  }
  return bpfSoReuseHandler_.registerSoReuseArraySocks(address, sockets);
}

TakeoverMaybe<folly::Unit> ServerTakeover::startAccepting(
    const VipAddress& address) noexcept {
  if (!bpfSoReuseHandler_.isInitialized()) {
    return TAKEOVER_ERROR(
        sklb::TakeoverError::Code::NOT_INITIALIZED,
        fmt::format(
            "Bpf program is not initialized. "
            "Did you call registerSoReuseArraySockets() for this vip?"));
  }
  return bpfSoReuseHandler_.startAccepting(address);
}
TakeoverMaybe<folly::Unit> ServerTakeover::startAccepting(
    std::vector<VipAddress>& addresses) noexcept {
  int flockFd;

  std::vector<VipAddress> filteredAddresses;

  if (takeoverConfig_.priority.hasValue()) {
    try {
      flockFd = sklb::lockFileOrDie(kFlockPath, kFlockTimeoutSeconds);
    } catch (std::exception& exc) {
      LOG(FATAL) << "Failed to grab flock on " << kFlockPath << ". Error is "
                 << exc.what();
    }

    auto vipPriorities = bpfSoReuseHandler_.getVipPriorities(addresses);
    for (const auto& vipAddress : addresses) {
      if (!vipPriorities.contains(vipAddress)) {
        VLOG(2) << "Priority for vip " << vipAddress.describe()
                << " does not exist in the priorities map. "
                << "Will continue to accept connections for it.";
        filteredAddresses.push_back(vipAddress);
        continue;
      }

      const auto& maybeVipPriority = vipPriorities.at(vipAddress);

      if (maybeVipPriority.hasError()) {
        LOG(FATAL) << "Failed to get priority of vip " << vipAddress.describe()
                   << ". Error is " << maybeVipPriority.error().what();
      }

      if (*takeoverConfig_.priority < maybeVipPriority.value()) {
        VLOG(2) << "Skipping accepting for vip " << vipAddress.describe()
                << " because the current priority " << maybeVipPriority.value()
                << " is lower than the priority for this process "
                << *takeoverConfig_.priority;
        continue;
      }

      filteredAddresses.push_back(vipAddress);
    }
  } else {
    filteredAddresses = addresses;
  }

  if (!bpfSoReuseHandler_.isInitialized()) {
    return TAKEOVER_ERROR(
        sklb::TakeoverError::Code::NOT_INITIALIZED,
        fmt::format(
            "Bpf program is not initialized. "
            "Did you call registerSoReuseArraySockets() for this vip?"));
  }

  auto startAcceptingResult =
      bpfSoReuseHandler_.startAccepting(filteredAddresses);

  if (takeoverConfig_.priority.hasValue() && !startAcceptingResult.hasError()) {
    auto setVipPriorityResult = bpfSoReuseHandler_.setVipPriorities(
        filteredAddresses, *takeoverConfig_.priority);
    if (setVipPriorityResult.hasError()) {
      LOG(FATAL) << "Failed to set priority of vips. " << "Error is "
                 << setVipPriorityResult.error().what();
    }
  }

  if (takeoverConfig_.priority.hasValue()) {
    close(flockFd);
  }

  return startAcceptingResult;
}

TakeoverMaybe<folly::Unit> ServerTakeover::setActiveSocketCount(
    uint32_t activeSocketCount) noexcept {
  if (!bpfSoReuseHandler_.isInitialized()) {
    return TAKEOVER_ERROR(
        sklb::TakeoverError::Code::NOT_INITIALIZED,
        "Bpf program is not initialized. Did you call "
        "registerSoReuseArraySockets() first?");
  }
  return bpfSoReuseHandler_.setActiveSocketCount(activeSocketCount);
}

TakeoverMaybe<uint8_t> ServerTakeover::lookupAcceptingProcessForUdpVip(
    const VipAddress& address) {
  if (!bpfSoReuseHandler_.isInitialized()) {
    VLOG(2) << "[takeover] initializing bpf soreuse handler; NUMA size: "
            << numaMapping_.size();
    bpfSoReuseHandler_.setNumaMapping(numaMapping_);
    auto res = bpfSoReuseHandler_.initialize(
        takeoverConfig_.numaAware,
        takeoverConfig_.modeSuffix,
        takeoverConfig_.bpfDir);
    if (res.hasError()) {
      return TAKEOVER_ERROR(res.error().code(), res.error().msg());
    }
  }
  return bpfSoReuseHandler_.lookupAcceptingProcessForUdpVip(address);
}

TakeoverMaybe<folly::Unit> ServerTakeover::cleanupUDPVips() noexcept {
  if (bpfSoReuseHandler_.isInitialized()) {
    return bpfSoReuseHandler_.cleanupUDPVips();
  }
  return noError();
}

TakeoverMaybe<folly::Unit> ServerTakeover::ensureSkLookupAdapter() noexcept {
  if (skLookupAdapter_) {
    return noError();
  }
  // Lazily initialize the SK_LOOKUP adapter on first use.
  // initialize() loads the BPF program and attaches it to the netns.
  // During takeover, the kernel runs SK_LOOKUP programs in FIFO order
  // and the old process's bpf_sk_assign() sticks (no REPLACE flag),
  // so attaching early is safe.
  skLookupAdapter_ = std::make_unique<SkLookupBpfAdapter>();
  auto res = skLookupAdapter_->initialize(
      takeoverConfig_.modeSuffix, takeoverConfig_.bpfDir);
  if (res.hasError()) {
    skLookupAdapter_.reset();
    return res;
  }
  return noError();
}

TakeoverMaybe<folly::Unit> ServerTakeover::registerWildcardVip(
    const folly::IPAddress& network,
    uint8_t prefixLen,
    const folly::IPAddress& representativeAddr,
    int socketFd) noexcept {
  auto res = ensureSkLookupAdapter();
  if (res.hasError()) {
    return res;
  }
  return skLookupAdapter_->addWildcardVip(
      network, prefixLen, representativeAddr, socketFd);
}

TakeoverMaybe<folly::Unit> ServerTakeover::registerWildcardVip(
    const folly::SocketAddress& vipIp,
    int socketFd) noexcept {
  auto ip = vipIp.getIPAddress();
  return registerWildcardVip(ip, 128, ip, socketFd);
}

TakeoverMaybe<folly::Unit> ServerTakeover::removeWildcardVip(
    const folly::IPAddress& network,
    uint8_t prefixLen,
    const folly::IPAddress& representativeAddr) noexcept {
  if (!skLookupAdapter_ || !skLookupAdapter_->isInitialized()) {
    return TAKEOVER_ERROR(
        sklb::TakeoverError::Code::NOT_INITIALIZED,
        "SK_LOOKUP adapter not initialized. "
        "Did you call registerWildcardVip() first?");
  }
  return skLookupAdapter_->removeWildcardVip(
      network, prefixLen, representativeAddr);
}

TakeoverMaybe<folly::Unit> ServerTakeover::removeWildcardVip(
    const folly::SocketAddress& vipIp) noexcept {
  auto ip = vipIp.getIPAddress();
  return removeWildcardVip(ip, 128, ip);
}

void ServerTakeover::markVipAsWildcardPort(const VipAddress& addr) {
  bpfSoReuseHandler_.markWildcardPort(addr);
}

// === Takeover V1 code ==
TakeoverMaybe<folly::Unit> ServerTakeover::registerSocket(
    int port,
    int socket,
    TakeoverCallback* callback) {
  SocketAddress address;
  address.setFromLocalPort(port);
  return registerSocket(address, socket, callback);
}

TakeoverMaybe<folly::Unit> ServerTakeover::registerSocket(
    const SocketAddress& address,
    int socket,
    TakeoverCallback* callback) {
  SocketAddress socketAddressFromFd;
  socketAddressFromFd.setFromLocalAddress(folly::NetworkSocket::fromFd(socket));
  if (socketAddressFromFd != address) {
    return TAKEOVER_ERROR(
        sklb::TakeoverError::Code::INVALID_ARGUMENT,
        fmt::format(
            "Attempting to register a socket with different address, address: {} not matching with address from fd: {}",
            address.describe(),
            socketAddressFromFd.describe()));
  }
  TakeoverSocketData socketData(socket, false, callback);
  socketMap_.insert(std::make_pair(address, std::move(socketData)));
  return noError();
}

void ServerTakeover::registerQuicSocket(
    const folly::SocketAddress& address,
    std::vector<int> sockets,
    TakeoverCallback* callback) {
  TakeoverSocketData socketData(std::move(sockets), false, callback);
  insertQuicSocket(address, std::move(socketData));
}

void ServerTakeover::registerAllSocketsForTcpVip(
    const folly::SocketAddress& address,
    std::vector<int> sockets,
    TakeoverCallback* callback) {
  TakeoverSocketData socketData(std::move(sockets), false, callback);
  socketMap_.insert(std::make_pair(address, std::move(socketData)));
}

void ServerTakeover::registerQuicTakeoverHandlerSocket(
    const folly::SocketAddress& address,
    int socket,
    TakeoverCallback* callback) {
  TakeoverSocketData socketData(socket, false, callback);
  insertQuicSocket(address, std::move(socketData), true);
}

void ServerTakeover::insertQuicSocket(
    const folly::SocketAddress& address,
    TakeoverSocketData&& socketData,
    bool takeoverPort) {
  // For each quic vip, we store a pair of sockets:
  // the first socket is the listening socket for the vip
  // the second socket is the socket ('takeover handler socket') that the
  // old server listens for forwarded packets from the new server for this vip
  std::pair<TakeoverSocketData, TakeoverSocketData> sockets;
  if (takeoverPort) {
    sockets.second = socketData;
  } else {
    sockets.first = socketData;
  }
  auto res = quicSocketMap_.emplace(address, std::move(sockets));
  if (!res.second) {
    auto& existingSocketPair = res.first->second;
    if (takeoverPort) {
      existingSocketPair.second = std::move(socketData);
    } else {
      existingSocketPair.first = std::move(socketData);
    }
  }
}

void ServerTakeover::updateStatsPeriodically(EventBase* eventBase) {
  eventBase->runInEventBaseThread([this, eventBase]() {
    eventBase->runAfterDelay(
        [this, eventBase]() {
          if (stats_ && bpfSoReuseHandler_.isInitialized()) {
            auto res = bpfSoReuseHandler_.getStats();
            if (!res.hasError()) {
              stats_->addTimeseries(
                  "takeover.packets_dropped", res->packets_dropped);
              stats_->addTimeseries(
                  "takeover.packets_processed", res->packets_processed);
              stats_->addTimeseries(
                  "takeover.packets_skipped", res->packets_skipped);
              stats_->addTimeseries("takeover.unknown_dest", res->unknown_dest);
              stats_->addTimeseries(
                  "takeover.udp_unknown_vip", res->udp_unknown_vip);
              stats_->addTimeseries(
                  "takeover.unknown_protocol", res->unknown_protocol);
              stats_->addTimeseries("takeover.error_counts", res->error_counts);
              stats_->addTimeseries(
                  "takeover.numa_fallback", res->numa_fallback);
              stats_->addTimeseries(
                  "takeover.fallback_route_attempt",
                  res->fallback_route_attempt);
              stats_->addTimeseries(
                  "takeover.fallback_route_success",
                  res->fallback_route_success);
            }
            auto stable_rt_res = bpfSoReuseHandler_.getStableRoutingStats();
            if (!stable_rt_res.hasError()) {
              stats_->addTimeseries(
                  "stable_rt.packets_processed",
                  stable_rt_res->packets_processed);
              stats_->addTimeseries(
                  "stable_rt.kernel_fallback", stable_rt_res->kernel_fallback);
              stats_->addTimeseries(
                  "stable_rt.err_packet_type", stable_rt_res->err_packet_type);
              stats_->addTimeseries(
                  "stable_rt.fallback_generic_udp",
                  stable_rt_res->fallback_generic_udp);
            }
          }
          if (stats_) {
            auto wildcardRes = bpfSoReuseHandler_.getWildcardStats();
            if (!wildcardRes.hasError()) {
              stats_->addTimeseries(
                  "wildcard.port_fallback",
                  wildcardRes->wildcard_port_fallback);
              stats_->addTimeseries(
                  "wildcard.cidr_reuseport_fallback",
                  wildcardRes->cidr_reuseport_fallback);
            }
            if (skLookupAdapter_ && skLookupAdapter_->isInitialized()) {
              auto skLookupRes = skLookupAdapter_->getStats();
              if (!skLookupRes.hasError()) {
                stats_->addTimeseries(
                    "sk_lookup.packets_redirected",
                    skLookupRes->packets_redirected);
                stats_->addTimeseries(
                    "sk_lookup.packets_missed", skLookupRes->packets_missed);
                stats_->addTimeseries(
                    "sk_lookup.assign_errors", skLookupRes->assign_errors);
                stats_->addTimeseries(
                    "sk_lookup.cidr_redirected", skLookupRes->cidr_redirected);
              }
            }
          }
          updateStatsPeriodically(eventBase);
        },
        kTenSeconds);
  });
}

void ServerTakeover::start(
    EventBase* eventBase,
    TakeoverCallback* callback,
    const char* path /* = kTakeoverPath */,
    uint32_t /* version */) {
  // We start both v1 and v2 servers to make it backwards compatible for
  // existing clients just run one server, and rely on default value of the
  // path
  startAllTakeoverServers(eventBase, callback, path);
  // update stats
  updateStatsPeriodically(eventBase);
}

void ServerTakeover::startAllTakeoverServers(
    EventBase* eventBase,
    TakeoverCallback* callback,
    const char* path) {
  initServer(server_, eventBase, callback, path);
  // start listening and accepting connections
  server_.takeoverServer_->start();
  // clear map contents, since ServerTakeover is used via Singleton interface,
  // for cases such as for hot-reload where the process isn't restarted, we
  // should not be reusing the same content (such as callbacks for vips)
  socketMap_.clear();
  quicSocketMap_.clear();
}

void ServerTakeover::initServer(
    ServerHandler& server,
    folly::EventBase* eventBase,
    TakeoverCallback* callback,
    const char* path) {
  server.setPath(path);
  setAddressFromPath(server.address_, server.getPath());
  // the server already exists: this is the case when we hotreload
  // We need to ::dup and store all the takeover fds before we reset the
  // server
  if (server.takeoverServer_) {
    dupTakeoverFds(server);
  }
  // create a new server:
  SocketTakeoverServer::UniquePtr takeoverServer(new SocketTakeoverServer(
      server.getPath(), server.fd_, eventBase, callback, server.version_));
  TakeoverSocketMap socketMapCopy(socketMap_);
  takeoverServer->setSocketMap(std::move(socketMapCopy));

  // populate info related to QUIC server
  TakeoverQuicSocketMap quicSocketMapCopy(quicSocketMap_);
  takeoverServer->setQuicSocketMap(std::move(quicSocketMapCopy));
  takeoverServer->setSelfQuicServerId(quicServerId_);
  takeoverServer->setQuicTakeoverVersion(quicTakeoverVersion_);

  takeoverServer->bind(server.address());
  // This allows safely restarting takeover server after hot-reload.
  // Without this, the old takeoverServer_ would be deleted before
  // we call useExistingSocket on SocketTakeoverServer, thus invalidating fd.
  if (server.takeoverServer_) {
    server.takeoverServer_->resetTakeoverSocket();
    eventBase->runInEventBaseThreadAndWait(
        [&]() mutable { server.takeoverServer_ = std::move(takeoverServer); });
  } else {
    server.takeoverServer_ = std::move(takeoverServer);
  }
}

void ServerTakeover::dupTakeoverFds(ServerHandler& server) {
  int fd = server.takeoverServer_->getTakeoverSocket();
  int dupFd = ::dup(fd);
  if (dupFd == -1) {
    folly::throwSystemError(errno, "error calling ::dup() for takeover socket");
  }
  server.fd_ = dupFd;
}

bool ServerTakeover::takeoverAllSockets(
    std::chrono::milliseconds timeout,
    const char* path,
    uint32_t version) {
  CHECK(version >= kDefaultTakeoverVersion);
  takeoverStart_ = sklb::getCurrentTime();
  clientVersion_ = version;
  server_.setPath(path);
  takeoverClient_.reset(
      new SocketTakeoverClient(server_.getPath(), false, server_.version_));
  return takeoverClient_->takeover(timeout);
}

// Retrieve the taken over socket bound to this port on all interfaces
int ServerTakeover::getSocket(int port) {
  SocketAddress address;
  address.setFromLocalPort(port);
  return getSocket(address);
}

// Retrieve the taken over socket bound to the specified address
int ServerTakeover::getSocket(const SocketAddress& address) {
  return takeoverClient_->getSocket(address);
}

const std::vector<int>& ServerTakeover::getAllSocketsForTcpVip(
    const folly::SocketAddress& address) const noexcept {
  return takeoverClient_->getAllSocketsForTcpVip(address);
}

const std::vector<int>& ServerTakeover::getAllSocketsForQuicVip(
    const folly::SocketAddress& address) const noexcept {
  return takeoverClient_->getAllSocketsForQuicVip(address);
}

int ServerTakeover::getQuicTakeoverHandlerSocket(
    const folly::SocketAddress& address) {
  return takeoverClient_->getQuicTakeoverHandlerSocket(address);
}

uint8_t ServerTakeover::getTakenOverQuicServerId() const noexcept {
  return takeoverClient_->getTakenOverQuicServerId();
}

uint32_t ServerTakeover::getQuicTakeoverVersion() const noexcept {
  return takeoverClient_->getQuicTakeoverVersion();
}

void ServerTakeover::extractTakeoverServerFd() {
  // we need both fds to be able to spawn the takeover server
  folly::SocketAddress addr;
  // make this function idompotent i.e. its okay to call it multiple times
  if (server_.fd_ == -1) {
    setAddressFromPath(addr, server_.path_.c_str());
    server_.fd_ = takeoverClient_->getTakeoverSocket(addr);
  }
  isTakeoverServerFdExtracted_ = server_.fd_ != -1;
}

// Notify the previous process about which sockets were successfully taken
// over, and instruct him to initiate shutdown.
void ServerTakeover::confirmTakeover() {
  // extract fds for the server if not done already
  if (!isTakeoverServerFdExtracted_) {
    extractTakeoverServerFd();
    isTakeoverServerFdExtracted_ = true;
  }
  // send confirmation to the old server for each takenover socket
  takeoverClient_->sendConfirmation(kConfirmationSendTimeout);
  auto duration = sklb::millisecondsSince(takeoverStart_).count();
  LOG(INFO) << "socket takeover completes after " << duration << " ms";

  if (takeoverClient_->success() && bpfSoReuseHandler_.isInitialized()) {
    bpfSoReuseHandler_.cleanupTakenOverTCPVips();
  }
}

bool ServerTakeover::isEverythingTakenOver() const noexcept {
  return server_.takeoverServer_
      ? server_.takeoverServer_->isEverythingTakenOver()
      : true;
}
} // namespace sklb

/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include "socket-lb/SocketTakeover.h"
#include "socket-lb/SocketTakeoverBpfAdapter.h"
#include "socket-lb/SocketTakeoverClient.h"
#include "socket-lb/SocketTakeoverServer.h"
#include "socket-lb/SocketTakeoverTypes.h"

#include <chrono>
#include <condition_variable>

#include <folly/Random.h>
#include <folly/SocketAddress.h>
#include <folly/io/async/AsyncServerSocket.h>
#include <folly/io/async/AsyncUDPSocket.h>
#include <folly/io/async/ScopedEventBaseThread.h>

#include <gtest/gtest.h>

using namespace sklb;
const std::chrono::milliseconds kTakeoverTimeout(5000);
constexpr const char* kTakeoverPathPrefix = "test_socket_lb_takeover_";
constexpr int kNumOfDupSocketsTest = 5;

TEST(PinnedMapPathsTest, DefaultModeUsesNamedPathAndLegacyFallback) {
  const auto paths = SocketTakeoverBpfAdapter::getPinnedMapPaths(
      "/bpffs/", "takeover_vips", TakeoverConfig{}.modeSuffix);

  EXPECT_EQ(paths.canonical, "/bpffs/takeover_vips_default");
  EXPECT_EQ(paths.legacy, "/bpffs/takeover_vips");
}

TEST(PinnedMapPathsTest, CustomModeDoesNotUseLegacyFallback) {
  const auto paths = SocketTakeoverBpfAdapter::getPinnedMapPaths(
      "/bpffs/", "takeover_vips", "_blue");

  EXPECT_EQ(paths.canonical, "/bpffs/takeover_vips_blue");
  EXPECT_TRUE(paths.legacy.empty());
}

/**
 * Test for SocketTakeover with parameters for different variations:
 *                             SO_REUSE        UDP
 *  SO_REUSE_PORT_DISABLED |   (F, F)          (F, T)
 *  SO_REUSE_PORT_ENABLED  |   (T, F)          (T, T)
 *  (Truth table is at the bottom of this test)
 */
class SocketTakeoverTest
    : public ::testing::TestWithParam<std::tuple<bool, bool>> {
 protected:
  void initTakeoverServer(int numSockets) {
    // initialize given number of sockets bound to local ephemeral ports
    auto randPrefix = folly::Random::rand32();
    takeoverPath_ = folly::to<std::string>(kTakeoverPathPrefix, randPrefix);
    reusePortEnabled_ = std::get<0>(GetParam());
    addUDPSockets_ = std::get<1>(GetParam());
    for (int i = 0; i < numSockets; i++) {
      folly::SocketAddress addr;
      addr.setFromLocalPort((uint16_t)0);
      folly::AsyncServerSocket::UniquePtr socket;
      serverThread_.getEventBaseKeepAlive()->runInEventBaseThreadAndWait([&] {
        socket.reset(
            new folly::AsyncServerSocket(serverThread_.getEventBase()));
        socket->bind(addr);
        TakeoverSocketData socketData(socket->getNetworkSocket().toFd());
        if (reusePortEnabled_) {
          socket->setReusePortEnabled(true);
          socketData.sockets.push_back(socket->getNetworkSocket().toFd());
          // create some num of dup'ed sockets, and add them to be takenover
          for (int j = 0; j < kNumOfDupSocketsTest; j++) {
            folly::AsyncServerSocket::UniquePtr dupSock;
            dupSock.reset(
                new folly::AsyncServerSocket(serverThread_.getEventBase()));
            dupSock->useExistingSocket(
                folly::NetworkSocket::fromFd(
                    ::dup(socket->getNetworkSocket().toFd())));
            socketData.sockets.push_back(dupSock->getNetworkSocket().toFd());
            sockets_.push_back(std::move(dupSock));
          }
          // 5 dup'ed sockets + 1 original one
          EXPECT_EQ(socketData.sockets.size(), kNumOfDupSocketsTest + 1);
        }
        folly::SocketAddress boundAddress(socket->getAddress());
        socketMap_.insert(std::make_pair(boundAddress, std::move(socketData)));
        sockets_.push_back(std::move(socket));

        // Add UDP if specified
        if (addUDPSockets_) {
          folly::SocketAddress udpAddr;
          udpAddr.setFromLocalPort((uint16_t)0);
          auto sock = std::make_unique<folly::AsyncUDPSocket>(
              serverThread_.getEventBase());
          sock->bind(udpAddr);
          sock->setReusePort(reusePortEnabled_);
          TakeoverSocketData listeningSocketData(
              sock->getNetworkSocket().toFd());
          listeningSocketData.sockets.push_back(
              sock->getNetworkSocket().toFd());

          auto dupSock = std::make_unique<folly::AsyncUDPSocket>(
              serverThread_.getEventBase());
          dupSock->setFD(
              folly::NetworkSocket::fromFd(
                  ::dup(sock->getNetworkSocket().toFd())),
              folly::AsyncUDPSocket::FDOwnership::OWNS);
          listeningSocketData.sockets.push_back(
              dupSock->getNetworkSocket().toFd());
          udpSockets_.emplace_back(
              std::move(dupSock), std::unique_ptr<folly::AsyncUDPSocket>{});

          // takeover handler port:
          folly::SocketAddress takeoverHdlrAddr;
          auto takeoverSock = std::make_unique<folly::AsyncUDPSocket>(
              serverThread_.getEventBase());
          takeoverHdlrAddr.setFromLocalPort((uint16_t)0);
          takeoverSock->bind(takeoverHdlrAddr);
          TakeoverSocketData takeoverSocketData(
              takeoverSock->getNetworkSocket().toFd());
          folly::SocketAddress boundUdpAddress(sock->address());

          quicSocketMap_.insert(
              std::make_pair(
                  boundUdpAddress,
                  std::make_pair(listeningSocketData, takeoverSocketData)));
          udpSockets_.emplace_back(std::move(sock), std::move(takeoverSock));
        }
      });
    }

    // start takeover server and wait listening
    serverThread_.getEventBaseKeepAlive()->runInEventBaseThreadAndWait([&] {
      SocketTakeoverServer::UniquePtr takeoverServer(new SocketTakeoverServer(
          takeoverPath_.c_str(),
          -1,
          serverThread_.getEventBase(),
          nullptr,
          version_));
      TakeoverSocketMap socketMapCopy(socketMap_);
      TakeoverQuicSocketMap quicSocketMapCopy(quicSocketMap_);
      takeoverServer->setSocketMap(std::move(socketMapCopy));
      takeoverServer->setQuicSocketMap(std::move(quicSocketMapCopy));
      if (addUDPSockets_) {
        takeoverServer->setSelfQuicServerId(1);
      }
      folly::SocketAddress addr;
      std::string abstractPath(1, 0);
      abstractPath.append(takeoverPath_);
      addr.setFromPath(abstractPath);
      takeoverServer->bind(addr);
      takeoverServer->start();
      takeoverServer_ = std::move(takeoverServer);
    });
    waitTillEverythingIsTakenOver();
  }

  void waitTillEverythingIsTakenOver() {
    using namespace std::chrono_literals;

    // keep the server alive till everything is taken over
    pollThread_.getEventBase()->runInEventBaseThread([&] {
      while (true) {
        {
          std::lock_guard lock{startMutex_};
          if (!takeoverServer_) {
            // TearDown() initiated.
            return;
          } else if (takeoverServer_->isEverythingTakenOver()) {
            takeoverCv_.notify_all();
            return;
          }
        }
        // NOLINTNEXTLINE
        std::this_thread::sleep_for(1ms);
      }
    });
  }

  void TearDown() override {
    // cleanup test sockets
    serverThread_.getEventBaseKeepAlive()->runInEventBaseThreadAndWait([&] {
      for (auto i = sockets_.begin(); i != sockets_.end(); i++) {
        i->reset();
      }
      for (auto i = udpSockets_.begin(); i != udpSockets_.end(); i++) {
        i->first.reset();
        i->second.reset();
      }
    });
    std::lock_guard lock{startMutex_};
    takeoverServer_.reset();
  }

  void verifyTakenOverSockets() {
    // start client a takeover client and verify that server gets confirmation
    // for all sockets
    SocketTakeoverClient takeoverClient(takeoverPath_.c_str(), false, version_);
    takeoverClient.takeover(kTakeoverTimeout);
    for (auto it = socketMap_.begin(); it != socketMap_.end(); it++) {
      if (reusePortEnabled_) {
        auto takenoverSocks = takeoverClient.getAllSocketsForTcpVip(it->first);
        EXPECT_EQ(takenoverSocks.size(), kNumOfDupSocketsTest + 1);
        // verify that all the takeover sockets are from the same address
        folly::SocketAddress address;
        for (auto sock : takenoverSocks) {
          address.setFromLocalAddress(folly::NetworkSocket::fromFd(sock));
          EXPECT_EQ(address, it->first);
        }
        // if multiple sockets per address are sent, make sure this mode of just
        // using one socket is disabled
        EXPECT_EQ(takeoverClient.getSocket(it->first), -1);
      } else {
        EXPECT_NE(takeoverClient.getSocket(it->first), -1);
        EXPECT_EQ(takeoverClient.getAllSocketsForTcpVip(it->first).size(), 0);
      }
    }
    for (auto it = quicSocketMap_.begin(); it != quicSocketMap_.end(); it++) {
      EXPECT_EQ(takeoverClient.getAllSocketsForQuicVip(it->first).size(), 2);
    }
    if (addUDPSockets_) {
      EXPECT_EQ(takeoverClient.getTakenOverQuicServerId(), 1);
    }
    // verify the unix socket is takeover as well
    folly::SocketAddress address;
    address.setFromLocalAddress(
        folly::NetworkSocket::fromFd(takeoverServer_->getTakeoverSocket()));
    EXPECT_NE(takeoverClient.getSocket(address), -1);
    takeoverClient.sendConfirmation(kTakeoverTimeout);
    // block till the server receives the confirmation from client
    std::unique_lock<std::mutex> guard(startMutex_);
    takeoverCv_.wait_for(guard, kTakeoverTimeout * 2, [&] {
      return takeoverServer_->isEverythingTakenOver();
    });

    EXPECT_TRUE(takeoverServer_->isEverythingTakenOver());
  }

  SocketTakeoverClientCodec clientCodec_{1};
  SocketTakeoverServerCodec serverCodec_{1};
  TakeoverSocketMap socketMap_;
  TakeoverQuicSocketMap quicSocketMap_;
  folly::ScopedEventBaseThread serverThread_{"TakeoverServerThread"};
  std::vector<folly::AsyncServerSocket::UniquePtr> sockets_;
  std::vector<std::pair<
      std::unique_ptr<folly::AsyncUDPSocket>,
      std::unique_ptr<folly::AsyncUDPSocket>>>
      udpSockets_;
  SocketTakeoverServer::UniquePtr takeoverServer_;
  std::condition_variable takeoverCv_;
  std::mutex startMutex_;
  // pollThread_ must be declared after startMutex_/takeoverCv_/takeoverServer_
  // so it is destroyed (joined) first, preventing use-after-destroy races.
  folly::ScopedEventBaseThread pollThread_;
  std::string takeoverPath_;
  bool reusePortEnabled_{false};
  bool addUDPSockets_{false};
  uint8_t version_{2};
};

TEST_P(SocketTakeoverTest, TestTakeoverWithNoRegisteredSocket) {
  initTakeoverServer(0);
  verifyTakenOverSockets();
}

TEST_P(SocketTakeoverTest, TestTakeoverWithOneRegisteredSocket) {
  initTakeoverServer(1);
  verifyTakenOverSockets();
}

TEST_P(SocketTakeoverTest, TestNormalTakeover) {
  initTakeoverServer(10);
  verifyTakenOverSockets();
}

TEST_P(SocketTakeoverTest, TestVeryLargeNumOfSockets) {
  // if we ever decide to send all the sockets per worker for lots of vips
  initTakeoverServer(50 * 20);
  verifyTakenOverSockets();
}

TEST_P(SocketTakeoverTest, TestWithClientGoneAway) {
  // First client connects and dies before confirming.
  // Verify that the next client can still takeover all sockets
  initTakeoverServer(5);
  SocketTakeoverClient takeoverClient(takeoverPath_.c_str(), false, version_);
  takeoverClient.takeover(kTakeoverTimeout);
  for (auto it = socketMap_.begin(); it != socketMap_.end(); it++) {
    if (reusePortEnabled_) {
      EXPECT_EQ(
          takeoverClient.getAllSocketsForTcpVip(it->first).size(),
          kNumOfDupSocketsTest + 1);
      EXPECT_EQ(takeoverClient.getSocket(it->first), -1);
    } else {
      EXPECT_NE(takeoverClient.getSocket(it->first), -1);
      EXPECT_EQ(takeoverClient.getAllSocketsForTcpVip(it->first).size(), 0);
    }
  }
  takeoverClient.reset(false);
  // NOLINTNEXTLINE
  std::this_thread::sleep_for(std::chrono::milliseconds(kTakeoverTimeout));
  verifyTakenOverSockets();
}

INSTANTIATE_TEST_CASE_P(
    SocketTakeoverTests,
    SocketTakeoverTest,
    testing::Values(
        //          reusePort?  udp?
        std::make_tuple(false, false),
        std::make_tuple(true, false),
        std::make_tuple(false, true),
        std::make_tuple(true, true)));

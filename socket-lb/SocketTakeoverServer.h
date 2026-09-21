/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include "socket-lb/SocketTakeover.h"
#include "socket-lb/SocketTakeoverServerCodec.h"
#include "socket-lb/SocketTakeoverServerSM.h"
#include "socket-lb/SocketTakeoverTypes.h"

#include <folly/SocketAddress.h>
#include <folly/futures/Future.h>
#include <folly/io/async/AsyncServerSocket.h>
#include <folly/io/async/AsyncSocket.h>
#include <folly/io/async/AsyncTimeout.h>
#include <folly/io/async/EventBase.h>

namespace sklb {

class SocketTakeoverServer : public SocketTakeoverBase,
                             public folly::AsyncServerSocket::AcceptCallback,
                             public folly::DelayedDestruction {
 public:
  using UniquePtr = std::unique_ptr<SocketTakeoverServer, Destructor>;

  SocketTakeoverServer(
      char const* path,
      int fd,
      folly::EventBase* eventBase,
      TakeoverCallback* callback,
      uint8_t version = kTakeoverVersion2);

  folly::SemiFuture<folly::Unit> updateSocketMap(TakeoverSocketMap&& socketMap);

  void start();

  // attempt to bind (gracefully) to the given address.
  // This is call on a cold start, when there is no takenover unix socket
  void bind(const folly::SocketAddress& addr);

  void insertTakeoverSocket(
      const folly::SocketAddress& address,
      int socket,
      TakeoverCallback* callback = nullptr) noexcept;

  /**
   * Set the server id of (this) quic server to pass it to the new server
   */
  void setSelfQuicServerId(uint8_t quicServerId) noexcept {
    confirmationData_.quicServerId = quicServerId;
  }

  /**
   * Set the takeover version that the old quic server is using
   */
  void setQuicTakeoverVersion(uint8_t quicTakeoverVersion) noexcept {
    confirmationData_.quicTakeoverVersion = quicTakeoverVersion;
  }

  int getTakeoverSocket(const folly::SocketAddress& address) noexcept;

  int getTakeoverSocket() {
    return serverSocket_ ? serverSocket_->getNetworkSocket().toFd() : -1;
  }

  void resetTakeoverSocket() {
    serverSocket_->removeAcceptCallback(this, nullptr);
    serverSocket_.reset();
  }

  /**
   * Returns true if all the registered sockets are confirmed by the taking over
   * client
   */
  bool isEverythingTakenOver() const noexcept;

  /**
   * Resets all the local states and unregisters event callbacks.
   * If 'done', clears the listening socket
   */
  void reset(bool done = false) override;

 private:
  using ControlBuf =
      std::unique_ptr<SocketTakeoverServerCodec::TakeoverControlBufPacket>;

  std::shared_ptr<folly::AsyncServerSocket> serverSocket_;
  TakeoverCallback* callback_;
  SocketTakeoverServerCodec codec_;
  std::vector<ControlBuf> controlBuffers_;
  size_t nextToSend_;
  SocketTakeoverServerSMData::State state_;
  SocketTakeoverServerSMData::State lastKnownState_;
  TakeoverSocketMap unixTakeoverSocketMap_;

  ~SocketTakeoverServer() override {}

  void connectionAccepted(
      folly::NetworkSocket fdNetworkSocket,
      const folly::SocketAddress& clientAddr,
      AcceptInfo /* info */) noexcept override;

  void acceptError(folly::exception_wrapper ex) noexcept override;

  void timeoutExpired() noexcept override {
    auto ex = folly::make_exception_wrapper<folly::AsyncSocketException>(
        folly::AsyncSocketException::TIMED_OUT,
        "timeout during socket takeover");
    invokeErrorCallback(std::move(ex), false);
    reset(false /* not done */);
  }

  void handlerReady(uint16_t events) noexcept override;

  /**
   * Helper method to handle read events for takeover v2
   */
  void onReadReady();

  /**
   * Helper method to handle write events for takeover v2
   */
  void onWriteReady();

  bool onSupportedVersionsReceived();

  void onUnknownOpcodeReceived() override;

  /** Pick the takeover version from the list sent by the client
   * in the order of priority from the beginning of the given vector
   */
  uint8_t pickTakeoverVersion(std::vector<uint8_t> versions);

  /**
   * Send the buffer containing FDs to the listening client.
   */
  void trySendSockets();

  /**
   * Attempt to read confirmation message from the client regarding list of
   * FDs takenover
   */
  void receiveConfirmationMessage();

  /**
   * Check if the message sent to the client is read by the client completely.
   */
  bool checkComplete();

  void invokeErrorCallback(folly::exception_wrapper ex, bool fatal);

  using ServerState = SocketTakeoverServerSMData::State;
};
} // namespace sklb

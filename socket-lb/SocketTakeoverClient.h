/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include "socket-lb/SocketTakeover.h"
#include "socket-lb/SocketTakeoverClientCodec.h"
#include "socket-lb/SocketTakeoverClientSM.h"
#include "socket-lb/SocketTakeoverTypes.h"

#include <folly/SocketAddress.h>
#include <folly/io/async/AsyncSocket.h>
#include <folly/io/async/AsyncTimeout.h>
#include <folly/io/async/EventBase.h>

namespace sklb {

class SocketTakeoverClient : public SocketTakeoverBase,
                             public folly::AsyncSocket::ConnectCallback {
 public:
  explicit SocketTakeoverClient(
      char const* path,
      bool fromPeerAddress = false,
      uint8_t version = kTakeoverVersion2);

  ~SocketTakeoverClient() override {
    reset();
  }

  SocketTakeoverClient(const SocketTakeoverClient&) = delete;
  SocketTakeoverClient& operator=(const SocketTakeoverClient&) = delete;
  SocketTakeoverClient(SocketTakeoverClient&&) = delete;
  SocketTakeoverClient& operator=(SocketTakeoverClient&&) = delete;

  /**
   * Connects to the takeover unix domain socket and receives all available
   * sockets.  Returns true if at least one socket was retrieved, or false
   * otherwise.
   */
  bool takeover(std::chrono::milliseconds timeout);

  int getSocket(const folly::SocketAddress& address);

  /**
   * Retrieve all the taken over Quic sockets bound to this vip address and mark
   * the vip as taken over.
   */
  const std::vector<int>& getAllSocketsForQuicVip(
      const folly::SocketAddress& address) noexcept;

  /**
   * Retrieve all the taken over TCP sockets bound to this vip address and mark
   * the vip as taken over.
   */
  const std::vector<int>& getAllSocketsForTcpVip(
      const folly::SocketAddress& address) noexcept;

  /**
   * Retrieve the takeover handler socket that the quic vip bound to this
   * address is listening to and mark it as taken over.
   * Returns -1 if not present
   */
  int getQuicTakeoverHandlerSocket(
      const folly::SocketAddress& address) noexcept;

  /**
   * Retrieve server id of the (old) quic server
   */
  uint8_t getTakenOverQuicServerId() const noexcept {
    return confirmationData_.quicServerId;
  }

  /**
   * Get the takeover version that the old quic server is currently using.
   */
  uint32_t getQuicTakeoverVersion() const noexcept {
    return confirmationData_.quicTakeoverVersion;
  }

  int getTakeoverSocket(const folly::SocketAddress& address) {
    return getSocket(address);
  }

  int getTakeoverSocket() {
    return getSocket(address_);
  }

  void sendConfirmation(std::chrono::milliseconds timeout);

  /**
   * Returns true if the client completes the takeover process
   */
  bool success() const noexcept {
    return success_;
  }

 private:
  folly::EventBase clientEventBase_;
  std::shared_ptr<folly::AsyncSocket> transportSocket_;
  SocketTakeoverClientCodec codec_;
  bool success_;
  // flag to indicate the takeonover socket is from peer address and not local
  bool fromPeerAddress_;
  SocketTakeoverClientSMData::State state_;
  SocketTakeoverClientSMData::State lastKnownState_;

  void connectSuccess() noexcept override {
    fd_ = transportSocket_->detachNetworkSocket().toFd();
    transportSocket_.reset();
    changeHandlerFD(folly::NetworkSocket::fromFd(fd_));
    SocketTakeoverClientSM::transit(
        state_, SocketTakeoverClientSM::Event::onConnect);
    VLOG(2) << "Successfully connected to takeover server";

    // start to negotiate protocol version
    registerHandler(WRITE);
  }

  void connectErr(const folly::AsyncSocketException& ex) noexcept override {
    // This is expected when no server is running
    LOG(ERROR) << "Failed to connect to takeover server: " << ex.what();
    reset();
  }

  void timeoutExpired() noexcept override {
    LOG(ERROR) << "timeout during socket takeover, state=" << state_;
    reset();
  }

  void handlerReady(uint16_t events) noexcept override;

  // helper method to handle read events for takeover v2
  void onReadReady();

  // helper method to handle write events for takeover v2
  void onWriteReady();

  void onReceiveSockets();

  void onUnknownOpcodeReceived() override;

  /**
   * Sends the ACK for each socket that is successfully takeover
   */
  void trySendConfirmation();

  /**
   * Attempts to read all sockets sent by the takeover server
   * Returns true if successfully completed
   */
  bool receiveTransferredSockets();
};
} // namespace sklb

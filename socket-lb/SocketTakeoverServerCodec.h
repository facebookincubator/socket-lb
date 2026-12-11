/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include "socket-lb/SocketTakeoverCodecBase.h"
#include "socket-lb/SocketTakeoverTypes.h"

#include <folly/SocketAddress.h>
#include <folly/io/IOBufQueue.h>

namespace sklb {

class SocketTakeoverServerCodec : public SocketTakeoverCodecBase {
 public:
  explicit SocketTakeoverServerCodec(uint8_t version)
      : SocketTakeoverCodecBase(version) {}

  ~SocketTakeoverServerCodec() override = default;

  // Wrapper around raw byte array of control buffer that can be sent in a batch
  struct TakeoverControlBufPacket {
    TakeoverControlBufPacket(
        std::unique_ptr<uint8_t[]> controlBuf,
        char packetType)
        : controlBuf_(std::move(controlBuf)), packetType_(packetType) {}

    cmsghdr* getCmsg() const noexcept {
      return (struct cmsghdr*)controlBuf_.get();
    }

    char getPacketType() const noexcept {
      return packetType_;
    }

    std::unique_ptr<uint8_t[]> controlBuf_;
    char packetType_;
  };
  /**
   * Processes supported list of versions sent by the client
   */
  std::vector<uint8_t> processClientSupportedVersion(
      folly::IOBufQueue& readBuffer);

  /**
   * Prepares control buffer with a list of sockets in the given socket map.
   */
  int* FOLLY_NULLABLE prepareSocketControlBuf(
      std::vector<std::unique_ptr<TakeoverControlBufPacket>>& controlBuffers,
      const TakeoverSocketMap& socketMap,
      size_t extraFds);

  /**
   * Prepares control buffer with a list of quic sockets in the given socket map
   */
  void prepareControlBufForQuicSockets(
      std::vector<std::unique_ptr<TakeoverControlBufPacket>>& controlBuffers,
      const TakeoverQuicSocketMap& quicSocketMap);

  /**
   * Processes confirmation message from the client containing a list of
   * takenover sockets
   */
  void processTakeoverConfirmMessage(
      folly::IOBufQueue& readBuffer,
      TakeoverSocketMap& socketMap,
      TakeoverQuicSocketMap& quicSocketMap);

  /**
   * Prepare message with confirmed version to send to the client
   */
  std::unique_ptr<folly::IOBuf> prepareConfirmedVersionMsg(
      const ServerConfirmedVersionData& confirmedVersions);

  /**
   * Prepare non-control metadata about information about control
   */
  std::unique_ptr<folly::IOBuf> prepareSocketPayloadMetadata(char socketType);

 private:
  using ControlBuf = std::unique_ptr<TakeoverControlBufPacket>;
  /**
   * Helped function to create and setup ancillary data buffer
   * Returns pointer to the beginning of allocated space to write fd
   */
  int* FOLLY_NULLABLE makeControlBufPacket(
      std::vector<ControlBuf>& controlBuffers,
      size_t nfds,
      char packetType);

  bool confirmedTCPSocket(
      const folly::SocketAddress& address,
      TakeoverSocketMap& socketMap);

  bool confirmedQuicSocket(
      const folly::SocketAddress& address,
      TakeoverQuicSocketMap& quicSocketMap);
};
} // namespace sklb

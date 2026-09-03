/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include "socket-lb/SocketTakeoverCodecBase.h"
#include "socket-lb/SocketTakeoverTypes.h"

#include <folly/io/IOBuf.h>
#include <folly/io/IOBufQueue.h>

namespace sklb {

class SocketTakeoverClientCodec : public SocketTakeoverCodecBase {
 public:
  explicit SocketTakeoverClientCodec(uint8_t version)
      : SocketTakeoverCodecBase(version) {}

  ~SocketTakeoverClientCodec() override = default;

  /**
   * Prepare message with the given list of versions of takeover that client
   * supports (e.g. v1, v2)
   */
  std::unique_ptr<folly::IOBuf> prepareSupportedVersions(
      const std::vector<uint8_t>& versions);

  /**
   * Parse the version that server confirms *after* client sends
   * a list of all versions it supports
   */
  ServerConfirmedVersionData processConfirmedVersion(
      folly::IOBufQueue& readBuffer);

  /**
   * Creates confirmation message for each socket that the client successfully
   * takenover
   */
  std::unique_ptr<folly::IOBuf> prepareTakeoverConfirmation(
      TakeoverSocketMap& socketMap,
      TakeoverQuicSocketMap& quicSocketMap);

  /**
   * Parses all sockets encapsulated in the given msghdr and adds them to
   * the given TakeoverSocketMap
   */
  bool parseReceivedSockets(
      folly::IOBufQueue& readBuffer,
      msghdr* msg,
      TakeoverSocketMap& socketMap,
      TakeoverQuicSocketMap& quicSocketMap,
      bool fromPeerAddress = false);

  /**
   * Iov len for the buffer to recvmsg for control message.
   */
  uint64_t recvIovLen();

 private:
  void insertTakenoverSocket(
      const folly::SocketAddress& address,
      const TakeoverSocketData& socketData,
      TakeoverSocketMap& socketMap,
      TakeoverQuicSocketMap& quicSocketMap);

  void writeConfirmationMessageForSocket(
      TakeoverPacketBuilder& builder,
      const folly::SocketAddress& address,
      TakeoverSocketData& socketData);

 private:
  // states maintained while parsing received quic sockets
  enum class QuicParsingState : uint8_t {
    NOT_PARSING,
    PARSING_VIP,
    PARSING_TAKEOVER_SOCKET,
  };
  folly::SocketAddress currentQuicVip_;
  QuicParsingState quicParseState_{QuicParsingState::NOT_PARSING};
};
} // namespace sklb

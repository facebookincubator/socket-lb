/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include "socket-lb/SocketTakeoverClientSM.h"
#include "socket-lb/SocketTakeoverCodecBase.h"
#include "socket-lb/SocketTakeoverServerSM.h"
#include "socket-lb/SocketTakeoverTypes.h"

#include <folly/SocketAddress.h>
#include <folly/Unit.h>
#include <folly/io/Cursor.h>
#include <folly/io/IOBufQueue.h>
#include <folly/io/async/AsyncServerSocket.h>
#include <folly/io/async/AsyncSocket.h>
#include <folly/io/async/AsyncTimeout.h>
#include <folly/io/async/EventBase.h>
#include <algorithm>
#include <chrono>

namespace sklb {

namespace {
constexpr uint64_t kMinReadBuf = 1024;
constexpr uint64_t kMaxReadBuf = 2048;
} // anonymous namespace

class SocketTakeoverBase : public folly::EventHandler,
                           public folly::AsyncTimeout {
 public:
  SocketTakeoverBase(
      char const* path,
      folly::EventBase* eventBase,
      uint8_t version);

  virtual ~SocketTakeoverBase() override = default;

  void setSocketMap(TakeoverSocketMap&& socketMap) {
    socketMap_.swap(socketMap);
  }

  void setQuicSocketMap(TakeoverQuicSocketMap&& socketMap) {
    quicSocketMap_.swap(socketMap);
  }

  /**
   * Resets all the local states and unregisters event callbacks.
   * If 'done', clears the listening socket on the takeover server
   */
  virtual void reset(bool done = false);

 protected:
  ssize_t sendMessage(iovec* vec, size_t n_iovs, struct cmsghdr* controlMsg);

  /**
   * Helper function to send write buffer to the connected peer.
   * Returns true if all the data in writeBuf_ are sent.
   * Else it re-registers WRITE event to send remaining data and returns false.
   */
  bool sendData(struct cmsghdr* controlMessage = nullptr);

  /**
   * Helper function to receive non control data from the connected peer.
   * Returns the size of the received data in bytes.
   */
  ssize_t receiveData(
      uint64_t minBuf = kMinReadBuf,
      uint64_t maxBuf = kMaxReadBuf);

  /**
   * Helper method to receive data and check if it completely received data
   * corresponding to OPCODE. If not, it re-registers READ events.
   */
  bool receiveCompleteData(
      uint64_t minBuf = kMinReadBuf,
      uint64_t maxBuf = kMaxReadBuf);

  /**
   * Helper function to check if all the data for the given opcode is received.
   */
  bool receivedCompleteData(TAKEOVER_OPCODE opcode);

  /**
   * Helper function to check if all the data for an opcode is received.
   */
  bool isReceivedDataComplete();

  bool validOpcode(uint8_t opcodeVal);

  /**
   * Only reset read and write buffers filled in different states.
   */
  virtual void resetBuffer();

  virtual void onUnknownOpcodeReceived() = 0;

  // wrapper to encapsulate read buffer for control and data plane
  struct ReadBuffer {
    explicit ReadBuffer()
        : readBuffer_(folly::IOBufQueue::cacheChainLength()) {}
    uint8_t controlBuffer_[CMSG_SPACE(kScmMaxNumFds * sizeof(int))];

    msghdr* makeControlBuffer(uint64_t minBuf, uint64_t maxBuf) {
      memset(controlBuffer_, 0, sizeof(controlBuffer_));
      std::pair<void*, uint32_t> readBuffer =
          readBuffer_.preallocate(minBuf, maxBuf);
      op_.iov_base = readBuffer.first;
      op_.iov_len = std::min(maxBuf, (uint64_t)readBuffer.second);
      msg.msg_name = nullptr;
      msg.msg_namelen = 0;
      msg.msg_flags = 0;
      msg.msg_iov = &op_;
      msg.msg_iovlen = 1;
      msg.msg_control = (struct cmsghdr*)controlBuffer_;
      msg.msg_controllen = sizeof(controlBuffer_);
      return &msg;
    }

    msghdr* getControlMsgBuf() noexcept {
      return &msg;
    }

    folly::IOBufQueue& buf() noexcept {
      return readBuffer_;
    }

    struct msghdr msg;
    struct iovec op_;
    folly::IOBufQueue readBuffer_;
  };

  folly::EventBase* eventBase_;
  folly::SocketAddress address_;
  int fd_;
  TakeoverSocketMap socketMap_;
  TakeoverQuicSocketMap quicSocketMap_;
  // buffers for reading and writing data
  ReadBuffer readBuffer_;
  folly::IOBufQueue writeBuf_;
  uint8_t version_{kTakeoverVersion2};
  // Not feasible to continue to takeover process. Abort!
  bool aborted_{false};
  // states to drive takeover process
  TAKEOVER_OPCODE curOpcode_;
  bool unknownOpcodeRead_;
  // versions the server supports in the order of preference
  std::vector<uint8_t> supportedVersions_{kTakeoverVersion2};
  // Takeover version confirmation related data (e.g. includes takeover version,
  // quic takeover version and quic server id) that the old process sends to the
  // new process
  ServerConfirmedVersionData confirmationData_;
};

} // namespace sklb

/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include "socket-lb/SocketTakeoverTypes.h"

#include <folly/io/Cursor.h>
#include <folly/io/IOBuf.h>

namespace sklb {

/**
 * Abstraction for Takeover version confirmation related data
 * It includes takeover version, quic takeover version and quic server id
 * that the old process sends to the new process
 */
struct ServerConfirmedVersionData {
  explicit ServerConfirmedVersionData(
      uint8_t versionIn,
      uint8_t quicServerIdIn = 0,
      uint8_t quicTakeoverVersionIn = 1)
      : version(versionIn),
        quicServerId(quicServerIdIn),
        quicTakeoverVersion(quicTakeoverVersionIn) {}
  uint8_t version;
  uint8_t quicServerId;
  uint32_t quicTakeoverVersion;
};

class SocketTakeoverCodecBase {
 public:
  explicit SocketTakeoverCodecBase(uint8_t version) : version_(version) {}

  virtual ~SocketTakeoverCodecBase() = default;

  /**
   * Prepare message to let the sender know that the received opcode is invalid
   */
  std::unique_ptr<folly::IOBuf> prepareUnknownOpcodeResponse() {
    // the message is of length 0
    TakeoverPacketBuilder builder(0);
    return builder
        .writeBE<uint8_t>(
            static_cast<uint8_t>(TAKEOVER_OPCODE::UNKNOWN_OPCODE_RECEIVED))
        .writeBE<uint32_t>(0)
        .build();
  }

  void setVersion(uint8_t version) noexcept {
    version_ = version;
  }

 protected:
  // This is a wrapper for appender to avoid repeated code in ServerCodec and
  // ClientCodec for takeover
  class TakeoverPacketBuilder {
   public:
    TakeoverPacketBuilder(uint32_t payloadSize, bool withOpCode = true) {
      uint32_t bufSize =
          (withOpCode ? sizeof(uint8_t) : 0) + sizeof(uint32_t) + payloadSize;
      buf_ = folly::IOBuf::create(bufSize);
      appender_ = std::make_unique<folly::io::Appender>(buf_.get(), bufSize);
    }

    ~TakeoverPacketBuilder() = default;

    template <typename T>
    TakeoverPacketBuilder& writeBE(T value) {
      appender_->writeBE<T>(value);
      return *this;
    }

    TakeoverPacketBuilder& push(uint8_t* bytes, uint32_t len) {
      CHECK_NOTNULL(bytes);
      appender_->push(bytes, len);
      return *this;
    }

    std::unique_ptr<folly::IOBuf> build() {
      // coalesce to allow sending of data across multiple batches
      buf_->coalesce();
      return std::move(buf_);
    }

   private:
    std::unique_ptr<folly::IOBuf> buf_;
    std::unique_ptr<folly::io::Appender> appender_;
  };

  bool supportsOpcode(uint8_t version) {
    return version != 1;
  }

  uint8_t version_;
};
} // namespace sklb

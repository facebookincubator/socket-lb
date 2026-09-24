/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SocketTakeoverClientCodec.h"
#include "socket-lb/SocketTakeover.h"

#include <folly/Conv.h>
#include <folly/io/Cursor.h>
#include <sys/socket.h>

namespace sklb {

ServerConfirmedVersionData SocketTakeoverClientCodec::processConfirmedVersion(
    folly::IOBufQueue& readBuffer) {
  CHECK_NE(version_, 1);
  folly::io::Cursor cursor(readBuffer.front());
  cursor.readBE<uint8_t>(); // Advance the cursor past the opcode
  auto bytesProcessed = sizeof(uint8_t);

  uint32_t msgRem = cursor.readBE<uint32_t>();
  bytesProcessed += sizeof(uint32_t);
  if (msgRem < sizeof(uint8_t)) {
    auto errorMsg = folly::to<std::string>(
        "Received msg length=",
        msgRem,
        " is not enough to parse the confirmed version.");
    throw SocketTakeoverException(errorMsg);
  }
  uint8_t version = cursor.readBE<uint8_t>();
  bytesProcessed += msgRem;
  msgRem -= sizeof(uint8_t);

  ServerConfirmedVersionData confirmedVersions(version);
  // Check for quic server id: (opcode)     (id)
  auto expectedPayload = sizeof(uint8_t) + sizeof(uint8_t);
  if (msgRem > expectedPayload && cursor.canAdvance(expectedPayload)) {
    cursor.readBE<uint8_t>(); // Advance cursor past opcode
    confirmedVersions.quicServerId = cursor.readBE<uint8_t>();
    msgRem -= expectedPayload;
  }

  // Check for quic takeover version:
  expectedPayload = sizeof(uint8_t) + sizeof(uint32_t);
  if (msgRem > expectedPayload && cursor.canAdvance(expectedPayload)) {
    cursor.readBE<uint8_t>(); // Advance cursor past opcode
    confirmedVersions.quicTakeoverVersion = cursor.readBE<uint32_t>();
  }
  readBuffer.trimStart(bytesProcessed);
  return confirmedVersions;
}

bool SocketTakeoverClientCodec::parseReceivedSockets(
    folly::IOBufQueue& readBuffer,
    msghdr* msg,
    TakeoverSocketMap& socketMap,
    TakeoverQuicSocketMap& quicSocketMap,
    bool fromPeerAddress) {
  CHECK(msg);
  folly::io::Cursor cursor(readBuffer.front());
  auto bytesProcessed = 0;
  if (supportsOpcode(version_)) {
    TAKEOVER_OPCODE opcode = (TAKEOVER_OPCODE)cursor.readBE<uint8_t>();
    bytesProcessed += sizeof(uint8_t);
    DCHECK_EQ(opcode, TAKEOVER_OPCODE::SOCKET_PAYLOAD);

    uint32_t len = cursor.readBE<uint32_t>();
    bytesProcessed += sizeof(uint32_t);
    if (len != 1) {
      auto errorMsg = folly::to<std::string>(
          "Received unexpected length of bytes=",
          len,
          " while parsing received sockets");
      throw SocketTakeoverException(errorMsg);
    }
  }
  char readByte = (char)(cursor.readBE<uint8_t>());
  bytesProcessed += sizeof(uint8_t);
  readBuffer.trimStart(bytesProcessed);

  bool lastBatch = false;
  switch (readByte) {
    case kDoneByte:
      lastBatch = true;
      break;
    case kContByte:
      quicParseState_ = QuicParsingState::NOT_PARSING;
      break;
    case kQuicVipBeginByte:
      quicParseState_ = QuicParsingState::PARSING_VIP;
      break;
    case kQuicVipEndByte:
      quicParseState_ = QuicParsingState::PARSING_TAKEOVER_SOCKET;
      break;
    default:
      auto errorMsg = folly::to<std::string>(
          "Received unknown data byte during takeover: ", readByte);
      throw SocketTakeoverException(errorMsg);
  }

  for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(msg); cmsg != nullptr;
       cmsg = CMSG_NXTHDR(msg, cmsg)) {
    if (cmsg->cmsg_len >= CMSG_LEN(sizeof(int)) &&
        cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
      int* fds = (int*)CMSG_DATA(cmsg);
      uint32_t n_fds = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);

      for (uint32_t i = 0; i < n_fds; i++) {
        TakeoverSocketData socketData;
        socketData.socket = fds[i];
        folly::SocketAddress address;
        try {
          if (fromPeerAddress) {
            address.setFromPeerAddress(
                folly::NetworkSocket::fromFd(socketData.socket));
          } else {
            address.setFromLocalAddress(
                folly::NetworkSocket::fromFd(socketData.socket));
          }
        } catch (const std::exception& ex) {
          LOG(ERROR) << "Unable to determine takeover socket name: "
                     << ex.what();
          continue;
        }
        VLOG(5) << "Received socket from old process: " << address.describe();
        insertTakenoverSocket(
            std::move(address), socketData, socketMap, quicSocketMap);
      }
      if (quicParseState_ == QuicParsingState::PARSING_VIP) {
        // next step is to parse takeover
        // this is needed to if quic takeover socket is sent on the last batch
        quicParseState_ = QuicParsingState::PARSING_TAKEOVER_SOCKET;
      }
      break;
    }
  }
  return lastBatch;
}

void SocketTakeoverClientCodec::insertTakenoverSocket(
    const folly::SocketAddress& address,
    const TakeoverSocketData& socketData,
    TakeoverSocketMap& socketMap,
    TakeoverQuicSocketMap& quicSocketMap) {
  switch (quicParseState_) {
    case QuicParsingState::PARSING_VIP: {
      currentQuicVip_ = address;
      auto it = quicSocketMap.find(currentQuicVip_);
      if (it != quicSocketMap.end()) {
        // we're parsing quic sockets for a quic vip - append this fd
        // to the list
        auto& takeoverSocketData = it->second.first;
        takeoverSocketData.sockets.push_back(socketData.socket);
      } else {
        std::pair<TakeoverSocketData, TakeoverSocketData> takenoverQuicSockets;
        // begin inserting fds for this quic vip
        takenoverQuicSockets.first = socketData;
        takenoverQuicSockets.first.sockets.push_back(socketData.socket);
        quicSocketMap.insert(
            std::make_pair(address, std::move(takenoverQuicSockets)));
      }

    } break;
    case QuicParsingState::PARSING_TAKEOVER_SOCKET: {
      auto it = quicSocketMap.find(currentQuicVip_);
      if (it != quicSocketMap.end()) {
        it->second.second = socketData;
      } else {
        LOG(ERROR) << "Unable to match the received address= "
                   << address.describe()
                   << " with the current QUIC vip in process="
                   << currentQuicVip_.describe();
      }
      DCHECK(!currentQuicVip_.empty());
      currentQuicVip_.reset();
      quicParseState_ = QuicParsingState::NOT_PARSING;
    } break;
    case QuicParsingState::NOT_PARSING:
      // this is a tcp vip
      auto it = socketMap.find(address);
      if (it != socketMap.end()) {
        // we're parsing sockets for a vip - append this fd
        // to the list that already exists
        VLOG(3) << "takeover client received multiple FD for TCP vip="
                << address << ", fd=" << socketData.socket;
        auto& sockets = it->second.sockets;
        // we also need to insert the one that already exisits
        if (sockets.size() == 0) {
          sockets.push_back(it->second.socket);
          // clear this to force clients to takeover all sockets, and avoid
          // potential socket leaks
          it->second.socket = -1;
        }
        // now insert this fd
        sockets.push_back(socketData.socket);
      } else {
        VLOG(2) << "takeover: creating new entry for TCP vip=" << address
                << ", received fd=" << socketData.socket;
        TakeoverSocketData socketDataCopy(socketData);
        socketDataCopy.socket = socketData.socket;
        socketMap.insert(std::make_pair(address, std::move(socketDataCopy)));
      }
      break;
  }
}

std::unique_ptr<folly::IOBuf>
SocketTakeoverClientCodec::prepareTakeoverConfirmation(
    TakeoverSocketMap& socketMap,
    TakeoverQuicSocketMap& quicSocketMap) {
  // compute the length of the message
  uint32_t payloadSize = 0;
  for (const auto& mapit : socketMap) {
    // send confirmation for only takenover sockets
    if (mapit.second.takenOver) {
      payloadSize += sizeof(uint32_t) + mapit.first.getActualSize();
    }
  }

  for (const auto& mapit : quicSocketMap) {
    if (mapit.second.first.takenOver) {
      payloadSize += sizeof(uint32_t) + mapit.first.getActualSize();
    }
  }

  TakeoverPacketBuilder builder(payloadSize, supportsOpcode(version_));
  if (supportsOpcode(version_)) {
    builder.writeBE<uint8_t>(
        static_cast<uint8_t>(TAKEOVER_OPCODE::CONFIRMATION_MESSAGE));
  }
  // Serialize length
  builder.writeBE<uint32_t>(payloadSize);

  // Serialize taken over sockets
  for (auto& mapit : socketMap) {
    writeConfirmationMessageForSocket(builder, mapit.first, mapit.second);
  }
  for (auto& mapit : quicSocketMap) {
    writeConfirmationMessageForSocket(builder, mapit.first, mapit.second.first);
  }
  return builder.build();
}

void SocketTakeoverClientCodec::writeConfirmationMessageForSocket(
    TakeoverPacketBuilder& builder,
    const folly::SocketAddress& address,
    TakeoverSocketData& socketData) {
  if (socketData.takenOver) {
    sockaddr_storage addrStorage;
    uint32_t socklen = address.getAddress(&addrStorage);
    builder.writeBE<uint32_t>(socklen);
    builder.push((uint8_t*)&addrStorage, socklen);
  } else {
    VLOG(2) << "New process did not takeover address=" << address.describe();
    // close it if we don't need it
    ::close(socketData.socket);
    socketData.socket = -1;
    if (socketData.sockets.size() > 0) {
      VLOG(2) << "Closing " << socketData.sockets.size()
              << " dup'ed sockets for address=" << address.describe();
      for (auto socket : socketData.sockets) {
        ::close(socket);
      }
      socketData.sockets.clear();
    }
  }
}

std::unique_ptr<folly::IOBuf>
SocketTakeoverClientCodec::prepareSupportedVersions(
    const std::vector<uint8_t>& versions) {
  uint32_t payloadSize = sizeof(uint8_t) * versions.size();
  TakeoverPacketBuilder builder(payloadSize);

  builder
      .writeBE<uint8_t>(
          static_cast<uint8_t>(TAKEOVER_OPCODE::SUPPORTED_VERSIONS))
      .writeBE<uint32_t>(payloadSize);
  for (const auto& it : versions) {
    builder.writeBE<uint8_t>(it);
  }
  return builder.build();
}

uint64_t SocketTakeoverClientCodec::recvIovLen() {
  //             OPCODE        Len               packetType
  return sizeof(uint8_t) + sizeof(uint32_t) + sizeof(uint8_t);
}
} // namespace sklb

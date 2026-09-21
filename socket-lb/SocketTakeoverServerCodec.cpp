/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SocketTakeoverServerCodec.h"

#include <folly/Conv.h>
#include <folly/io/Cursor.h>
#include <folly/io/IOBufQueue.h>

namespace {
constexpr uint32_t maxAddrLen = 1024 * 1024;
}

namespace sklb {

int* SocketTakeoverServerCodec::makeControlBufPacket(
    std::vector<ControlBuf>& controlBuffers,
    size_t nfds,
    char packetType) {
  size_t msglen = CMSG_LEN(sizeof(int) * nfds);
  std::unique_ptr<uint8_t[]> cmsgBuf(new uint8_t[msglen]);
  struct cmsghdr* cmsg = (struct cmsghdr*)cmsgBuf.get();
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = msglen;
  ControlBuf ctrlBufPkt = std::make_unique<TakeoverControlBufPacket>(
      std::move(cmsgBuf), packetType);
  controlBuffers.emplace_back(std::move(ctrlBufPkt));
  return (int*)CMSG_DATA(controlBuffers.back()->getCmsg());
}

int* FOLLY_NULLABLE SocketTakeoverServerCodec::prepareSocketControlBuf(
    std::vector<ControlBuf>& controlBuffers,
    const TakeoverSocketMap& socketMap,
    size_t extraFds) {
  auto it = socketMap.cbegin();
  while (it != socketMap.cend()) {
    size_t socksPerBatch = 0;
    const auto& sockets = it->second.sockets;
    // Either write all the sockets in the vector 'sockets' or just one single
    // socket (in TakeoverSocketData.socket), but do not do both
    if (sockets.empty()) {
      if (it->second.socket == -1) {
        VLOG(2) << "No takenover listening socket for the TCP vip=" << it->first
                << ". Skip to parsing next TCP vip";
        it++;
        continue;
      } else {
        socksPerBatch = 1;
        int* fdPtr =
            makeControlBufPacket(controlBuffers, socksPerBatch, kContByte);
        *fdPtr = it->second.socket;
        fdPtr++;
        it++;
        continue;
      }
    }
    // count number of valid sockets to pre-allocate space for for them
    for (auto sock : sockets) {
      if (sock != -1) {
        socksPerBatch++;
      }
    }
    // NOTE the there's a limitation in kernel that prevents from sending more
    // than 256 fds at a time. Since we send one batch per vip, it should be
    // enough forseeable future.
    int* fdPtr = makeControlBufPacket(controlBuffers, socksPerBatch, kContByte);
    // write each valid socket fd
    for (auto sock : sockets) {
      if (sock != -1) {
        *fdPtr = sock;
        fdPtr++;
      }
    }
    it++;
  }

  // allocate extra space for 'extraFds (i.e. unix sockets)' and return
  // the pointer to the beginning of the allocation
  return makeControlBufPacket(controlBuffers, extraFds, kDoneByte);
}

void SocketTakeoverServerCodec::prepareControlBufForQuicSockets(
    std::vector<ControlBuf>& controlBuffers,
    const TakeoverQuicSocketMap& quicSocketMap) {
  auto it = quicSocketMap.cbegin();
  while (it != quicSocketMap.cend()) {
    // write a pair of quic socket specific to each quic vip
    const auto& takeoverSocketPair = it->second;
    if (takeoverSocketPair.first.sockets.empty()) {
      // there's no takenover listening socket for this quic vip. Skip.
      it++;
      continue;
    }
    int* fdPtr = makeControlBufPacket(
        controlBuffers,
        takeoverSocketPair.first.sockets.size(),
        kQuicVipBeginByte);
    for (auto sock : takeoverSocketPair.first.sockets) {
      *fdPtr = sock;
      fdPtr++;
    }
    if (takeoverSocketPair.second.socket == -1) {
      it++;
      continue;
    }
    fdPtr = makeControlBufPacket(controlBuffers, 1, kQuicVipEndByte);
    *fdPtr = takeoverSocketPair.second.socket;
    it++;
  }
}

std::vector<uint8_t> SocketTakeoverServerCodec::processClientSupportedVersion(
    folly::IOBufQueue& readBuffer) {
  CHECK_NE(version_, 1);
  folly::io::Cursor cursor(readBuffer.front());
  TAKEOVER_OPCODE opcode = (TAKEOVER_OPCODE)cursor.readBE<uint8_t>();
  auto bytesProcessed = sizeof(uint8_t);
  DCHECK_EQ(opcode, TAKEOVER_OPCODE::SUPPORTED_VERSIONS);

  uint32_t numVersions = cursor.readBE<uint32_t>();
  bytesProcessed += sizeof(uint32_t);
  if (numVersions > kMaxTakeoverVersions) {
    return {};
  }
  std::vector<uint8_t> clientVersions(numVersions);
  for (int i = 0; i < numVersions; i++) {
    if (!cursor.canAdvance(sizeof(uint8_t))) {
      throw SocketTakeoverException(
          folly::to<std::string>(
              "Cannot read versions sent by client, opcode=.", opcode));
    }
    clientVersions.push_back(cursor.readBE<uint8_t>());
  }
  bytesProcessed += numVersions;
  readBuffer.trimStart(bytesProcessed);
  return clientVersions;
}

void SocketTakeoverServerCodec::processTakeoverConfirmMessage(
    folly::IOBufQueue& readBuffer,
    TakeoverSocketMap& socketMap,
    TakeoverQuicSocketMap& quicSocketMap) {
  folly::io::Cursor cursor(readBuffer.front());
  if (supportsOpcode(version_)) {
    TAKEOVER_OPCODE opcode = (TAKEOVER_OPCODE)cursor.readBE<uint8_t>();
    DCHECK_EQ(opcode, TAKEOVER_OPCODE::CONFIRMATION_MESSAGE);
  }
  uint32_t msglen = cursor.readBE<uint32_t>();
  while (msglen > 0) {
    // read one sock addr
    uint32_t addrlen = cursor.readBE<uint32_t>();
    if (addrlen > maxAddrLen) {
      throw SocketTakeoverException(
          folly::to<std::string>("address length exceeded - ", addrlen));
    }
    msglen -= sizeof(uint32_t);
    struct sockaddr* sockaddr = nullptr;
    std::unique_ptr<uint8_t[]> sockaddrBuf;
    auto peekResult = cursor.peek();
    if (peekResult.size() >= addrlen) {
      // the address is contiguous in the queue
      sockaddr = (struct sockaddr*)peekResult.data();
      cursor.skip(addrlen);
    } else {
      // the address is not contiguous, copy it to a local buffer
      sockaddrBuf.reset(new uint8_t[addrlen]);
      cursor.pull(sockaddrBuf.get(), addrlen);
      sockaddr = (struct sockaddr*)sockaddrBuf.get();
    }
    msglen -= addrlen;
    folly::SocketAddress address;
    try {
      CHECK_NOTNULL(sockaddr);
      address.setFromSockaddr(sockaddr, addrlen);
    } catch (const std::exception& ex) {
      LOG(ERROR) << "New server confirmed invalid address: addrlen=" << addrlen
                 << " ex=" << ex.what();
      continue;
    }

    bool addressTakenover = false;
    addressTakenover = confirmedQuicSocket(address, quicSocketMap);
    addressTakenover |= confirmedTCPSocket(address, socketMap);
    if (!addressTakenover) {
      // invalid confirmation address, log and continue
      LOG(ERROR) << "New server confirmed unregistered address="
                 << address.describe();
      continue;
    }
    VLOG(2) << "New process took over: " << address.describe();
  }
}

bool SocketTakeoverServerCodec::confirmedTCPSocket(
    const folly::SocketAddress& address,
    TakeoverSocketMap& socketMap) {
  // look up this address in the map of sockets we're serving
  auto it = socketMap.find(address);
  if (it == socketMap.end()) {
    return false;
  }
  // mark this socket as taken over
  it->second.takenOver = true;
  if (it->second.callback != nullptr) {
    TakeoverCallback* callback = it->second.callback;
    it->second.callback = nullptr;
    callback->takeoverComplete();
  }
  return true;
}

bool SocketTakeoverServerCodec::confirmedQuicSocket(
    const folly::SocketAddress& address,
    TakeoverQuicSocketMap& quicSocketMap) {
  auto it = quicSocketMap.find(address);
  if (it == quicSocketMap.end()) {
    // Not a Quic vip
    return false;
  }
  // mark this socket as taken over
  auto& takeoverSocketPair = it->second;
  takeoverSocketPair.first.takenOver = true;
  if (takeoverSocketPair.first.callback != nullptr) {
    TakeoverCallback* callback = takeoverSocketPair.first.callback;
    takeoverSocketPair.first.callback = nullptr;
    callback->takeoverComplete();
  }
  return true;
}

std::unique_ptr<folly::IOBuf>
SocketTakeoverServerCodec::prepareConfirmedVersionMsg(
    const ServerConfirmedVersionData& confirmedVersions) {
  // Payload:
  //     takeover version:        sizeof(version_)
  //     quic server id:          (opcode + uint8_t)
  //     quic takeover protocol:  (opcode + uint32_t)
  uint32_t payloadSize = sizeof(version_) + sizeof(TAKEOVER_OPCODE::SERVER_ID) +
      sizeof(confirmedVersions.quicServerId) +
      sizeof(TAKEOVER_OPCODE::QUIC_TAKEOVER_PROTOCOL_VERSION) +
      sizeof(confirmedVersions.quicTakeoverVersion);
  TakeoverPacketBuilder builder(payloadSize);
  return builder
      .writeBE<uint8_t>(
          static_cast<uint8_t>(TAKEOVER_OPCODE::COMFIRMED_VERSION))
      .writeBE<uint32_t>(payloadSize)
      .writeBE<uint8_t>(version_)
      .writeBE<uint8_t>(static_cast<uint8_t>(TAKEOVER_OPCODE::SERVER_ID))
      .writeBE<uint8_t>(confirmedVersions.quicServerId)
      .writeBE<uint8_t>(
          static_cast<uint8_t>(TAKEOVER_OPCODE::QUIC_TAKEOVER_PROTOCOL_VERSION))
      .writeBE<uint32_t>(confirmedVersions.quicTakeoverVersion)
      .build();
}

std::unique_ptr<folly::IOBuf>
SocketTakeoverServerCodec::prepareSocketPayloadMetadata(char socketType) {
  uint32_t payloadSize = sizeof(socketType);
  TakeoverPacketBuilder builder(payloadSize);
  return builder
      .writeBE<uint8_t>(static_cast<uint8_t>(TAKEOVER_OPCODE::SOCKET_PAYLOAD))
      .writeBE<uint32_t>(payloadSize)
      .writeBE<uint8_t>(socketType)
      .build();
}

} // namespace sklb

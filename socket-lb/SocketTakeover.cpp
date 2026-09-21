/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SocketTakeover.h"

namespace sklb {

SocketTakeoverBase::SocketTakeoverBase(
    char const* path,
    folly::EventBase* eventBase,
    uint8_t version)
    : folly::EventHandler(),
      eventBase_(eventBase),
      fd_(-1),
      writeBuf_(folly::IOBufQueue::cacheChainLength()),
      version_(version),
      curOpcode_(TAKEOVER_OPCODE::NULL_OP),
      unknownOpcodeRead_(false),
      confirmationData_(version) {
  // Use a path in the abstract namespace to avoid issues with creating
  // and cleaning up files.
  std::string abstractPath(1, 0);
  abstractPath.append(path);
  address_.setFromPath(abstractPath);
  if (eventBase) {
    EventHandler::attachEventBase(eventBase);
    AsyncTimeout::attachEventBase(eventBase);
  }
  // Takeover v1 is not supported.
  CHECK(version >= kTakeoverVersion2);
}

ssize_t SocketTakeoverBase::sendMessage(
    iovec* vec,
    size_t n_iovs,
    struct cmsghdr* controlMessage) {
  struct msghdr msg;
  msg.msg_name = nullptr;
  msg.msg_namelen = 0;
  msg.msg_iov = vec;
  msg.msg_iovlen = n_iovs;
  msg.msg_control = controlMessage;
  msg.msg_controllen =
      (controlMessage != nullptr) ? controlMessage->cmsg_len : 0;
  msg.msg_flags = 0;
  ssize_t rc = ::sendmsg(fd_, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
  if (rc < 0) {
    if (errno == EAGAIN) {
      VLOG(2) << "EAGAIN received on write. Wait for next WRITE ready";
      registerHandler(WRITE);
      return 0;
    } else {
      return -1;
    }
  } else {
    CHECK(rc != 0);
    return rc;
  }
}

bool SocketTakeoverBase::sendData(struct cmsghdr* controlMessage) {
  if (writeBuf_.empty()) {
    LOG(ERROR) << "No buffer available to write takeover data";
    reset();
    return false;
  }
  struct iovec iov;
  auto buf = writeBuf_.front();
  auto len = writeBuf_.chainLength();
  CHECK_EQ(1, buf->fillIov(&iov, len).numIovecs);
  ssize_t bytes = sendMessage(&iov, 1, controlMessage);
  if (bytes < 0) {
    LOG(ERROR) << "error writing takeover data, errno=" << errno;
    // clean up since there is no way to proceed takeover
    aborted_ = true;
    reset();
  } else if (bytes > 0) {
    writeBuf_.trimStart(bytes);
    if (bytes >= len) {
      // we're done.
      return true;
    } else {
      VLOG(5) << "need to resend the remaining " << (len - bytes) << " amount";
      registerHandler(folly::EventHandler::WRITE);
    }
  }
  return false;
}

ssize_t SocketTakeoverBase::receiveData(uint64_t minBuf, uint64_t maxBuf) {
  ssize_t bytes =
      recvmsg(fd_, readBuffer_.makeControlBuffer(minBuf, maxBuf), MSG_DONTWAIT);
  if (bytes < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      VLOG(2) << "read is blocked during takeover. Try again.";
      registerHandler(folly::EventHandler::READ);
    } else {
      // other error
      LOG(ERROR) << "Read error during takeover, errno=" << errno;
      // Note: we must not crash client on takeover failure
      aborted_ = true;
    }
  } else if (bytes == 0) {
    LOG(ERROR) << "Premature EOF received on read during takeover";
    aborted_ = true;
  } else {
    readBuffer_.buf().postallocate(bytes);
  }
  return bytes;
}

bool SocketTakeoverBase::isReceivedDataComplete() {
  // Note: this method must remain idompotent
  uint32_t bytesRead = readBuffer_.buf().chainLength();
  //                OPCODE                 Payload Size
  if (bytesRead < (sizeof(uint8_t) + sizeof(uint32_t))) {
    // not enough bytes read. Try again.
    return false;
  }

  folly::io::Cursor cursor(readBuffer_.buf().front());
  uint8_t opcodeVal = cursor.readBE<uint8_t>();
  if (!validOpcode(opcodeVal)) {
    unknownOpcodeRead_ = true;
    // no need to fetch more data
    return true;
  }
  curOpcode_ = (TAKEOVER_OPCODE)opcodeVal;
  if (curOpcode_ == TAKEOVER_OPCODE::GOING_AWAY ||
      curOpcode_ == TAKEOVER_OPCODE::NULL_OP) {
    VLOG(3) << "cannot complete takeover process. Received opcode="
            << curOpcode_;
    aborted_ = true;
    return false;
  }
  if (!cursor.canAdvance(sizeof(uint32_t))) {
    VLOG(4) << "Cannot read payload size for opcode=" << curOpcode_;
    return false;
  }
  uint32_t len = cursor.readBE<uint32_t>();
  return (bytesRead >= sizeof(uint8_t) + sizeof(uint32_t) + len);
}

bool SocketTakeoverBase::receiveCompleteData(uint64_t minBuf, uint64_t maxBuf) {
  ssize_t bytes = receiveData(minBuf, maxBuf);
  if (aborted_ || bytes <= 0) {
    return false;
  }
  if (!isReceivedDataComplete()) {
    VLOG(5) << "need to read more data. Registering READ event";
    registerHandler(folly::EventHandler::READ);
    return false;
  }

  // read OPCODE that is unknown
  if (unknownOpcodeRead_) {
    onUnknownOpcodeReceived();
    return false;
  }
  return true;
}

bool SocketTakeoverBase::validOpcode(uint8_t opcodeVal) {
  return opcodeVal < (uint8_t)TAKEOVER_OPCODE::NULL_OP;
}

void SocketTakeoverBase::resetBuffer() {
  readBuffer_.buf().move();
  writeBuf_.move();
  aborted_ = false;
  curOpcode_ = TAKEOVER_OPCODE::NULL_OP;
}

void SocketTakeoverBase::reset(bool /* unused */) {
  unregisterHandler();
  resetBuffer();
  if (fd_ != -1) {
    close(fd_);
    fd_ = -1;
    changeHandlerFD(folly::NetworkSocket::fromFd(-1));
  }
  cancelTimeout();
}

std::ostream& operator<<(std::ostream& os, TAKEOVER_OPCODE opcode) {
  switch (opcode) {
    case TAKEOVER_OPCODE::SUPPORTED_VERSIONS:
      os << "SUPPORTED_VERSIONS";
      break;
    case TAKEOVER_OPCODE::COMFIRMED_VERSION:
      os << "COMFIRMED_VERSION";
      break;
    case TAKEOVER_OPCODE::SOCKET_PAYLOAD:
      os << "SOCKET_PAYLOAD";
      break;
    case TAKEOVER_OPCODE::CONFIRMATION_MESSAGE:
      os << "CONFIRMATION_MESSAGE";
      break;
    case TAKEOVER_OPCODE::GOING_AWAY:
      os << "GOING_AWAY";
      break;
    case TAKEOVER_OPCODE::SERVER_ID:
      os << "SERVER_ID";
      break;
    case TAKEOVER_OPCODE::QUIC_TAKEOVER_PROTOCOL_VERSION:
      os << "QUIC_TAKEOVER_PROTOCOL_VERSION";
      break;
    case TAKEOVER_OPCODE::UNKNOWN_OPCODE_RECEIVED:
      os << "UNKNOWN_OPCODE_RECEIVED";
      break;
    case TAKEOVER_OPCODE::NULL_OP:
      os << "NULL_OP";
      break;
  }
  return os;
}

} // namespace sklb

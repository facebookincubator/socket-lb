/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SocketTakeoverClient.h"

#include <algorithm>

using folly::AsyncSocket;
using folly::SocketAddress;

namespace sklb {

using ClientState = SocketTakeoverClientSM::State;
using ClientEvent = SocketTakeoverClientSM::Event;

SocketTakeoverClient::SocketTakeoverClient(
    char const* path,
    bool fromPeerAddress,
    uint8_t version)
    : SocketTakeoverBase(path, nullptr, version),
      codec_(version),
      success_(false),
      fromPeerAddress_(fromPeerAddress),
      state_{SocketTakeoverClientSMData::State::Connect},
      lastKnownState_{SocketTakeoverClientSMData::State::Connect} {
  EventHandler::attachEventBase(&clientEventBase_);
  AsyncTimeout::attachEventBase(&clientEventBase_);
}

bool SocketTakeoverClient::takeover(std::chrono::milliseconds timeout) {
  transportSocket_ = AsyncSocket::newSocket(&clientEventBase_);
  if (timeout.count() > 0) {
    scheduleTimeout(timeout.count());
  }
  transportSocket_->connect(this, address_);
  clientEventBase_.loop();
  if (!socketMap_.empty()) {
    return true;
  }
  return false;
}

void SocketTakeoverClient::handlerReady(uint16_t events) noexcept {
  CHECK_NE((events & (READ | WRITE)), (READ | WRITE));
  if (events & READ) {
    onReadReady();
  } else if (events & WRITE) {
    onWriteReady();
  }
}

void SocketTakeoverClient::onUnknownOpcodeReceived() {
  resetBuffer();
  lastKnownState_ = state_;
  SocketTakeoverClientSM::transit(state_, ClientEvent::onUnknownOpcodeReceived);
  registerHandler(folly::EventHandler::WRITE);
}

void SocketTakeoverClient::onReadReady() {
  switch (state_) {
    case ClientState::WaitingForConfirmedVersion: {
      if (!receiveCompleteData()) {
        return;
      }
      try {
        confirmationData_ = codec_.processConfirmedVersion(readBuffer_.buf());
      } catch (const SocketTakeoverException& e) {
        LOG(ERROR)
            << "Exception during parsing of confirmed version from the server: "
            << e.what() << ". Resetting the takeover process on client.";
        aborted_ = true;
        break;
      }
      if (std::find(
              std::begin(supportedVersions_),
              std::end(supportedVersions_),
              confirmationData_.version) == std::end(supportedVersions_)) {
        LOG(ERROR) << "Version: " << confirmationData_.version
                   << " sent by server is not supported. Aborting.";
        aborted_ = true;
        break;
      }
      version_ = confirmationData_.version;
      codec_.setVersion(version_);
      SocketTakeoverClientSM::transit(
          state_, ClientEvent::onConfirmedVersionReceived);
      if (!readBuffer_.buf().empty() && isReceivedDataComplete()) {
        onReceiveSockets();
      } else {
        registerHandler(folly::EventHandler::READ);
      }
      break;
    }
    case ClientState::WaitingForSockets:
      onReceiveSockets();
      break;
    case ClientState::TakeoverConfirmationSent:
      // done
      reset(true);
      success_ = true;
      break;
    // states where READ should not have been called.
    case ClientState::Connect:
      LOG(FATAL) << "READ event registered before client is connected";
    case ClientState::SendSupportedVersions:
      [[fallthrough]];
    case ClientState::SendTakeoverConfirmation:
      [[fallthrough]];
    case ClientState::RespondToUnknownOpcode:
      LOG(FATAL) << "READ event received when the WRITE is expected for state="
                 << state_;
  }
  if (aborted_) {
    // something went horribly wrong
    reset(false);
    return;
  }
}

void SocketTakeoverClient::onReceiveSockets() {
  if (receiveTransferredSockets()) {
    VLOG(10) << "Done receiving all the sockets at the client";
    resetBuffer();
    SocketTakeoverClientSM::transit(state_, ClientEvent::onSocketsTakenOver);
  }
}

void SocketTakeoverClient::onWriteReady() {
  switch (state_) {
    case ClientState::SendSupportedVersions:
      if (writeBuf_.empty()) {
        // for now just send the version client is instantiated with:
        std::vector<uint8_t> versions{version_};
        writeBuf_.append(codec_.prepareSupportedVersions(versions));
      }
      if (sendData()) {
        resetBuffer();
        registerHandler(folly::EventHandler::READ);
        SocketTakeoverClientSM::transit(
            state_, ClientEvent::onSupportedVersionsSent);
      }
      break;
    case ClientState::SendTakeoverConfirmation:
      if (writeBuf_.empty()) {
        writeBuf_.append(
            codec_.prepareTakeoverConfirmation(socketMap_, quicSocketMap_));
      }
      if (sendData()) {
        SocketTakeoverClientSM::transit(
            state_, ClientEvent::onTakeoverConfirmationSent);
        // we're done. Cleanup buffers.
        reset(true);
        success_ = true;
      }
      break;
    case ClientState::RespondToUnknownOpcode:
      if (writeBuf_.empty()) {
        writeBuf_.append(codec_.prepareUnknownOpcodeResponse());
      }
      if (sendData()) {
        resetBuffer();
        // restore the last state and listen to client for message
        state_ = lastKnownState_;
        registerHandler(folly::EventHandler::READ);
      }
      break;
    // States where WRITE shouldn't have been called
    case ClientState::Connect:
      LOG(FATAL) << "WRITE event registered before client is connected";
    case ClientState::WaitingForConfirmedVersion:
      [[fallthrough]];
    case ClientState::WaitingForSockets:
      [[fallthrough]];
    case ClientState::TakeoverConfirmationSent:
      LOG(FATAL) << "WRITE event received when the READ is expected for state="
                 << state_;
  }
  if (aborted_) {
    // something went wrong. Bail out.
    reset(false);
    return;
  }
}

bool SocketTakeoverClient::receiveTransferredSockets() {
  bool lastBatch = false;
  do {
    if (!readBuffer_.buf().empty()) {
      auto msg = readBuffer_.getControlMsgBuf();
      if (msg->msg_flags & MSG_CTRUNC) {
        LOG(ERROR) << "Control message truncated during takeover";
        reset();
        return false;
      }
      try {
        lastBatch = codec_.parseReceivedSockets(
            readBuffer_.buf(),
            msg,
            socketMap_,
            quicSocketMap_,
            fromPeerAddress_);
      } catch (SocketTakeoverException const& e) {
        LOG(ERROR) << "Exception on parsing takenover sockets: " << e.what()
                   << ". Resetting the takeover process on client.";
        reset();
        return false;
      }
    }
  } while (!lastBatch &&
           receiveCompleteData(codec_.recvIovLen(), codec_.recvIovLen()));
  if (lastBatch) {
    cancelTimeout();
    return true;
  }
  return false;
}

int SocketTakeoverClient::getSocket(const SocketAddress& address) {
  int result = -1;
  auto it = socketMap_.find(address);
  if (it != socketMap_.end()) {
    result = it->second.socket;
    it->second.takenOver = true;
    if (result < 0) {
      LOG(ERROR) << "takeover client did not receive valid socket for address="
                 << address;
    }

    // the older process sent more than one fd for this vip, but this client
    // only wants one. In such case, we need to ::close all the unused fds to
    // avoid socket / connection leaks.
    if (it->second.sockets.size() > 0) {
      LOG(ERROR) << "Takeover client received more than one fd for vip="
                 << address << ", but only one fd is need. Closing all others.";
      for (auto sock : it->second.sockets) {
        ::close(sock);
      }
      // closed all sockets, so clear it.
      it->second.sockets.clear();
    }
  }
  return result;
}

const std::vector<int>& SocketTakeoverClient::getAllSocketsForQuicVip(
    const folly::SocketAddress& address) noexcept {
  auto it = quicSocketMap_.find(address);
  if (it != quicSocketMap_.end()) {
    auto& takeoverSocketPair = it->second;
    // we send confirmation to the (old) server for those sockets that are
    // marked as 'takenOver'.
    takeoverSocketPair.first.takenOver = true;
    return takeoverSocketPair.first.sockets;
  }
  static const std::vector<int> empty;
  return empty;
}

const std::vector<int>& SocketTakeoverClient::getAllSocketsForTcpVip(
    const folly::SocketAddress& address) noexcept {
  auto it = socketMap_.find(address);
  if (it != socketMap_.end()) {
    it->second.takenOver = true;
    // close the unused socket fd, if any to avoid leak
    if (it->second.socket != -1) {
      LOG(ERROR) << "Takeover client received socket fd for vip=" << address
                 << ", but is not used. Closing it.";
      ::close(it->second.socket);
    }
    return it->second.sockets;
  }
  static const std::vector<int> empty;
  return empty;
}

int SocketTakeoverClient::getQuicTakeoverHandlerSocket(
    const folly::SocketAddress& address) noexcept {
  auto it = quicSocketMap_.find(address);
  if (it != quicSocketMap_.end()) {
    return it->second.second.socket;
  }
  return -1;
}

void SocketTakeoverClient::sendConfirmation(std::chrono::milliseconds timeout) {
  if (writeBuf_.empty()) {
    writeBuf_.append(
        codec_.prepareTakeoverConfirmation(socketMap_, quicSocketMap_));
  }
  if (timeout.count() > 0) {
    scheduleTimeout(timeout.count());
  }
  registerHandler(folly::EventHandler::WRITE);
  clientEventBase_.loop();
}

void SocketTakeoverClient::trySendConfirmation() {
  if (sendData()) {
    // we're done. Cleanup buffers.
    reset(true);
    success_ = true;
  }
}

} // namespace sklb

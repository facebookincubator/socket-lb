/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SocketTakeoverServer.h"
#include "socket-lb/flags.h"

#include <folly/Conv.h>
#include <folly/io/Cursor.h>
#include <folly/io/async/AsyncServerSocket.h>
#include <algorithm>

using folly::AsyncServerSocket;
using folly::EventBase;
using folly::SocketAddress;
using folly::io::Cursor;

namespace sklb {

using ServerEvent = SocketTakeoverServerSM::Event;

SocketTakeoverServer::SocketTakeoverServer(
    char const* path,
    int fd,
    EventBase* eventBase,
    TakeoverCallback* callback,
    uint8_t version)
    : SocketTakeoverBase(path, eventBase, version),
      callback_(callback),
      codec_(version),
      nextToSend_(0),
      state_(ServerState::Start),
      lastKnownState_(ServerState::Start) {
  serverSocket_ = AsyncServerSocket::newSocket(eventBase);
  if (fd >= 0) {
    serverSocket_->useExistingSocket(folly::NetworkSocket::fromFd(fd));
  }
}

folly::SemiFuture<folly::Unit> SocketTakeoverServer::updateSocketMap(
    TakeoverSocketMap&& socketMap) {
  return via(eventBase_)
      .thenValue([this, s = std::move(socketMap)](auto&&) mutable {
        setSocketMap(std::move(s));
        controlBuffers_.clear();
        codec_.prepareSocketControlBuf(controlBuffers_, socketMap_, 0);
      });
}

void SocketTakeoverServer::bind(const folly::SocketAddress& addr) {
  try {
    CHECK(serverSocket_);
    // Bind if we need to
    if (serverSocket_->getNetworkSocket().toFd() < 0) {
      VLOG(2) << "Binding to the address for socket takeover";
      serverSocket_->bind(addr);
    }
    TakeoverSocketData socketData(
        serverSocket_->getNetworkSocket().toFd(), false, nullptr);
    unixTakeoverSocketMap_.insert(std::make_pair(addr, std::move(socketData)));
  } catch (...) {
    auto ex = folly::exception_wrapper(std::current_exception());
    invokeErrorCallback(ex, true /* fatal */);
  }
}

void SocketTakeoverServer::start() {
  // +1 for the takeover Unix Domain Socket fd
  controlBuffers_.clear();
  codec_.prepareControlBufForQuicSockets(controlBuffers_, quicSocketMap_);
  VLOG(2) << "prepared ctrl buf for " << quicSocketMap_.size()
          << " quic sockets for takeover by another process.";
  int* fds = codec_.prepareSocketControlBuf(
      controlBuffers_, socketMap_, unixTakeoverSocketMap_.size());
  CHECK_NOTNULL(fds);

  // Insert fds for unix sockets into the socket map to takeover
  for (auto it = unixTakeoverSocketMap_.cbegin();
       it != unixTakeoverSocketMap_.cend();
       it++) {
    *fds = it->second.socket;
    fds++;
    socketMap_.insert(std::make_pair(it->first, it->second));
  }
  VLOG(2) << "prepared ctrl buf for " << socketMap_.size()
          << " TCP sockets for takeover by another process.";

  try {
    serverSocket_->listen(1024);
    serverSocket_->addAcceptCallback(this, nullptr);
    serverSocket_->startAccepting();
    VLOG(2) << "Successfully started socket takeover server";
    SocketTakeoverServerSM::transit(state_, ServerEvent::onStartAccepting);
  } catch (const std::exception& ex) {
    invokeErrorCallback(ex, true /* fatal */);
  }
}

void SocketTakeoverServer::insertTakeoverSocket(
    const folly::SocketAddress& address,
    int socket,
    TakeoverCallback* callback) noexcept {
  TakeoverSocketData socketData(socket, false, callback);
  unixTakeoverSocketMap_.insert(std::make_pair(address, std::move(socketData)));
}

int SocketTakeoverServer::getTakeoverSocket(
    const folly::SocketAddress& address) noexcept {
  int result = -1;
  auto it = unixTakeoverSocketMap_.find(address);
  if (it != unixTakeoverSocketMap_.end()) {
    result = it->second.socket;
  }
  return result;
}

bool SocketTakeoverServer::isEverythingTakenOver() const noexcept {
  return std::all_of(
             socketMap_.begin(),
             socketMap_.end(),
             [](auto& it) { return it.second.takenOver; }) &&
      std::all_of(quicSocketMap_.begin(), quicSocketMap_.end(), [](auto& it) {
           return it.second.first.takenOver;
         });
}

void SocketTakeoverServer::connectionAccepted(
    folly::NetworkSocket fdNetworkSocket,
    const SocketAddress& /*clientAddr*/,
    AcceptInfo /* info */) noexcept {
  int fd = fdNetworkSocket.toFd();

  SocketTakeoverServerSM::transit(state_, ServerEvent::onNewConnection);
  // one at a time please
  serverSocket_->pauseAccepting();
  fd_ = fd;
  changeHandlerFD(folly::NetworkSocket::fromFd(fd));

  // Notify the callback subscriber that takeover has started.
  if (callback_) {
    callback_->takeoverStarted();
  }
  VLOG(2) << "Accepted new connection for socket takeover, version="
          << version_;
  // Start ticking as soon as a client fd is accepted.
  scheduleTimeout(FLAGS_takeover_timeout * 1000);
  // wait for supported versions from client
  registerHandler(folly::EventHandler::READ);
}

void SocketTakeoverServer::handlerReady(uint16_t events) noexcept {
  CHECK_NE((events & (READ | WRITE)), (READ | WRITE));
  DestructorGuard dg(this);
  if (events & READ) {
    onReadReady();
  } else if (events & WRITE) {
    onWriteReady();
  }
}

void SocketTakeoverServer::onUnknownOpcodeReceived() {
  resetBuffer();
  lastKnownState_ = state_;
  SocketTakeoverServerSM::transit(state_, ServerEvent::onUnknownOpcodeReceived);
  registerHandler(folly::EventHandler::WRITE);
}

void SocketTakeoverServer::onReadReady() {
  if (!receiveCompleteData()) {
    if (aborted_) {
      folly::AsyncSocketException ex(
          folly::AsyncSocketException::INTERNAL_ERROR,
          folly::to<std::string>("Read error during takeover errno=", errno));
      invokeErrorCallback(ex, false);
      reset();
    }
    return;
  }

  if (state_ == ServerState::WaitingForClientSupportedVersion) {
    if (onSupportedVersionsReceived()) {
      SocketTakeoverServerSM::transit(
          state_, ServerEvent::onSupportedVersionsReceived);
    }
  } else if (state_ == ServerState::WaitingForTakeoverConfirmation) {
    codec_.processTakeoverConfirmMessage(
        readBuffer_.buf(), socketMap_, quicSocketMap_);
    SocketTakeoverServerSM::transit(
        state_, ServerEvent::onTakeoverConfirmationReceived);
    reset(true /* done */);
    return;
  } else {
    // States where READ shouldn't have been called
    LOG(FATAL) << "READ event received when the WRITE is expected for state="
               << state_;
  }
  resetBuffer();
  registerHandler(folly::EventHandler::WRITE);
}

bool SocketTakeoverServer::onSupportedVersionsReceived() {
  auto clientVersions = codec_.processClientSupportedVersion(readBuffer_.buf());
  uint8_t version = pickTakeoverVersion(clientVersions);
  if (version == 0) {
    folly::AsyncSocketException ex(
        folly::AsyncSocketException::INTERNAL_ERROR,
        folly::to<std::string>("Versions sent by clients are not supported"));
    invokeErrorCallback(ex, false);
    reset(false);
    return false;
  }
  version_ = version;
  confirmationData_.version = version;
  codec_.setVersion(version_);
  return true;
}

void SocketTakeoverServer::onWriteReady() {
  switch (state_) {
    case ServerState::SendConfirmedVersion:
      if (writeBuf_.empty()) {
        writeBuf_.append(codec_.prepareConfirmedVersionMsg(confirmationData_));
      }
      if (sendData()) {
        resetBuffer();
        registerHandler(folly::EventHandler::WRITE);
        SocketTakeoverServerSM::transit(
            state_, ServerEvent::onVersionConfirmed);
      }
      break;
    case ServerState::SendSockets:
      // this sends via control channel
      trySendSockets();
      if (nextToSend_ == controlBuffers_.size()) {
        resetBuffer();
        registerHandler(folly::EventHandler::READ);
        SocketTakeoverServerSM::transit(state_, ServerEvent::onSocketsSent);
      } else {
        VLOG(10) << "Retry sending sockets after sending" << nextToSend_
                 << " batches";
      }
      break;
    case ServerState::RespondToUnknownOpcode:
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
    case ServerState::Start:
      LOG(FATAL) << "WRITE event registered before server is started";
    case ServerState::WaitingForConnection:
      LOG(FATAL) << "WRITE event registered before any connection is accepted";
    case ServerState::WaitingForClientSupportedVersion:
      [[fallthrough]];
    case ServerState::WaitingForTakeoverConfirmation:
      LOG(FATAL) << "WRITE event received when the READ is expected for state="
                 << state_;
  }
  if (aborted_) {
    // something went wrong. Bail out.
    folly::AsyncSocketException ex(
        folly::AsyncSocketException::INTERNAL_ERROR,
        folly::to<std::string>(
            "Failed to write takeover message, at state=",
            state_,
            ", errno=",
            errno));
    invokeErrorCallback(ex, false);
    reset(false);
    return;
  }
}

uint8_t SocketTakeoverServer::pickTakeoverVersion(
    std::vector<uint8_t> versions) {
  int version = 0;
  // iterate supportedVersions_ in the order of preference to pick version
  for (auto it = supportedVersions_.begin(); it != supportedVersions_.end();
       it++) {
    if (std::find(std::begin(versions), std::end(versions), *it) !=
        std::end(versions)) {
      version = *it;
      break;
    }
  }
  return version;
}

void SocketTakeoverServer::trySendSockets() {
  while (nextToSend_ < controlBuffers_.size()) {
    char pktType = controlBuffers_[nextToSend_]->getPacketType();
    VLOG(10) << "sending packet type=" << pktType;
    if (writeBuf_.empty()) {
      writeBuf_.append(codec_.prepareSocketPayloadMetadata(pktType));
    }
    struct cmsghdr* cmsg = controlBuffers_[nextToSend_]->getCmsg();
    if (!sendData(cmsg)) {
      // try again
      if (aborted_) {
        folly::AsyncSocketException ex(
            folly::AsyncSocketException::INTERNAL_ERROR,
            folly::to<std::string>(
                "Failed to transfer sockets, errno=", errno));
        invokeErrorCallback(ex, false);
        reset();
      }
      return;
    }
    nextToSend_++;
  }
  VLOG(2) << "Done sending all fds for takeover. Waiting for confirmation.";
  registerHandler(folly::EventHandler::READ);
}

void SocketTakeoverServer::receiveConfirmationMessage() {
  receiveData();
  if (aborted_) {
    folly::AsyncSocketException ex(
        folly::AsyncSocketException::INTERNAL_ERROR,
        folly::to<std::string>("Read error during takeover errno=", errno));
    invokeErrorCallback(ex, false);
    reset();
    return;
  }
  if (checkComplete()) {
    codec_.processTakeoverConfirmMessage(
        readBuffer_.buf(), socketMap_, quicSocketMap_);
    reset(true /* done */);
  } else {
    // need more data
    registerHandler(folly::EventHandler::READ);
  }
}

bool SocketTakeoverServer::checkComplete() {
  uint32_t bytesRead = readBuffer_.buf().chainLength();
  if (bytesRead < sizeof(uint32_t)) {
    return false;
  }
  Cursor cursor(readBuffer_.buf().front());
  uint32_t len = cursor.readBE<uint32_t>();
  return (bytesRead >= sizeof(uint32_t) + len);
}

void SocketTakeoverServer::acceptError(folly::exception_wrapper ex) noexcept {
  invokeErrorCallback(std::move(ex), false);
}

void SocketTakeoverServer::reset(bool done) {
  SocketTakeoverBase::reset(done);
  if (done) {
    DestructorGuard dg(this);
    if (callback_) {
      TakeoverCallback* callback = callback_;
      callback_ = nullptr;
      callback->takeoverComplete();
    }
    serverSocket_.reset();
  } else {
    VLOG(2) << "(non-fatal) reset on socket takeover server on state=" << state_
            << ". Transition back to startAccepting()";
    SocketTakeoverServerSM::transit(state_, ServerEvent::onReset);
    serverSocket_->startAccepting();
  }
  nextToSend_ = 0;
}

void SocketTakeoverServer::invokeErrorCallback(
    folly::exception_wrapper ex,
    bool fatal) {
  // fatal is true only if the server can't spin (e.g. can't bind())
  if (fatal) {
    VLOG(2) << "FATAL error during socket takeover server on state=" << state_;
    // notify eveyone about fatal errors
    for (auto it : socketMap_) {
      if (it.second.callback != nullptr) {
        it.second.callback->takeoverError(ex, fatal);
      }
    }
    for (auto& it : quicSocketMap_) {
      auto& takeoverSocketPair = it.second;
      if (takeoverSocketPair.first.callback != nullptr) {
        takeoverSocketPair.first.callback->takeoverError(ex, fatal);
      }
    }
  }
  if (callback_) {
    callback_->takeoverError(ex, fatal);
  }
  // In case of non-fatal errors - (i.e. due to clients) make sure to undo
  // any change that client did
}
} // namespace sklb

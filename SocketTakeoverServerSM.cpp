/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SocketTakeoverServerSM.h"

#include <folly/Indestructible.h>

namespace sklb {

//    (onStartAccepting)                 (onNewConnection)
// Start -------> WaitingForConnection -------> WaitingForClientSupportedVersion
//   ^               ^                                                        |
//   |               |                          (onSupportedVersionsReceived) |
//   |               |  (onReset)                                             v
//   |               |<------------------------------------ SendConfirmedVersion
//   |               |                                                        |
//   |               |                                   (onVersionConfirmed) |
//   |               |  (onReset)                                             v
//   |               |<--------------------------------------------- SendSockets
//   |               |                                                        |
//   |               |                                        (onSocketsSent) |
//   |               |  (onReset)                                             v
//   +------------------------------------------- WaitingForTakeoverConfirmation
//                 (onTakeoverConfirmationReceived)
//
// Note: After the server gets a new client connection, all states that read
// data from the client transit to 'RespondToUnknownOpcode' on event
// 'onUnknownOpcodeReceived'. It is upto the implementation on how to handle
// transition from that point.

std::pair<SocketTakeoverServerSMData::State, bool>
SocketTakeoverServerSMData::find(
    SocketTakeoverServerSMData::State s,
    SocketTakeoverServerSMData::Event e) {
  using State = SocketTakeoverServerSMData::State;
  using Event = SocketTakeoverServerSMData::Event;
  using TransitionTable = std::map<std::pair<State, Event>, State>;

  static const folly::Indestructible<TransitionTable> transitions{
      TransitionTable{
          {{State::Start, Event::onStartAccepting},
           State::WaitingForConnection},
          {{State::WaitingForConnection, Event::onNewConnection},
           State::WaitingForClientSupportedVersion},
          {{State::WaitingForClientSupportedVersion,
            Event::onSupportedVersionsReceived},
           State::SendConfirmedVersion},
          {{State::SendConfirmedVersion, Event::onVersionConfirmed},
           State::SendSockets},
          {{State::SendSockets, Event::onSocketsSent},
           State::WaitingForTakeoverConfirmation},
          {{State::WaitingForTakeoverConfirmation,
            Event::onTakeoverConfirmationReceived},
           State::Start},

          // Gracefully handle unknown opcodes to allow flexible extension
          {{State::WaitingForClientSupportedVersion,
            Event::onUnknownOpcodeReceived},
           State::RespondToUnknownOpcode},
          {{State::WaitingForTakeoverConfirmation,
            Event::onUnknownOpcodeReceived},
           State::RespondToUnknownOpcode},

          // RESET
          {{State::WaitingForClientSupportedVersion, Event::onReset},
           State::WaitingForConnection},
          {{State::SendConfirmedVersion, Event::onReset},
           State::WaitingForConnection},
          {{State::SendSockets, Event::onReset}, State::WaitingForConnection},
          {{State::WaitingForTakeoverConfirmation, Event::onReset},
           State::WaitingForConnection},
          {{State::RespondToUnknownOpcode, Event::onReset},
           State::WaitingForConnection},
      }};

  auto const& it = transitions->find(std::make_pair(s, e));
  if (it == transitions->end()) {
    return std::make_pair(s, false);
  }

  return std::make_pair(it->second, true);
}

std::ostream& operator<<(
    std::ostream& os,
    SocketTakeoverServerSMData::State s) {
  switch (s) {
    case SocketTakeoverServerSMData::State::Start:
      os << "Start";
      break;
    case SocketTakeoverServerSMData::State::WaitingForConnection:
      os << "WaitingForConnection";
      break;
    case SocketTakeoverServerSMData::State::WaitingForClientSupportedVersion:
      os << "WaitingForClientSupportedVersion";
      break;
    case SocketTakeoverServerSMData::State::SendConfirmedVersion:
      os << "SendConfirmedVersion";
      break;
    case SocketTakeoverServerSMData::State::SendSockets:
      os << "SendSockets";
      break;
    case SocketTakeoverServerSMData::State::WaitingForTakeoverConfirmation:
      os << "WaitingForTakeoverConfirmation";
      break;
    case SocketTakeoverServerSMData::State::RespondToUnknownOpcode:
      os << "RespondToUnknownOpcode";
      break;
  }
  return os;
}

std::ostream& operator<<(
    std::ostream& os,
    SocketTakeoverServerSMData::Event e) {
  switch (e) {
    case SocketTakeoverServerSMData::Event::onStartAccepting:
      os << "onStartAccepting";
      break;
    case SocketTakeoverServerSMData::Event::onNewConnection:
      os << "onNewConnection";
      break;
    case SocketTakeoverServerSMData::Event::onSupportedVersionsReceived:
      os << "onSupportedVersionsReceived";
      break;
    case SocketTakeoverServerSMData::Event::onVersionConfirmed:
      os << "onVersionConfirmed";
      break;
    case SocketTakeoverServerSMData::Event::onSocketsSent:
      os << "onSocketsSent";
      break;
    case SocketTakeoverServerSMData::Event::onTakeoverConfirmationReceived:
      os << "onTakeoverConfirmationReceived";
      break;
    case SocketTakeoverServerSMData::Event::onUnknownOpcodeReceived:
      os << "onUnknownOpcodeReceived";
      break;
    case SocketTakeoverServerSMData::Event::onReset:
      os << "onReset";
      break;
  }
  return os;
}

} // namespace sklb

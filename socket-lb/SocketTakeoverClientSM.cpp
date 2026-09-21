/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include "socket-lb/SocketTakeoverClientSM.h"

#include <folly/Indestructible.h>

namespace sklb {

//                    (onConnect)
//          Connect -------------------------------------> SendSupportedVersions
//           ^                                                             |
//           |                                   (onSupportedVersionsSent) |
//           |  (onReset)                                                  v
//           |<-------------------------------------- WaitingForConfirmedVersion
//           ^                                                             |
//           |                                (onConfirmedVersionReceived) |
//           |  (onReset)                                                  v
//           |<----------------------------------------------- WaitingForSockets
//           |                                                             |
//           |                                        (onSocketsTakenOver) |
//           |  (onReset)                                                  v
//           |<---------------------------------------- SendTakeoverConfirmation
//                                                                         |
//                                            (onTakeoverConfirmationSent) |
//                                                                         v
//                                                      TakeoverConfirmationSent
//
// Note: After the client is connected to the server, all states that
// reads data from the server transit to 'RespondToUnknownOpcode' on event
// 'onUnknownOpcodeReceived'. It is upto the implementation on how to handle
// transition from that point.

std::pair<SocketTakeoverClientSMData::State, bool>
SocketTakeoverClientSMData::find(
    SocketTakeoverClientSMData::State s,
    SocketTakeoverClientSMData::Event e) {
  using State = SocketTakeoverClientSMData::State;
  using Event = SocketTakeoverClientSM::Event;
  using TransitionTable = std::map<std::pair<State, Event>, State>;

  static const folly::Indestructible<TransitionTable> transitions{
      TransitionTable{
          {{State::Connect, Event::onConnect}, State::SendSupportedVersions},
          {{State::SendSupportedVersions, Event::onSupportedVersionsSent},
           State::WaitingForConfirmedVersion},
          {{State::WaitingForConfirmedVersion,
            Event::onConfirmedVersionReceived},
           State::WaitingForSockets},
          {{State::WaitingForSockets, Event::onSocketsTakenOver},
           State::SendTakeoverConfirmation},
          {{State::SendTakeoverConfirmation, Event::onTakeoverConfirmationSent},
           State::TakeoverConfirmationSent},

          // Gracefully handle unknown opcodes to allow flexible extension
          {{State::WaitingForConfirmedVersion, Event::onUnknownOpcodeReceived},
           State::RespondToUnknownOpcode},
          {{State::WaitingForSockets, Event::onUnknownOpcodeReceived},
           State::RespondToUnknownOpcode},

          // RESET
          {{State::SendSupportedVersions, Event::onReset}, State::Connect},
          {{State::WaitingForConfirmedVersion, Event::onReset}, State::Connect},
          {{State::WaitingForSockets, Event::onReset}, State::Connect},
          {{State::SendTakeoverConfirmation, Event::onReset}, State::Connect},
      }};

  auto const& it = transitions->find(std::make_pair(s, e));
  if (it == transitions->end()) {
    return std::make_pair(s, false);
  }
  return std::make_pair(it->second, true);
}

std::ostream& operator<<(
    std::ostream& os,
    SocketTakeoverClientSMData::State s) {
  switch (s) {
    case SocketTakeoverClientSMData::State::Connect:
      os << "Connect";
      break;
    case SocketTakeoverClientSMData::State::SendSupportedVersions:
      os << "SendSupportedVersions";
      break;
    case SocketTakeoverClientSMData::State::WaitingForConfirmedVersion:
      os << "WaitingForConfirmedVersion";
      break;
    case SocketTakeoverClientSMData::State::WaitingForSockets:
      os << "WaitingForSockets";
      break;
    case SocketTakeoverClientSMData::State::SendTakeoverConfirmation:
      os << "SendTakeoverConfirmation";
      break;
    case SocketTakeoverClientSMData::State::TakeoverConfirmationSent:
      os << "TakeoverConfirmationSent";
      break;
    case SocketTakeoverClientSMData::State::RespondToUnknownOpcode:
      os << "RespondToUnknownOpcode";
      break;
  }
  return os;
}

std::ostream& operator<<(
    std::ostream& os,
    SocketTakeoverClientSMData::Event e) {
  switch (e) {
    case SocketTakeoverClientSMData::Event::onConnect:
      os << "onConnect";
      break;
    case SocketTakeoverClientSMData::Event::onSupportedVersionsSent:
      os << "onSupportedVersionsSent";
      break;
    case SocketTakeoverClientSMData::Event::onConfirmedVersionReceived:
      os << "onConfirmedVersionReceived";
      break;
    case SocketTakeoverClientSMData::Event::onSocketsTakenOver:
      os << "onSocketsTakenOver";
      break;
    case SocketTakeoverClientSMData::Event::onTakeoverConfirmationSent:
      os << "onTakeoverConfirmationSent";
      break;
    case SocketTakeoverClientSMData::Event::onUnknownOpcodeReceived:
      os << "onUnknownOpcodeReceived";
      break;
    case SocketTakeoverClientSMData::Event::onReset:
      os << "onReset";
      break;
  }
  return os;
}

} // namespace sklb

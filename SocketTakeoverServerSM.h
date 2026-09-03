/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include <map>
#include "socket-lb/StateMachine.h"

namespace sklb {

class SocketTakeoverServerSMData {
 public:
  enum class State : uint8_t {
    Start,
    WaitingForConnection,
    WaitingForClientSupportedVersion,
    SendConfirmedVersion,
    SendSockets,
    WaitingForTakeoverConfirmation,
    RespondToUnknownOpcode,
  };

  enum class Event : uint8_t {
    onStartAccepting,
    onNewConnection,
    onSupportedVersionsReceived,
    onVersionConfirmed,
    onSocketsSent,
    onTakeoverConfirmationReceived,
    onUnknownOpcodeReceived,
    onReset,
  };

  static State getInitialState() {
    return State::Start;
  }

  static std::pair<State, bool> find(State s, Event e);

  static const std::string getName() {
    return "SocketTakeoverServerSM";
  }
};

std::ostream& operator<<(std::ostream& os, SocketTakeoverServerSMData::State s);

std::ostream& operator<<(std::ostream& os, SocketTakeoverServerSMData::Event e);

using SocketTakeoverServerSM = sklb::StateMachine<SocketTakeoverServerSMData>;

} // namespace sklb

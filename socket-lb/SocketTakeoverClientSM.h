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

class SocketTakeoverClientSMData {
 public:
  enum class State : uint8_t {
    Connect,
    SendSupportedVersions,
    WaitingForConfirmedVersion,
    WaitingForSockets,
    SendTakeoverConfirmation,
    TakeoverConfirmationSent,
    RespondToUnknownOpcode,
  };

  enum class Event : uint8_t {
    onConnect,
    onSupportedVersionsSent,
    onConfirmedVersionReceived,
    onSocketsTakenOver,
    onTakeoverConfirmationSent,
    onUnknownOpcodeReceived,
    onReset,
  };

  static State getInitialState() {
    return State::Connect;
  }

  static std::pair<State, bool> find(State s, Event e);

  static const std::string getName() {
    return "SocketTakeoverClientSM";
  }
};

std::ostream& operator<<(std::ostream& os, SocketTakeoverClientSMData::State s);

std::ostream& operator<<(std::ostream& os, SocketTakeoverClientSMData::Event e);

using SocketTakeoverClientSM = sklb::StateMachine<SocketTakeoverClientSMData>;

} // namespace sklb

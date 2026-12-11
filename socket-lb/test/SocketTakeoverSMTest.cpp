/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#include <gtest/gtest.h>
#include "socket-lb/SocketTakeoverClientSM.h"
#include "socket-lb/SocketTakeoverServerSM.h"

using namespace sklb;

class ServerStateMachineFixture : public ::testing::Test {
 public:
  ServerStateMachineFixture()
      : instance_(SocketTakeoverServerSM::getNewInstance()) {}

  void follow(SocketTakeoverServerSM::Event e) {
    EXPECT_TRUE(SocketTakeoverServerSM::transit(instance_, e));
  }

  void fail(SocketTakeoverServerSM::Event e) {
    EXPECT_FALSE(SocketTakeoverServerSM::transit(instance_, e));
  }

 private:
  SocketTakeoverServerSM::State instance_;
};

class ClientStateMachineFixture : public ::testing::Test {
 public:
  ClientStateMachineFixture()
      : instance_(SocketTakeoverClientSM::getNewInstance()) {}

  void follow(SocketTakeoverClientSM::Event e) {
    EXPECT_TRUE(SocketTakeoverClientSM::transit(instance_, e));
  }

  void fail(SocketTakeoverClientSM::Event e) {
    EXPECT_FALSE(SocketTakeoverClientSM::transit(instance_, e));
  }

 private:
  SocketTakeoverClientSM::State instance_;
};

// Server tests

TEST_F(ServerStateMachineFixture, BadTransitions1) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  fail(SocketTakeoverServerSM::Event::onSocketsSent);
}

TEST_F(ServerStateMachineFixture, BadTransitions2) {
  fail(SocketTakeoverServerSM::Event::onNewConnection);
}

TEST_F(ServerStateMachineFixture, NormalTransitions3) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
  follow(SocketTakeoverServerSM::Event::onVersionConfirmed);
  follow(SocketTakeoverServerSM::Event::onSocketsSent);
}

TEST_F(ServerStateMachineFixture, BadTransitions4) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  fail(SocketTakeoverServerSM::Event::onVersionConfirmed);
}

TEST_F(ServerStateMachineFixture, NormalTransitions5) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
}

TEST_F(ServerStateMachineFixture, NormalTransitions) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
  follow(SocketTakeoverServerSM::Event::onVersionConfirmed);
  follow(SocketTakeoverServerSM::Event::onSocketsSent);
  follow(SocketTakeoverServerSM::Event::onTakeoverConfirmationReceived);
}

TEST_F(ServerStateMachineFixture, ValidTransitionWithReset) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
  follow(SocketTakeoverServerSM::Event::onVersionConfirmed);
  follow(SocketTakeoverServerSM::Event::onSocketsSent);

  follow(SocketTakeoverServerSM::Event::onReset);
  // should listen to new connection
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
  follow(SocketTakeoverServerSM::Event::onVersionConfirmed);
  follow(SocketTakeoverServerSM::Event::onSocketsSent);
  follow(SocketTakeoverServerSM::Event::onTakeoverConfirmationReceived);
}

TEST_F(ServerStateMachineFixture, TestReset1) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onReset);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onReset);
}

TEST_F(ServerStateMachineFixture, TestFailReset) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onReset);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onReset);
  fail(SocketTakeoverServerSM::Event::onReset);
}

TEST_F(ServerStateMachineFixture, ValidTransitionWithReset2) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
  follow(SocketTakeoverServerSM::Event::onVersionConfirmed);
  follow(SocketTakeoverServerSM::Event::onReset);

  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
  follow(SocketTakeoverServerSM::Event::onVersionConfirmed);
  follow(SocketTakeoverServerSM::Event::onSocketsSent);
  follow(SocketTakeoverServerSM::Event::onTakeoverConfirmationReceived);
}

TEST_F(ServerStateMachineFixture, UnKnownOpcode) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onUnknownOpcodeReceived);
}

TEST_F(ServerStateMachineFixture, UnKnownOpcodeFail) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
  fail(SocketTakeoverServerSM::Event::onUnknownOpcodeReceived);
}

TEST_F(ServerStateMachineFixture, UnKnownOpcode1) {
  follow(SocketTakeoverServerSM::Event::onStartAccepting);
  follow(SocketTakeoverServerSM::Event::onNewConnection);
  follow(SocketTakeoverServerSM::Event::onSupportedVersionsReceived);
  follow(SocketTakeoverServerSM::Event::onVersionConfirmed);
  follow(SocketTakeoverServerSM::Event::onSocketsSent);
  follow(SocketTakeoverServerSM::Event::onUnknownOpcodeReceived);
}

// Client tests

TEST_F(ClientStateMachineFixture, BadTransitions1) {
  follow(SocketTakeoverClientSM::Event::onConnect);
  follow(SocketTakeoverClientSM::Event::onSupportedVersionsSent);
  follow(SocketTakeoverClientSM::Event::onConfirmedVersionReceived);
  fail(SocketTakeoverClientSM::Event::onTakeoverConfirmationSent);
}

TEST_F(ClientStateMachineFixture, BadTransitions2) {
  fail(SocketTakeoverClientSM::Event::onConfirmedVersionReceived);
}

TEST_F(ClientStateMachineFixture, NormalTransitions) {
  follow(SocketTakeoverClientSM::Event::onConnect);
  follow(SocketTakeoverClientSM::Event::onSupportedVersionsSent);
  follow(SocketTakeoverClientSM::Event::onConfirmedVersionReceived);
  follow(SocketTakeoverClientSM::Event::onSocketsTakenOver);
  follow(SocketTakeoverClientSM::Event::onTakeoverConfirmationSent);
}

TEST_F(ClientStateMachineFixture, TransitionFollowedByReset) {
  follow(SocketTakeoverClientSM::Event::onConnect);
  follow(SocketTakeoverClientSM::Event::onSupportedVersionsSent);
  follow(SocketTakeoverClientSM::Event::onConfirmedVersionReceived);
  follow(SocketTakeoverClientSM::Event::onSocketsTakenOver);

  follow(SocketTakeoverClientSM::Event::onReset);
  follow(SocketTakeoverClientSM::Event::onConnect);
  follow(SocketTakeoverClientSM::Event::onSupportedVersionsSent);
  follow(SocketTakeoverClientSM::Event::onConfirmedVersionReceived);
  follow(SocketTakeoverClientSM::Event::onSocketsTakenOver);
}

TEST_F(ClientStateMachineFixture, FailedTransitionAfterReset) {
  follow(SocketTakeoverClientSM::Event::onConnect);
  follow(SocketTakeoverClientSM::Event::onSupportedVersionsSent);
  follow(SocketTakeoverClientSM::Event::onReset);
  fail(SocketTakeoverClientSM::Event::onConfirmedVersionReceived);
}

TEST_F(ClientStateMachineFixture, UnKnownOpcodeRecv) {
  follow(SocketTakeoverClientSM::Event::onConnect);
  follow(SocketTakeoverClientSM::Event::onSupportedVersionsSent);
  follow(SocketTakeoverClientSM::Event::onUnknownOpcodeReceived);
}

TEST_F(ClientStateMachineFixture, UnKnownOpcodeRecv1) {
  follow(SocketTakeoverClientSM::Event::onConnect);
  follow(SocketTakeoverClientSM::Event::onSupportedVersionsSent);
  follow(SocketTakeoverClientSM::Event::onConfirmedVersionReceived);
  follow(SocketTakeoverClientSM::Event::onUnknownOpcodeReceived);
}

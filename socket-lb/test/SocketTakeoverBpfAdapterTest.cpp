/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include "socket-lb/SocketTakeoverBpfAdapter.h"

#include <gtest/gtest.h>

namespace sklb {
namespace {

TEST(SocketTakeoverBpfAdapterTest, RejectsMismatchedUdpBatchInputs) {
  SocketTakeoverBpfAdapter adapter;
  const std::vector<saddr> vipKeys(1);
  const std::vector<uint8_t> processIds;

  const auto result =
      adapter.updateAcceptingProcessForUdpVips(vipKeys, processIds);

  ASSERT_TRUE(result.hasError());
  EXPECT_EQ(result.error().code(), TakeoverError::Code::INVALID_ARGUMENT);
}

TEST(SocketTakeoverBpfAdapterTest, AcceptsEmptyUdpBatch) {
  SocketTakeoverBpfAdapter adapter;

  const auto result = adapter.updateAcceptingProcessForUdpVips({}, {});

  EXPECT_FALSE(result.hasError());
}

TEST(SocketTakeoverBpfAdapterTest, AcceptsEmptyPriorityBatch) {
  SocketTakeoverBpfAdapter adapter;

  const auto result = adapter.setVipPriorities({}, 1);

  EXPECT_FALSE(result.hasError());
}

} // namespace
} // namespace sklb

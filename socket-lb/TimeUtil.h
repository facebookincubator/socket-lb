/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <chrono>

namespace sklb {

using TimePoint = std::chrono::steady_clock::time_point;

inline TimePoint getCurrentTime() {
  return std::chrono::steady_clock::now();
}

inline std::chrono::milliseconds millisecondsSince(const TimePoint& t) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t);
}

} // namespace sklb

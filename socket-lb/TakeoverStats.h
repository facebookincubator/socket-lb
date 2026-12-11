/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <cstdint>
#include <string>

namespace sklb {

class TakeoverStats {
 public:
  virtual ~TakeoverStats() = default;

  virtual void incrementCounter(
      const std::string& /* name */,
      int64_t delta = 1) {}

  virtual void addTimeseries(const std::string& /* name */, int64_t value) {}
};

} // namespace sklb

/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <glog/logging.h>
#include <limits>
#include <tuple>

namespace sklb {

template <typename T>
class StateMachine {
 public:
  using State = typename T::State;
  using Event = typename T::Event;

  static State getNewInstance() {
    return T::getInitialState();
  }

  static bool transit(State& state, Event event) {
    bool ok;
    State newState;

    std::tie(newState, ok) = T::find(state, event);
    if (!ok) {
      LOG_EVERY_N(ERROR, 100)
          << T::getName() << ": invalid transition tried: " << state << " "
          << event;
      return false;
    } else {
      VLOG(6) << T::getName() << ": transitioning from " << state << " to "
              << newState;
      state = newState;
      return true;
    }
  }

  static bool canTransit(const State state, Event event) {
    bool ok;

    std::tie(std::ignore, ok) = T::find(state, event);
    return ok;
  }
};

} // namespace sklb

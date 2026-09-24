/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */
#pragma once

#include <system_error>

#include <folly/Conv.h>
#include <folly/Expected.h>
#include <folly/String.h>
#include <folly/Try.h>

namespace sklb {

/**
 * Holds error encountered during takeover lookup operations.
 */
class TakeoverError : public std::runtime_error {
 public:
  /**
   * Types of errors that can be encountered during takeover operations.
   *
   *  - BPF_OBJ_GET_ERROR:
   *      Error while opening the pinned table file with bpf_obj_get, so
   *      a lookup could not be performed.
   *  - BPF_UPDATE_ERROR:
   *      Error during bpf_map_update calls
   *  - BPF_CREATE_ERROR:
   *      Error during bpf_create such as bpf_create_map_node calls
   *  - BPF_ATTACH_ERROR:
   *      Error to attach a bpf program to socket fd
   *  - NOT_INITIALIZED,
   *      Error due to uninitialized obj, such as prog not loaded
   *  - INVALID_ARGUMENT,
   *      Error due to supplied parameter
   *  - INITIALIZATION_ERROR
   *      Error during initialization and setup of the bpf program
   *  - UNKNOWN_ERROR
   *      Error occurred for unknown reasons
   */
  enum class Code : uint8_t {
    NO_ERROR = 0,
    BPF_OBJ_GET_ERROR = 1,
    BPF_UPDATE_ERROR = 2,
    BPF_CREATE_ERROR = 3,
    BPF_ATTACH_ERROR = 4,
    NOT_INITIALIZED = 5,
    INVALID_ARGUMENT = 6,
    INITIALIZATION_ERROR = 7,
    UNKNOWN_ERROR = 255
  };

  TakeoverError(Code const code, std::string const& errStr)
      : std::runtime_error(makeMessageStr(code, errStr)),
        code_(code),
        errorStr_(errStr) {}

  Code code() const noexcept {
    return code_;
  }

  std::string msg() const {
    return makeMessageStr(code_, errorStr_);
  }

  static const char* str(Code type) {
    switch (type) {
      case Code::NO_ERROR:
        return "NO_ERROR";
      case Code::BPF_OBJ_GET_ERROR:
        return "BPF_OBJ_GET_ERROR";
      case Code::BPF_UPDATE_ERROR:
        return "BPF_UPDATE_ERROR";
      case Code::BPF_CREATE_ERROR:
        return "BPF_CREATE_ERROR";
      case Code::BPF_ATTACH_ERROR:
        return "BPF_ATTACH_ERROR";
      case Code::NOT_INITIALIZED:
        return "NOT_INITIALIZED";
      case Code::INVALID_ARGUMENT:
        return "INVALID_ARGUMENT";
      case Code::INITIALIZATION_ERROR:
        return "INITIALIZATION_ERROR";
      case Code::UNKNOWN_ERROR:
        return "UNKNOWN_ERROR";
      default:
        throw std::runtime_error("Undefined TakeoverError::Code passed");
    }
  }

 private:
  static std::string makeMessageStr(Code code, std::string const& errStr) {
    return fmt::format("ErrorCode::{}: {}", str(code), errStr);
  }

  Code code_;
  std::string errorStr_;
};

// Abstraction for reporting and propagating errors without std::exception
template <typename Value>
using TakeoverMaybe = folly::Expected<Value, TakeoverError>;

#define TAKEOVER_ERROR(c, ...) \
  ::sklb::takeoverError(c, "[", __FILE__, ":", __LINE__, "] ", ##__VA_ARGS__)

template <typename... Msg>
auto takeoverError(TakeoverError err, Msg&&... msg) {
  return folly::makeUnexpected(TakeoverError(
      err.code(),
      folly::to<std::string>(
          folly::to<std::string>(std::forward<Msg>(msg)...))));
}

template <typename... Msg>
auto takeoverError(TakeoverError::Code code, Msg&&... msg) {
  return folly::makeUnexpected(TakeoverError(
      code,
      folly::to<std::string>(
          folly::to<std::string>(std::forward<Msg>(msg)...))));
}

// useful to return 'Success' value on void functions.
inline TakeoverMaybe<folly::Unit> noError() {
  return folly::unit;
}

} // namespace sklb

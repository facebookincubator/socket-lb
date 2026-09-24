/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <vector>

#include <folly/String.h>
#include <glog/logging.h>

namespace sklb::example {

// NOLINTNEXTLINE
inline int createReusePortSocket(int port, bool reusePort = true) {
  int fd = ::socket(AF_INET6, SOCK_STREAM,
                    0); // NOLINT
  if (fd < 0) {
    LOG(FATAL) << "socket() failed: " << folly::errnoStr(errno);
  }

  int opt = 1;
  int rc = ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  if (rc != 0) {
    int savedErrno = errno;
    ::close(fd);
    LOG(FATAL) << "SO_REUSEADDR failed: " << folly::errnoStr(savedErrno);
  }

  if (reusePort) {
    rc = ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
    if (rc != 0) {
      int savedErrno = errno;
      ::close(fd);
      LOG(FATAL) << "SO_REUSEPORT failed: " << folly::errnoStr(savedErrno);
    }
  }

  struct sockaddr_in6 addr{};
  addr.sin6_family = AF_INET6;
  addr.sin6_port = htons(port);
  addr.sin6_addr = in6addr_any;

  rc = ::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
  if (rc != 0) {
    int savedErrno = errno;
    ::close(fd);
    LOG(FATAL) << "bind() failed on port " << port << ": "
               << folly::errnoStr(savedErrno);
  }

  rc = ::listen(fd, 128);
  if (rc != 0) {
    int savedErrno = errno;
    ::close(fd);
    LOG(FATAL) << "listen() failed: " << folly::errnoStr(savedErrno);
  }

  return fd;
}

inline void closeFds(const std::vector<uint64_t>& fds) {
  for (auto fd : fds) {
    ::close(static_cast<int>(fd));
  }
}

} // namespace sklb::example

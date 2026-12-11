/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#pragma once

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <stdexcept>
#include <string>

namespace sklb {

inline int lockFileOrDie(const std::string& path, int timeoutSeconds) {
  int fd = open(
      path.c_str(),
      O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW,
      S_IRUSR | S_IWUSR);
  if (fd < 0) {
    throw std::runtime_error("Failed to open lock file: " + path);
  }
  if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
    close(fd);
    throw std::runtime_error("Failed to secure lock file: " + path);
  }
  struct flock fl = {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 0;

  // Try non-blocking first, then poll with sleep
  if (fcntl(fd, F_SETLK, &fl) == 0) {
    return fd;
  }

  // Blocking lock with timeout via alarm
  auto remaining = timeoutSeconds;
  while (remaining > 0) {
    struct timespec sleepTime = {1, 0};
    nanosleep(&sleepTime, nullptr);
    if (fcntl(fd, F_SETLK, &fl) == 0) {
      return fd;
    }
    --remaining;
  }

  close(fd);
  throw std::runtime_error("Timed out waiting for lock on " + path);
}

} // namespace sklb

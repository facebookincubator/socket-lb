/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include "socket-lb/FileLock.h"
#include "socket-lb/flags.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <folly/ScopeGuard.h>
#include <gtest/gtest.h>
#include <cstdlib>

namespace sklb {
namespace {

TEST(FileLockTest, RestrictsPermissionsAndSetsCloseOnExec) {
  char path[] = "/tmp/socket_lb_file_lock_test.XXXXXX";
  const int initialFd = mkstemp(path);
  ASSERT_GE(initialFd, 0);
  ASSERT_EQ(close(initialFd), 0);
  ASSERT_EQ(chmod(path, 0666), 0);
  auto cleanup = folly::makeGuard([&] { unlink(path); });

  const int lockFd = lockFileOrDie(path, 1);
  ASSERT_GE(lockFd, 0);
  auto closeGuard = folly::makeGuard([&] { close(lockFd); });

  struct stat fileStat = {};
  ASSERT_EQ(fstat(lockFd, &fileStat), 0);
  EXPECT_EQ(fileStat.st_mode & 0777, S_IRUSR | S_IWUSR);

  const int fdFlags = fcntl(lockFd, F_GETFD);
  ASSERT_GE(fdFlags, 0);
  EXPECT_NE(fdFlags & FD_CLOEXEC, 0);
}

TEST(SocketLbFlagsTest, HostWideMapLookupIsDisabledByDefault) {
  EXPECT_FALSE(FLAGS_sklb_find_bpf_maps_by_name);
}

} // namespace
} // namespace sklb

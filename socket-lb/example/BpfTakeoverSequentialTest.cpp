/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Single-process sequential BPF takeover test.
//
// Verifies that BPF SO_REUSEPORT takeover works when OLD and NEW
// SoReuseArrayHandler instances live in the same process — the same
// setup the unit tests use.  If this works but the cross-process
// BpfTakeoverExample flaps, the bug is in cross-process reuseport
// group handling.
//
// Usage (two terminals):
//
//   Terminal 1 (server, needs sudo):
//     sudo ./bpf_takeover_seq_test --port 8088 --bpf_dir /sys/fs/bpf/
//
//   Terminal 2 (client, no sudo):
//     ./bpf_takeover_seq_test --mode client --port 8088
//
// Expected behavior:
//   - Phase 1 (first 30s): all connections → OLD
//   - Phase 2 (after takeover): all NEW connections → NEW,
//     no connections should go to OLD

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <signal.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <thread>
#include <vector>

#include <gflags/gflags.h>
#include <glog/logging.h>

#include <folly/SocketAddress.h>
#include <folly/init/Init.h>

#include "socket-lb/SoReuseArrayHandler.h"
#include "socket-lb/SocketTakeoverTypes.h"
#include "socket-lb/example/ExampleUtils.h"

DEFINE_string(mode, "server", "Process role: 'server' or 'client'");
DEFINE_int32(port, 8088, "TCP port");
DEFINE_int32(workers, 4, "Number of SO_REUSEPORT sockets per phase");
DEFINE_string(bpf_dir, "/sys/fs/bpf/", "Directory for pinned BPF maps");
DEFINE_int32(phase1_sec, 30, "Seconds to run OLD phase before takeover");
DEFINE_int32(phase2_sec, 60, "Seconds to run after takeover");

namespace {

// NOLINTNEXTLINE
std::atomic<bool> g_running{true};

void sigintHandler(int) {
  g_running.store(false);
}

using sklb::example::createReusePortSocket;

void printStats(sklb::SoReuseArrayHandler& handler, const char* label) {
  auto statsResult = handler.getStats();
  if (statsResult.hasError()) {
    LOG(WARNING) << "[" << label
                 << "] getStats failed: " << statsResult.error().what();
    return;
  }
  auto& s = statsResult.value();
  LOG(INFO) << "[" << label << " BPF stats]"
            << " processed=" << s.packets_processed
            << " error_counts=" << s.error_counts
            << " unknown_dest=" << s.unknown_dest
            << " fallback_attempt=" << s.fallback_route_attempt
            << " fallback_success=" << s.fallback_route_success
            << " dropped=" << s.packets_dropped
            << " skipped=" << s.packets_skipped;
}

struct PhaseResults {
  int oldAccepted{0};
  int newAccepted{0};
};

// Accept on two sets of sockets, labeling which set accepted each connection.
// Either set may be empty.
PhaseResults serverLoop(
    const std::vector<uint64_t>& oldFds,
    const std::vector<uint64_t>& newFds,
    int durationSec,
    std::atomic<bool>& running) {
  auto start = std::chrono::steady_clock::now();
  int oldAccepted = 0;
  int newAccepted = 0;

  while (running.load()) {
    auto elapsed = std::chrono::steady_clock::now() - start;
    if (std::chrono::duration_cast<std::chrono::seconds>(elapsed).count() >=
        durationSec) {
      break;
    }

    fd_set readfds;
    FD_ZERO(&readfds);
    int maxfd = 0;

    for (auto fd : oldFds) {
      int sfd = static_cast<int>(fd);
      if (sfd < FD_SETSIZE) {
        FD_SET(sfd, &readfds);
        if (sfd > maxfd) {
          maxfd = sfd;
        }
      }
    }
    for (auto fd : newFds) {
      int sfd = static_cast<int>(fd);
      if (sfd < FD_SETSIZE) {
        FD_SET(sfd, &readfds);
        if (sfd > maxfd) {
          maxfd = sfd;
        }
      }
    }

    struct timeval tv{1, 0};
    int ready = ::select(maxfd + 1, &readfds, nullptr, nullptr, &tv);
    if (ready <= 0) {
      continue;
    }

    auto acceptFromFds = [&](const std::vector<uint64_t>& fds,
                             const char* label,
                             int& counter) {
      for (auto fd : fds) {
        int sfd = static_cast<int>(fd);
        if (sfd < FD_SETSIZE && FD_ISSET(sfd, &readfds)) {
          struct sockaddr_in6 clientAddr{};
          socklen_t addrLen = sizeof(clientAddr);
          int clientFd = ::accept(
              sfd, reinterpret_cast<struct sockaddr*>(&clientAddr), &addrLen);
          if (clientFd >= 0) {
            ++counter;
            char msg[128];
            int len = snprintf(
                msg,
                sizeof(msg),
                "CONNECTED to %s (conn #%d)\n",
                label,
                counter);
            ::write(clientFd, msg, len);
            ::close(clientFd);
            LOG(INFO) << "[" << label << "] Accepted #" << counter;
          }
        }
      }
    };

    acceptFromFds(oldFds, "OLD", oldAccepted);
    acceptFromFds(newFds, "NEW", newAccepted);
  }

  LOG(INFO) << "=== Phase results: OLD=" << oldAccepted
            << " NEW=" << newAccepted << " ===";
  return {oldAccepted, newAccepted};
}

void runServer() {
  LOG(INFO) << "=== Sequential BPF Takeover Test (single process) ===";
  LOG(INFO) << "Phase 1: OLD accepts for " << FLAGS_phase1_sec << "s";
  LOG(INFO) << "Phase 2: After takeover, run for " << FLAGS_phase2_sec << "s";
  LOG(INFO) << "Run client in another terminal:";
  LOG(INFO) << "  ./bpf_takeover_seq_test --mode client --port " << FLAGS_port;

  signal(SIGINT, sigintHandler);

  // --- Phase 1: OLD ---
  sklb::SoReuseArrayHandler oldHandler;
  auto initRes = oldHandler.initialize(false, "", FLAGS_bpf_dir);
  CHECK(!initRes.hasError()) << "OLD init failed: " << initRes.error().what();
  LOG(INFO) << "OLD handler initialized";

  std::vector<uint64_t> oldFds;
  oldFds.reserve(FLAGS_workers);
  for (int i = 0; i < FLAGS_workers; ++i) {
    int fd = createReusePortSocket(FLAGS_port);
    oldFds.push_back(static_cast<uint64_t>(fd));
    LOG(INFO) << "OLD socket " << i << ": fd=" << fd;
  }

  // Register with ::1, not :: — the BPF program extracts the packet's
  // destination IP for its map lookup, which is ::1 for loopback traffic.
  sklb::VipAddress vipAddr(
      folly::SocketAddress("::1", FLAGS_port), sklb::VipAddress::VipType::TCP);

  auto regRes = oldHandler.registerSoReuseArraySocks(vipAddr, oldFds);
  CHECK(!regRes.hasError()) << "OLD register failed: " << regRes.error().what();

  auto acceptRes = oldHandler.startAccepting(vipAddr);
  CHECK(!acceptRes.hasError())
      << "OLD startAccepting failed: " << acceptRes.error().what();

  LOG(INFO) << ">>> OLD is accepting on port " << FLAGS_port
            << ". Start client now. <<<";

  std::vector<uint64_t> emptyFds;
  auto phase1Results =
      serverLoop(oldFds, emptyFds, FLAGS_phase1_sec, g_running);

  if (!g_running.load()) {
    LOG(INFO) << "Interrupted during Phase 1";
    printStats(oldHandler, "OLD");
    for (auto fd : oldFds) {
      ::close(static_cast<int>(fd));
    }
    return;
  }
  CHECK_GT(phase1Results.oldAccepted, 0)
      << "No connections reached OLD during phase 1";
  CHECK_EQ(phase1Results.newAccepted, 0);

  printStats(oldHandler, "after-phase1");

  // --- Phase 2: NEW (takeover in same process) ---
  LOG(INFO) << ">>> Starting takeover: creating NEW handler + sockets <<<";

  sklb::SoReuseArrayHandler newHandler;
  auto newInitRes = newHandler.initialize(false, "", FLAGS_bpf_dir);
  CHECK(!newInitRes.hasError())
      << "NEW init failed: " << newInitRes.error().what();
  LOG(INFO) << "NEW handler initialized";

  std::vector<uint64_t> newFds;
  newFds.reserve(FLAGS_workers);
  for (int i = 0; i < FLAGS_workers; ++i) {
    int fd = createReusePortSocket(FLAGS_port);
    newFds.push_back(static_cast<uint64_t>(fd));
    LOG(INFO) << "NEW socket " << i << ": fd=" << fd;
  }

  auto newRegRes = newHandler.registerSoReuseArraySocks(vipAddr, newFds);
  CHECK(!newRegRes.hasError())
      << "NEW register failed: " << newRegRes.error().what();

  auto newAcceptRes = newHandler.startAccepting(vipAddr);
  CHECK(!newAcceptRes.hasError())
      << "NEW startAccepting failed: " << newAcceptRes.error().what();

  LOG(INFO) << ">>> Takeover complete. New connections should go to NEW. <<<";

  auto phase2Results = serverLoop(oldFds, newFds, FLAGS_phase2_sec, g_running);
  CHECK_EQ(phase2Results.oldAccepted, 0)
      << "Connections still reached OLD after takeover";
  CHECK_GT(phase2Results.newAccepted, 0)
      << "No connections reached NEW after takeover";

  printStats(newHandler, "after-phase2");

  for (auto fd : newFds) {
    ::close(static_cast<int>(fd));
  }
  for (auto fd : oldFds) {
    ::close(static_cast<int>(fd));
  }
  LOG(INFO) << "Test complete.";
}

void runClient() {
  LOG(INFO) << "=== Client: connecting every second ===";
  LOG(INFO) << "Watch for OLD vs NEW in the greeting message.";

  signal(SIGINT, sigintHandler);

  char buf[256];
  for (int i = 1; g_running.load(); ++i) {
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) {
      LOG(WARNING) << "Round " << i << ": socket() failed";
      // NOLINTNEXTLINE
      std::this_thread::sleep_for(std::chrono::seconds(1));
      continue;
    }

    struct sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(FLAGS_port);
    addr.sin6_addr = in6addr_loopback;

    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) <
        0) {
      int savedErrno = errno;
      LOG(WARNING) << "Round " << i
                   << ": connect failed: " << folly::errnoStr(savedErrno);
      ::close(fd);
      if (savedErrno == ECONNREFUSED) {
        LOG(ERROR) << "Server not running. Start server first with sudo.";
        break;
      }
      // NOLINTNEXTLINE
      std::this_thread::sleep_for(std::chrono::seconds(1));
      continue;
    }

    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    if (n > 0) {
      buf[n] = '\0';
      LOG(INFO) << "Round " << i << ": " << buf;
    }
    ::close(fd);

    // NOLINTNEXTLINE
    std::this_thread::sleep_for(std::chrono::seconds(1));
  }

  LOG(INFO) << "Client done";
}

} // namespace

int main(int argc, char* argv[]) {
  folly::Init init(&argc, &argv);

  if (FLAGS_mode == "server") {
    runServer();
  } else if (FLAGS_mode == "client") {
    runClient();
  } else {
    LOG(FATAL) << "Unknown --mode '" << FLAGS_mode
               << "'. Use 'server' or 'client'.";
  }
  return 0;
}

/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Demonstrates BPF-based zero-packet-loss takeover using SO_REUSEPORT.
//
// Run three terminals to see the full flow:
//
//   Terminal 1 (old process — registers sockets, accepts connections):
//     sudo ./bpf_takeover_example --mode old --port 8088 --bpf_dir /sys/fs/bpf/
//
//   Terminal 2 (client — sends TCP connections every second):
//     ./bpf_takeover_example --mode client --port 8088
//
//   Terminal 3 (new process — takes over, new connections shift here):
//     sudo ./bpf_takeover_example --mode new --port 8088 --bpf_dir /sys/fs/bpf/
//
// Key behaviors to observe:
//   - NEW connections shift from OLD → NEW after takeover
//   - EXISTING connections continue to be served by OLD (packets stay pinned)
//
// NOTE: old/new modes require:
//   - Linux kernel 5.x+ with BPF support
//   - CAP_BPF / CAP_NET_ADMIN capabilities (run with sudo)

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

#include "socket-lb/ServerTakeover.h"
#include "socket-lb/SocketTakeoverTypes.h"
#include "socket-lb/example/ExampleUtils.h"

DEFINE_string(mode, "old", "Process role: 'old', 'new', or 'client'");
DEFINE_int32(port, 8088, "TCP port for the VIP");
DEFINE_int32(workers, 4, "Number of worker sockets (SO_REUSEPORT group size)");
DEFINE_string(bpf_dir, "/sys/fs/bpf/", "Directory with pinned BPF maps");
DEFINE_int32(
    client_duration_sec,
    120,
    "How long the client sends before exiting");

namespace {

// NOLINTNEXTLINE
std::atomic<bool> g_running{true};

void sigintHandler(int) {
  g_running.store(false);
}

using sklb::example::closeFds;
using sklb::example::createReusePortSocket;

void serverLoop(
    const std::vector<uint64_t>& listenFds,
    const char* label,
    std::atomic<bool>& running) {
  std::vector<int> connectedFds;

  int accepted = 0;
  int messagesHandled = 0;
  std::vector<int> stillAlive;
  while (running.load()) {
    fd_set readfds;
    FD_ZERO(&readfds);
    int maxfd = 0;

    for (auto fd : listenFds) {
      int sfd = static_cast<int>(fd);
      if (sfd < FD_SETSIZE) {
        FD_SET(sfd, &readfds);
        if (sfd > maxfd) {
          maxfd = sfd;
        }
      }
    }
    for (auto fd : connectedFds) {
      if (fd < FD_SETSIZE) {
        FD_SET(fd, &readfds);
        if (fd > maxfd) {
          maxfd = fd;
        }
      }
    }

    struct timeval tv{};
    tv.tv_sec = 1;
    tv.tv_usec = 0;

    int ready = ::select(maxfd + 1, &readfds, nullptr, nullptr, &tv);
    if (ready <= 0) {
      continue;
    }

    for (auto fd : listenFds) {
      int sfd = static_cast<int>(fd);
      if (sfd < FD_SETSIZE && FD_ISSET(sfd, &readfds)) {
        struct sockaddr_in6 clientAddr{};
        socklen_t addrLen = sizeof(clientAddr);
        int clientFd = ::accept(
            sfd, reinterpret_cast<struct sockaddr*>(&clientAddr), &addrLen);
        if (clientFd >= 0) {
          if (clientFd >= FD_SETSIZE) {
            ::close(clientFd);
            LOG(WARNING) << "[" << label << "] fd=" << clientFd
                         << " exceeds FD_SETSIZE, closing";
            continue;
          }
          ++accepted;
          connectedFds.push_back(clientFd);
          char response[128];
          int len = snprintf(
              response,
              sizeof(response),
              "CONNECTED to %s process (conn #%d)\n",
              label,
              accepted);
          ::write(clientFd, response, len);
          LOG(INFO) << "[" << label << "] New connection #" << accepted
                    << " fd=" << clientFd;
        }
      }
    }

    stillAlive.clear();
    for (auto fd : connectedFds) {
      if (FD_ISSET(fd, &readfds)) {
        char buf[256];
        ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) {
          ::close(fd);
          LOG(INFO) << "[" << label << "] Connection fd=" << fd << " closed";
          continue;
        }
        buf[n] = '\0';
        ++messagesHandled;
        char response[256];
        int len = snprintf(
            response,
            sizeof(response),
            "REPLY from %s: msg #%d received\n",
            label,
            messagesHandled);
        ::write(fd, response, len);
        LOG(INFO) << "[" << label << "] fd=" << fd << " got: " << buf;
      }
      stillAlive.push_back(fd);
    }
    connectedFds = std::move(stillAlive);
  }

  for (auto fd : connectedFds) {
    ::close(fd);
  }
  LOG(INFO) << "[" << label << "] Server loop done. Accepted: " << accepted
            << ", messages: " << messagesHandled;
}

bool runServer(const char* label) {
  LOG(INFO) << "=== " << label << " process: BPF SO_REUSEPORT takeover ===";

  sklb::TakeoverConfig config;
  config.bpfDir = FLAGS_bpf_dir;
  auto* st = sklb::ServerTakeover::createInstance(config);
  if (st == nullptr) {
    LOG(ERROR) << "Failed to create ServerTakeover singleton";
    return false;
  }
  LOG(INFO) << "ServerTakeover created with bpfDir=" << FLAGS_bpf_dir;

  std::vector<uint64_t> socketFds;
  socketFds.reserve(FLAGS_workers);
  for (int i = 0; i < FLAGS_workers; ++i) {
    int fd = createReusePortSocket(FLAGS_port);
    socketFds.push_back(static_cast<uint64_t>(fd));
    LOG(INFO) << "  Worker " << i << ": fd=" << fd;
  }
  LOG(INFO) << "Created " << FLAGS_workers << " SO_REUSEPORT sockets on port "
            << FLAGS_port;

  // Register with ::1, not :: — the BPF program extracts the packet's
  // destination IP for its map lookup, which is ::1 for loopback traffic.
  sklb::VipAddress vipAddr(
      folly::SocketAddress("::1", FLAGS_port), sklb::VipAddress::VipType::TCP);

  auto regResult = st->registerSoReuseArraySockets(vipAddr, socketFds);
  if (regResult.hasError()) {
    LOG(ERROR) << "registerSoReuseArraySockets failed: "
               << regResult.error().what();
    closeFds(socketFds);
    return false;
  }
  LOG(INFO) << "Registered " << socketFds.size()
            << " sockets in BPF SO_REUSEPORT array";

  auto acceptResult = st->startAccepting(vipAddr);
  if (acceptResult.hasError()) {
    LOG(ERROR) << "startAccepting failed: " << acceptResult.error().what();
    closeFds(socketFds);
    return false;
  }
  LOG(INFO) << "startAccepting() succeeded — BPF now routes traffic to ["
            << label << "]";

  LOG(INFO) << "Serving until Ctrl-C... "
            << "(start the client and/or new process now)";

  signal(SIGINT, sigintHandler);
  serverLoop(socketFds, label, g_running);

  closeFds(socketFds);
  LOG(INFO) << "[" << label << "] Process exiting";
  return true;
}

int connectToServer() {
  int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }

  struct sockaddr_in6 addr{};
  addr.sin6_family = AF_INET6;
  addr.sin6_port = htons(FLAGS_port);
  addr.sin6_addr = in6addr_loopback;

  int rc =
      ::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
  if (rc < 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

bool runClient() {
  LOG(INFO) << "=== Client: persistent + new connections every second ===";
  LOG(INFO) << "Opens a persistent connection first, then each round:";
  LOG(INFO) << "  1) Sends data on the persistent conn (should stay with OLD)";
  LOG(INFO) << "  2) Opens a new short conn (routes via BPF to current owner)";
  LOG(INFO) << "After takeover: persistent → OLD, new conns → NEW.";

  signal(SIGINT, sigintHandler);

  int persistFd = connectToServer();
  if (persistFd < 0) {
    LOG(ERROR) << "Failed to open persistent connection";
    return false;
  }

  char buf[256];
  ssize_t n = ::read(persistFd, buf, sizeof(buf) - 1);
  if (n <= 0) {
    LOG(ERROR) << "Failed to read the persistent connection greeting";
    ::close(persistFd);
    return false;
  }
  buf[n] = '\0';
  LOG(INFO) << "[persistent] initial greeting: " << buf;

  bool succeeded = true;

  for (int i = 1; g_running.load() && i <= FLAGS_client_duration_sec; ++i) {
    LOG(INFO) << "--- Round " << i << " ---";

    // 1) Send on persistent connection — packets should stay with OLD
    char msg[64];
    snprintf(msg, sizeof(msg), "ping %d\n", i);
    ssize_t written = ::send(persistFd, msg, strlen(msg), MSG_NOSIGNAL);
    if (written > 0) {
      n = ::read(persistFd, buf, sizeof(buf) - 1);
      if (n > 0) {
        buf[n] = '\0';
        LOG(INFO) << "[persistent] " << buf;
      } else {
        LOG(ERROR) << "[persistent] connection closed by server";
        succeeded = false;
        break;
      }
    } else {
      LOG(ERROR) << "[persistent] send failed";
      succeeded = false;
      break;
    }

    // 2) Open a new short connection — routes via BPF
    int newFd = connectToServer();
    if (newFd >= 0) {
      n = ::read(newFd, buf, sizeof(buf) - 1);
      if (n > 0) {
        buf[n] = '\0';
        LOG(INFO) << "[new conn]   " << buf;
      } else {
        LOG(ERROR) << "[new conn]   Failed to read greeting";
        succeeded = false;
      }
      ::close(newFd);
    } else {
      LOG(ERROR) << "[new conn]   Failed to connect";
      succeeded = false;
    }

    // NOLINTNEXTLINE
    std::this_thread::sleep_for(std::chrono::seconds(1));
  }

  ::close(persistFd);
  LOG(INFO) << "Client done";
  return succeeded;
}

} // namespace

int main(int argc, char* argv[]) {
  folly::Init init(&argc, &argv);

  if (FLAGS_mode == "old") {
    return runServer("OLD") ? 0 : 1;
  } else if (FLAGS_mode == "new") {
    return runServer("NEW") ? 0 : 1;
  } else if (FLAGS_mode == "client") {
    return runClient() ? 0 : 1;
  } else {
    LOG(FATAL) << "Unknown --mode '" << FLAGS_mode
               << "'. Use 'old', 'new', or 'client'.";
  }
}

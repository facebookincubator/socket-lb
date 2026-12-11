/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the GPL v2 license found in the
 * LICENSE file in the root directory of this source tree.
 */

// Demonstrates socket takeover between an old and new process using
// the sklb::ServerTakeover singleton API over a Unix domain socket.
//
// Usage:
//   Terminal 1 (old process):
//     ./takeover_server --mode old --port 8080
//   Terminal 2 (new process, while old is waiting):
//     ./takeover_server --mode new --port 8080

#include <unistd.h>

#include <chrono>

#include <gflags/gflags.h>
#include <glog/logging.h>

#include <folly/SocketAddress.h>
#include <folly/init/Init.h>
#include <folly/io/async/EventBase.h>

#include "socket-lb/ServerTakeover.h"
#include "socket-lb/SocketTakeoverTypes.h"
#include "socket-lb/example/ExampleUtils.h"

DEFINE_string(
    mode,
    "old",
    "Process role: 'old' (donates sockets) or 'new' (receives them)");
DEFINE_int32(port, 8080, "TCP port to listen on");
DEFINE_string(
    takeover_path,
    "demo",
    "Abstract Unix socket name for the takeover channel");
DEFINE_int32(timeout_ms, 5000, "Takeover timeout in milliseconds");

namespace {

class DemoTakeoverCallback : public sklb::TakeoverCallback {
 public:
  explicit DemoTakeoverCallback(folly::EventBase* eventBase = nullptr)
      : eventBase_(eventBase) {}

  void takeoverStarted() noexcept override {
    LOG(INFO) << "[callback] Takeover started — new process is connecting";
  }

  void takeoverComplete() noexcept override {
    LOG(INFO) << "[callback] Takeover complete — safe to shut down";
    if (eventBase_ != nullptr) {
      eventBase_->terminateLoopSoon();
    }
  }

  void takeoverError(folly::exception_wrapper const& ex, bool fatal) noexcept
      override {
    LOG(ERROR) << "[callback] Takeover error (fatal=" << fatal
               << "): " << ex.what();
    if (fatal && eventBase_ != nullptr) {
      eventBase_->terminateLoopSoon();
    }
  }

 private:
  folly::EventBase* eventBase_{nullptr};
};

using sklb::example::createReusePortSocket;

bool runOldProcess() {
  LOG(INFO) << "=== OLD process: setting up socket takeover ===";

  // 1. Create the singleton with default config
  sklb::TakeoverConfig config;
  auto* st = sklb::ServerTakeover::createInstance(config);
  if (st == nullptr) {
    LOG(ERROR) << "Failed to create ServerTakeover singleton";
    return false;
  }
  LOG(INFO) << "Step 1: ServerTakeover singleton created";

  // 2. Create and bind a listening TCP socket
  int socketFd = createReusePortSocket(FLAGS_port, false);

  // 3. Register the socket for takeover
  DemoTakeoverCallback perSocketCb;
  auto result = st->registerSocket(FLAGS_port, socketFd, &perSocketCb);
  CHECK(result.hasValue()) << "registerSocket failed: "
                           << result.error().what();
  LOG(INFO) << "Step 2: Registered socket (port " << FLAGS_port
            << ") for takeover";

  // 4. Start the takeover server on an EventBase
  folly::EventBase evb;
  DemoTakeoverCallback globalCb(&evb);
  st->start(&evb, &globalCb, FLAGS_takeover_path.c_str());
  LOG(INFO) << "Step 3: Takeover server started on path '"
            << FLAGS_takeover_path << "'";

  // 5. Run the event loop, waiting for the new process to connect
  LOG(INFO)
      << "Waiting for new process to take over... (run the new process now)";
  evb.loopForever();

  LOG(INFO) << "Old process exiting";
  ::close(socketFd);
  return true;
}

bool runNewProcess() {
  LOG(INFO) << "=== NEW process: taking over sockets ===";

  // 1. Create the singleton
  sklb::TakeoverConfig config;
  auto* st = sklb::ServerTakeover::createInstance(config);
  if (st == nullptr) {
    LOG(ERROR) << "Failed to create ServerTakeover singleton";
    return false;
  }
  LOG(INFO) << "Step 1: ServerTakeover singleton created";

  // 2. Connect to the old process and receive all sockets
  auto timeout = std::chrono::milliseconds(FLAGS_timeout_ms);
  bool received = st->takeoverAllSockets(timeout, FLAGS_takeover_path.c_str());
  if (!received) {
    LOG(ERROR) << "No sockets received — old process may not be running";
    return false;
  }
  LOG(INFO) << "Step 2: Received sockets from old process";

  // 3. Retrieve the specific socket we expect
  folly::SocketAddress addr("::", FLAGS_port);
  int fd = st->getSocket(addr);
  CHECK_GE(fd, 0) << "getSocket failed for port " << FLAGS_port;
  LOG(INFO) << "Step 3: Got socket fd=" << fd << " for [::]:" << FLAGS_port;

  // 4. Confirm takeover — tells the old process it can shut down
  st->confirmTakeover();
  LOG(INFO) << "Step 4: Takeover confirmed — old process will exit";

  // 5. The taken-over fd is now ours; we could serve on it
  LOG(INFO) << "New process now owns the listening socket. "
            << "In production, you would start accepting connections on fd="
            << fd;

  ::close(fd);
  LOG(INFO) << "New process exiting";
  return true;
}

} // namespace

int main(int argc, char* argv[]) {
  folly::Init init(&argc, &argv);

  if (FLAGS_mode == "old") {
    return runOldProcess() ? 0 : 1;
  } else if (FLAGS_mode == "new") {
    return runNewProcess() ? 0 : 1;
  } else {
    LOG(FATAL) << "Unknown --mode '" << FLAGS_mode << "'. Use 'old' or 'new'.";
  }
}

# socket-lb

**Zero-downtime socket takeover using BPF SK_REUSEPORT**

[![License](https://img.shields.io/badge/License-GPLv2-blue.svg)](LICENSE)

## Overview

socket-lb enables hot-swap socket takeover for zero-packet-loss service upgrades. When a service binary is upgraded, the new process atomically takes over listening sockets from the old process without dropping a single packet.

Two takeover mechanisms are provided:

### v2 FD Transfer Protocol

Unix domain socket-based file descriptor passing via `SCM_RIGHTS`. The old process sends socket FDs to the new process over an abstract Unix socket, using an opcode-based wire protocol with explicit state machines. This is a straightforward approach suitable for TCP services that can tolerate a brief gap during the handoff.

### BPF SO_REUSEPORT (SkLB)

Kernel-level traffic routing using `BPF_PROG_TYPE_SK_REUSEPORT` programs. Both old and new processes bind with `SO_REUSEPORT`, and a BPF program atomically switches which process receives new connections. This achieves zero-packet-loss for TCP SYNs, QUIC, and UDP traffic.

### QUIC Support

QUIC connections are routed by connection ID. The BPF program parses QUIC long and short headers, extracts the destination connection ID, and routes packets to the correct process. This ensures seamless QUIC takeover without breaking in-flight connections.

### SK_LOOKUP for Wildcard VIPs

An additional `BPF_PROG_TYPE_SK_LOOKUP` program handles wildcard VIPs (any-port or CIDR-based). When no matching socket exists for an incoming packet, SK_LOOKUP steers it to a sentinel socket via `bpf_sk_assign()`, which then triggers the SK_REUSEPORT program for worker selection.

## Architecture

```
                        ┌─────────────────────┐
                        │   ServerTakeover     │  (singleton facade)
                        └──────┬──────┬────────┘
                               │      │
              ┌────────────────┘      └────────────────┐
              │                                        │
              ▼                                        ▼
┌──────────────────────────┐           ┌──────────────────────────┐
│  v2 FD Transfer Path     │           │  BPF SO_REUSEPORT Path   │
├──────────────────────────┤           ├──────────────────────────┤
│ SocketTakeoverServer     │           │ SoReuseArrayHandler      │
│ SocketTakeoverClient     │           │   (BPF control plane)    │
│ SocketTakeoverServerSM   │           ├──────────────────────────┤
│ SocketTakeoverClientSM   │           │ SocketTakeoverBpfAdapter │
│ Server/Client Codecs     │           │   (BPF program mgmt)     │
└──────────────────────────┘           ├──────────────────────────┤
                                       │ SkLookupBpfAdapter       │
                                       │   (wildcard VIP support) │
                                       └──────────┬───────────────┘
                                                   │
                                                   ▼
                                       ┌──────────────────────────┐
                                       │ BPF Programs (kernel)    │
                                       │  takeover.bpf.c          │
                                       │    (SK_REUSEPORT)        │
                                       │  sk_lookup.bpf.c         │
                                       │    (SK_LOOKUP for        │
                                       │     wildcard VIPs)       │
                                       └──────────────────────────┘
```

## API Usage

### Simple TCP Takeover (no BPF)

```cpp
#include <socket-lb/ServerTakeover.h>

// Old process: register sockets and start server
auto* st = sklb::ServerTakeover::createInstance(sklb::TakeoverConfig{});
st->registerSocket(address, socketFd, &callback);
st->start(eventBase, &globalCallback, "myapp");
// ... serve traffic until new process connects

// New process: take over sockets
auto* st = sklb::ServerTakeover::instance();
st->takeoverAllSockets(std::chrono::seconds(15), "myapp");
int fd = st->getSocket(address);
// ... use fd with your server framework
st->confirmTakeover();
```

### BPF SO_REUSEPORT Takeover (zero-packet-loss)

```cpp
#include <socket-lb/ServerTakeover.h>

sklb::TakeoverConfig config;
config.bpfDir = "/sys/fs/bpf/";
auto* st = sklb::ServerTakeover::createInstance(config);

// Register per-worker sockets for a VIP
sklb::VipAddress vip{
    folly::SocketAddress("10.0.0.1", 443),
    sklb::VipAddress::VipType::TCP};
std::vector<uint64_t> workerFds = {fd1, fd2, fd3, fd4};
st->registerSoReuseArraySockets(vip, workerFds);

// Atomically switch traffic to this process
st->startAccepting(vip);

// Confirm and clean up old process
st->confirmTakeover();
```

### TakeoverCallback Interface

```cpp
class MyCallback : public sklb::TakeoverCallback {
 public:
  void takeoverComplete() noexcept override {
    LOG(INFO) << "Takeover done!";
  }

  void takeoverError(
      folly::exception_wrapper const& ew, bool fatal) noexcept override {
    LOG(ERROR) << "Takeover error: " << ew.what()
               << ", fatal=" << fatal;
  }

  void takeoverStarted() noexcept override {
    LOG(INFO) << "Takeover started";
  }
};
```

### VIP Types

socket-lb supports multiple protocol types via `VipAddress::VipType`:

| Type | Description |
|------|-------------|
| `TCP` | Standard TCP listener sockets |
| `QUIC` | QUIC/UDP sockets with connection-ID routing |
| `UDP` | Plain UDP sockets |
| `UDP_STABLE_ROUTING` | UDP with stable routing by packet header |

### Error Handling

APIs return `TakeoverMaybe<T>` (an alias for `folly::Expected<T, TakeoverError>`), so callers can check for errors without exceptions:

```cpp
auto result = st->registerSoReuseArraySockets(vip, fds);
if (result.hasError()) {
  LOG(ERROR) << "Registration failed: " << result.error().msg();
}
```

## Dependencies

| Dependency | Version | Purpose |
|------------|---------|---------|
| folly | latest | Async I/O, networking, utilities |
| katran | latest | BPF program loading (BpfAdapter) |
| glog | latest | Logging |
| gflags | latest | Command-line flags |
| libbpf | >= 0.8 | BPF program loading |
| libnuma | any | NUMA-aware socket routing |
| Linux kernel | >= 5.6 | BPF SK_REUSEPORT, SK_LOOKUP support |

## Building

Run these commands from the root of the exported repository.

### From Source (OSS)

```bash
./build_socket_lb.sh
```

### Manual CMake Build

```bash
cmake -S . -B _build/cmake \
  -DCMAKE_PREFIX_PATH=/path/to/deps \
  -DBUILD_TESTING=ON
cmake --build _build/cmake -j$(nproc)
ctest --test-dir _build/cmake --output-on-failure
```

## Examples

Reference the `socket-lb/example/` directory:

- `socket-lb/example/TakeoverServer.cpp` -- Complete TCP takeover demo (old/new process modes)
- `socket-lb/example/BpfTakeoverExample.cpp` -- BPF SO_REUSEPORT takeover demo
- `socket-lb/example/BpfTakeoverSequentialTest.cpp` -- In-process BPF takeover smoke test

The commands below use the manual CMake build directory. If you used
`build_socket_lb.sh`, replace `_build/cmake` with `_build/build`.

```bash
# Build examples
cmake --build _build/cmake --target takeover_server

# Run old process
./_build/cmake/socket-lb/example/takeover_server --mode old --port 8080

# In another terminal, run new process to take over
./_build/cmake/socket-lb/example/takeover_server --mode new --port 8080
```

## Protocol Details

The v2 FD transfer protocol operates over an abstract Unix domain socket with the following characteristics:

- **Wire format**: Opcode-based messages (version negotiation, socket payload, confirmation, QUIC metadata)
- **Handshake**: Server advertises supported versions; client confirms which version to use
- **FD transfer**: Socket file descriptors sent via `SCM_RIGHTS` ancillary data, batched at 253 FDs per `sendmsg()` (kernel `SCM_MAX_FD` limit)
- **Confirmation**: New process sends back a list of successfully taken-over addresses; old process invokes `TakeoverCallback::takeoverComplete()` for each confirmed socket
- **State machines**: Both server (`SocketTakeoverServerSM`) and client (`SocketTakeoverClientSM`) sides use explicit state machines to drive the protocol

## License

GPL v2 License. See [LICENSE](LICENSE) for details.

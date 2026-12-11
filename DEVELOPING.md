# Building socket-lb

## Prerequisites

- Linux with kernel 5.8+ (for BPF sk_lookup support)
- Root access (for installing system packages)
- A Linux architecture supported by both clang's BPF target and the running
  kernel's BTF metadata

## Quick Start

The build script handles all dependencies automatically:

```bash
./build_socket_lb.sh
```

This will clone and build all dependencies into `_build/deps/`, compile the BPF
programs, build the socket-lb library, and run tests.

### Build Options

```bash
./build_socket_lb.sh -p /path/to/build    # Custom build directory
./build_socket_lb.sh -i /path/to/install   # Custom install prefix
INSTALL_DEPS_ONLY=1 ./build_socket_lb.sh   # Only install dependencies
FORCE_INSTALL=1 ./build_socket_lb.sh       # Clean rebuild
```

## Manual Build

### 1. Install system dependencies

Ubuntu/Debian:
```bash
sudo apt-get install -y build-essential clang cmake git llvm pkg-config \
  libgoogle-glog-dev libgflags-dev libelf-dev \
  libboost-all-dev libevent-dev libdouble-conversion-dev \
  libssl-dev zlib1g-dev
```

### 2. Install library dependencies

Build and install these libraries (all available via `build_socket_lb.sh`):
- [folly](https://github.com/facebook/folly)
- [libbpf](https://github.com/libbpf/libbpf)
- [bpftool](https://github.com/libbpf/bpftool)
- [katran](https://github.com/facebookincubator/katran) (bpfadapter)
- [googletest](https://github.com/google/googletest)
- clang 10+ (for BPF compilation)

### 3. Build BPF modules

```bash
./build_bpf_modules.sh -s /path/to/socket-lb -b /path/to/build
```

### 4. CMake build

```bash
cmake -S . -B _build/cmake \
  -DCMAKE_PREFIX_PATH=/path/to/deps \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DBUILD_TESTING=ON
cmake --build _build/cmake -j$(nproc)
```

### 5. Run tests

```bash
ctest --test-dir _build/cmake -v --output-on-failure
```

## BPF Programs

socket-lb includes two BPF programs:

- **takeover.bpf.c** — `sk_reuseport` program for socket takeover during restarts
- **sk_lookup.bpf.c** — `sk_lookup` program for wildcard address steering

Both are compiled to BPF CO-RE object files and use `bpftool gen skeleton` to
generate C skeleton headers linked into the main library.

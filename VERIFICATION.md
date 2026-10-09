# Release verification

Use this checklist to validate socket-lb from a clean Linux environment before
publishing a release.

## Build and test

From the directory containing `build_socket_lb.sh`, run:

```bash
./build_socket_lb.sh
ctest --test-dir _build/build --output-on-failure
```

The build script installs or builds the required dependencies, compiles both
BPF programs, generates their skeleton headers, builds the C++ library and
examples, and runs the unit tests.

For a custom build and install location:

```bash
./build_socket_lb.sh -p /tmp/socket-lb-build -i /opt/socket-lb
ctest --test-dir /tmp/socket-lb-build/build --output-on-failure
```

## Clean-container check

A release candidate should also be built in a clean Linux container or virtual
machine. The environment needs a compiler with a BPF target, CMake, bpftool,
libbpf development headers and the dependencies listed in
`DEVELOPING.md`.

## Checklist

- [ ] CMake configuration succeeds with `BUILD_TESTING=ON`.
- [ ] `takeover.bpf.c` and `sk_lookup.bpf.c` compile without warnings.
- [ ] bpftool generates both skeleton headers.
- [ ] The C++ library and all examples compile.
- [ ] `ctest --output-on-failure` passes.
- [ ] The sequential and cross-process BPF examples pass on a privileged host.
- [ ] Existing TCP connections remain on the old process during takeover.
- [ ] New TCP connections move to the new process after takeover.
- [ ] Source files contain no private hostnames, credentials, or deployment
      identifiers.
- [ ] All source files retain their license headers.

## Runtime requirements

- Loading and attaching BPF programs requires root or the appropriate Linux
  capabilities.
- `BPF_PROG_TYPE_SK_LOOKUP` requires Linux 5.8 or newer.
- BPF CO-RE builds require kernel BTF data, normally exposed at
  `/sys/kernel/btf/vmlinux`.
- Skeleton generation requires libbpf and bpftool.
- NUMA-aware routing requires a BPF build with NUMA routing enabled, a
  caller-supplied CPU-to-NUMA mapping, and an explicit
  `TakeoverConfig::numaAware` setting at runtime.

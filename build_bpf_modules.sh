#!/usr/bin/env bash

# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the GPL v2 license found in the
# LICENSE file in the root directory of this source tree.

set -xeo pipefail

COLOR_RED="\033[0;31m"
COLOR_GREEN="\033[0;32m"
COLOR_OFF="\033[0m"

usage() {
cat 1>&2 <<EOF

Usage ${0##*/} [-h|?] [-s SRC_DIR] [-b BUILD_DIR]
  -s SRC_DIR                     (optional): Path to socket-lb source directory
  -b BUILD_DIR                   (optional): Path to build directory
  -h|?                                       Show this help message
EOF
}

while getopts ":hb:s:" arg; do
  case $arg in
    b)
      BUILD_DIR="${OPTARG}"
      ;;
    s)
      SRC_DIR="${OPTARG}"
      ;;
    h)
      usage
      exit 0
      ;;
    *)
      usage
      exit 1
      ;;
  esac
done

if [ -z "${BUILD_DIR-}" ]; then
  BUILD_DIR="$(pwd)/_build"
fi

if [ -z "${SRC_DIR-}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [ -d "$(pwd)/bpf" ]; then
    SRC_DIR=$(realpath "$(pwd)")
  elif [ -d "$SCRIPT_DIR/socket-lb/bpf" ]; then
    SRC_DIR=$(realpath "$SCRIPT_DIR/socket-lb")
  elif [ "$(basename "$SCRIPT_DIR")" = "public_root" ] &&
    [ -d "$SCRIPT_DIR/../bpf" ]; then
    SRC_DIR=$(realpath "$SCRIPT_DIR/..")
  else
    echo -e "${COLOR_RED}[ ERROR ] Could not locate the socket-lb source directory. Pass it with -s.${COLOR_OFF}"
    exit 1
  fi
fi

DEPS_DIR="${BUILD_DIR}/deps"
BPF_OUTPUT_DIR="${BUILD_DIR}/bpf"

mkdir -p "$BPF_OUTPUT_DIR"

# Find clang
CLANG_PATH="${DEPS_DIR}/clang/clang+llvm-12.0.0-x86_64-linux-gnu-ubuntu-20.04"
if [ -f /etc/redhat-release ]; then
  CLANG_PATH=/usr
fi
if [ ! -x "${CLANG_PATH}/bin/clang" ]; then
  CLANG_BIN=$(command -v clang 2>/dev/null || true)
  if [ -z "$CLANG_BIN" ]; then
    echo -e "${COLOR_RED}[ ERROR ] clang not found. Install clang >= 10 or run build_socket_lb.sh first.${COLOR_OFF}"
    exit 1
  fi
  CLANG_PATH=$(dirname "$(dirname "$CLANG_BIN")")
fi

CLANG="${CLANG_PATH}/bin/clang"
if [ ! -x "$CLANG" ]; then
  echo -e "${COLOR_RED}[ ERROR ] clang not found at ${CLANG}. Install clang >= 10 or run build_socket_lb.sh first.${COLOR_OFF}"
  exit 1
fi

# Verify clang version >= 10
CLANG_VERSION=$("$CLANG" --version | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
CLANG_MAJOR=$(echo "$CLANG_VERSION" | cut -d. -f1)
if [ -z "$CLANG_MAJOR" ]; then
  echo -e "${COLOR_RED}[ ERROR ] Could not determine clang version from: $("$CLANG" --version | head -1)${COLOR_OFF}"
  exit 1
fi
if [ "$CLANG_MAJOR" -lt 10 ]; then
  echo -e "${COLOR_RED}[ ERROR ] clang version ${CLANG_VERSION} is too old. Need >= 10.${COLOR_OFF}"
  exit 1
fi
echo -e "${COLOR_GREEN}[ INFO ] Using clang ${CLANG_VERSION} at ${CLANG}${COLOR_OFF}"

# Find bpftool
BPFTOOL="${DEPS_DIR}/bin/bpftool"
if [ ! -x "$BPFTOOL" ]; then
  BPFTOOL=$(command -v bpftool 2>/dev/null || true)
  if [ -z "$BPFTOOL" ]; then
    echo -e "${COLOR_RED}[ ERROR ] bpftool not found. Install bpftool or run build_socket_lb.sh first.${COLOR_OFF}"
    exit 1
  fi
fi
echo -e "${COLOR_GREEN}[ INFO ] Using bpftool at ${BPFTOOL}${COLOR_OFF}"

# Find libbpf includes
LIBBPF_INCLUDE="${DEPS_DIR}/include"
if [ ! -d "${LIBBPF_INCLUDE}/bpf" ]; then
  LIBBPF_INCLUDE="/usr/include"
  if [ ! -d "${LIBBPF_INCLUDE}/bpf" ]; then
    echo -e "${COLOR_RED}[ ERROR ] libbpf headers not found.${COLOR_OFF}"
    exit 1
  fi
fi
echo -e "${COLOR_GREEN}[ INFO ] Using libbpf headers from ${LIBBPF_INCLUDE}${COLOR_OFF}"

# Detect target architecture
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)   TARGET_ARCH="x86" ;;
  aarch64)  TARGET_ARCH="arm64" ;;
  arm*)     TARGET_ARCH="arm" ;;
  s390x)    TARGET_ARCH="s390" ;;
  ppc64le)  TARGET_ARCH="powerpc" ;;
  *)        TARGET_ARCH="$ARCH" ;;
esac

# Generate vmlinux.h if not present
VMLINUX_H="${BPF_OUTPUT_DIR}/vmlinux.h"
if [ ! -f "$VMLINUX_H" ]; then
  if [ -f /sys/kernel/btf/vmlinux ]; then
    echo -e "${COLOR_GREEN}[ INFO ] Generating vmlinux.h${COLOR_OFF}"
    "$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > "$VMLINUX_H"
  else
    echo -e "${COLOR_RED}[ ERROR ] /sys/kernel/btf/vmlinux not found. Cannot generate vmlinux.h for BPF compilation.${COLOR_OFF}"
    exit 1
  fi
fi

# Get clang system includes for BPF target
read -r -a CLANG_BPF_SYS_INCLUDES <<< "$("$CLANG" -v -E - </dev/null 2>&1 \
  | sed -n '/#include <...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }' \
  | tr '\n' ' ')"

BPF_SRCS=(
  "takeover"
  "sk_lookup"
)

for prog in "${BPF_SRCS[@]}"; do
  SRC_FILE="${SRC_DIR}/bpf/${prog}.bpf.c"
  OBJ_FILE="${BPF_OUTPUT_DIR}/${prog}.bpf.o"
  SKEL_FILE="${BPF_OUTPUT_DIR}/${prog}.skel.h"

  if [ ! -f "$SRC_FILE" ]; then
    echo -e "${COLOR_RED}[ ERROR ] Source file not found: ${SRC_FILE}${COLOR_OFF}"
    exit 1
  fi

  echo -e "${COLOR_GREEN}[ INFO ] Compiling ${prog}.bpf.c${COLOR_OFF}"
  "$CLANG" -g -O2 -target bpf "-D__TARGET_ARCH_${TARGET_ARCH}" \
    -I"$LIBBPF_INCLUDE"                                       \
    -I"${SRC_DIR}/bpf"                                        \
    -I"$BPF_OUTPUT_DIR"                                        \
    "${CLANG_BPF_SYS_INCLUDES[@]}"                              \
    -c "$SRC_FILE" -o "$OBJ_FILE"

  echo -e "${COLOR_GREEN}[ INFO ] Generating skeleton for ${prog}${COLOR_OFF}"
  "$BPFTOOL" gen skeleton "$OBJ_FILE" > "$SKEL_FILE"
done

echo -e "${COLOR_GREEN}BPF modules built successfully in ${BPF_OUTPUT_DIR}${COLOR_OFF}"
echo "  Objects:   ${BPF_SRCS[*]/%/.bpf.o}"
echo "  Skeletons: ${BPF_SRCS[*]/%/.skel.h}"

#!/usr/bin/env bash

# Copyright (c) Meta Platforms, Inc. and affiliates.
# All rights reserved.
#
# This source code is licensed under the GPL v2 license found in the
# LICENSE file in the root directory of this source tree.

set -xeo pipefail

NCPUS=$(nproc)
if (( NCPUS < 4 )); then
  NCPUS=4
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -d "$SCRIPT_DIR/socket-lb/bpf" ]; then
  ROOT_DIR=$(realpath "$SCRIPT_DIR/socket-lb")
elif [ -d "$SCRIPT_DIR/../bpf" ]; then
  ROOT_DIR=$(realpath "$SCRIPT_DIR/..")
else
  ROOT_DIR="$SCRIPT_DIR"
fi

COLOR_GREEN="\033[0;32m"
COLOR_RED="\033[0;31m"
COLOR_OFF="\033[0m"

usage() {
cat 1>&2 <<EOF

Usage ${0##*/} [-h|?] [-p PATH] [-i INSTALL_DIR]
  -p BUILD_DIR                       (optional): Path to the build directory
  -i INSTALL_DIR                     (optional): Install prefix path
  -h|?                                           Show this help message
EOF
}

while getopts ":hp:i:" arg; do
  case $arg in
    p)
      BUILD_DIR="${OPTARG}"
      ;;
    i)
      INSTALL_DIR="${OPTARG}"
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
  echo -e "${COLOR_GREEN}[ INFO ] Build dir is not set. Building into _build${COLOR_OFF}"
  BUILD_DIR=${SCRIPT_DIR}/_build
fi

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR" || exit
DEPS_DIR=$BUILD_DIR/deps
mkdir -p "$DEPS_DIR" || exit

if [ -z "${INSTALL_DIR-}" ]; then
  echo -e "${COLOR_GREEN}[ INFO ] Install dir is not set. Installing into ${DEPS_DIR}${COLOR_OFF}"
  INSTALL_DIR=${DEPS_DIR}
  mkdir -p "$INSTALL_DIR"
fi

if [ -n "${FORCE_INSTALL-}" ]; then
  BUILD_DIR_REAL=$(realpath "$BUILD_DIR")
  ROOT_DIR_REAL=$(realpath "$ROOT_DIR")
  SCRIPT_DIR_REAL=$(realpath "$SCRIPT_DIR")
  if [ "$BUILD_DIR_REAL" = "/" ] ||
    [ "$BUILD_DIR_REAL" = "$ROOT_DIR_REAL" ] ||
    [ "$BUILD_DIR_REAL" = "$SCRIPT_DIR_REAL" ] ||
    [[ "$ROOT_DIR_REAL" == "$BUILD_DIR_REAL/"* ]] ||
    [[ "$SCRIPT_DIR_REAL" == "$BUILD_DIR_REAL/"* ]]; then
    echo -e "${COLOR_RED}[ ERROR ] BUILD_DIR contains the source tree; refusing to rm -rf.${COLOR_OFF}"
    exit 1
  fi
  cd "$ROOT_DIR"
  rm -rf "$DEPS_DIR"
  rm -rf "$BUILD_DIR"
  mkdir -p "$BUILD_DIR"
  cd "$BUILD_DIR"
  mkdir -p "$DEPS_DIR"
fi

mkdir -p "$INSTALL_DIR/lib" "$INSTALL_DIR/bin" "$INSTALL_DIR/include"

get_dev_tools() {
  if [ -f /etc/redhat-release ]; then
    sudo yum groupinstall -y "Development Tools"
    sudo yum install -y cmake
  else
    sudo apt-get update
    sudo apt-get install -y \
      build-essential       \
      cmake                 \
      pkg-config
  fi
}

get_required_libs() {
  if [ -f /etc/redhat-release ]; then
    sudo yum install -y \
      git \
      elfutils-libelf-devel \
      numactl-devel \
      xz-devel \
      zlib-devel \
      fmt-devel
  else
    sudo apt-get install -y \
      libgoogle-glog-dev    \
      libgflags-dev         \
      libelf-dev            \
      libnuma-dev           \
      liblzma-dev           \
      zlib1g-dev            \
      libfmt-dev
  fi
}

get_folly() {
  if [ -f "${DEPS_DIR}/folly_installed" ]; then
    return
  fi
  FOLLY_DIR=$DEPS_DIR/folly
  FOLLY_BUILD_DIR=$DEPS_DIR/folly/build

  rm -rf "$FOLLY_DIR"
  if [ -f /etc/redhat-release ]; then
    sudo yum install -y \
      boost-devel \
      boost-static \
      lz4-devel \
      snappy-devel \
      zlib-static \
      glog-devel \
      double-conversion-devel \
      openssl-devel \
      libdwarf-devel \
      elfutils-devel \
      libunwind-devel \
      bzip2-devel \
      binutils-devel
  else
    sudo apt-get install -y       \
      g++                         \
      automake                    \
      autoconf                    \
      autoconf-archive            \
      libtool                     \
      libboost-all-dev            \
      libevent-dev                \
      libdouble-conversion-dev    \
      libgoogle-glog-dev          \
      libgflags-dev               \
      liblz4-dev                  \
      liblzma-dev                 \
      libsnappy-dev               \
      make                        \
      zlib1g-dev                  \
      binutils-dev                \
      libjemalloc-dev             \
      libssl-dev                  \
      pkg-config                  \
      libiberty-dev               \
      libunwind-dev               \
      libdwarf-dev
  fi

  pushd .
  echo -e "${COLOR_GREEN}[ INFO ] Cloning folly repo${COLOR_OFF}"
  git clone https://github.com/facebook/folly --depth 1 "$FOLLY_DIR"
  echo -e "${COLOR_GREEN}[ INFO ] Building folly${COLOR_OFF}"
  mkdir -p "$FOLLY_BUILD_DIR"
  cd "$FOLLY_BUILD_DIR" || exit

  cmake -DCXX_STD=gnu++20                        \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo             \
    -DCMAKE_PREFIX_PATH="$INSTALL_DIR"            \
    -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR"         \
    ..
  make -j "$NCPUS"
  make install
  echo -e "${COLOR_GREEN}folly is installed${COLOR_OFF}"
  popd
  touch "${DEPS_DIR}/folly_installed"
}

get_libbpf() {
  if [ -f "${DEPS_DIR}/libbpf_installed" ]; then
    return
  fi
  LIBBPF_DIR="${DEPS_DIR}/libbpf"
  rm -rf "${LIBBPF_DIR}"
  pushd .
  cd "${DEPS_DIR}"
  echo -e "${COLOR_GREEN}[ INFO ] Cloning libbpf repo${COLOR_OFF}"
  git clone --depth 1 https://github.com/libbpf/libbpf
  cd "${LIBBPF_DIR}"/src
  make
  DESTDIR="$INSTALL_DIR" make install
  cd "$INSTALL_DIR"
  if [ -d "$INSTALL_DIR/usr/include/bpf" ]; then
    cp -r "$INSTALL_DIR"/usr/include/bpf "$INSTALL_DIR"/include/
  fi
  if [ -d "$INSTALL_DIR/usr/lib64" ]; then
    cp -r "$INSTALL_DIR"/usr/lib64/* "$INSTALL_DIR"/lib/
  fi
  echo -e "${COLOR_GREEN}libbpf is installed${COLOR_OFF}"
  popd
  touch "${DEPS_DIR}/libbpf_installed"
}

get_bpftool() {
  if [ -f "${DEPS_DIR}/bpftool_installed" ]; then
    return
  fi
  BPFTOOL_DIR="${DEPS_DIR}/bpftool"
  rm -rf "${BPFTOOL_DIR}"
  pushd .
  cd "${DEPS_DIR}"
  echo -e "${COLOR_GREEN}[ INFO ] Cloning bpftool repo${COLOR_OFF}"
  git clone --recurse-submodules https://github.com/libbpf/bpftool.git
  cd "${BPFTOOL_DIR}"/src
  make
  cp "${BPFTOOL_DIR}"/src/bpftool "${INSTALL_DIR}/bin/bpftool"
  echo -e "${COLOR_GREEN}bpftool is installed${COLOR_OFF}"
  popd
  touch "${DEPS_DIR}/bpftool_installed"
}

get_clang() {
  if [ -f "${DEPS_DIR}/clang_installed" ]; then
    return
  fi

  if [ -f /etc/redhat-release ]; then
    sudo yum install -y clang llvm
  else
    CLANG_DIR=$DEPS_DIR/clang
    rm -rf "$CLANG_DIR"
    pushd .
    mkdir -p "$CLANG_DIR"
    cd "$CLANG_DIR"
    CLANG_TARBALL="clang+llvm-12.0.0-x86_64-linux-gnu-ubuntu-20.04.tar.xz"
    echo -e "${COLOR_GREEN}[ INFO ] Downloading Clang${COLOR_OFF}"
    wget "https://github.com/llvm/llvm-project/releases/download/llvmorg-12.0.0/${CLANG_TARBALL}"
    tar xvf "./${CLANG_TARBALL}"
    echo -e "${COLOR_GREEN}Clang is installed${COLOR_OFF}"
    popd
  fi
  touch "${DEPS_DIR}/clang_installed"
}

get_gtest() {
  if [ -f "${DEPS_DIR}/googletest_installed" ]; then
    return
  fi
  GTEST_DIR=${DEPS_DIR}/googletest
  GTEST_BUILD_DIR=${DEPS_DIR}/googletest/build

  rm -rf "$GTEST_DIR"
  pushd .
  mkdir -p "$GTEST_DIR"
  cd "$GTEST_DIR"
  echo -e "${COLOR_GREEN}[ INFO ] Cloning googletest repo${COLOR_OFF}"
  git clone --depth 1 https://github.com/google/googletest
  mkdir -p "$GTEST_BUILD_DIR"
  cd "$GTEST_BUILD_DIR"
  cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo         \
    -DCMAKE_PREFIX_PATH="$INSTALL_DIR"             \
    -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR"          \
    ../googletest
  make -j "$NCPUS"
  make install
  echo -e "${COLOR_GREEN}googletest is installed${COLOR_OFF}"
  popd
  touch "${DEPS_DIR}/googletest_installed"
}

get_katran() {
  if [ -f "${DEPS_DIR}/katran_installed" ]; then
    return
  fi
  KATRAN_DIR=${DEPS_DIR}/katran
  KATRAN_BUILD_DIR=${DEPS_DIR}/katran/build

  rm -rf "$KATRAN_DIR"
  pushd .
  echo -e "${COLOR_GREEN}[ INFO ] Cloning katran repo${COLOR_OFF}"
  git clone --depth 1 https://github.com/facebookincubator/katran "$KATRAN_DIR"
  echo -e "${COLOR_GREEN}[ INFO ] Building katran (bpfadapter only)${COLOR_OFF}"
  mkdir -p "$KATRAN_BUILD_DIR"
  cd "$KATRAN_BUILD_DIR" || exit

  cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo         \
    -DCMAKE_PREFIX_PATH="$INSTALL_DIR"             \
    -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR"          \
    -DPKG_CONFIG_USE_CMAKE_PREFIX_PATH=ON          \
    -DCMAKE_CXX_STANDARD=20                        \
    -DBUILD_TESTS=OFF                              \
    "$KATRAN_DIR"
  make -j "$NCPUS" -C katran/lib/bpfadapter 2>/dev/null || make -j "$NCPUS"
  make install
  echo -e "${COLOR_GREEN}katran is installed${COLOR_OFF}"
  popd
  touch "${DEPS_DIR}/katran_installed"
}

build_bpf_modules() {
  if [ -x "$SCRIPT_DIR/build_bpf_modules.sh" ]; then
    echo -e "${COLOR_GREEN}[ INFO ] Building BPF modules${COLOR_OFF}"
    "$SCRIPT_DIR/build_bpf_modules.sh" -s "$ROOT_DIR" -b "$BUILD_DIR"
  else
    echo -e "${COLOR_RED}[ WARNING ] build_bpf_modules.sh not found at ${SCRIPT_DIR}; skipping BPF build${COLOR_OFF}"
  fi
}

build_socket_lb() {
  pushd .
  SOCKET_LB_BUILD_DIR=$BUILD_DIR/build
  rm -rf "$SOCKET_LB_BUILD_DIR"
  mkdir -p "$SOCKET_LB_BUILD_DIR"

  cd "$SOCKET_LB_BUILD_DIR" || exit

  cmake "$SCRIPT_DIR"                            \
    -DCMAKE_PREFIX_PATH="$INSTALL_DIR"             \
    -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR"          \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo              \
    -DPKG_CONFIG_USE_CMAKE_PREFIX_PATH=ON          \
    -DBUILD_TESTING=ON
  make -j "$NCPUS"
  echo -e "${COLOR_GREEN}socket-lb is built${COLOR_OFF}"
  popd
}

test_socket_lb() {
  pushd .
  cd "$BUILD_DIR/build"
  ctest -v --output-on-failure
  popd
}

get_dev_tools
get_required_libs
get_folly
get_clang
get_gtest
get_libbpf
get_bpftool
get_katran
if [ -z "${INSTALL_DEPS_ONLY-}" ]; then
  build_bpf_modules
  build_socket_lb
  test_socket_lb
fi

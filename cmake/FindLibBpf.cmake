# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the GPL v2 license found in the
# LICENSE file in the root directory of this source tree.

# Find libbpf headers and library via pkg-config.

include(FindPackageHandleStandardArgs)

find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
  pkg_check_modules(PC_LIBBPF QUIET libbpf)
endif()

find_path(LIBBPF_INCLUDE_DIRS bpf/bpf.h
  HINTS ${PC_LIBBPF_INCLUDEDIR})

find_library(LIBBPF_LIBRARIES NAMES bpf
  HINTS ${PC_LIBBPF_LIBDIR})

find_package_handle_standard_args(LibBpf
  REQUIRED_VARS LIBBPF_LIBRARIES LIBBPF_INCLUDE_DIRS)

if(LibBpf_FOUND AND NOT TARGET LibBpf::LibBpf)
  add_library(LibBpf::LibBpf UNKNOWN IMPORTED)
  set_target_properties(LibBpf::LibBpf PROPERTIES
    IMPORTED_LOCATION "${LIBBPF_LIBRARIES}"
    INTERFACE_INCLUDE_DIRECTORIES "${LIBBPF_INCLUDE_DIRS}")
endif()

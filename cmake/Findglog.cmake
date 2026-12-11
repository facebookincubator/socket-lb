# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the GPL v2 license found in the
# LICENSE file in the root directory of this source tree.

# Find glog via pkg-config, then create the glog::glog imported target
# that downstream CMakeLists expect.

include(FindPackageHandleStandardArgs)

find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
  pkg_check_modules(PC_GLOG QUIET libglog)
endif()

find_path(GLOG_INCLUDE_DIR glog/logging.h
  HINTS ${PC_GLOG_INCLUDEDIR})

find_library(GLOG_LIBRARY NAMES glog
  HINTS ${PC_GLOG_LIBDIR})

find_package_handle_standard_args(glog
  REQUIRED_VARS GLOG_LIBRARY GLOG_INCLUDE_DIR)

if(glog_FOUND AND NOT TARGET glog::glog)
  add_library(glog::glog UNKNOWN IMPORTED)
  set_target_properties(glog::glog PROPERTIES
    IMPORTED_LOCATION "${GLOG_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${GLOG_INCLUDE_DIR}")
endif()

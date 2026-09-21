# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the GPL v2 license found in the
# LICENSE file in the root directory of this source tree.

cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED SOCKET_LB_BINARY_DIR OR SOCKET_LB_BINARY_DIR STREQUAL "")
  message(FATAL_ERROR "SOCKET_LB_BINARY_DIR is required")
endif()
if(NOT DEFINED TEST_ROOT OR TEST_ROOT STREQUAL "")
  message(FATAL_ERROR "TEST_ROOT is required")
endif()
if(NOT DEFINED CTEST_COMMAND OR CTEST_COMMAND STREQUAL "")
  message(FATAL_ERROR "CTEST_COMMAND is required")
endif()

set(install_dir "${TEST_ROOT}/install")
set(consumer_source_dir "${TEST_ROOT}/source")
set(consumer_binary_dir "${TEST_ROOT}/build")
set(missing_dependency_source_dir "${TEST_ROOT}/missing-dependency-source")
set(missing_dependency_binary_dir "${TEST_ROOT}/missing-dependency-build")

file(REMOVE_RECURSE "${TEST_ROOT}")
file(MAKE_DIRECTORY "${consumer_source_dir}" "${missing_dependency_source_dir}")

file(WRITE "${consumer_source_dir}/CMakeLists.txt" [=[
cmake_minimum_required(VERSION 3.20)
project(socket_lb_installed_consumer LANGUAGES CXX)

set(sentinel_module_path "${CMAKE_CURRENT_SOURCE_DIR}/sentinel-module-path")
set(CMAKE_MODULE_PATH "${sentinel_module_path}")
find_package(socket-lb CONFIG REQUIRED)
list(FIND CMAKE_MODULE_PATH "${sentinel_module_path}" sentinel_path_index)
if(sentinel_path_index EQUAL -1)
  message(FATAL_ERROR "socket-lb removed the consumer CMAKE_MODULE_PATH")
endif()
list(FIND CMAKE_MODULE_PATH "${socket-lb_DIR}" socket_lb_path_index)
if(NOT socket_lb_path_index EQUAL -1)
  message(FATAL_ERROR "socket-lb leaked its package directory into CMAKE_MODULE_PATH")
endif()

add_executable(socket_lb_installed_consumer main.cpp)
target_link_libraries(
    socket_lb_installed_consumer
    PRIVATE socket-lb::socket_lb)

enable_testing()
add_test(
    NAME socket_lb_installed_consumer_runs
    COMMAND socket_lb_installed_consumer)
]=])

file(WRITE "${consumer_source_dir}/main.cpp" [=[
#include "socket-lb/ServerTakeover.h"

int main() {
  return sklb::ServerTakeover::getInstance().hasError() ? 0 : 1;
}
]=])

file(WRITE "${missing_dependency_source_dir}/CMakeLists.txt" [=[
cmake_minimum_required(VERSION 3.20)
project(socket_lb_missing_dependency_consumer LANGUAGES CXX)

set(sentinel_module_path "${CMAKE_CURRENT_SOURCE_DIR}/sentinel-module-path")
set(CMAKE_MODULE_PATH "${sentinel_module_path}")
find_package(socket-lb CONFIG QUIET)
if(socket-lb_FOUND)
  message(FATAL_ERROR "socket-lb unexpectedly found disabled LibBpf")
endif()
list(FIND CMAKE_MODULE_PATH "${sentinel_module_path}" sentinel_path_index)
if(sentinel_path_index EQUAL -1)
  message(FATAL_ERROR "socket-lb removed CMAKE_MODULE_PATH after a failed lookup")
endif()
list(FIND CMAKE_MODULE_PATH "${socket-lb_DIR}" socket_lb_path_index)
if(NOT socket_lb_path_index EQUAL -1)
  message(FATAL_ERROR "socket-lb leaked its package directory after a failed lookup")
endif()
]=])

set(
    install_command
    "${CMAKE_COMMAND}"
    --install
    "${SOCKET_LB_BINARY_DIR}"
    --prefix
    "${install_dir}")
if(DEFINED BUILD_CONFIG AND NOT BUILD_CONFIG STREQUAL "")
  list(APPEND install_command --config "${BUILD_CONFIG}")
endif()
execute_process(COMMAND ${install_command} COMMAND_ERROR_IS_FATAL ANY)

set(prefix_path "${install_dir}")
if(DEFINED ENV{CMAKE_PREFIX_PATH} AND NOT "$ENV{CMAKE_PREFIX_PATH}" STREQUAL "")
  string(APPEND prefix_path ":$ENV{CMAKE_PREFIX_PATH}")
endif()

function(configure_consumer source_dir binary_dir)
  set(
      configure_command
      "${CMAKE_COMMAND}"
      -E
      env
      "CMAKE_PREFIX_PATH=${prefix_path}"
      "${CMAKE_COMMAND}"
      -S
      "${source_dir}"
      -B
      "${binary_dir}"
      ${ARGN})
  if(DEFINED BUILD_CONFIG AND NOT BUILD_CONFIG STREQUAL "")
    list(APPEND configure_command "-DCMAKE_BUILD_TYPE=${BUILD_CONFIG}")
  endif()
  execute_process(COMMAND ${configure_command} COMMAND_ERROR_IS_FATAL ANY)
endfunction()

configure_consumer("${consumer_source_dir}" "${consumer_binary_dir}")
configure_consumer(
    "${missing_dependency_source_dir}"
    "${missing_dependency_binary_dir}"
    -DCMAKE_DISABLE_FIND_PACKAGE_LibBpf=TRUE)

set(build_command "${CMAKE_COMMAND}" --build "${consumer_binary_dir}")
if(DEFINED BUILD_CONFIG AND NOT BUILD_CONFIG STREQUAL "")
  list(APPEND build_command --config "${BUILD_CONFIG}")
endif()
execute_process(COMMAND ${build_command} COMMAND_ERROR_IS_FATAL ANY)

set(
    test_command
    "${CTEST_COMMAND}"
    --test-dir
    "${consumer_binary_dir}"
    --output-on-failure)
if(DEFINED BUILD_CONFIG AND NOT BUILD_CONFIG STREQUAL "")
  list(APPEND test_command -C "${BUILD_CONFIG}")
endif()
execute_process(COMMAND ${test_command} COMMAND_ERROR_IS_FATAL ANY)

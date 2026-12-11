cmake_minimum_required(VERSION 3.20)
project(socket-lb VERSION 1.0.0 LANGUAGES C CXX)

cmake_policy(SET CMP0118 NEW)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/socket-lb/CMakeLists.txt")
  set(SOCKET_LB_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/socket-lb")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../CMakeLists.txt")
  set(SOCKET_LB_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/..")
else()
  message(FATAL_ERROR "Could not locate the socket-lb source directory")
endif()

include(CTest)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

find_package(folly REQUIRED)
find_package(glog REQUIRED)
find_package(gflags REQUIRED)
find_package(katran CONFIG REQUIRED)
find_package(LibBpf REQUIRED)
if(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
  set(BPFOBJECT_EXTRA_DEFINES "-D__x86_64__")
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64")
  set(BPFOBJECT_EXTRA_DEFINES "-D__aarch64__")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^arm")
  set(BPFOBJECT_EXTRA_DEFINES "-D__arm__")
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "s390x")
  set(BPFOBJECT_EXTRA_DEFINES "-D__s390x__")
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "ppc64le")
  set(BPFOBJECT_EXTRA_DEFINES "-D__powerpc64__")
else()
  set(BPFOBJECT_EXTRA_DEFINES "-D__${CMAKE_SYSTEM_PROCESSOR}__")
endif()
set(SOCKET_LB_INSTALL ON CACHE BOOL "Generate install targets" FORCE)

find_package(BpfObject REQUIRED)

add_subdirectory(
    ${SOCKET_LB_SOURCE_DIR}
    ${CMAKE_CURRENT_BINARY_DIR}/socket-lb
)

include(CMakePackageConfigHelpers)
configure_package_config_file(
    cmake/socket-lb-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/socket-lb-config.cmake
    INSTALL_DESTINATION lib/cmake/socket-lb
)

if(SOCKET_LB_INSTALL)
install(
    FILES
        ${CMAKE_CURRENT_BINARY_DIR}/socket-lb-config.cmake
        ${CMAKE_CURRENT_SOURCE_DIR}/cmake/FindLibBpf.cmake
    DESTINATION lib/cmake/socket-lb
)
endif()

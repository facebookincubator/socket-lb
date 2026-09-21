find_package(GTest REQUIRED)

add_executable(takeover_test SocketTakeoverTest.cpp)
target_link_libraries(takeover_test
    socket_lb
    GTest::gtest
    GTest::gtest_main
    Folly::folly
)
add_test(NAME takeover_test COMMAND takeover_test)

add_executable(takeover_sm_test SocketTakeoverSMTest.cpp)
target_link_libraries(takeover_sm_test
    socket_lb
    GTest::gtest
    GTest::gtest_main
)
add_test(NAME takeover_sm_test COMMAND takeover_sm_test)

add_executable(file_lock_test FileLockTest.cpp)
target_link_libraries(file_lock_test
    socket_lb
    GTest::gtest
    GTest::gtest_main
    Folly::folly
)
add_test(NAME file_lock_test COMMAND file_lock_test)

add_executable(socket_takeover_bpf_adapter_test SocketTakeoverBpfAdapterTest.cpp)
target_link_libraries(socket_takeover_bpf_adapter_test
    socket_lb
    GTest::gtest
    GTest::gtest_main
)
add_test(
    NAME socket_takeover_bpf_adapter_test
    COMMAND socket_takeover_bpf_adapter_test)

if(SOCKET_LB_INSTALL)
  add_test(
      NAME installed_package_test
      COMMAND
          ${CMAKE_COMMAND}
          -DSOCKET_LB_BINARY_DIR=${CMAKE_BINARY_DIR}
          -DTEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/installed-package-test
          -DBUILD_CONFIG=$<CONFIG>
          -DCTEST_COMMAND=${CMAKE_CTEST_COMMAND}
          -P ${CMAKE_CURRENT_SOURCE_DIR}/VerifyInstalledPackage.cmake)
endif()

add_executable(takeover_server TakeoverServer.cpp)
target_link_libraries(takeover_server socket_lb Folly::folly glog::glog gflags)

add_executable(bpf_takeover_example BpfTakeoverExample.cpp)
target_link_libraries(bpf_takeover_example
    socket_lb Folly::folly glog::glog gflags)

add_executable(bpf_takeover_seq_test BpfTakeoverSequentialTest.cpp)
target_link_libraries(bpf_takeover_seq_test
    socket_lb Folly::folly glog::glog gflags)

if(BUILD_TESTING)
  add_test(
      NAME takeover_server_example_test
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/RunTakeoverServerTest.sh
              $<TARGET_FILE:takeover_server>)
  set_tests_properties(takeover_server_example_test PROPERTIES TIMEOUT 20)

  add_test(
      NAME bpf_takeover_client_failure_test
      COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/RunBpfTakeoverClientFailureTest.sh
              $<TARGET_FILE:bpf_takeover_example>)
  set_tests_properties(bpf_takeover_client_failure_test PROPERTIES TIMEOUT 5)
endif()

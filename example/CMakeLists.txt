add_executable(takeover_server TakeoverServer.cpp)
target_link_libraries(takeover_server socket_lb Folly::folly glog::glog gflags)

add_executable(bpf_takeover_example BpfTakeoverExample.cpp)
target_link_libraries(bpf_takeover_example
    socket_lb Folly::folly glog::glog gflags)

add_executable(bpf_takeover_seq_test BpfTakeoverSequentialTest.cpp)
target_link_libraries(bpf_takeover_seq_test
    socket_lb Folly::folly glog::glog gflags)

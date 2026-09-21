find_package(BpfObject REQUIRED)

bpf_object(takeover bpf/takeover.bpf.c)
bpf_object(sk_lookup bpf/sk_lookup.bpf.c)

add_library(socket_lb
    flags.cpp
    ServerTakeover.cpp
    SkLookupBpfAdapter.cpp
    SocketTakeover.cpp
    SocketTakeoverBpfAdapter.cpp
    SocketTakeoverClient.cpp
    SocketTakeoverClientCodec.cpp
    SocketTakeoverClientSM.cpp
    SocketTakeoverServer.cpp
    SocketTakeoverServerCodec.cpp
    SocketTakeoverServerSM.cpp
    SoReuseArrayHandler.cpp
)

target_compile_features(socket_lb PUBLIC cxx_std_20)

file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/include)
file(CREATE_LINK ${CMAKE_CURRENT_SOURCE_DIR}
     ${CMAKE_CURRENT_BINARY_DIR}/include/socket-lb SYMBOLIC)

target_include_directories(socket_lb
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_sources(socket_lb PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/takeover.skel.h
    ${CMAKE_CURRENT_BINARY_DIR}/sk_lookup.skel.h)
target_include_directories(socket_lb PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/..)
target_include_directories(socket_lb SYSTEM PRIVATE ${LIBBPF_INCLUDE_DIRS})

target_link_libraries(socket_lb
    PUBLIC
        Folly::folly
        glog::glog
        gflags
        katran::bpfadapter
        LibBpf::LibBpf
        elf
        z
        numa
)

option(SOCKET_LB_INSTALL "Generate install targets" OFF)

if(SOCKET_LB_INSTALL)
install(TARGETS socket_lb EXPORT socket-lb-targets
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
    INCLUDES DESTINATION include
)

install(
    FILES
        ErrorTypes.h
        FileLock.h
        ServerTakeover.h
        SkLookupBpfAdapter.h
        SocketTakeover.h
        SocketTakeoverBpfAdapter.h
        SocketTakeoverClient.h
        SocketTakeoverClientCodec.h
        SocketTakeoverClientSM.h
        SocketTakeoverCodecBase.h
        SocketTakeoverServer.h
        SocketTakeoverServerCodec.h
        SocketTakeoverServerSM.h
        SocketTakeoverTypes.h
        SoReuseArrayHandler.h
        StateMachine.h
        TakeoverStats.h
        TimeUtil.h
        flags.h
    DESTINATION include/socket-lb
)

install(EXPORT socket-lb-targets
    FILE socket-lb-targets.cmake
    NAMESPACE socket-lb::
    DESTINATION lib/cmake/socket-lb
)
endif()

if(BUILD_TESTING)
  add_subdirectory(test)
endif()

add_subdirectory(example)

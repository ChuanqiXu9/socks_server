cmake_minimum_required(VERSION 3.28)
project(socks_server VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# 引入 FetchContent 模块用于下载第三方依赖
include(FetchContent)

# 查找 OpenSSL
find_package(OpenSSL REQUIRED)

if(OPENSSL_FOUND)
  message(STATUS "Found OpenSSL: ${OPENSSL_VERSION}")
  message(STATUS "  - Includes: ${OPENSSL_INCLUDE_DIR}")
  message(STATUS "  - Libraries: ${OPENSSL_LIBRARIES}")
  
  # 检查 OpenSSL 版本是否大于 1.1
  if(OPENSSL_VERSION VERSION_GREATER_EQUAL "1.1")
    message(STATUS "OpenSSL version is sufficient (>= 1.1)")
  else()
    message(FATAL_ERROR "OpenSSL version is too old (${OPENSSL_VERSION}), required >= 1.1")
  endif()
else()
  message(FATAL_ERROR "OpenSSL is required")
endif()

# 查找 libsodium
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBSODIUM REQUIRED libsodium)

message(STATUS "Fetching async_simple")
# 下载并集成 async_simple
FetchContent_Declare(
  async_simple
  GIT_REPOSITORY https://github.com/alibaba/async_simple.git
  GIT_TAG f376f197e54d4921a7f0d8e40ad303e41018f7c2
)
set(ASYNC_SIMPLE_ENABLE_TESTS OFF CACHE INTERNAL "")
set(ASYNC_SIMPLE_DISABLE_AIO ON CACHE INTERNAL "")
set(ASYNC_SIMPLE_BUILD_DEMO_EXAMPLE OFF CACHE INTERNAL "")
set(ASYNC_SIMPLE_ENABLE_ASAN OFF CACHE INTERNAL "")
set(ASYNC_SIMPLE_BUILD_MODULES ON CACHE INTERNAL "")
FetchContent_MakeAvailable(async_simple)

add_executable(socks_server src/main.cpp src/util/argparse.cpp src/crypto.cpp src/util/logger.cpp)

target_sources(socks_server
  PUBLIC
    FILE_SET CXX_MODULES FILES
      src/common.cppm
      src/IP.cppm
      src/IP.cpp
      src/socks.cppm
      src/network.cppm
      src/network.cpp
      src/socks_protocol.cppm
      src/crypto.cppm
      src/server.cppm
      src/server.cpp
      src/executors/executors.cppm
      src/executors/queue.cppm
      src/executors/threadpool.cppm
      thirdparty_modules/std.socks.cppm
      src/util/argparse.cppm
      src/util/logger.cppm
      src/util/on_exit.cppm
      src/util/lambda_awaiter.cppm
)

target_link_libraries(socks_server
    pthread
    OpenSSL::SSL
    OpenSSL::Crypto
    ${LIBSODIUM_LIBRARIES}
    async_simple_static
)

target_link_options(socks_server PRIVATE "-static-libgcc" "-static-libstdc++")

target_include_directories(socks_server PRIVATE ${LIBSODIUM_INCLUDE_DIRS})
target_compile_options(socks_server PRIVATE ${LIBSODIUM_CFLAGS_OTHER})

set_target_properties(socks_server PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
)

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -O3")

# 添加 ThinLTO 编译和链接选项
target_compile_options(socks_server PRIVATE -flto=thin)
target_link_options(socks_server PRIVATE -fuse-ld=lld -flto=thin)

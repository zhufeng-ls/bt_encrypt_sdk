cmake_minimum_required(VERSION 3.14)
project(bt_encrypt_sdk CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type")

# ─── 查找 OpenSSL（自动检测 Homebrew 路径）──────────────────────
if(APPLE)
  # 尝试常见 Homebrew 位置
  foreach(SSL_VER openssl@3 openssl@1.1 openssl)
    foreach(BREW_PREFIX /opt/homebrew /usr/local)
      if(EXISTS "${BREW_PREFIX}/opt/${SSL_VER}/lib/libssl.a" OR
         EXISTS "${BREW_PREFIX}/opt/${SSL_VER}/lib/libssl.dylib")
        set(OPENSSL_ROOT_DIR "${BREW_PREFIX}/opt/${SSL_VER}")
        message(STATUS "Found OpenSSL via Homebrew: ${OPENSSL_ROOT_DIR}")
        break()
      endif()
    endforeach()
    if(OPENSSL_ROOT_DIR)
      break()
    endif()
  endforeach()
endif()

find_package(OpenSSL REQUIRED)

# ─── 编译选项 ───────────────────────────────────────────────────
# -Wno-deprecated-declarations: 抑制 OpenSSL 3.0 中 AES_ecb_encrypt 的 deprecation 警告
# （原有协议使用 ECB 模式，与旧版本兼容，后续可迁移到 EVP API）
add_compile_options(-Wall -Wextra -pthread -Wno-deprecated-declarations)

# macOS: 确保使用正确的 SDK 头文件
if(APPLE)
  execute_process(
    COMMAND xcrun --show-sdk-path
    OUTPUT_VARIABLE MACOS_SDK_PATH
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  include_directories(SYSTEM "${MACOS_SDK_PATH}/usr/include")
  include_directories(SYSTEM "${MACOS_SDK_PATH}/usr/include/c++/v1")
endif()

# ─── 头文件目录 ─────────────────────────────────────────────────
include_directories(${CMAKE_SOURCE_DIR}/include)

# ─── 核心静态库 bt_encrypt ──────────────────────────────────────
add_library(bt_encrypt STATIC
    src/aes_manager.cpp
    src/auth_manager.cpp
)
target_include_directories(bt_encrypt PUBLIC include)
target_link_libraries(bt_encrypt
    PUBLIC OpenSSL::SSL OpenSSL::Crypto
    PUBLIC pthread
)

# ─── Demo 子目录 ────────────────────────────────────────────────
add_subdirectory(demo)

# ─── 安装（可选）───────────────────────────────────────────────
install(TARGETS bt_encrypt ARCHIVE DESTINATION lib)
install(DIRECTORY include/ DESTINATION include/bt_encrypt_sdk)

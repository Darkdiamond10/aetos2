cmake_minimum_required(VERSION 3.20)
project(aetos_downloader
    VERSION 1.0.0
    LANGUAGES CXX
    DESCRIPTION "AETOS Stage 2 Downloader"
)

# ─── Compiler Settings ──────────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Release build by default with maximum optimization
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Aggressive optimization flags
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -s -DNDEBUG")

# Strip all symbols in release
set(CMAKE_EXE_LINKER_FLAGS_RELEASE "-s -Wl,--gc-sections -Wl,--strip-all")

# ─── Anti-Analysis Compiler Flags ────────────────────────────────────────────────
add_compile_options(
    -fno-exceptions          # Remove exception handling tables
    -fno-rtti                # Remove runtime type information
    -fno-stack-protector     # Remove stack canaries (reduces signature)
    -fvisibility=hidden      # Hide all symbols by default
    -ffunction-sections      # Place each function in its own section
    -fdata-sections          # Place each data item in its own section
    -fno-ident               # Remove compiler identification string
    -fno-asynchronous-unwind-tables  # Remove unwind tables
    -pipe                    # Use pipes for compilation speed
)

# Static linking options (makes the binary self-contained and more portable)
option(STATIC_BUILD "Build with static linking" ON)
if(STATIC_BUILD)
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
    set(BUILD_SHARED_LIBS OFF)
    # Note: Full static linking with -static can cause issues with NSS/DNS
    # Instead, we statically link OpenSSL and curl
endif()

# ─── Dependencies ────────────────────────────────────────────────────────────────
find_package(OpenSSL 3.0 REQUIRED)
find_package(CURL REQUIRED)

if(STATIC_BUILD)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(NGHTTP2 libnghttp2)
    pkg_check_modules(LIBIDN2 libidn2)
    pkg_check_modules(LIBSSH libssh)
    pkg_check_modules(LIBPSL libpsl)
    pkg_check_modules(LIBRTMP librtmp)
    pkg_check_modules(ZSTD libzstd)
    pkg_check_modules(BROTLI libbrotlienc libbrotlidec)
    pkg_check_modules(ZLIB zlib)
    pkg_check_modules(KRB5 krb5-gssapi)
    pkg_check_modules(LDAP lber ldap)
endif()

# ─── Source Files ────────────────────────────────────────────────────────────────
set(SOURCES
    src/main.cpp
    src/evasion.cpp
    src/comms.cpp
    src/crypto.cpp
    src/injector.cpp
)

set(HEADERS
    include/config.h
    include/evasion.h
    include/comms.h
    include/crypto.h
    include/injector.h
)

# ─── Target ──────────────────────────────────────────────────────────────────────
add_executable(${PROJECT_NAME} ${SOURCES} ${HEADERS})

target_include_directories(${PROJECT_NAME} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${OPENSSL_INCLUDE_DIR}
    ${CURL_INCLUDE_DIRS}
)

target_link_libraries(${PROJECT_NAME} PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    CURL::libcurl
    dl          # dlopen/dlsym for shared library injection
    pthread     # Threading support
)

if(STATIC_BUILD)
    target_link_libraries(${PROJECT_NAME} PRIVATE
        ${NGHTTP2_LIBRARIES}
        ${LIBIDN2_LIBRARIES}
        ${LIBSSH_LIBRARIES}
        ${LIBPSL_LIBRARIES}
        ${LIBRTMP_LIBRARIES}
        ${ZSTD_LIBRARIES}
        ${BROTLI_LIBRARIES}
        ${ZLIB_LIBRARIES}
        ${KRB5_LIBRARIES}
        ${LDAP_LIBRARIES}
    )
endif()

# ─── Post-Build: Strip and Optimize ──────────────────────────────────────────────
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
        # Strip debug symbols
        COMMAND strip --strip-all $<TARGET_FILE:${PROJECT_NAME}>
        # Strip section headers
        COMMAND strip --strip-section-headers $<TARGET_FILE:${PROJECT_NAME}> 2>/dev/null || true
        # Remove .comment and .note sections
        COMMAND objcopy --remove-section=.comment
                        --remove-section=.note
                        --remove-section=.note.ABI-tag
                        --remove-section=.note.gnu.build-id
                        $<TARGET_FILE:${PROJECT_NAME}> 2>/dev/null || true
        COMMENT "Post-build: Stripping debug info and compiler artifacts"
    )
endif()

# ─── Installation ────────────────────────────────────────────────────────────────
install(TARGETS ${PROJECT_NAME}
    RUNTIME DESTINATION bin
)

# ─── Build Info ──────────────────────────────────────────────────────────────────
message(STATUS "")
message(STATUS "=== AETOS Downloader Build Configuration ===")
message(STATUS "  Build type:     ${CMAKE_BUILD_TYPE}")
message(STATUS "  C++ compiler:   ${CMAKE_CXX_COMPILER}")
message(STATUS "  C++ standard:   ${CMAKE_CXX_STANDARD}")
message(STATUS "  OpenSSL:        ${OPENSSL_VERSION}")
message(STATUS "  CURL:           ${CURL_VERSION_STRING}")
message(STATUS "  Static build:   ${STATIC_BUILD}")
message(STATUS "============================================")
message(STATUS "")

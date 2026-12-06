cmake_minimum_required(VERSION 3.10)
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
    set(CMAKE_POLICY_DEFAULT_CMP0091 NEW)
endif()
project(molessh VERSION 0.8.9 LANGUAGES C CXX)

if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/3rd/libutp/libutp/CMakeLists.txt")
    message(FATAL_ERROR "This source snapshot does not include its third-party dependencies, including libutp. See README.md.")
endif()

if(MSVC OR CMAKE_CXX_SIMULATE_ID STREQUAL "MSVC")
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
    add_compile_options(/utf-8)
    set(EVENT__MSVC_STATIC_RUNTIME OFF CACHE BOOL "Use static MSVC runtime for libevent" FORCE)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
option(MOLESSH_RELEASE_VISIBILITY "Hide internal symbols for release builds" OFF)
option(MOLESSH_RELEASE_STRIP "Create stripped release copies" OFF)
option(MOLESSH_OBFUSCATE "Obfuscate annotated security functions with the vetted LLVM plugin" OFF)
option(MOLESSH_OBFUSCATE_STRINGS "Obfuscate selected built-in strings" ON)
set(MOLESSH_OBFUSCATOR_PLUGIN "" CACHE FILEPATH "Path to the patched LLVM 22 obfuscation plugin")
if(MOLESSH_RELEASE_VISIBILITY)
    set(CMAKE_C_VISIBILITY_PRESET hidden)
    set(CMAKE_CXX_VISIBILITY_PRESET hidden)
    set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
endif()
if(MOLESSH_OBFUSCATE)
    get_property(_molessh_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    if(_molessh_multi_config OR NOT CMAKE_BUILD_TYPE STREQUAL "Release")
        message(FATAL_ERROR "MOLESSH_OBFUSCATE currently requires a single-configuration Release build")
    endif()
    if(CMAKE_INTERPROCEDURAL_OPTIMIZATION OR CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE OR
       "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_RELEASE}" MATCHES "(^| )-flto")
        message(FATAL_ERROR "MOLESSH_OBFUSCATE does not support LTO; disable CMAKE_INTERPROCEDURAL_OPTIMIZATION")
    endif()
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 22 OR CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 23)
        message(FATAL_ERROR "MOLESSH_OBFUSCATE requires the matching upstream LLVM Clang 22 toolchain")
    endif()
    if(NOT EXISTS "${MOLESSH_OBFUSCATOR_PLUGIN}")
        message(FATAL_ERROR "Set MOLESSH_OBFUSCATOR_PLUGIN to the patched LLVM 22 plugin")
    endif()
    execute_process(COMMAND "${CMAKE_NM}" -g "${MOLESSH_OBFUSCATOR_PLUGIN}"
        OUTPUT_VARIABLE _molessh_plugin_symbols RESULT_VARIABLE _molessh_nm_result ERROR_QUIET)
    if(NOT _molessh_nm_result EQUAL 0 OR NOT _molessh_plugin_symbols MATCHES "molessh_selective_obfuscator_v1")
        message(FATAL_ERROR "Obfuscator is not the project-patched selective plugin")
    endif()
    set_source_files_properties(src/common/secure_stream.cpp src/common/tracker_client.cpp src/common/crypto_util.cpp src/daemon/session_manager.cpp
        PROPERTIES COMPILE_OPTIONS "-fpass-plugin=${MOLESSH_OBFUSCATOR_PLUGIN}")
    add_definitions(-DMOLESSH_OBFUSCATE=1)
endif()

find_package(Threads REQUIRED)

# 1. 3rd/utils
set(UTILS_STATIC_LIB ON CACHE BOOL "" FORCE)
set(UTILS_DYNAMIC_LIB OFF CACHE BOOL "" FORCE)
set(UTILS_ENABLE_TEST OFF CACHE BOOL "" FORCE)
set(SUBMODULE_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
add_subdirectory(3rd/utils/utils)

# 2. 3rd/libutp (provides libevent + event_wrapper + utp)
set(EVENT_DYNAMIC_LIB OFF CACHE BOOL "" FORCE)
set(EVENT_STATIC_LIB ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_TESTS ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_REGRESS ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_SAMPLES ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_BENCHMARK ON CACHE BOOL "" FORCE)
set(EVENT__DISABLE_OPENSSL ON CACHE BOOL "" FORCE)
add_subdirectory(3rd/libutp/libevent)
if(WIN32 AND TARGET event_wrapper_static)
    target_compile_definitions(event_wrapper_static PRIVATE EVENT_WRAPPER_EXTERNAL_WINSOCK)
endif()
if(TARGET event_wrapper_static)
    target_compile_definitions(event_wrapper_static PUBLIC EVENT_WRAPPER_STATIC)
endif()

set(UTP_BUILD_LIBRARY ON CACHE BOOL "" FORCE)
set(UTP_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(UTP_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(UTP_BUILD_NTRS OFF CACHE BOOL "" FORCE)
set(UTP_ENABLE_WIRE_OBFUSCATION ON CACHE BOOL "" FORCE)
add_subdirectory(3rd/libutp/libutp)

# 3. Direct logging dependency. UPnP logging is disabled so its nested log2
# checkout is not needed; the application uses this single log2 target.
set(LOG2_STATIC_LIB ON CACHE BOOL "" FORCE)
set(LOG2_DYNAMIC_LIB OFF CACHE BOOL "" FORCE)
option(LOG2_ENABLE_CALLSTACK "Enable log2 call stack capture" OFF)
add_subdirectory(3rd/log2)

# 4. 3rd/upnp
set(UPNPEV_BUILD_STATIC ON CACHE BOOL "" FORCE)
set(UPNPEV_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(UPNPC_BUILD_EXAMPLE OFF CACHE BOOL "" FORCE)
set(UPNPEV_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(UPNPEV_ENABLE_LOG OFF CACHE BOOL "" FORCE)
add_subdirectory(3rd/upnp)
if(WIN32)
    target_compile_definitions(upnpev_static PRIVATE UPNPEV_EXTERNAL_WINSOCK)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT CMAKE_CXX_SIMULATE_ID STREQUAL "MSVC")
    # UPnP treats warnings as errors; Clang diagnoses unused private fields
    # more strictly than GCC. Keep the workaround scoped to that dependency.
    target_compile_options(upnpev_static PRIVATE -Wno-unused-private-field)
endif()

# 4. 3rd/libssh2
set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
# Reuse the bundled Mbed TLS built by libutp.  This prevents libssh2's
# find-module from silently selecting a host installation, which breaks
# cross and musl builds with duplicate crypto symbols.
set(CRYPTO_BACKEND "mbedTLS" CACHE STRING "" FORCE)
set(MBEDCRYPTO_LIBRARY utp_mbedcrypto CACHE STRING "" FORCE)
set(MBEDTLS_FOUND TRUE CACHE BOOL "" FORCE)
set(MBEDTLS_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/3rd/libutp/libutp/3rd/mbedtls/include" CACHE PATH "Bundled Mbed TLS headers for libssh2" FORCE)
# libssh2 is an archive; the final application already links the bundled
# crypto target through molessh_common. Keep this empty to avoid exporting a
# nested target from libssh2's standalone package metadata.
set(MBEDTLS_LIBRARIES "")
add_subdirectory(3rd/libssh2)

# 5. 3rd/libyaml
set(YAML_STATIC_LIB_NAME "yaml" CACHE STRING "" FORCE)
add_subdirectory(3rd/libyaml EXCLUDE_FROM_ALL)

# 6. 3rd/libtcppunch
set(TCPPUNCH_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(TCPPUNCH_BUILD_SERVER OFF CACHE BOOL "" FORCE)
set(TCPPUNCH_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(TCPPUNCH_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(3rd/libtcppunch EXCLUDE_FROM_ALL)

# 7. Vendored crypto, JSON & conversion libraries
add_library(monocypher STATIC
    3rd/monocypher/src/monocypher.c
    3rd/monocypher/src/optional/monocypher-ed25519.c
)
target_include_directories(monocypher PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/monocypher/src>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/monocypher/src/optional>
)

add_library(yyjson STATIC
    3rd/yyjson/yyjson.c
)
target_include_directories(yyjson PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/yyjson>
)

add_library(c4core STATIC
    3rd/c4core/c4core_impl.cpp
)
target_include_directories(c4core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/c4core>
)
target_compile_features(c4core PUBLIC cxx_std_17)

# Common library
file(GLOB COMMON_SOURCES
    "src/common/*.cpp"
)

add_library(molessh_common STATIC ${COMMON_SOURCES})
if(MOLESSH_OBFUSCATE_STRINGS)
    target_compile_definitions(molessh_common PRIVATE MOLESSH_OBFUSCATE_STRINGS=1)
endif()

target_include_directories(molessh_common PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/utils/utils/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/libutp/libutp/utp/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/libutp/libutp/3rd/mbedtls/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/upnp/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/libutp/libevent/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/libutp/libevent/libevent_V2_1_13/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/libssh2/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/libyaml/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/libtcppunch/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/monocypher/src>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/monocypher/src/optional>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/yyjson>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/3rd/c4core>
)

target_link_libraries(molessh_common PUBLIC
    eular::utils_static
    eular::utp
    eular::upnpev_static
    eular::event_wrapper_static
    libssh2_static
    yaml
    tcppunch
    monocypher
    yyjson
    c4core
    utp_mbedtls
    utp_mbedx509
    utp_mbedcrypto
    Threads::Threads
)

target_include_directories(molessh_common PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/3rd/log2")
target_link_libraries(molessh_common PUBLIC eular::log2_static)

if(WIN32)
    target_compile_definitions(molessh_common PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE)
    target_include_directories(molessh_common PUBLIC
        ${CMAKE_CURRENT_BINARY_DIR}/3rd/utils/utils/3rd/libiconv_v1_18/include)
endif()

if(UNIX AND NOT APPLE)
    target_link_libraries(molessh_common PUBLIC m dl)
endif()

if(WIN32)
    target_link_libraries(molessh_common PUBLIC ws2_32 iphlpapi bcrypt crypt32 advapi32)
endif()

# Daemon executable
file(GLOB DAEMON_SOURCES
    "src/daemon/*.cpp"
)

add_executable(molesshd ${DAEMON_SOURCES})
target_include_directories(molesshd PRIVATE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/daemon>
)
target_link_libraries(molesshd PRIVATE molessh_common)
target_compile_definitions(molesshd PRIVATE MOLESSH_VERSION="${PROJECT_VERSION}")

if(UNIX AND NOT APPLE)
    find_library(UTIL_LIB util)
    if(UTIL_LIB)
        target_link_libraries(molesshd PRIVATE ${UTIL_LIB})
    endif()
endif()

# Client executable
file(GLOB CLIENT_SOURCES
    "src/client/*.cpp"
)

add_executable(molessh ${CLIENT_SOURCES})
target_include_directories(molessh PRIVATE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/client>
)
target_link_libraries(molessh PRIVATE molessh_common)
target_compile_definitions(molessh PRIVATE MOLESSH_VERSION="${PROJECT_VERSION}")

if(MOLESSH_RELEASE_VISIBILITY)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        # Hide symbols originating in static archives from the executable's dynamic table.
        set_property(TARGET molessh molesshd APPEND_STRING PROPERTY LINK_FLAGS " -Wl,--exclude-libs,ALL")
    elseif(APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # Restrict Mach-O executable exports to _main so static 3rd-party symbols are not re-exported.
        set_property(TARGET molessh molesshd APPEND_STRING PROPERTY LINK_FLAGS " -Wl,-exported_symbol,_main")
    endif()
endif()

if(MOLESSH_RELEASE_STRIP)
    if(WIN32 OR NOT CMAKE_STRIP)
        message(FATAL_ERROR "Stripped release copies currently require a Linux or macOS strip tool")
    endif()
    set(_molessh_release_dir "${CMAKE_BINARY_DIR}/release/$<IF:$<BOOL:$<CONFIG>>,$<CONFIG>,default>")
    if(APPLE)
        set(_molessh_strip_flag -x)
        find_program(_molessh_codesign codesign)
    else()
        set(_molessh_strip_flag --strip-all)
    endif()
    set(_molessh_post_strip_cmd "")
    if(APPLE AND _molessh_codesign)
        set(_molessh_post_strip_cmd
            COMMAND "${_molessh_codesign}" --force --sign - "${_molessh_release_dir}/molessh" "${_molessh_release_dir}/molesshd")
    endif()
    add_custom_target(molessh_release ALL
        COMMAND ${CMAKE_COMMAND} -E make_directory "${_molessh_release_dir}"
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:molessh>" "${_molessh_release_dir}/molessh"
        COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:molesshd>" "${_molessh_release_dir}/molesshd"
        COMMAND "${CMAKE_STRIP}" ${_molessh_strip_flag} "${_molessh_release_dir}/molessh" "${_molessh_release_dir}/molesshd"
        ${_molessh_post_strip_cmd}
        DEPENDS molessh molesshd VERBATIM)
endif()

option(MOLESSH_BUILD_TESTS "Build MoleSSH regression tests" OFF)
if(MOLESSH_BUILD_TESTS)
    enable_testing()
    if(CMAKE_VERSION VERSION_LESS 3.14)
        message(FATAL_ERROR "Building tests requires CMake 3.14 or newer (Catch2 FetchContent).")
    endif()
    include(FetchContent)
    set(CATCH_BUILD_STATIC_LIBRARY ON CACHE BOOL "" FORCE)
    set(CATCH_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(Catch2 GIT_REPOSITORY https://github.com/catchorg/Catch2.git GIT_TAG 182c910b4b63ff587a3440e08f84f70497e49a81)
    FetchContent_MakeAvailable(Catch2)
    if(MOLESSH_OBFUSCATE_STRINGS)
        add_test(NAME molessh_obfuscated_strings_test
            COMMAND ${CMAKE_COMMAND}
                "-DCLIENT=$<TARGET_FILE:molessh>" "-DDAEMON=$<TARGET_FILE:molesshd>"
                "-DCONFIG=$<CONFIG>" -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_obfuscated_strings.cmake")
    endif()
    add_executable(molessh_handshake_test tests/handshake_response_test.cpp)
    target_link_libraries(molessh_handshake_test PRIVATE molessh_common)
    add_test(NAME molessh_handshake_test COMMAND molessh_handshake_test)
    add_executable(molessh_transport_lifecycle_test tests/transport_lifecycle_test.cpp)
    target_link_libraries(molessh_transport_lifecycle_test PRIVATE molessh_common)
    add_test(NAME molessh_transport_lifecycle_test COMMAND molessh_transport_lifecycle_test)
    add_executable(molessh_zmodem_test tests/zmodem_handler_test.cpp src/client/zmodem_handler.cpp src/client/terminal_guard.cpp)
    target_link_libraries(molessh_zmodem_test PRIVATE molessh_common)
    if(UNIX AND NOT APPLE AND UTIL_LIB)
        target_link_libraries(molessh_zmodem_test PRIVATE ${UTIL_LIB})
    endif()
    add_test(NAME molessh_zmodem_test COMMAND molessh_zmodem_test)
    add_executable(molessh_token_auth_test tests/token_auth_test.cpp src/client/terminal_guard.cpp)
    target_link_libraries(molessh_token_auth_test PRIVATE molessh_common)
    add_test(NAME molessh_token_auth_test COMMAND molessh_token_auth_test)
    add_executable(molessh_crypto_json_config_test tests/crypto_json_config_test.cpp)
    target_link_libraries(molessh_crypto_json_config_test PRIVATE molessh_common)
    add_test(NAME molessh_crypto_json_config_test COMMAND molessh_crypto_json_config_test)
    add_executable(molessh_audit_log_test tests/audit_log_test.cpp)
    target_link_libraries(molessh_audit_log_test PRIVATE molessh_common)
    add_test(NAME molessh_audit_log_test COMMAND molessh_audit_log_test)
    add_executable(molessh_sftp_scp_test
        tests/sftp_scp_test.cpp
        src/client/sftp_client.cpp
        src/client/ssh_client.cpp
        src/client/terminal_guard.cpp
        src/client/zmodem_handler.cpp
    )
    target_link_libraries(molessh_sftp_scp_test PRIVATE molessh_common)
    add_test(NAME molessh_sftp_scp_test COMMAND molessh_sftp_scp_test)
    if(NOT WIN32)
        add_executable(molessh_tracker_client_test tests/tracker_client_test.cpp)
        target_link_libraries(molessh_tracker_client_test PRIVATE molessh_common)
        add_test(NAME molessh_tracker_client_test COMMAND molessh_tracker_client_test)
        add_executable(molessh_tracker_coordinator_test tests/tracker_coordinator_test.cpp)
        target_link_libraries(molessh_tracker_coordinator_test PRIVATE molessh_common)
        add_test(NAME molessh_tracker_coordinator_test COMMAND molessh_tracker_coordinator_test)
        add_executable(molessh_secure_stream_test
            tests/secure_stream_test.cpp
            src/daemon/session_manager.cpp
            src/daemon/pty_session.cpp
            src/daemon/tcp_session.cpp
        )
        target_include_directories(molessh_secure_stream_test PRIVATE
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/daemon>
        )
        target_link_libraries(molessh_secure_stream_test PRIVATE molessh_common)
        if(UNIX AND NOT APPLE AND UTIL_LIB)
            target_link_libraries(molessh_secure_stream_test PRIVATE ${UTIL_LIB})
        endif()
        add_test(NAME molessh_secure_stream_test COMMAND molessh_secure_stream_test)
        add_executable(molessh_security_reliability_test
            tests/security_reliability_test.cpp
            src/daemon/session_manager.cpp
            src/daemon/pty_session.cpp
            src/daemon/tcp_session.cpp
        )
        target_include_directories(molessh_security_reliability_test PRIVATE
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/daemon>
        )
        target_link_libraries(molessh_security_reliability_test PRIVATE molessh_common)
        if(UNIX AND NOT APPLE AND UTIL_LIB)
            target_link_libraries(molessh_security_reliability_test PRIVATE ${UTIL_LIB})
        endif()
        add_test(NAME molessh_security_reliability_test COMMAND molessh_security_reliability_test)
        add_executable(molessh_direct_connect_test
            tests/direct_connect_test.cpp
            src/daemon/session_manager.cpp
            src/daemon/pty_session.cpp
            src/daemon/tcp_session.cpp
        )
        target_include_directories(molessh_direct_connect_test PRIVATE
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/daemon>
        )
        target_link_libraries(molessh_direct_connect_test PRIVATE molessh_common)
        if(UNIX AND NOT APPLE AND UTIL_LIB)
            target_link_libraries(molessh_direct_connect_test PRIVATE ${UTIL_LIB})
        endif()
        add_test(NAME molessh_direct_connect_test COMMAND molessh_direct_connect_test)
    endif()
    if(WIN32)
        add_executable(molessh_windows_io_test tests/windows_io_test.cpp)
        target_link_libraries(molessh_windows_io_test PRIVATE molessh_common)
        add_test(NAME molessh_windows_io_test COMMAND molessh_windows_io_test)
    endif()
    set(_molessh_catch_tests
        molessh_handshake_test molessh_transport_lifecycle_test molessh_zmodem_test
        molessh_token_auth_test molessh_crypto_json_config_test molessh_audit_log_test
        molessh_sftp_scp_test molessh_tracker_client_test molessh_tracker_coordinator_test
        molessh_secure_stream_test molessh_security_reliability_test molessh_direct_connect_test
        molessh_windows_io_test)
    foreach(_test IN LISTS _molessh_catch_tests)
        if(TARGET ${_test})
            target_link_libraries(${_test} PRIVATE Catch2::Catch2WithMain)
            if(WIN32)
                target_sources(${_test} PRIVATE tests/socket_runtime_init.cpp)
            endif()
        endif()
    endforeach()
endif()

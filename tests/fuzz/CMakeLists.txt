# Copyright (c) [2019] - [2026], Argenox Technologies LLC
# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
#
# Self-contained coverage-guided fuzzing (libFuzzer) and deterministic
# standalone corpus replay (CTest) build for NoxTLS.

cmake_minimum_required(VERSION 3.16)
project(NoxTLSFuzzing LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

include(CheckCSourceCompiles)

# Locate parent NoxTLS repository root (default: ../.. relative to tests/fuzz)
if(NOT DEFINED NOXTLS_SOURCE_DIR)
    get_filename_component(NOXTLS_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
endif()
if(NOT EXISTS "${NOXTLS_SOURCE_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "NoxTLS source directory not found at '${NOXTLS_SOURCE_DIR}'. Set -DNOXTLS_SOURCE_DIR=...")
endif()

# Fuzzing engine selection: libfuzzer | standalone | auto
set(NOXTLS_FUZZ_ENGINE "auto" CACHE STRING "Fuzzing engine: libfuzzer, standalone, or auto (default: libfuzzer when Clang supports it)")
set_property(CACHE NOXTLS_FUZZ_ENGINE PROPERTY STRINGS auto libfuzzer standalone)

# Sanitizers selection: e.g. "address,undefined" (default ON) or "OFF"/"NONE"/""
set(NOXTLS_FUZZ_SANITIZERS "address,undefined" CACHE STRING "Comma-separated sanitizers (e.g. address,undefined) or OFF")

if(NOXTLS_FUZZ_SANITIZERS STREQUAL "ON" OR NOXTLS_FUZZ_SANITIZERS STREQUAL "TRUE")
    set(_fuzz_sanitizers "address,undefined")
elseif(NOXTLS_FUZZ_SANITIZERS STREQUAL "OFF" OR NOXTLS_FUZZ_SANITIZERS STREQUAL "FALSE" OR
       NOXTLS_FUZZ_SANITIZERS STREQUAL "NONE" OR NOXTLS_FUZZ_SANITIZERS STREQUAL "")
    set(_fuzz_sanitizers "")
else()
    set(_fuzz_sanitizers "${NOXTLS_FUZZ_SANITIZERS}")
endif()

# Detect libFuzzer support when engine is auto or libfuzzer
set(_clang_has_libfuzzer OFF)
if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(_saved_req_flags "${CMAKE_REQUIRED_FLAGS}")
    set(_saved_req_link "${CMAKE_REQUIRED_LINK_OPTIONS}")
    set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer")
    set(CMAKE_REQUIRED_LINK_OPTIONS "-fsanitize=fuzzer")
    check_c_source_compiles(
        "#include <stddef.h>
         #include <stdint.h>
         int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
             (void)data; (void)size; return 0;
         }"
        NOXTLS_COMPILER_SUPPORTS_LIBFUZZER
    )
    set(CMAKE_REQUIRED_FLAGS "${_saved_req_flags}")
    set(CMAKE_REQUIRED_LINK_OPTIONS "${_saved_req_link}")
    if(NOXTLS_COMPILER_SUPPORTS_LIBFUZZER)
        set(_clang_has_libfuzzer ON)
    endif()
endif()

if(NOXTLS_FUZZ_ENGINE STREQUAL "auto")
    if(_clang_has_libfuzzer)
        set(_resolved_fuzz_engine "libfuzzer")
    else()
        set(_resolved_fuzz_engine "standalone")
    endif()
elseif(NOXTLS_FUZZ_ENGINE STREQUAL "libfuzzer")
    if(NOT _clang_has_libfuzzer)
        message(FATAL_ERROR "NOXTLS_FUZZ_ENGINE=libfuzzer requested, but '${CMAKE_C_COMPILER}' does not support -fsanitize=fuzzer.")
    endif()
    set(_resolved_fuzz_engine "libfuzzer")
elseif(NOXTLS_FUZZ_ENGINE STREQUAL "standalone")
    set(_resolved_fuzz_engine "standalone")
else()
    message(FATAL_ERROR "Invalid NOXTLS_FUZZ_ENGINE='${NOXTLS_FUZZ_ENGINE}'. Expected: libfuzzer, standalone, or auto.")
endif()

message(STATUS "NoxTLS Fuzzing Engine: ${_resolved_fuzz_engine}")
message(STATUS "NoxTLS Fuzzing Sanitizers: ${_fuzz_sanitizers}")

# Instrumentation & sanitizer flags applied to BOTH NoxTLS and fuzz harnesses
set(_fuzz_compile_flags -fno-omit-frame-pointer -g)
set(_fuzz_link_flags)

if(NOT CMAKE_BUILD_TYPE)
    list(APPEND _fuzz_compile_flags -O1)
endif()

if(_resolved_fuzz_engine STREQUAL "libfuzzer")
    list(APPEND _fuzz_compile_flags -fsanitize=fuzzer-no-link)
endif()

if(_fuzz_sanitizers)
    list(APPEND _fuzz_compile_flags "-fsanitize=${_fuzz_sanitizers}")
    list(APPEND _fuzz_link_flags "-fsanitize=${_fuzz_sanitizers}")
    if(_fuzz_sanitizers MATCHES "undefined")
        list(APPEND _fuzz_compile_flags -fno-sanitize-recover=all)
    endif()
endif()

add_compile_options(${_fuzz_compile_flags})
add_link_options(${_fuzz_link_flags})

# Configure NoxTLS feature set for comprehensive fuzzing.
# Keep static memory OFF so noxtls_memory.c routes allocations through stdlib
# malloc/free and ASan/LSan can detect heap OOB, UAF, double-free, and leaks.
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_APPLICATIONS OFF CACHE BOOL "" FORCE)
set(NOXTLS_CONFIG_STATIC_MEMORY OFF CACHE BOOL "" FORCE)
set(NOXTLS_SILENCE_ASN1_PRINTF ON CACHE BOOL "" FORCE)

set(NOXTLS_CFG_FEATURE_HQC ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ML_KEM ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ML_DSA ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_SLH_DSA ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_FALCON ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_DTLS ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_TLS12 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_TLS13 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_CERT ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_PBKDF2 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_SHA3 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_AES_256 ON CACHE BOOL "" FORCE)

add_subdirectory("${NOXTLS_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/noxtls" EXCLUDE_FROM_ALL)

set(NOXTLS_FUZZ_TARGETS
    fuzz_x509_cert_der
    fuzz_x509_crl_der
    fuzz_x509_privkey
    fuzz_asn1_parser
    fuzz_tls13_handshake
    fuzz_tls12_handshake
    fuzz_dtls_reassemble
    fuzz_pqc_decaps
)

set(NOXTLS_FUZZ_LIBS
    noxtls_tls
    noxtls_cert
    noxtls_certificates
    noxtls_pkc
    noxtls_sha3
    noxtls_hash
    noxtls_mac
    noxtls_kdf
    noxtls_encryption
    noxtls_drbg
    noxtls_utility
    noxtls_common
)

enable_testing()

foreach(_target IN LISTS NOXTLS_FUZZ_TARGETS)
    set(_sources "${CMAKE_CURRENT_SOURCE_DIR}/${_target}.c")
    if(_resolved_fuzz_engine STREQUAL "standalone")
        list(APPEND _sources "${CMAKE_CURRENT_SOURCE_DIR}/fuzz_standalone_main.c")
    endif()

    add_executable(${_target} ${_sources})
    target_include_directories(${_target} PRIVATE
        "${NOXTLS_SOURCE_DIR}"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/common"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/certs"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/tls"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/pkc"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/pkc/hqc"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/pkc/mlkem"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/pkc/mldsa"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/pkc/slhdsa"
        "${NOXTLS_SOURCE_DIR}/noxtls-lib/pkc/falcon"
    )
    target_link_libraries(${_target} PRIVATE ${NOXTLS_FUZZ_LIBS})
    target_compile_options(${_target} PRIVATE -Wall -Wextra)

    if(_resolved_fuzz_engine STREQUAL "libfuzzer")
        target_link_options(${_target} PRIVATE -fsanitize=fuzzer)
    else()
        add_test(
            NAME "replay_${_target}"
            COMMAND ${_target} "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${_target}"
        )
    endif()
endforeach()

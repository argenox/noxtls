cmake_minimum_required(VERSION 3.16)
project(NoxTLSConstantTimeTests C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Resolve NoxTLS library root relative to tests/ct/
get_filename_component(_default_noxtls_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(NOXTLS_ROOT "${_default_noxtls_root}" CACHE PATH "Path to NoxTLS library root")

if(NOT EXISTS "${NOXTLS_ROOT}/CMakeLists.txt")
    message(FATAL_ERROR "NoxTLS CMakeLists.txt not found at: ${NOXTLS_ROOT}")
endif()

# Configure NoxTLS with full symmetric, asymmetric, and post-quantum crypto enabled,
# skipping unrelated TLS/cert/app targets for fast constant-time verification builds.
set(BUILD_TESTS OFF CACHE BOOL "Disable NoxTLS unit tests in CT harness" FORCE)
set(BUILD_APPLICATIONS OFF CACHE BOOL "Disable NoxTLS applications in CT harness" FORCE)

if(NOT DEFINED NOXTLS_SIDECHANNEL_PROFILE OR "${NOXTLS_SIDECHANNEL_PROFILE}" STREQUAL "")
    set(NOXTLS_SIDECHANNEL_PROFILE "constant_time_strict" CACHE STRING
        "Side-channel profile: performance|balanced|constant_time_strict" FORCE)
endif()

# Enable table-free AES and bit-serial GHASH cores (explicit options per noxtls_check_config.h)
# so software AES-GCM has zero secret-dependent cache/table lookups under TIMECOP & dudect.
add_compile_definitions(NOXTLS_AES_CONSTANT_TIME=1 NOXTLS_GCM_TABLE_BITS=0)

set(NOXTLS_CFG_FEATURE_HASH ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_HMAC ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_HKDF ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_SHA256 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_SHA384 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_SHA512 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_SHA3 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ENCRYPTION ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_AES ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_AES_128 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_AES_192 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_AES_256 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_AES_GCM ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_CHACHA20_POLY1305 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_DRBG ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_PKC ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_BIGNUM ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_RSA ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ECC ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ECDH ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ECDSA ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_X25519 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_X448 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ED25519 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ED448 ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ML_KEM ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_ML_DSA ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_HQC ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_FALCON ON CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_CERT OFF CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_TLS OFF CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_TLS12 OFF CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_TLS13 OFF CACHE BOOL "" FORCE)
set(NOXTLS_CFG_FEATURE_DTLS OFF CACHE BOOL "" FORCE)
set(NOXTLS_CFG_HAVE_CERT_WRITE OFF CACHE BOOL "" FORCE)

add_subdirectory("${NOXTLS_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/noxtls")

# Valgrind memcheck header detection for TIMECOP / ctgrind taint annotations.
# Accepts AUTO (default), ON (require headers), or OFF (force no-op fallback).
set(NOXTLS_CT_VALGRIND "AUTO" CACHE STRING
    "Valgrind memcheck taint instrumentation: AUTO|ON|OFF")
set_property(CACHE NOXTLS_CT_VALGRIND PROPERTY STRINGS AUTO ON OFF)

include(CheckIncludeFile)
set(NOXTLS_CT_HAS_VALGRIND 0)
string(TOUPPER "${NOXTLS_CT_VALGRIND}" _ct_vg_mode)
if(_ct_vg_mode STREQUAL "ON" OR _ct_vg_mode STREQUAL "TRUE" OR _ct_vg_mode STREQUAL "1")
    check_include_file("valgrind/memcheck.h" HAVE_VALGRIND_MEMCHECK_H)
    if(NOT HAVE_VALGRIND_MEMCHECK_H)
        message(FATAL_ERROR
            "NOXTLS_CT_VALGRIND=ON requested, but <valgrind/memcheck.h> was not found.")
    endif()
    set(NOXTLS_CT_HAS_VALGRIND 1)
elseif(_ct_vg_mode STREQUAL "AUTO")
    check_include_file("valgrind/memcheck.h" HAVE_VALGRIND_MEMCHECK_H)
    if(HAVE_VALGRIND_MEMCHECK_H)
        set(NOXTLS_CT_HAS_VALGRIND 1)
    endif()
elseif(_ct_vg_mode STREQUAL "OFF" OR _ct_vg_mode STREQUAL "FALSE" OR _ct_vg_mode STREQUAL "0")
    set(NOXTLS_CT_HAS_VALGRIND 0)
else()
    message(FATAL_ERROR "Invalid NOXTLS_CT_VALGRIND='${NOXTLS_CT_VALGRIND}' (use AUTO, ON, or OFF)")
endif()

message(STATUS "NoxTLS CT Verification: NOXTLS_SIDECHANNEL_PROFILE=${NOXTLS_SIDECHANNEL_PROFILE}")
message(STATUS "NoxTLS CT Verification: NOXTLS_CT_HAS_VALGRIND=${NOXTLS_CT_HAS_VALGRIND}")

set(NOXTLS_LIB_DIR "${NOXTLS_ROOT}/noxtls-lib")
set(NOXTLS_CT_INCLUDE_DIRS
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${NOXTLS_ROOT}"
    "${NOXTLS_LIB_DIR}"
    "${NOXTLS_LIB_DIR}/common"
    "${NOXTLS_LIB_DIR}/mdigest"
    "${NOXTLS_LIB_DIR}/mdigest/sha256"
    "${NOXTLS_LIB_DIR}/mdigest/sha512"
    "${NOXTLS_LIB_DIR}/mdigest/sha3"
    "${NOXTLS_LIB_DIR}/encryption"
    "${NOXTLS_LIB_DIR}/encryption/aes"
    "${NOXTLS_LIB_DIR}/encryption/chacha20"
    "${NOXTLS_LIB_DIR}/drbg"
    "${NOXTLS_LIB_DIR}/pkc"
    "${NOXTLS_LIB_DIR}/pkc/rsa"
    "${NOXTLS_LIB_DIR}/pkc/ecc"
    "${NOXTLS_LIB_DIR}/pkc/ecdh"
    "${NOXTLS_LIB_DIR}/pkc/ecdsa"
    "${NOXTLS_LIB_DIR}/pkc/x25519"
    "${NOXTLS_LIB_DIR}/pkc/x448"
    "${NOXTLS_LIB_DIR}/pkc/ed25519"
    "${NOXTLS_LIB_DIR}/pkc/ed448"
    "${NOXTLS_LIB_DIR}/pkc/mlkem"
    "${NOXTLS_LIB_DIR}/pkc/mldsa"
    "${NOXTLS_LIB_DIR}/pkc/hqc"
    "${NOXTLS_LIB_DIR}/pkc/falcon"
)

set(NOXTLS_CT_LIBS
    noxtls_pkc
    noxtls_encryption
    noxtls_drbg
    noxtls_hash
    noxtls_sha3
    noxtls_common
)

# ---------------------------------------------------------------------------
# 1. TIMECOP / ctgrind Valgrind Taint Verification Suite
# ---------------------------------------------------------------------------
add_executable(noxtls_ct_timecop
    "${CMAKE_CURRENT_SOURCE_DIR}/ct_timecop_suite.c"
)
target_include_directories(noxtls_ct_timecop PRIVATE ${NOXTLS_CT_INCLUDE_DIRS})
target_compile_definitions(noxtls_ct_timecop PRIVATE
    NOXTLS_CT_HAS_VALGRIND=${NOXTLS_CT_HAS_VALGRIND}
)
target_link_libraries(noxtls_ct_timecop PRIVATE ${NOXTLS_CT_LIBS})
if(NOT MSVC)
    target_compile_options(noxtls_ct_timecop PRIVATE -Wall -Wextra)
endif()
if(UNIX)
    target_link_libraries(noxtls_ct_timecop PRIVATE m)
endif()

# ---------------------------------------------------------------------------
# 2. dudect Welch's t-test Statistical Timing Suite
# ---------------------------------------------------------------------------
add_executable(noxtls_ct_dudect
    "${CMAKE_CURRENT_SOURCE_DIR}/ct_dudect_suite.c"
)
target_include_directories(noxtls_ct_dudect PRIVATE ${NOXTLS_CT_INCLUDE_DIRS})
target_link_libraries(noxtls_ct_dudect PRIVATE ${NOXTLS_CT_LIBS})
if(NOT MSVC)
    target_compile_options(noxtls_ct_dudect PRIVATE -Wall -Wextra)
endif()
if(UNIX)
    target_link_libraries(noxtls_ct_dudect PRIVATE m)
endif()

# ---------------------------------------------------------------------------
# CTest Registration
# ---------------------------------------------------------------------------
enable_testing()

set(NOXTLS_CT_TIMECOP_CASES
    ct_primitives
    aes_gcm
    chacha20_poly1305
    x25519
    x448
    ed25519
    ed448
    ecc_ecdh
    ecc_ecdsa
    rsa_pkcs1_oaep
    mlkem_decaps
    mldsa_sign
    hqc_decaps
    falcon_sign
)

foreach(_ct_case IN LISTS NOXTLS_CT_TIMECOP_CASES)
    add_test(
        NAME "ct_timecop_${_ct_case}"
        COMMAND $<TARGET_FILE:noxtls_ct_timecop> "${_ct_case}"
    )
endforeach()

add_test(
    NAME "ct_dudect_all"
    COMMAND $<TARGET_FILE:noxtls_ct_dudect> --samples 2000 --threshold 10.0
)

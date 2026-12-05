# Independent OpenSSL peer regression for the CNSA 2.0 TLS 1.3 profile.
# This directory is intentionally separate from ut/tls_loopback: it remains
# buildable when TLS 1.2 is disabled by the dedicated CNSA profile.

option(NOXTLS_REQUIRE_CNSA2_INTEROP
       "Fail CNSA 2.0 test configuration/execution when OpenSSL lacks native ML-KEM-1024 and ML-DSA-87 TLS support"
       OFF)

if(NOT NOXTLS_CFG_FEATURE_TLS13 OR NOT NOXTLS_CFG_FEATURE_ML_KEM OR
   NOT NOXTLS_CFG_FEATURE_ML_DSA OR NOT NOXTLS_CFG_FEATURE_CERT)
    if(NOXTLS_REQUIRE_CNSA2_INTEROP)
        message(FATAL_ERROR "NOXTLS_REQUIRE_CNSA2_INTEROP requires TLS 1.3, CERT, ML_KEM and ML_DSA features")
    endif()
    message(STATUS "CNSA 2.0 peer tests skipped: TLS 1.3 / CERT / ML_KEM / ML_DSA are not all enabled")
    return()
endif()

find_package(Python3 QUIET COMPONENTS Interpreter)
find_program(NOXTLS_CNSA2_OPENSSL_EXECUTABLE NAMES openssl)
if(NOT Python3_Interpreter_FOUND)
    if(NOXTLS_REQUIRE_CNSA2_INTEROP)
        message(FATAL_ERROR "NOXTLS_REQUIRE_CNSA2_INTEROP requires Python 3")
    endif()
    message(STATUS "CNSA 2.0 peer tests skipped: Python 3 was not found")
    return()
endif()

add_executable(cnsa2_tls_peer cnsa2_tls_peer.c)
target_include_directories(cnsa2_tls_peer PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../.."
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
)
target_link_libraries(cnsa2_tls_peer PRIVATE
    noxtls_tls
    noxtls_cert
    noxtls_pkc
    noxtls_drbg
    noxtls_common
)
if(WIN32)
    target_link_libraries(cnsa2_tls_peer PRIVATE ws2_32)
endif()

add_executable(cnsa2_unified_policy cnsa2_unified_policy_test.c)
target_include_directories(cnsa2_unified_policy PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../.."
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
)
target_link_libraries(cnsa2_unified_policy PRIVATE noxtls_tls)
add_test(NAME cnsa2_unified_policy COMMAND cnsa2_unified_policy)
set_tests_properties(cnsa2_unified_policy PROPERTIES LABELS "cnsa2")

if(NOT NOXTLS_CNSA2_OPENSSL_EXECUTABLE)
    # Pass the normal PATH command name; the script will record the exact
    # capability gap and either skip (default) or fail (required CI mode).
    set(NOXTLS_CNSA2_OPENSSL_EXECUTABLE openssl)
endif()

if(NOXTLS_REQUIRE_CNSA2_INTEROP)
    set(_cnsa2_required_arg --require-openssl)
else()
    set(_cnsa2_required_arg)
endif()

add_test(NAME cnsa2_openssl_interop
    COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/openssl_cnsa2_interop.py"
            --openssl "${NOXTLS_CNSA2_OPENSSL_EXECUTABLE}"
            --peer "$<TARGET_FILE:cnsa2_tls_peer>"
            --work-dir "${CMAKE_CURRENT_BINARY_DIR}/interop"
            --build-profile "${NOXTLS_PROFILE}"
            ${_cnsa2_required_arg}
)
set_tests_properties(cnsa2_openssl_interop PROPERTIES
    TIMEOUT 600
    SKIP_RETURN_CODE 77
    LABELS "cnsa2;openssl_interop"
)

if(NOXTLS_CFG_FEATURE_DTLS)
    if(NOT WIN32)
        find_package(Threads REQUIRED)
    endif()
    add_executable(cnsa2_dtls13_loopback cnsa2_dtls13_loopback.c)
    target_include_directories(cnsa2_dtls13_loopback PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../.."
        "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
    )
    target_link_libraries(cnsa2_dtls13_loopback PRIVATE
        noxtls_tls noxtls_cert noxtls_pkc noxtls_drbg noxtls_common)
    if(NOT WIN32)
        target_link_libraries(cnsa2_dtls13_loopback PRIVATE Threads::Threads)
    endif()
    set(_cnsa2_dtls_pki "${CMAKE_CURRENT_BINARY_DIR}/../cnsa2_pki/interop/pki")
    set(_cnsa2_pki_skip_marker "${CMAKE_CURRENT_BINARY_DIR}/../cnsa2_pki/interop/capability-skip")
    add_test(NAME cnsa2_dtls13_loopback
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/../cnsa2_pki/fixture_runner.py"
                --mode dependent --skip-marker "${_cnsa2_pki_skip_marker}" --
                "$<TARGET_FILE:cnsa2_dtls13_loopback>" dtls-loopback
                "${_cnsa2_dtls_pki}/server.der"
                "${_cnsa2_dtls_pki}/server-key.der"
                "${_cnsa2_dtls_pki}/client.der"
                "${_cnsa2_dtls_pki}/client-key.der"
                "${_cnsa2_dtls_pki}/intermediate.der"
                "${_cnsa2_dtls_pki}/root.der"
                "${_cnsa2_dtls_pki}/intermediate-crl.der"
                "${_cnsa2_dtls_pki}/root-crl.der")
    set_tests_properties(cnsa2_dtls13_loopback PROPERTIES
        TIMEOUT 180
        SKIP_RETURN_CODE 77
        FIXTURES_REQUIRED cnsa2_pki_material
        LABELS "cnsa2;dtls"
    )
else()
    message(STATUS "CNSA DTLS 1.3 loopback skipped: DTLS is disabled")
endif()

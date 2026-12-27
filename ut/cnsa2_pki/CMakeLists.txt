# CNSA 2.0 PKIX certificate/CRL profile tests, using native OpenSSL ML-DSA-87 fixtures.
if(NOT TARGET noxtls_cert OR NOT NOXTLS_CFG_FEATURE_TLS13 OR
   NOT NOXTLS_CFG_FEATURE_ML_DSA OR NOT NOXTLS_CFG_FEATURE_CERT)
    message(STATUS "CNSA 2.0 PKI tests skipped: require TLS 1.3, CERT, ML-DSA and noxtls_cert")
    return()
endif()

find_package(Python3 QUIET COMPONENTS Interpreter)
find_program(NOXTLS_CNSA2_PKI_OPENSSL_EXECUTABLE NAMES openssl)
if(NOT Python3_Interpreter_FOUND)
    if(NOXTLS_REQUIRE_CNSA2_INTEROP)
        message(FATAL_ERROR "NOXTLS_REQUIRE_CNSA2_INTEROP requires Python 3 for CNSA PKI tests")
    endif()
    message(STATUS "CNSA 2.0 PKI tests skipped: Python 3 is required")
    return()
endif()
if(NOT NOXTLS_CNSA2_PKI_OPENSSL_EXECUTABLE)
    if(NOXTLS_REQUIRE_CNSA2_INTEROP)
        message(FATAL_ERROR "NOXTLS_REQUIRE_CNSA2_INTEROP requires OpenSSL for CNSA PKI tests")
    endif()
    # Keep the setup test registered so it can record an optional capability skip for its
    # CTest dependents (the profile gate and TLS DTLS loopback). The generator reports a
    # missing command as SKIP_RETURN_CODE 77 in optional mode.
    set(NOXTLS_CNSA2_PKI_OPENSSL_EXECUTABLE openssl)
endif()

add_executable(cnsa2_pki_test cnsa2_pki_test.c)
target_include_directories(cnsa2_pki_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../.."
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/certs"
)
target_link_libraries(cnsa2_pki_test PRIVATE noxtls_cert noxtls_pkc noxtls_hash noxtls_common)

set(_cnsa2_pki_work "${CMAKE_CURRENT_BINARY_DIR}/interop")
set(_cnsa2_pki_skip_marker "${_cnsa2_pki_work}/capability-skip")
set(_cnsa2_pki_fixture_runner "${CMAKE_CURRENT_SOURCE_DIR}/fixture_runner.py")
if(NOXTLS_REQUIRE_CNSA2_INTEROP)
    set(_cnsa2_pki_required_arg --require-openssl)
else()
    set(_cnsa2_pki_required_arg)
endif()
add_test(NAME cnsa2_pki_generate
    COMMAND "${Python3_EXECUTABLE}"
            "${_cnsa2_pki_fixture_runner}"
            --mode setup
            --skip-marker "${_cnsa2_pki_skip_marker}"
            -- "${Python3_EXECUTABLE}"
               "${CMAKE_CURRENT_SOURCE_DIR}/../cnsa2_tls/openssl_cnsa2_interop.py"
               --openssl "${NOXTLS_CNSA2_PKI_OPENSSL_EXECUTABLE}"
               --peer unused
               --work-dir "${_cnsa2_pki_work}"
               --generate-pki-only
               ${_cnsa2_pki_required_arg}
)
set_tests_properties(cnsa2_pki_generate PROPERTIES
    TIMEOUT 360
    SKIP_RETURN_CODE 77
    FIXTURES_SETUP cnsa2_pki_material
    LABELS "cnsa2;cnsa2_pki"
)

add_test(NAME cnsa2_pki_profile_gate
    COMMAND "${Python3_EXECUTABLE}"
            "${_cnsa2_pki_fixture_runner}"
            --mode dependent
            --skip-marker "${_cnsa2_pki_skip_marker}"
            -- "$<TARGET_FILE:cnsa2_pki_test>"
               "${_cnsa2_pki_work}/pki/root.der"
               "${_cnsa2_pki_work}/pki/intermediate.der"
               "${_cnsa2_pki_work}/pki/server.der"
               "${_cnsa2_pki_work}/pki/intermediate-crl.der"
               "${_cnsa2_pki_work}/pki/root-crl.der"
               "${_cnsa2_pki_work}/pki/revoked-intermediate-crl.der"
               "${_cnsa2_pki_work}/pki/server-key.der"
)
set_tests_properties(cnsa2_pki_profile_gate PROPERTIES
    TIMEOUT 180
    SKIP_RETURN_CODE 77
    FIXTURES_REQUIRED cnsa2_pki_material
    LABELS "cnsa2;cnsa2_pki"
)

set(NOXTLS_ROOT_UT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../ut")
# Several tests compile single library sources; with locking enabled those need the
# lock functions of noxtls_common as well.
if(NOXTLS_FEATURE_THREADING AND TARGET noxtls_common)
    link_libraries(noxtls_common)
endif()

# Link-time ABI fingerprint, in the heap and static-memory configurations.
if(TARGET noxtls_tls AND NOT TARGET noxtls_abi_match)
    add_subdirectory(abi_fingerprint)
endif()
if(TARGET noxtls_tls AND NOXTLS_CFG_FEATURE_TLS13 AND NOT TARGET psk_fail_step_test)
    add_subdirectory(psk_fail_step)
endif()
if(NOXTLS_CONFIG_STATIC_MEMORY)
    # Static memory (docs/static-memory.md): the second CTest configuration. Only the
    # TLS 1.3 / DTLS 1.3 handshake suites and the static-memory tests are registered;
    # the heap configuration runs everything else.
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(NAME allocator_policy_check
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/check_allocator_policy.py")
    if(TARGET noxtls_tls AND TARGET noxtls_cert AND TARGET noxtls_pkc AND
       NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_RSA AND
       NOXTLS_CFG_FEATURE_TLS_CLIENT AND NOXTLS_CFG_FEATURE_TLS_SERVER)
        add_subdirectory(tls_loopback)
    endif()
    # static_memory uses the loopback fixture, which is not built in every configuration.
    if(COMMAND noxtls_lb_add_suite AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/static_memory/CMakeLists.txt")
        add_subdirectory(static_memory)
    endif()
    if(COMMAND noxtls_lb_add_suite)
        add_subdirectory(multi_context)
        add_subdirectory(dtls13_single_association)
    endif()
    return()
endif()
if(TARGET noxtls_tls AND NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS_CLIENT AND
   NOT TARGET server_name_ack_test)
    add_subdirectory(server_name_ack)
endif()
# Stream errors in the utility file writers (utility.c is compiled into the test with stubs).
if(TARGET noxtls_common AND NOT TARGET utility_write_test)
    add_executable(utility_write_test utility/utility_write_test.c)
    target_link_libraries(utility_write_test PRIVATE noxtls_common)
    target_include_directories(utility_write_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../utility")
    add_test(NAME utility_write_test COMMAND utility_write_test)
endif()
# Hash / MAC / KDF / Ascon / HPKE additions.
if(NOT TARGET hmac_ext_test)
    add_subdirectory(gap_mac_kdf)
endif()
option(NOXTLS_BUILD_ACCEL_ERROR_TESTS "Build focused accelerator error-contract UTNox tests" OFF)
if(NOXTLS_BUILD_ACCEL_ERROR_TESTS)
    add_subdirectory(accel_errors_aes)
    add_subdirectory(accel_errors_ecc)
endif()
set(NOXTLS_EXTERNAL_UT_DIR "" CACHE PATH "Optional external unit-test directory")
if(NOT EXISTS "${NOXTLS_ROOT_UT_DIR}" AND NOXTLS_EXTERNAL_UT_DIR AND EXISTS "${NOXTLS_EXTERNAL_UT_DIR}")
    set(NOXTLS_ROOT_UT_DIR "${NOXTLS_EXTERNAL_UT_DIR}")
endif()
set(_noxtls_have_root_ut FALSE)
if(EXISTS "${NOXTLS_ROOT_UT_DIR}/common/noxtls_ct_test.c")
    set(_noxtls_have_root_ut TRUE)
endif()

if(_noxtls_have_root_ut)
add_executable(noxtls_ct_test "${NOXTLS_ROOT_UT_DIR}/common/noxtls_ct_test.c")
target_link_libraries(noxtls_ct_test PRIVATE noxtls_common)

add_test(NAME noxtls_ct_test COMMAND noxtls_ct_test)

add_executable(string_common_test "${NOXTLS_ROOT_UT_DIR}/common/string_common_test.c")
target_link_libraries(string_common_test PRIVATE noxtls_common)

add_test(NAME string_common_test COMMAND string_common_test)

add_executable(memory_hardening_test "${NOXTLS_ROOT_UT_DIR}/common/memory_hardening_test.c")
target_link_libraries(memory_hardening_test PRIVATE
    noxtls_common
    noxtls_pkc
    noxtls_cert
)

add_test(NAME memory_hardening_test COMMAND memory_hardening_test)

add_executable(pkc_memory_hardening_test "${NOXTLS_ROOT_UT_DIR}/pkc/pkc_memory_hardening_test.c")
target_link_libraries(pkc_memory_hardening_test PRIVATE
    noxtls_common
    noxtls_pkc
)
add_test(NAME pkc_memory_hardening_test COMMAND pkc_memory_hardening_test)

add_executable(cert_memory_hardening_test "${NOXTLS_ROOT_UT_DIR}/cert/cert_memory_hardening_test.c")
target_link_libraries(cert_memory_hardening_test PRIVATE
    noxtls_common
    noxtls_cert
)
if(DEFINED NOXTLS_HAVE_CERT_WRITE AND NOXTLS_HAVE_CERT_WRITE)
    target_compile_definitions(cert_memory_hardening_test PRIVATE NOXTLS_TEST_CERT_WRITE_API=1)
endif()
add_test(NAME cert_memory_hardening_test COMMAND cert_memory_hardening_test)

add_executable(bounded_memory_allocator_test "${NOXTLS_ROOT_UT_DIR}/common/bounded_memory_allocator_test.c")
target_link_libraries(bounded_memory_allocator_test PRIVATE
    noxtls_common
    noxtls_tls
    noxtls_pkc
    noxtls_cert
)
add_test(NAME bounded_memory_allocator_test COMMAND bounded_memory_allocator_test)
endif()

if(NOT TARGET utnox)
    set(_noxtls_utnox_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../utnox/utnox")
    if(EXISTS "${_noxtls_utnox_dir}/CMakeLists.txt")
        add_subdirectory("${_noxtls_utnox_dir}" utnox)
    endif()
endif()

set(_noxtls_have_utnox FALSE)
if(TARGET utnox)
    set(_noxtls_have_utnox TRUE)
endif()

if(_noxtls_have_utnox AND _noxtls_have_root_ut)
set(AES_ACCEL_BACKEND_TEST_SOURCE "${NOXTLS_ROOT_UT_DIR}/encryption/aes_accel_backend_test.c")
add_executable(aes_accel_backend_test "${AES_ACCEL_BACKEND_TEST_SOURCE}")
if(MSVC)
    set_source_files_properties("${AES_ACCEL_BACKEND_TEST_SOURCE}" PROPERTIES LANGUAGE CXX)
endif()
target_link_libraries(aes_accel_backend_test PRIVATE
    utnox
    noxtls_common
    noxtls_encryption
)
target_include_directories(aes_accel_backend_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib
    ${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/encryption
    ${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/encryption/aes
)
add_test(NAME aes_accel_backend_test COMMAND aes_accel_backend_test)

set(CMAC_STREAMING_TEST_SOURCE "${NOXTLS_ROOT_UT_DIR}/encryption/cmac_streaming_test.c")
add_executable(cmac_streaming_test "${CMAC_STREAMING_TEST_SOURCE}")
if(MSVC)
    set_source_files_properties("${CMAC_STREAMING_TEST_SOURCE}" PROPERTIES LANGUAGE CXX)
endif()
target_link_libraries(cmac_streaming_test PRIVATE
    utnox
    noxtls_common
    noxtls_encryption
)
target_include_directories(cmac_streaming_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib
    ${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/encryption
    ${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/encryption/aes
)
add_test(NAME cmac_streaming_test COMMAND cmac_streaming_test)
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(
    NAME allocator_policy_check
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/check_allocator_policy.py"
)
add_test(NAME allocator_policy_checker_self_test
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/check_allocator_policy.py" --self-test)
# docs/changelog.json is the source of release notes and quality records
# used by release packaging; keep it valid against its schema.
add_test(
    NAME changelog_check
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/check_changelog.py"
)
# MISRA C:2025 analysis with CodeNox (several minutes; needs CodeNox and the
# Arm GNU toolchain). Gates on Mandatory/Required findings that are not in the
# committed baseline misra/misra-baseline.json, see misra/README.md.
option(NOXTLS_MISRA_CHECK "Register the CodeNox MISRA C:2025 analysis as a ctest (label: misra)" OFF)
set(NOXTLS_MISRA_BASELINE "${CMAKE_CURRENT_SOURCE_DIR}/../misra/misra-baseline.json" CACHE FILEPATH
    "MISRA findings baseline for the misra_codenox test (empty: gate on every finding)")
if(NOXTLS_MISRA_CHECK)
    set(_misra_args --out-dir "${CMAKE_BINARY_DIR}/misra")
    if(NOXTLS_MISRA_BASELINE)
        list(APPEND _misra_args --baseline "${NOXTLS_MISRA_BASELINE}")
    else()
        list(APPEND _misra_args --no-baseline)
    endif()
    add_test(NAME misra_codenox
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/misra/run_codenox.py" ${_misra_args})
    set_tests_properties(misra_codenox PROPERTIES LABELS "misra" TIMEOUT 3600 SKIP_RETURN_CODE 5)
endif()
# Builds the fast subset of scripts/check_config_matrix.py (role, version and profile
# combinations in Debug) in build trees of its own; several minutes.
option(NOXTLS_CONFIG_MATRIX_CHECK "Register the fast configuration build matrix as a ctest (label: config-matrix)" OFF)
if(NOXTLS_CONFIG_MATRIX_CHECK)
    add_test(NAME config_matrix_fast
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/check_config_matrix.py"
                --subset fast --build-root "${CMAKE_BINARY_DIR}/config-matrix")
    set_tests_properties(config_matrix_fast PROPERTIES LABELS "config-matrix" TIMEOUT 3600 RUN_SERIAL TRUE)
endif()
# Application configs are generated copies of the top-level config; a stale
# copy builds application code against different struct layouts.
add_test(
    NAME app_config_sync_check
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../tools/app_config_sync/sync_app_configs.py"
            --root "${CMAKE_CURRENT_SOURCE_DIR}/.." --check
)
# Zephyr / ESP-IDF Kconfig generator: scalar and enum options.
add_test(
    NAME kconfig_generator_test
    COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
            -s "${CMAKE_CURRENT_SOURCE_DIR}/../tools/kconfig_gen" -p "test_*.py"
)
add_test(
    NAME config_catalog_generator_test
    COMMAND "${Python3_EXECUTABLE}" -B -m unittest discover
            -s "${CMAKE_CURRENT_SOURCE_DIR}/../tools/config_catalog" -p "test_*.py"
)

if(_noxtls_have_root_ut AND EXISTS "${NOXTLS_ROOT_UT_DIR}/tls/tls_version_policy_test.c")
add_executable(tls_version_policy_test "${NOXTLS_ROOT_UT_DIR}/tls/tls_version_policy_test.c")
target_link_libraries(tls_version_policy_test PRIVATE
    noxtls_common
    noxtls_tls
)
add_test(NAME tls_version_policy_test COMMAND tls_version_policy_test)
endif()

if(TARGET noxtls_tls)
add_executable(tls_nonblocking_io_test "${CMAKE_CURRENT_SOURCE_DIR}/tls_nonblocking_io_test.c")
target_link_libraries(tls_nonblocking_io_test PRIVATE noxtls_common noxtls_tls)
add_test(NAME tls_nonblocking_io_test COMMAND tls_nonblocking_io_test)

if(NOXTLS_CFG_FEATURE_ECDH)
add_executable(noxtls_ecdh_diagnostic_test
    "${CMAKE_CURRENT_SOURCE_DIR}/ecdh_diagnostic_test.c")
target_link_libraries(noxtls_ecdh_diagnostic_test PRIVATE
    noxtls_common
    noxtls_pkc
    noxtls_tls
)
add_test(NAME noxtls_ecdh_diagnostic_test COMMAND noxtls_ecdh_diagnostic_test)
endif()
endif()

if(TARGET noxtls_cert)
    add_subdirectory(mtls_policy)
endif()

# End-to-end TLS loopback, X.509 parsing and RAM budget regression suites. The shared
# fixture drives TLS 1.3, TLS 1.2 and the unified API with RSA and ECDSA credentials at
# both ends, so it needs both versions, both roles, RSA, ECDSA and ECDH.
if(TARGET noxtls_tls AND TARGET noxtls_cert AND TARGET noxtls_pkc AND
   NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_RSA AND
   NOXTLS_CFG_FEATURE_TLS_CLIENT AND NOXTLS_CFG_FEATURE_TLS_SERVER AND
   NOXTLS_CFG_FEATURE_ECDSA AND NOXTLS_CFG_FEATURE_ECDH)
    add_subdirectory(tls_loopback)
    add_subdirectory(x509_parse)
    add_subdirectory(x509_ca)
    add_subdirectory(rsa_keys)
    add_subdirectory(atecc608)
    add_subdirectory(ram_budget)
    add_subdirectory(static_memory)
    add_subdirectory(multi_context)
    add_subdirectory(dtls13_single_association)
    add_subdirectory(ports)
endif()

if(NOXTLS_CFG_FEATURE_ED25519)
    add_executable(ed25519_rfc8032_test
        "${CMAKE_CURRENT_SOURCE_DIR}/ed25519_rfc8032_test.c")
    target_link_libraries(ed25519_rfc8032_test PRIVATE
        noxtls_common
        noxtls_pkc
    )
    add_test(NAME ed25519_rfc8032_test COMMAND ed25519_rfc8032_test)

    # Ed25519 64-bit (FE51=1) and 32-bit (FE51=0) limb variants.
    foreach(_fe51 IN ITEMS 0 1)
        set(_ed_tgt ed25519_fe51_${_fe51}_test)
        add_executable(${_ed_tgt}
            "${CMAKE_CURRENT_SOURCE_DIR}/x25519_ed25519_variant_test.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/ed25519/noxtls_ed25519.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/ed25519/noxtls_ed25519_fe.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/ed25519/noxtls_ed25519_ge.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/ed25519/noxtls_ed25519_sc.c")
        target_include_directories(${_ed_tgt} PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/ed25519"
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common")
        target_compile_definitions(${_ed_tgt} PRIVATE
            TEST_ED25519=1 NOXTLS_ED25519_USE_FE51=${_fe51})
        target_link_libraries(${_ed_tgt} PRIVATE noxtls_pkc noxtls_hash noxtls_drbg noxtls_common)
        add_test(NAME ${_ed_tgt} COMMAND ${_ed_tgt})
    endforeach()
endif()

if(NOXTLS_CFG_FEATURE_X25519 AND TARGET noxtls_pkc)
    # X25519 64-bit (FE51=1) and 32-bit (FE51=0) limb variants.
    foreach(_fe51 IN ITEMS 0 1)
        set(_x2_tgt x25519_fe51_${_fe51}_test)
        add_executable(${_x2_tgt}
            "${CMAKE_CURRENT_SOURCE_DIR}/x25519_ed25519_variant_test.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/x25519/noxtls_x25519.c")
        target_include_directories(${_x2_tgt} PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/x25519"
            "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common")
        target_compile_definitions(${_x2_tgt} PRIVATE
            TEST_X25519=1 NOXTLS_X25519_USE_FE51=${_fe51})
        target_link_libraries(${_x2_tgt} PRIVATE noxtls_pkc noxtls_drbg noxtls_common)
        add_test(NAME ${_x2_tgt} COMMAND ${_x2_tgt})
    endforeach()
endif()

if(TARGET noxtls_tls AND NOT NOXTLS_CFG_FEATURE_DTLS)
    add_executable(dtls_stub_test "${CMAKE_CURRENT_SOURCE_DIR}/dtls_stub_test.c")
    target_link_libraries(dtls_stub_test PRIVATE noxtls_tls noxtls_common)
    add_test(NAME dtls_stub_test COMMAND dtls_stub_test)
endif()

# PKC correctness + heap-peak gates (ut/pkc_mem); feature gating is inside the sources.
if(TARGET noxtls_pkc)
    add_subdirectory(pkc_mem)
endif()

if(NOXTLS_CFG_FEATURE_AES_GCM)
    add_executable(aes_gcm_nist_test
        "${CMAKE_CURRENT_SOURCE_DIR}/aes_gcm_nist_test.c")
    target_link_libraries(aes_gcm_nist_test PRIVATE
        noxtls_common
        noxtls_encryption
    )
    target_include_directories(aes_gcm_nist_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/..
        ${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib
    )
    add_test(NAME aes_gcm_nist_test COMMAND aes_gcm_nist_test)
endif()

if(TARGET noxtls_encryption AND NOXTLS_CFG_FEATURE_AES_CMAC)
    add_executable(cmac_rfc4493_test cmac_rfc4493_test.c)
    target_link_libraries(cmac_rfc4493_test PRIVATE noxtls_encryption noxtls_common)
    add_test(NAME cmac_rfc4493_test COMMAND cmac_rfc4493_test)
endif()

if(TARGET noxtls_encryption)
    add_subdirectory(crypto_sym)
    add_subdirectory(drbg_entropy)
endif()

if(TARGET noxtls_encryption)
    add_subdirectory(aead)
endif()

if(NOXTLS_CFG_FEATURE_SLH_DSA AND _noxtls_have_root_ut)
    add_executable(slhdsa_sizes_test "${NOXTLS_ROOT_UT_DIR}/pkc/test_slhdsa_sizes.c")
    target_link_libraries(slhdsa_sizes_test PRIVATE noxtls_common noxtls_pkc)
    add_test(NAME slhdsa_sizes_test COMMAND slhdsa_sizes_test)
endif()

option(NOXTLS_BUILD_PAKE_TESTS "Build PBKDF2, SPAKE2+, Matter PASE and EC-JPAKE UTNox tests" OFF)
if(NOXTLS_BUILD_PAKE_TESTS)
    add_subdirectory(pake)
endif()

if(TARGET noxtls_pake)
    add_executable(pake_standalone_test "${CMAKE_CURRENT_SOURCE_DIR}/pake_standalone_test.c")
    target_link_libraries(pake_standalone_test PRIVATE noxtls_pake noxtls_common)
    if(TARGET noxtls_tls AND NOXTLS_CFG_FEATURE_DTLS_ECJPAKE)
        target_link_libraries(pake_standalone_test PRIVATE noxtls_tls)
    endif()
    add_test(NAME pake_standalone_test COMMAND pake_standalone_test)
    set_tests_properties(pake_standalone_test PROPERTIES TIMEOUT 120)
endif()

option(NOXTLS_BUILD_CC13XX_PORT_TESTS "Build injected CC13xx port contract tests" OFF)
if(NOXTLS_BUILD_CC13XX_PORT_TESTS)
    add_subdirectory(cc13xx_aes)
    add_subdirectory(cc13xx_p256)
endif()

# Unified self-test, pairwise consistency tests and the PSA Crypto API.
add_subdirectory(selftest)
add_subdirectory(psa)

# Post-quantum KAT suites (each gated on its NOXTLS_CFG_FEATURE_* option).
add_subdirectory(pq)
add_subdirectory(cnsa2_tls)
add_subdirectory(cnsa2_pki)
add_subdirectory(cnsa2_firmware)

# Library threading layer, allocator and wall-clock hooks.
if(TARGET noxtls_tls AND TARGET noxtls_cert)
    add_subdirectory(threading)
endif()

# Constant-time bignum / RSA / DSA regression tests (ut/pkc_ct).
if(TARGET noxtls_pkc)
    add_subdirectory(pkc_ct)
endif()

# Allocator memory hygiene (audit issues 166, 169): static LEGACY and HYBRID
# pools are scanned after free, realloc moves and cleanup; the host backend is
# checked for payload integrity across realloc.
foreach(_wipe_mode IN ITEMS legacy hybrid host)
    set(_wipe_target memory_wipe_${_wipe_mode}_test)
    add_executable(${_wipe_target} "${CMAKE_CURRENT_SOURCE_DIR}/memory_wipe/memory_wipe_test.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common/noxtls_memory.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common/noxtls_ct.c")
    target_include_directories(${_wipe_target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.."
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib" "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common")
    if(_wipe_mode STREQUAL "legacy")
        target_compile_definitions(${_wipe_target} PRIVATE NOXTLS_USE_STATIC_BUFFERS=1 NOXTLS_STATIC_ALLOCATOR_MODE=0)
    elseif(_wipe_mode STREQUAL "hybrid")
        target_compile_definitions(${_wipe_target} PRIVATE NOXTLS_USE_STATIC_BUFFERS=1 NOXTLS_STATIC_ALLOCATOR_MODE=2)
    else()
        target_compile_definitions(${_wipe_target} PRIVATE NOXTLS_USE_STATIC_BUFFERS=0)
    endif()
    add_test(NAME ${_wipe_target} COMMAND ${_wipe_target})
endforeach()

# Debug level 1 must not print secret byte dumps (audit issue 105).
add_executable(debug_filter_test "${CMAKE_CURRENT_SOURCE_DIR}/debug_filter/debug_filter_test.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common/noxtls_debug_printf_stdio.c")
target_include_directories(debug_filter_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/.."
    "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib" "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common")
target_compile_definitions(debug_filter_test PRIVATE NOXTLS_DEBUG_PRINTF_STDIO=1)
if(MSVC)
    target_compile_options(debug_filter_test PRIVATE "/UNDEBUG")
else()
    target_compile_options(debug_filter_test PRIVATE "-UNDEBUG")
endif()
add_test(NAME debug_filter_test COMMAND debug_filter_test WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")

# The ECDSA signing profile uses the monotonic clock (ut/ecdsa_profile).
if(TARGET noxtls_pkc AND NOXTLS_CFG_FEATURE_ECDSA AND NOT MSVC)
    add_subdirectory(ecdsa_profile)
endif()

# Hex parsing rejects non-hex characters (audit issue 106).
add_executable(hex_parse_test "${CMAKE_CURRENT_SOURCE_DIR}/hex_parse/hex_parse_test.c")
target_include_directories(hex_parse_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common")
target_link_libraries(hex_parse_test PRIVATE noxtls_common)
add_test(NAME hex_parse_test COMMAND hex_parse_test)

# BA414EP microcode identity gate (audit issue 206): the compiled array must
# match ucode/ba414ep_ucode.bin, and the image must match the pinned SHA-256.
add_test(
    NAME ba414ep_ucode_check
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../tools/ba414ep_ucode/gen_ba414ep_ucode.py" --check
)

# Signing keys without a usable private part (issue 232).
if(TARGET noxtls_pkc AND NOXTLS_CFG_FEATURE_ECC)
    add_executable(sign_invalid_key_test ecc_hardening/sign_invalid_key_test.c)
    target_link_libraries(sign_invalid_key_test PRIVATE noxtls_pkc noxtls_hash noxtls_common)
    if(TARGET noxtls_cert AND NOXTLS_CFG_FEATURE_CERT)
        target_compile_definitions(sign_invalid_key_test PRIVATE SIGN_KEY_TEST_HAVE_SIGNER=1)
        target_link_libraries(sign_invalid_key_test PRIVATE noxtls_cert noxtls_pkc noxtls_hash noxtls_common)
    endif()
    add_test(NAME sign_invalid_key_test COMMAND sign_invalid_key_test)
endif()

# ECC scalar-multiplication / nonce / shared-DRBG lock regression gate (security audit fixes).
if(TARGET noxtls_pkc AND NOT WIN32)
    add_subdirectory(ecc_hardening)
endif()

# secp384r1 dedicated arithmetic: NIST CAVP / Wycheproof vectors, degenerate scalars,
# cross-implementation fingerprint; also the small-table, no-table and generic builds.
if(TARGET noxtls_pkc AND NOXTLS_CFG_FEATURE_ECDSA AND NOXTLS_CFG_FEATURE_ECDH)
    add_subdirectory(ecc_p384)
endif()

# secp256r1 dedicated arithmetic (NOXTLS_ECC_P256_FAST): the same kinds of tests.
if(TARGET noxtls_pkc AND NOXTLS_CFG_FEATURE_ECDSA AND NOXTLS_CFG_FEATURE_ECDH)
    add_subdirectory(ecc_p256)
endif()

# Montgomery exponentiation / inversion and ChaCha20-Poly1305 known answers on the build's
# own limb arithmetic (also run on the bare-metal QEMU targets, ut/pq/arm).
if(TARGET noxtls_pkc AND TARGET noxtls_encryption AND NOXTLS_CFG_FEATURE_BIGNUM AND NOXTLS_CFG_FEATURE_RSA)
    add_subdirectory(bn_mont)
endif()

# Symmetric cipher / digest hardening regressions (constant-time AES, wipes, lengths).
if(TARGET noxtls_encryption OR TARGET noxtls_hash)
    add_subdirectory(sym_hardening)
endif()

# Round 2 security audit regressions (PQC, core crypto, firmware boot policy).
if(TARGET noxtls_pkc AND TARGET noxtls_encryption AND TARGET noxtls_hash AND TARGET noxtls_drbg AND
   NOXTLS_CFG_FEATURE_ECDSA AND NOXTLS_CFG_FEATURE_ECDH)
    add_subdirectory(crypto_audit_r2)
endif()

# ESP32-S31 ECC/ECDSA accelerator port error-wipe regressions (host mock).
if(TARGET noxtls_common AND TARGET noxtls_pkc)
    add_subdirectory(esp32s31)
    add_subdirectory(cc31x_pka)
    add_subdirectory(cc31x_dma)
endif()

# White-box PKC coverage tests (bignum, RSA primality/errors, ECC/ECDSA helpers).
if(TARGET noxtls_pkc AND NOXTLS_CFG_FEATURE_BIGNUM AND NOXTLS_CFG_FEATURE_RSA)
    add_executable(pkc_bn_wb_test "${CMAKE_CURRENT_SOURCE_DIR}/pkc_bn_wb_test.c")
    target_include_directories(pkc_bn_wb_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/rsa"
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common")
    target_link_libraries(pkc_bn_wb_test PRIVATE noxtls_pkc noxtls_common)
    add_test(NAME pkc_bn_wb_test COMMAND pkc_bn_wb_test)

    add_executable(pkc_rsa_wb_test "${CMAKE_CURRENT_SOURCE_DIR}/pkc_rsa_wb_test.c")
    target_include_directories(pkc_rsa_wb_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/rsa"
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common")
    target_link_libraries(pkc_rsa_wb_test PRIVATE noxtls_pkc noxtls_drbg noxtls_hash noxtls_common)
    add_test(NAME pkc_rsa_wb_test COMMAND pkc_rsa_wb_test)
    set_tests_properties(pkc_rsa_wb_test PROPERTIES TIMEOUT 180)
endif()

if(TARGET noxtls_pkc AND NOXTLS_CFG_FEATURE_ECC AND NOXTLS_CFG_FEATURE_ECDSA AND NOXTLS_CFG_FEATURE_ECDH)
    add_executable(pkc_ecc_wb_test "${CMAKE_CURRENT_SOURCE_DIR}/pkc_ecc_wb_test.c")
    target_include_directories(pkc_ecc_wb_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/ecc"
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/pkc/rsa"
        "${CMAKE_CURRENT_SOURCE_DIR}/../noxtls-lib/common")
    target_compile_definitions(pkc_ecc_wb_test PRIVATE $<TARGET_PROPERTY:noxtls_pkc,COMPILE_DEFINITIONS>)
    target_link_libraries(pkc_ecc_wb_test PRIVATE noxtls_pkc noxtls_drbg noxtls_hash noxtls_common)
    add_test(NAME pkc_ecc_wb_test COMMAND pkc_ecc_wb_test)
endif()

# High-yield smaller modules coverage (SP 800-185, RIPEMD-160, SHA dispatch, KBKDF, PSA asym).
if(TARGET noxtls_hash AND TARGET noxtls_common)
    add_executable(small_modules_cov_test "${CMAKE_CURRENT_SOURCE_DIR}/small_modules_cov_test.c")
    target_link_libraries(small_modules_cov_test PRIVATE noxtls_hash noxtls_common)
    foreach(_sm_dep noxtls_sha3 noxtls_kdf noxtls_mac noxtls_encryption noxtls_drbg noxtls_pkc noxtls_psa)
        if(TARGET ${_sm_dep})
            target_link_libraries(small_modules_cov_test PRIVATE ${_sm_dep})
        endif()
    endforeach()
    add_test(NAME small_modules_cov_test COMMAND small_modules_cov_test)
endif()

# ut/crypto_sym: plain-C regression tests for the symmetric crypto public APIs
# (digests, HMAC/HKDF/PBKDF2, TLS PRFs, AES modes, AEADs, CTR_DRBG,
# ARIA/Camellia, zeroization promises). One executable per area so a failure
# in one area never hides another. Expected values come from the generated
# crypto_sym_*_vectors.h headers (see gen_crypto_sym_vectors.py).
#
# Some sources are built twice with -DCRYPTO_SYM_PART=<n> to split checks that
# fail on the base library (in-place block-mode decryption, protocol-maximum
# TLS 1.3 HkdfLabel) into their own executables, so the main executables stay
# green and keep working as a refactoring safety net.
#
# Every test also builds with reduced feature sets: sections are guarded in C
# by the NOXTLS_FEATURE_* defines and here by the NOXTLS_CFG_FEATURE_* options
# and by the existence of the library targets.

set(_cs_dir "${CMAKE_CURRENT_SOURCE_DIR}")

# crypto_sym_add_test(<test name> <source base name> <part> <libs...>)
function(crypto_sym_add_test name source part)
    add_executable(${name} "${_cs_dir}/${source}.c")
    target_include_directories(${name} PRIVATE
        "${_cs_dir}"
        "${CMAKE_CURRENT_SOURCE_DIR}/../.."
        "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
    )
    target_compile_definitions(${name} PRIVATE CRYPTO_SYM_PART=${part})
    target_link_libraries(${name} PRIVATE ${ARGN} noxtls_common)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${name} PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES LABELS "crypto_sym" TIMEOUT 60)
endfunction()

if(TARGET noxtls_hash)
    crypto_sym_add_test(crypto_sym_hash_test crypto_sym_hash_test 0 noxtls_hash)
endif()

if(TARGET noxtls_hash)
    # SHA-2 and SHA-3 / SHAKE over every length 0..600 against Python hashlib values.
    set(_cs_hash_paths_libs noxtls_hash)
    if(TARGET noxtls_sha3)
        list(APPEND _cs_hash_paths_libs noxtls_sha3)
    endif()
    crypto_sym_add_test(crypto_sym_hash_paths_test crypto_sym_hash_paths_test 0 ${_cs_hash_paths_libs})
    # The same with the implementation selectors forced, so that a 64-bit host also runs the
    # code written for 32-bit targets (and a 32-bit host the generic code): the library
    # sources are compiled into the test and take precedence over the archive members.
    foreach(_cs_words IN ITEMS 0 1)
        set(_cs_name crypto_sym_hash_paths_words32_${_cs_words}_test)
        crypto_sym_add_test(${_cs_name} crypto_sym_hash_paths_test 0 ${_cs_hash_paths_libs})
        target_sources(${_cs_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/mdigest/sha512/noxtls_sha512.c")
        if(NOXTLS_CFG_FEATURE_SHA3)
            target_sources(${_cs_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/mdigest/sha3/noxtls_sha3.c")
        endif()
        target_include_directories(${_cs_name} PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/mdigest"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/common")
        target_compile_definitions(${_cs_name} PRIVATE
            NOXTLS_SHA3_KECCAK_32BIT=${_cs_words} NOXTLS_SHA512_WORDS32=${_cs_words})
    endforeach()
    if(NOXTLS_CFG_FEATURE_SHA256)
        crypto_sym_add_test(crypto_sym_sha256_unroll0_test crypto_sym_hash_paths_test 0 ${_cs_hash_paths_libs})
        target_sources(crypto_sym_sha256_unroll0_test PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/mdigest/sha256/noxtls_sha256.c")
        target_include_directories(crypto_sym_sha256_unroll0_test PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/mdigest"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/mdigest/sha256"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/common")
        if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
            target_compile_options(crypto_sym_sha256_unroll0_test PRIVATE -UNOXTLS_SHA256_UNROLL_8 -DNOXTLS_SHA256_UNROLL_8=0)
        elseif(MSVC)
            target_compile_options(crypto_sym_sha256_unroll0_test PRIVATE /UNOXTLS_SHA256_UNROLL_8 /DNOXTLS_SHA256_UNROLL_8=0)
        endif()
    endif()
endif()

if(TARGET noxtls_kdf AND TARGET noxtls_mac)
    crypto_sym_add_test(crypto_sym_hmac_kdf_test crypto_sym_hmac_kdf_test 0 noxtls_kdf noxtls_mac noxtls_hash)
endif()

if(TARGET noxtls_tls AND TARGET noxtls_kdf)
    crypto_sym_add_test(crypto_sym_tls_kdf_test crypto_sym_tls_kdf_test 0
        noxtls_tls noxtls_kdf noxtls_mac noxtls_hash)
    # Label and context both at the RFC 8446 maximum (514-byte HkdfLabel).
    crypto_sym_add_test(crypto_sym_tls13_label_limits_test crypto_sym_tls_kdf_test 1
        noxtls_tls noxtls_kdf noxtls_mac noxtls_hash)
endif()

if(TARGET noxtls_encryption AND NOXTLS_CFG_FEATURE_AES)
    crypto_sym_add_test(crypto_sym_aes_test crypto_sym_aes_test 0 noxtls_encryption)
    # ECB/CBC/CTR/CFB/OFB with output == input (one-shot and streaming).
    crypto_sym_add_test(crypto_sym_aes_inplace_test crypto_sym_aes_test 1 noxtls_encryption)

    # Compile-time AES table / constant-time variants (compiled directly into the test
    # executable so they take precedence over libnoxtls_encryption.a).
    set(_cs_aes_src "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/encryption/aes/noxtls_aes.c")
    foreach(_aes_var IN ITEMS compact ram_tables ram_compact ct)
        set(_aes_tgt crypto_sym_aes_${_aes_var}_test)
        crypto_sym_add_test(${_aes_tgt} crypto_sym_aes_test 0 noxtls_encryption)
        target_sources(${_aes_tgt} PRIVATE "${_cs_aes_src}")
        target_include_directories(${_aes_tgt} PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/encryption"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/encryption/aes"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/common")
        if(_aes_var STREQUAL "compact")
            target_compile_definitions(${_aes_tgt} PRIVATE NOXTLS_AES_COMPACT_TABLES=1)
        elseif(_aes_var STREQUAL "ram_tables")
            target_compile_definitions(${_aes_tgt} PRIVATE NOXTLS_AES_ROM_TABLES=0)
        elseif(_aes_var STREQUAL "ram_compact")
            target_compile_definitions(${_aes_tgt} PRIVATE NOXTLS_AES_ROM_TABLES=0 NOXTLS_AES_COMPACT_TABLES=1)
        elseif(_aes_var STREQUAL "ct")
            target_compile_definitions(${_aes_tgt} PRIVATE NOXTLS_AES_CONSTANT_TIME=1)
        endif()
    endforeach()
endif()

if(TARGET noxtls_encryption AND TARGET noxtls_mac)
    # AES-GCM, AES-CCM, ChaCha20-Poly1305 vectors, tampering, in-place AEAD.
    crypto_sym_add_test(crypto_sym_aead_test crypto_sym_aead_test 0 noxtls_encryption noxtls_mac noxtls_hash)
    # TLS 1.2 AES-CBC + HMAC record decrypted in place.
    crypto_sym_add_test(crypto_sym_tls_cbc_inplace_test crypto_sym_aead_test 1 noxtls_encryption noxtls_mac noxtls_hash)

    # Compile-time GHASH variants: 4-bit nibble-step, table-free CT, and self-check.
    if(NOXTLS_CFG_FEATURE_AES_GCM)
        set(_cs_ghash_srcs
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/encryption/aead/noxtls_ghash.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/encryption/aes/noxtls_aes_gcm.c")
        foreach(_gh_var IN ITEMS nibble ct selfcheck)
            set(_gh_tgt crypto_sym_ghash_${_gh_var}_test)
            crypto_sym_add_test(${_gh_tgt} crypto_sym_aead_test 0 noxtls_encryption noxtls_mac noxtls_hash)
            target_sources(${_gh_tgt} PRIVATE ${_cs_ghash_srcs})
            target_include_directories(${_gh_tgt} PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/encryption"
                "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/encryption/aead"
                "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/encryption/aes"
                "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/common")
            if(_gh_var STREQUAL "nibble")
                target_compile_definitions(${_gh_tgt} PRIVATE NOXTLS_GCM_TABLE_BITS=4 NOXTLS_GCM_TABLE_BYTE_STEP=0)
            elseif(_gh_var STREQUAL "ct")
                target_compile_definitions(${_gh_tgt} PRIVATE NOXTLS_GCM_TABLE_BITS=0)
            elseif(_gh_var STREQUAL "selfcheck")
                target_compile_definitions(${_gh_tgt} PRIVATE NOXTLS_GCM_GHASH_SELFCHECK=1)
            endif()
        endforeach()
    endif()
endif()

if(TARGET noxtls_encryption AND TARGET noxtls_drbg)
    crypto_sym_add_test(crypto_sym_edge_test crypto_sym_edge_test 0 noxtls_encryption noxtls_drbg noxtls_mac noxtls_hash)
endif()

if(TARGET noxtls_drbg AND NOXTLS_CFG_FEATURE_AES AND NOXTLS_CFG_FEATURE_CTR_DRBG)
    crypto_sym_add_test(crypto_sym_drbg_test crypto_sym_drbg_test 0 noxtls_drbg noxtls_encryption)
    # Conformance with NIST SP 800-90A Rev.1 10.2.1 (CTR_DRBG with and without
    # derivation function, prediction resistance): NIST CAVP CTR_DRBG vectors
    # (subset in crypto_sym_drbg_cavp_vectors.h; pass the CAVP .rsp files on the
    # command line to run all of them) and the SP 800-90A limits.
    crypto_sym_add_test(crypto_sym_drbg_sp800_90a_test crypto_sym_drbg_sp800_90a_test 0 noxtls_drbg noxtls_encryption)
    if(TARGET noxtls_pkc)
        # Shared PKC CTR_DRBG: instantiate / periodic reseed / failure handling.
        crypto_sym_add_test(crypto_sym_pkc_rng_test crypto_sym_pkc_rng_test 0 noxtls_pkc noxtls_drbg noxtls_encryption)
    endif()
endif()

if(TARGET noxtls_encryption AND (NOXTLS_CFG_FEATURE_ARIA OR NOXTLS_CFG_FEATURE_CAMELLIA))
    crypto_sym_add_test(crypto_sym_aria_camellia_test crypto_sym_aria_camellia_test 0 noxtls_encryption)
    crypto_sym_add_test(crypto_sym_aria_camellia_inplace_test crypto_sym_aria_camellia_test 1 noxtls_encryption)
endif()

if(TARGET noxtls_mac AND TARGET noxtls_drbg AND TARGET noxtls_encryption)
    set(_cs_wipe_libs noxtls_mac noxtls_hash noxtls_drbg noxtls_encryption)
    if(TARGET noxtls_kdf)
        list(APPEND _cs_wipe_libs noxtls_kdf)
    endif()
    crypto_sym_add_test(crypto_sym_wipe_test crypto_sym_wipe_test 0 ${_cs_wipe_libs})
endif()

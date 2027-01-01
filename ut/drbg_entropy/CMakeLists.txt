# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
#
# DRBG mechanisms, entropy framework, ECDSA nonce modes, EC point codec and
# blinded scalar multiplication.

function(drbg_entropy_add_test name)
    add_executable(${name} "${CMAKE_CURRENT_SOURCE_DIR}/${name}.c")
    target_include_directories(${name} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/../crypto_sym"
        "${CMAKE_CURRENT_SOURCE_DIR}/../.."
        "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
    )
    target_link_libraries(${name} PRIVATE ${ARGN} noxtls_common)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${name} PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 180)
endfunction()

if(TARGET noxtls_drbg AND NOXTLS_CFG_FEATURE_DRBG)
    drbg_entropy_add_test(drbg_mech_test noxtls_drbg noxtls_encryption)
    if(NOXTLS_CFG_FEATURE_ENTROPY_FRAMEWORK)
        drbg_entropy_add_test(entropy_framework_test noxtls_drbg noxtls_encryption)
    endif()
endif()

if(TARGET noxtls_pkc AND NOXTLS_CFG_FEATURE_ECC AND NOXTLS_CFG_FEATURE_ECDSA)
    drbg_entropy_add_test(ecc_nonce_test noxtls_pkc noxtls_drbg noxtls_hash)
endif()

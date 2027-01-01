# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
#
# ecc_p384_test (added from ut/CMakeLists.txt when ECDSA and ECDH are built): secp384r1
# against NIST CAVP and Wycheproof vectors, degenerate scalars, and a fingerprint of a
# pseudo-random operation sequence computed by gen_ecc_p384_vectors.py. The same source
# runs on the Cortex-M / RISC-V semihosting images (ut/pq/arm).

add_executable(ecc_p384_test ecc_p384_test.c)
target_link_libraries(ecc_p384_test PRIVATE noxtls_pkc noxtls_hash noxtls_common)
add_test(NAME ecc_p384_test COMMAND ecc_p384_test)

# White box: the Arm limb assembly must see the caller's earlier stores (noxtls_ecc.c is
# included by the test). Meaningful on the Cortex-M images; the host runs the portable code.
get_target_property(_ecc_dir noxtls_pkc SOURCE_DIR)
add_executable(ecc_p384_asm_test ecc_p384_asm_test.c)
target_compile_definitions(ecc_p384_asm_test PRIVATE $<TARGET_PROPERTY:noxtls_pkc,COMPILE_DEFINITIONS>)
target_include_directories(ecc_p384_asm_test PRIVATE "${_ecc_dir}/ecc"
    $<TARGET_PROPERTY:noxtls_pkc,INCLUDE_DIRECTORIES>)
target_link_libraries(ecc_p384_asm_test PRIVATE noxtls_pkc noxtls_hash noxtls_common)
add_test(NAME ecc_p384_asm_test COMMAND ecc_p384_asm_test)

# The same vectors on the configurations the default build does not cover: the small
# generator table, no generator table, no coordinate randomization (the default build
# randomizes), and the generic code the dedicated path replaces.
foreach(_variant IN ITEMS comb4 notable norand limb32 limb64 generic)
    if(_variant STREQUAL "comb4")
        set(_defs NOXTLS_ECC_P384_COMB_WIDTH=4)
    elseif(_variant STREQUAL "notable")
        set(_defs NOXTLS_ECC_P384_FLASH_PRECOMPUTE=0)
    elseif(_variant STREQUAL "norand")
        set(_defs NOXTLS_ECC_RANDOMIZE_COORDINATES=0)
    elseif(_variant STREQUAL "limb32")
        set(_defs NOXTLS_ECC_P384_LIMB64=0)
    elseif(_variant STREQUAL "limb64")
        set(_defs NOXTLS_ECC_P384_LIMB64=1)
    else()
        set(_defs NOXTLS_ECC_P384_FAST=0)
    endif()
    get_target_property(_ecc_dir noxtls_pkc SOURCE_DIR)
    add_executable(ecc_p384_${_variant}_test ecc_p384_test.c
        "${_ecc_dir}/ecc/noxtls_ecc.c" "${_ecc_dir}/ecdsa/noxtls_ecdsa.c")
    target_compile_definitions(ecc_p384_${_variant}_test PRIVATE ${_defs}
        $<TARGET_PROPERTY:noxtls_pkc,COMPILE_DEFINITIONS>)
    target_include_directories(ecc_p384_${_variant}_test PRIVATE
        $<TARGET_PROPERTY:noxtls_pkc,INCLUDE_DIRECTORIES>)
    target_link_libraries(ecc_p384_${_variant}_test PRIVATE noxtls_pkc noxtls_hash noxtls_common)
    add_test(NAME ecc_p384_${_variant}_test COMMAND ecc_p384_${_variant}_test)
endforeach()

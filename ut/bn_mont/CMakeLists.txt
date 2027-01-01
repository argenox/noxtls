# ut/bn_mont: known-answer test of the Montgomery exponentiations, the modular inversion
# and ChaCha20-Poly1305 (vectors: gen_bn_mont_vectors.py). Freestanding; ut/pq/arm runs the
# same source on the Cortex-M and RISC-V QEMU targets.
if(TARGET noxtls_pkc AND TARGET noxtls_encryption)
    add_executable(bn_mont_test "${CMAKE_CURRENT_SOURCE_DIR}/bn_mont_test.c")
    target_include_directories(bn_mont_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/../.."
        "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
    )
    target_link_libraries(bn_mont_test PRIVATE noxtls_pkc noxtls_encryption noxtls_common)
    add_test(NAME bn_mont_test COMMAND bn_mont_test)
    set_tests_properties(bn_mont_test PROPERTIES TIMEOUT 300)

    # Compile-time Montgomery window width (1, 2, 6) and 32-bit limb path variants.
    set(_bn_src "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/pkc/rsa/noxtls_bignum.c")
    foreach(_bn_var IN ITEMS w1 w2 w6 limb32)
        set(_bn_tgt bn_mont_${_bn_var}_test)
        add_executable(${_bn_tgt} "${CMAKE_CURRENT_SOURCE_DIR}/bn_mont_test.c" "${_bn_src}")
        target_include_directories(${_bn_tgt} PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}"
            "${CMAKE_CURRENT_SOURCE_DIR}/../.."
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/pkc/rsa"
            "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/common"
        )
        if(_bn_var STREQUAL "w1")
            target_compile_definitions(${_bn_tgt} PRIVATE NOXTLS_BN_MONT_WINDOW_BITS=1)
        elseif(_bn_var STREQUAL "w2")
            target_compile_definitions(${_bn_tgt} PRIVATE NOXTLS_BN_MONT_WINDOW_BITS=2)
        elseif(_bn_var STREQUAL "w6")
            target_compile_definitions(${_bn_tgt} PRIVATE NOXTLS_BN_MONT_WINDOW_BITS=6)
        elseif(_bn_var STREQUAL "limb32")
            target_compile_definitions(${_bn_tgt} PRIVATE NOXTLS_BN_MONT_LIMB64=0)
        endif()
        target_link_libraries(${_bn_tgt} PRIVATE noxtls_pkc noxtls_encryption noxtls_common)
        add_test(NAME ${_bn_tgt} COMMAND ${_bn_tgt})
        set_tests_properties(${_bn_tgt} PROPERTIES TIMEOUT 300)
    endforeach()
endif()

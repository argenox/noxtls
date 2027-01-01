# ut/aead: AEAD layer (streaming GCM/CCM/ChaCha20-Poly1305, GMAC, CCM*, SIV,
# EAX, GCM-SIV, OCB3, generic interface) and the extra AES/SM4 modes. The test
# checks whatever the NOXTLS_FEATURE_* selection builds. Vectors are generated
# by gen_aead_vectors.py.
if(TARGET noxtls_encryption)
    add_executable(aead_test "${CMAKE_CURRENT_SOURCE_DIR}/aead_test.c")
    target_include_directories(aead_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/../crypto_sym"
        "${CMAKE_CURRENT_SOURCE_DIR}/../.."
        "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
    )
    target_link_libraries(aead_test PRIVATE noxtls_encryption noxtls_common)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(aead_test PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME aead_test COMMAND aead_test)
    set_tests_properties(aead_test PROPERTIES TIMEOUT 300)
endif()

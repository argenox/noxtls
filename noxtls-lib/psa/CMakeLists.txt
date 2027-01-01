# PSA Certified Crypto API 1.2 frontend (NOXTLS_CFG_FEATURE_PSA_CRYPTO).

include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/nox_noxtls_sections.cmake")

add_library(noxtls_psa STATIC
    noxtls_psa_core.c
    noxtls_psa_keys.c
    noxtls_psa_hash_mac.c
    noxtls_psa_cipher.c
    noxtls_psa_aead.c
    noxtls_psa_asym.c
    noxtls_psa_kdf.c
)
nox_noxtls_enable_sections("noxtls_psa")

if(MSVC)
    target_compile_options(noxtls_psa PRIVATE /wd5045)
endif()

target_include_directories(noxtls_psa PUBLIC
    ${NOXTLS_LIB_ROOT}
    ${NOXTLS_LIB_ROOT}/psa/include
)

foreach(_noxtls_psa_dep noxtls_selftest noxtls_pkc noxtls_mac noxtls_drbg noxtls_encryption
        noxtls_hash noxtls_sha3 noxtls_common)
    if(TARGET ${_noxtls_psa_dep})
        target_link_libraries(noxtls_psa PUBLIC ${_noxtls_psa_dep})
    endif()
endforeach()

# Key derivation function library (HKDF RFC 5869, PBKDF2 RFC 8018)

include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/nox_noxtls_sections.cmake")
set(NOXTLS_KDF_SOURCES)
# Builds that add this directory directly (e.g. the OEM unit-test tree) may not
# define the HKDF knob; keep HKDF compiled unless it is explicitly disabled.
if(NOT DEFINED NOXTLS_CFG_FEATURE_HKDF OR NOXTLS_CFG_FEATURE_HKDF)
    list(APPEND NOXTLS_KDF_SOURCES noxtls_hkdf.c)
endif()
if(NOXTLS_CFG_FEATURE_PBKDF2)
    list(APPEND NOXTLS_KDF_SOURCES noxtls_pbkdf.c)
endif()
if(NOXTLS_CFG_FEATURE_SP800_108 OR NOXTLS_CFG_FEATURE_SP800_56C OR NOXTLS_CFG_FEATURE_X963KDF)
    list(APPEND NOXTLS_KDF_SOURCES noxtls_kbkdf.c)
endif()
if(NOXTLS_CFG_FEATURE_SCRYPT)
    list(APPEND NOXTLS_KDF_SOURCES noxtls_scrypt.c)
endif()
if(NOXTLS_CFG_FEATURE_ARGON2)
    list(APPEND NOXTLS_KDF_SOURCES noxtls_argon2.c)
endif()

add_library(noxtls_kdf STATIC
    ${NOXTLS_KDF_SOURCES}
    noxtls_kdf_api_refs.c
)
nox_noxtls_enable_sections("noxtls_kdf")

if(MSVC)
    target_compile_options(noxtls_kdf PRIVATE /wd5045)
endif()

target_include_directories(noxtls_kdf PUBLIC
    ${NOXTLS_LIB_ROOT}
    ${NOXTLS_LIB_ROOT}/kdf
    ${NOXTLS_LIB_ROOT}/mac
    ${NOXTLS_LIB_ROOT}/mdigest
)

target_link_libraries(noxtls_kdf PUBLIC
    noxtls_mac
    noxtls_common
)

# AES-CMAC PRF (SP 800-108 / 800-56C) and BLAKE2b (Argon2id).
if((NOXTLS_CFG_FEATURE_SP800_108 OR NOXTLS_CFG_FEATURE_SP800_56C) AND NOXTLS_CFG_FEATURE_AES_CMAC)
    target_link_libraries(noxtls_kdf PUBLIC noxtls_encryption)
endif()
if(NOXTLS_CFG_FEATURE_X963KDF OR NOXTLS_CFG_FEATURE_SP800_56C OR NOXTLS_CFG_FEATURE_ARGON2)
    target_link_libraries(noxtls_kdf PUBLIC noxtls_hash)
endif()

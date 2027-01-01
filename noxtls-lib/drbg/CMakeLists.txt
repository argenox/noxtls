# DRBG (Deterministic Random Bit Generator) library
# CTR_DRBG, HMAC_DRBG and Hash_DRBG per NIST SP 800-90A, and the entropy framework

include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/nox_noxtls_sections.cmake")
set(NOXTLS_DRBG_SOURCES noxtls_drbg.c
    noxtls_drbg_hmac.c noxtls_drbg_hash.c noxtls_drbg_compat.c noxtls_entropy.c)
if(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL)
    # nRF54L CRACEN TRNG as the NOXTLS_ENTROPY_SOURCE_AUTO entropy source.
    include(${NOXTLS_LIB_ROOT}/vendor/nordic/nrf54x/noxtls_nrf54_sources.cmake)
    list(APPEND NOXTLS_DRBG_SOURCES ${NOXTLS_NRF54_PORT_DRBG_SOURCES})
endif()
if(NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL)
    # EFR32xG2x Secure Engine TRNG as the NOXTLS_ENTROPY_SOURCE_AUTO entropy source.
    include(${NOXTLS_LIB_ROOT}/vendor/silabs/efr32xg2x/noxtls_efr32_sources.cmake)
    list(APPEND NOXTLS_DRBG_SOURCES ${NOXTLS_EFR32_PORT_DRBG_SOURCES})
endif()
if(NOXTLS_CFG_FEATURE_ATECC608_ENTROPY)
    # ATECC608B/C RNG as the NOXTLS_ENTROPY_SOURCE_AUTO hardware entropy source.
    include(${NOXTLS_LIB_ROOT}/vendor/microchip/atecc608/noxtls_atecc608_sources.cmake)
    list(APPEND NOXTLS_DRBG_SOURCES ${NOXTLS_ATECC608_PORT_DRBG_SOURCES})
endif()
if(NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL)
    # STM32WB5x RNG (HSEM-locked, with seed / clock error health checks) as the AUTO entropy source.
    include(${NOXTLS_LIB_ROOT}/vendor/st/stm32wb/noxtls_stm32wb_sources.cmake)
    list(APPEND NOXTLS_DRBG_SOURCES ${NOXTLS_STM32WB_PORT_DRBG_SOURCES})
endif()
add_library(noxtls_drbg STATIC
    ${NOXTLS_DRBG_SOURCES}
    noxtls_drbg_api_refs.c
)
nox_noxtls_enable_sections("noxtls_drbg")

if(MSVC)
    # Disable Spectre mitigation warning C5045 for embedded targets.
    target_compile_options(noxtls_drbg PRIVATE /wd5045)
endif()

if(NOXTLS_CFG_FEATURE_ATECC608_ENTROPY)
    target_include_directories(noxtls_drbg PRIVATE ${NOXTLS_LIB_ROOT}/vendor/microchip/atecc608)
endif()
target_include_directories(noxtls_drbg PUBLIC
    ${NOXTLS_LIB_ROOT}
    ${NOXTLS_LIB_ROOT}/drbg
    ${NOXTLS_LIB_ROOT}/encryption
    ${NOXTLS_LIB_ROOT}/encryption/aes
)

target_link_libraries(noxtls_drbg PUBLIC
    noxtls_encryption
    noxtls_hash
)
if(NOXTLS_CFG_FEATURE_HMAC_DRBG)
    target_link_libraries(noxtls_drbg PUBLIC noxtls_mac)
endif()
if(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL)
    target_link_libraries(noxtls_drbg PUBLIC noxtls_nrf54)
endif()
if(NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL)
    target_link_libraries(noxtls_drbg PUBLIC noxtls_efr32)
endif()
if(NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL)
    target_link_libraries(noxtls_drbg PUBLIC noxtls_stm32wb)
endif()
# Windows Crypto API (CryptGenRandom etc.) used by drbg for entropy
if(WIN32)
    target_link_libraries(noxtls_drbg PUBLIC advapi32)
endif()



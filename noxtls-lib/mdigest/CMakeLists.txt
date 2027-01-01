# Message Digest library
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/nox_noxtls_sections.cmake")
set(NOXTLS_HASH_SOURCES
    noxtls_hash.c
    noxtls_sha.c
)

if(NOXTLS_CFG_FEATURE_MD4)
    list(APPEND NOXTLS_HASH_SOURCES md4/noxtls_md4.c)
endif()
if(NOXTLS_CFG_FEATURE_MD5)
    list(APPEND NOXTLS_HASH_SOURCES md5/noxtls_md5.c)
endif()
if(NOXTLS_CFG_FEATURE_SHA1)
    list(APPEND NOXTLS_HASH_SOURCES sha1/noxtls_sha1.c)
endif()
if(NOXTLS_CFG_FEATURE_SHA224 OR NOXTLS_CFG_FEATURE_SHA256)
    list(APPEND NOXTLS_HASH_SOURCES
        sha256/noxtls_sha256.c
        sha256/noxtls_sha256_cortexm7.c
    )
    if(ESP_PLATFORM)
        set(_noxtls_esp32_sha256_accel "${NOXTLS_ESP_IDF_DIR}/target/esp32/noxtls_esp32_sha256_accel.c")
        if(EXISTS "${_noxtls_esp32_sha256_accel}")
            list(APPEND NOXTLS_HASH_SOURCES "${_noxtls_esp32_sha256_accel}")
        else()
            list(APPEND NOXTLS_HASH_SOURCES sha256/noxtls_sha256_accel_port.c)
        endif()
    elseif(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL)
        # nRF54L CRACEN: SHA-224/256 and SHA-384/512 block ports (added once below).
    elseif(NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL)
        # EFR32xG2x Secure Engine: SHA-224/256 and SHA-384/512 block ports (added once below).
    elseif(NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL)
        # ESP32-S31 SHA engine: SHA-256 and SHA-512 block ports (added once below).
    elseif(NOXTLS_CFG_FEATURE_CC31X_DMA_ACCEL)
        # Nordic CryptoCell-310/312 bulk DMA: SHA-224/256 block port (added once below).
    else()
        if(NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL)
            list(APPEND NOXTLS_HASH_SOURCES sha256/noxtls_sha256_accel_noxv_port.c)
        else()
            list(APPEND NOXTLS_HASH_SOURCES sha256/noxtls_sha256_accel_port.c)
        endif()
        if(NOXTLS_CFG_FEATURE_STM32_HW_ACCEL)
            list(APPEND NOXTLS_HASH_SOURCES
                ${NOXTLS_LIB_ROOT}/vendor/st/common/noxtls_stm32_hash_dispatch.c
                ${NOXTLS_LIB_ROOT}/vendor/st/common/noxtls_stm32_hash_core.c
            )
        endif()
    endif()
endif()
if(NOXTLS_CFG_FEATURE_SHA384 OR NOXTLS_CFG_FEATURE_SHA512)
    list(APPEND NOXTLS_HASH_SOURCES sha512/noxtls_sha512.c)
    if((NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL OR NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL) AND
       NOT NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL)
        list(APPEND NOXTLS_HASH_SOURCES sha512/noxtls_sha512_accel_cc13xx_port.c)
    endif()
endif()
if(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL AND NOT ESP_PLATFORM AND
   (NOXTLS_CFG_FEATURE_SHA224 OR NOXTLS_CFG_FEATURE_SHA256 OR NOXTLS_CFG_FEATURE_SHA384 OR
    NOXTLS_CFG_FEATURE_SHA512 OR NOXTLS_CFG_FEATURE_SHA3))
    include(${NOXTLS_LIB_ROOT}/vendor/nordic/nrf54x/noxtls_nrf54_sources.cmake)
    list(APPEND NOXTLS_HASH_SOURCES ${NOXTLS_NRF54_PORT_HASH_SOURCES})
    set(_noxtls_hash_nrf54 ON)
endif()
if(NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL AND NOT ESP_PLATFORM AND
   (NOXTLS_CFG_FEATURE_SHA224 OR NOXTLS_CFG_FEATURE_SHA256 OR NOXTLS_CFG_FEATURE_SHA384 OR NOXTLS_CFG_FEATURE_SHA512))
    include(${NOXTLS_LIB_ROOT}/vendor/silabs/efr32xg2x/noxtls_efr32_sources.cmake)
    list(APPEND NOXTLS_HASH_SOURCES ${NOXTLS_EFR32_PORT_HASH_SOURCES})
    set(_noxtls_hash_efr32 ON)
endif()
if(NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL AND NOT ESP_PLATFORM AND
   (NOXTLS_CFG_FEATURE_SHA224 OR NOXTLS_CFG_FEATURE_SHA256 OR NOXTLS_CFG_FEATURE_SHA384 OR NOXTLS_CFG_FEATURE_SHA512))
    include(${NOXTLS_LIB_ROOT}/vendor/espressif/esp32s31/noxtls_esp32s31_sources.cmake)
    list(APPEND NOXTLS_HASH_SOURCES ${NOXTLS_ESP32S31_PORT_HASH_SOURCES})
    set(_noxtls_hash_esp32s31 ON)
endif()
if(NOXTLS_CFG_FEATURE_CC31X_DMA_ACCEL AND NOT ESP_PLATFORM AND
   (NOXTLS_CFG_FEATURE_SHA224 OR NOXTLS_CFG_FEATURE_SHA256))
    include(${NOXTLS_LIB_ROOT}/vendor/nordic/cc31x/noxtls_cc31x_sources.cmake)
    list(APPEND NOXTLS_HASH_SOURCES ${NOXTLS_CC31X_PORT_HASH_SOURCES})
    set(_noxtls_hash_cc31x ON)
endif()
if(NOXTLS_CFG_FEATURE_SHA3)
    list(APPEND NOXTLS_HASH_SOURCES sha3/noxtls_sha3.c)
endif()
if(NOXTLS_CFG_FEATURE_RIPEMD160)
    list(APPEND NOXTLS_HASH_SOURCES ripemd160/noxtls_ripemd160.c)
endif()
if(NOXTLS_CFG_FEATURE_BLAKE2)
    list(APPEND NOXTLS_HASH_SOURCES blake2/noxtls_blake2.c)
endif()

if(NOXTLS_CFG_FEATURE_SP800_185)
    list(APPEND NOXTLS_HASH_SOURCES sha3/noxtls_sp800_185.c)
endif()
if(NOXTLS_CFG_FEATURE_SM3)
    list(APPEND NOXTLS_HASH_SOURCES sm3/noxtls_sm3.c)
endif()
if(NOXTLS_CFG_FEATURE_BLAKE3)
    list(APPEND NOXTLS_HASH_SOURCES blake3/noxtls_blake3.c)
endif()

list(APPEND NOXTLS_HASH_SOURCES noxtls_hash_api_refs.c)
add_library(noxtls_hash STATIC ${NOXTLS_HASH_SOURCES})
nox_noxtls_enable_sections("noxtls_hash")

# Use CURRENT_SOURCE_DIR so this works when mdigest is built as a subdirectory (e.g. from ut/)
target_include_directories(noxtls_hash BEFORE PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/md4
    ${CMAKE_CURRENT_SOURCE_DIR}/md5
    ${CMAKE_CURRENT_SOURCE_DIR}/sha1
    ${CMAKE_CURRENT_SOURCE_DIR}/sha256
    ${CMAKE_CURRENT_SOURCE_DIR}/sha512
    ${CMAKE_CURRENT_SOURCE_DIR}/sha3
    ${CMAKE_CURRENT_SOURCE_DIR}/ripemd160
    ${CMAKE_CURRENT_SOURCE_DIR}/blake2
    ${CMAKE_CURRENT_SOURCE_DIR}/blake3
    ${CMAKE_CURRENT_SOURCE_DIR}/sm3
)

target_link_libraries(noxtls_hash
    noxtls_common
)
if(_noxtls_hash_nrf54)
    target_link_libraries(noxtls_hash noxtls_nrf54)
endif()
if(_noxtls_hash_efr32)
    target_link_libraries(noxtls_hash noxtls_efr32)
endif()
if(_noxtls_hash_esp32s31)
    target_include_directories(noxtls_hash PRIVATE ${NOXTLS_ESP32S31_DRIVER_INCLUDES})
endif()
if(_noxtls_hash_cc31x)
    target_link_libraries(noxtls_hash noxtls_cc31x)
endif()

if(MSVC)
    # Suppress Spectre mitigation notice for mdigest on MSVC.
    target_compile_options(noxtls_hash PRIVATE /wd5045)
endif()

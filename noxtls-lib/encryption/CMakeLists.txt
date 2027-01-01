# Encryption library (when NOXTLS_OMIT_UT_SOURCES=ON, exclude unit-test sources for embedded build)
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/nox_noxtls_sections.cmake")
set(ENC_SOURCES
)
# The root CMakeLists expands the CC13xx umbrella; repeat it for consumers
# that add noxtls-lib directly.
if(NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL)
    set(NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL ON)
endif()
if(NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL AND
   (ESP_PLATFORM OR NOXTLS_CFG_FEATURE_STM32_HW_ACCEL OR
    NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL OR NOXTLS_CFG_FEATURE_NRF52_HW_ACCEL))
    message(FATAL_ERROR "CC13xx requires exclusive platform AES accelerator selection")
endif()
if(NOXTLS_CFG_FEATURE_AES)
  list(APPEND ENC_SOURCES aes/noxtls_aes.c)
  if(NOT NOXTLS_OMIT_UT_SOURCES)
    list(APPEND ENC_SOURCES aes/noxtls_aes_debug.c)
  endif()
  if(ESP_PLATFORM)
    set(_noxtls_esp32_aes_accel "${NOXTLS_ESP_IDF_DIR}/target/esp32/noxtls_esp32_aes_accel.c")
    if(EXISTS "${_noxtls_esp32_aes_accel}")
      list(APPEND ENC_SOURCES "${_noxtls_esp32_aes_accel}")
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
    else()
      list(APPEND ENC_SOURCES aes/noxtls_aes_accel_esp.c)
      set(NOXTLS_PORT_AES_ACCEL_ENABLED OFF)
    endif()
  else()
    if(NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL)
      list(APPEND ENC_SOURCES aes/noxtls_aes_accel_cc13xx_port.c)
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
    elseif(NOXTLS_CFG_FEATURE_STM32_HW_ACCEL)
      list(APPEND ENC_SOURCES
          aes/noxtls_aes_accel_stm32_port.c
          ${NOXTLS_LIB_ROOT}/vendor/st/common/noxtls_stm32_aes_core.c
          ${NOXTLS_LIB_ROOT}/vendor/st/common/noxtls_stm32_gcm_core.c
          ${NOXTLS_LIB_ROOT}/vendor/st/common/noxtls_stm32_u5_aes_core.c
          ${NOXTLS_LIB_ROOT}/vendor/st/common/noxtls_stm32_accel_dispatch.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32f2/noxtls_stm32f2_accel.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32f4/noxtls_stm32f4_accel.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32f7/noxtls_stm32f7_accel.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32h7/noxtls_stm32h7_accel.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32l4/noxtls_stm32l4_accel.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32u3/noxtls_stm32u3_accel.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32u5/noxtls_stm32u5_accel.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32wb/noxtls_stm32wb_accel.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32wb/noxtls_stm32wb_bus.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32wb/noxtls_stm32wb_hsem.c
          ${NOXTLS_LIB_ROOT}/vendor/st/stm32wb/noxtls_stm32wb_aes.c
      )
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
    elseif(NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL)
      list(APPEND ENC_SOURCES aes/noxtls_aes_accel_noxv_port.c)
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
    elseif(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL)
      # nRF54L CRACEN: block, ECB / CBC / CTR, GCM and CCM ports.
      include(${NOXTLS_LIB_ROOT}/vendor/nordic/nrf54x/noxtls_nrf54_sources.cmake)
      list(APPEND ENC_SOURCES ${NOXTLS_NRF54_PORT_AES_SOURCES})
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
    elseif(NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL)
      # EFR32xG2x RADIOAES: block, ECB / CBC / CTR and CCM ports (GCM stays in software).
      include(${NOXTLS_LIB_ROOT}/vendor/silabs/efr32xg2x/noxtls_efr32_sources.cmake)
      list(APPEND ENC_SOURCES ${NOXTLS_EFR32_PORT_AES_SOURCES})
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
    elseif(NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL)
      # STM32WB5x AES1: block, ECB / CBC / CTR, GCM / GMAC and CCM ports (drivers in noxtls_stm32wb).
      include(${NOXTLS_LIB_ROOT}/vendor/st/stm32wb/noxtls_stm32wb_sources.cmake)
      list(APPEND ENC_SOURCES ${NOXTLS_STM32WB_PORT_AES_SOURCES})
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
    elseif(NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL)
      # ESP32-S31 AES engine: block, ECB / CBC / CTR ports (GCM and CCM stay in software).
      include(${NOXTLS_LIB_ROOT}/vendor/espressif/esp32s31/noxtls_esp32s31_sources.cmake)
      list(APPEND ENC_SOURCES ${NOXTLS_ESP32S31_PORT_AES_SOURCES})
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
      set(_noxtls_enc_esp32s31 ON)
    elseif(NOXTLS_CFG_FEATURE_CC31X_DMA_ACCEL)
      # Nordic CryptoCell-310/312 bulk DMA: ECB / CBC / CTR / CMAC / CCM / GCM-CTR ports.
      # Keep NOXTLS_PORT_AES_ACCEL_ENABLED OFF so single-block SW AES (ECB 16B, CTR-DRBG)
      # avoids per-block port dispatch overhead while bulk modes use NOXTLS_PORT_AES_MODE_ACCEL.
      include(${NOXTLS_LIB_ROOT}/vendor/nordic/cc31x/noxtls_cc31x_sources.cmake)
      list(APPEND ENC_SOURCES ${NOXTLS_CC31X_PORT_AES_SOURCES})
      set(NOXTLS_PORT_AES_ACCEL_ENABLED OFF)
    elseif(NOXTLS_CFG_FEATURE_NRF52_HW_ACCEL)
      list(APPEND ENC_SOURCES aes/noxtls_aes_accel_nrf52_port.c)
      set(NOXTLS_PORT_AES_ACCEL_ENABLED ON)
    else()
      list(APPEND ENC_SOURCES aes/noxtls_aes_accel_esp.c)
      set(NOXTLS_PORT_AES_ACCEL_ENABLED OFF)
    endif()
  endif()
  set(NOXTLS_AES_ACCEL_NI_SOURCE_ENABLED OFF)
  set(NOXTLS_AES_ACCEL_APPLE_SOURCE_ENABLED OFF)
  if(NOXTLS_CFG_FEATURE_AES_ACCEL_NI)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|X86_64|amd64|AMD64)$")
      list(APPEND ENC_SOURCES aes/noxtls_aes_accel_ni.c)
      set(NOXTLS_AES_ACCEL_NI_SOURCE_ENABLED ON)
    endif()
  endif()
  if(NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64|ARM64|AARCH64)$")
      list(APPEND ENC_SOURCES aes/noxtls_aes_accel_apple.c)
      set(NOXTLS_AES_ACCEL_APPLE_SOURCE_ENABLED ON)
    endif()
  endif()
  if(NOXTLS_CFG_FEATURE_AES_ECB)
    list(APPEND ENC_SOURCES aes/noxtls_aes_ecb.c)
    # RFC 3394 key wrap is built on single-block AES-ECB.
    list(APPEND ENC_SOURCES aes/noxtls_aes_keywrap.c)
  endif()
  if(NOXTLS_CFG_FEATURE_AES_CBC)
    list(APPEND ENC_SOURCES aes/noxtls_aes_cbc.c)
  endif()
  if(NOXTLS_CFG_FEATURE_AES_CTR)
    list(APPEND ENC_SOURCES aes/noxtls_aes_ctr.c)
  endif()
  if(NOXTLS_CFG_FEATURE_AES_CFB)
    list(APPEND ENC_SOURCES aes/noxtls_aes_cfb.c)
  endif()
  if(NOXTLS_CFG_FEATURE_AES_OFB)
    list(APPEND ENC_SOURCES aes/noxtls_aes_ofb.c)
  endif()
  if(NOXTLS_CFG_FEATURE_AES_XTS)
    list(APPEND ENC_SOURCES aes/noxtls_aes_xts.c)
  endif()
  if(NOXTLS_CFG_FEATURE_AES_GCM)
    list(APPEND ENC_SOURCES aes/noxtls_aes_gcm.c)
  endif()
  if(NOXTLS_CFG_FEATURE_AES_CCM)
    list(APPEND ENC_SOURCES aes/noxtls_aes_ccm.c)
  endif()
  if(NOXTLS_CFG_FEATURE_AES_CMAC)
    list(APPEND ENC_SOURCES aes/noxtls_aes_cmac.c)
  endif()
endif()
if(NOXTLS_CFG_FEATURE_CAMELLIA)
  list(APPEND ENC_SOURCES
      camellia/noxtls_camellia.c
      camellia/noxtls_camellia_ecb.c
      camellia/noxtls_camellia_cbc.c
      camellia/noxtls_camellia_ctr.c
      camellia/noxtls_camellia_cfb.c
      camellia/noxtls_camellia_ofb.c
  )
endif()
if(NOXTLS_CFG_FEATURE_ARIA)
  list(APPEND ENC_SOURCES
      aria/noxtls_aria.c
      aria/noxtls_aria_ecb.c
      aria/noxtls_aria_cbc.c
      aria/noxtls_aria_ctr.c
      aria/noxtls_aria_cfb.c
      aria/noxtls_aria_ofb.c
  )
endif()
if(NOXTLS_CFG_FEATURE_CHACHA20_POLY1305)
  list(APPEND ENC_SOURCES
      chacha20/noxtls_chacha20.c
      chacha20/noxtls_chacha20_poly1305.c
  )
endif()
if(NOXTLS_CFG_FEATURE_DES)
  list(APPEND ENC_SOURCES
      des/noxtls_des.c
      des/noxtls_des_cbc.c
  )
endif()
if(NOXTLS_CFG_FEATURE_RC4)
  list(APPEND ENC_SOURCES rc4/noxtls_rc4.c)
endif()

if(NOXTLS_CFG_FEATURE_ASCON)
  list(APPEND ENC_SOURCES ascon/noxtls_ascon.c)
endif()

if(NOT ENC_SOURCES)
  message(FATAL_ERROR "At least one NOXTLS_FEATURE_* cipher must be enabled.")
endif()
# AEAD layer and SM4. Every unit is guarded by its NOXTLS_FEATURE_* macros, so
# the list does not depend on the selection above.
list(APPEND ENC_SOURCES
    aead/noxtls_aead_common.c
    aead/noxtls_block128.c
    aead/noxtls_ghash.c
    aead/noxtls_gcm.c
    aead/noxtls_ccm.c
    aead/noxtls_aes_eax.c
    aead/noxtls_aes_siv.c
    aead/noxtls_aes_gcm_siv.c
    aead/noxtls_aes_ocb.c
    aead/noxtls_aead.c
    chacha20/noxtls_chacha20_poly1305_stream.c
    sm4/noxtls_sm4.c
)

# _ut sources moved to ut/encryption; not built into library
list(APPEND ENC_SOURCES noxtls_encryption_api_refs.c)
add_library(noxtls_encryption STATIC
    ${ENC_SOURCES}
)
nox_noxtls_enable_sections("noxtls_encryption")

if(NOXTLS_PORT_AES_ACCEL_ENABLED)
  target_compile_definitions(noxtls_encryption PRIVATE NOXTLS_PORT_AES_ACCEL=1)
else()
  target_compile_definitions(noxtls_encryption PRIVATE NOXTLS_PORT_AES_ACCEL=0)
endif()

if(NOXTLS_AES_ACCEL_NI_SOURCE_ENABLED)
  if(NOT MSVC)
    target_compile_options(noxtls_encryption PRIVATE -maes -msse2)
  endif()
endif()

if(NOXTLS_AES_ACCEL_APPLE_SOURCE_ENABLED)
  if(NOT MSVC)
    # Enable ARMv8 Crypto Extensions on Apple Silicon and AArch64 (Cortex-A53/A55/A72+)
    # unless the caller already passed an explicit -march= or -mcpu= flag.
    if(NOT CMAKE_C_FLAGS MATCHES "-march=" AND NOT CMAKE_C_FLAGS MATCHES "-mcpu=")
      target_compile_options(noxtls_encryption PRIVATE -march=armv8-a+crypto)
    endif()
  endif()
endif()

if(MSVC)
    # Disable Spectre mitigation warning C5045 for embedded targets.
    target_compile_options(noxtls_encryption PRIVATE /wd5045)
endif()

target_include_directories(noxtls_encryption BEFORE PUBLIC
    ${NOXTLS_LIB_ROOT}
    ${NOXTLS_LIB_ROOT}/common
    ${NOXTLS_LIB_ROOT}/encryption
    ${NOXTLS_LIB_ROOT}/encryption/aes
    ${NOXTLS_LIB_ROOT}/encryption/camellia
    ${NOXTLS_LIB_ROOT}/encryption/aria
    ${NOXTLS_LIB_ROOT}/encryption/chacha20
    ${NOXTLS_LIB_ROOT}/encryption/des
    ${NOXTLS_LIB_ROOT}/encryption/rc4
    ${NOXTLS_LIB_ROOT}/encryption/aead
    ${NOXTLS_LIB_ROOT}/encryption/sm4
    ${NOXTLS_LIB_ROOT}/encryption/ascon
)

target_link_libraries(noxtls_encryption
    noxtls_common
)
if(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL AND NOT ESP_PLATFORM)
  target_link_libraries(noxtls_encryption noxtls_nrf54)
endif()
if(NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL AND NOT ESP_PLATFORM)
  target_link_libraries(noxtls_encryption noxtls_efr32)
endif()
if(NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL AND NOT ESP_PLATFORM)
  target_link_libraries(noxtls_encryption noxtls_stm32wb)
endif()
if(NOXTLS_CFG_FEATURE_CC31X_DMA_ACCEL AND NOT ESP_PLATFORM)
  target_link_libraries(noxtls_encryption noxtls_cc31x)
endif()
if(_noxtls_enc_esp32s31)
  target_include_directories(noxtls_encryption PRIVATE ${NOXTLS_ESP32S31_DRIVER_INCLUDES})
endif()

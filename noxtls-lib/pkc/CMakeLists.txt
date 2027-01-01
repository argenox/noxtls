# Public Key Cryptography library
# This library contains implementations of public key cryptography algorithms
# including RSA, ECC (Elliptic Curve Cryptography), ECDSA, ECDH, etc.
#
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/nox_noxtls_sections.cmake")
option(USE_REF_ECC_POINT_MUL "Use reference ECC point multiply for tests" OFF)
option(NOXTLS_ECDSA_VERIFY_DEBUG "Enable ECDSA verify debug prints (hex dumps of h, r, s, u1, u2, v)" OFF)
option(NOXTLS_ECDSA_SIGN_SELF_VERIFY "Re-verify signatures inside noxtls_ecdsa_sign (safety check)" OFF)
option(NOXTLS_ECDSA_SIGN_SKIP_SELF_VERIFY_P256 "Skip sign-time self-verify for 32-byte curves (P-256 class) to improve performance" ON)
# Force Montgomery ladder only (disable windowed scalar mult). Use to isolate windowed-path bugs.
option(NOXTLS_ECC_LADDER_ONLY "Use Montgomery ladder only for ECC point multiply (set NOXTLS_ECC_POINT_MUL_WINDOW_SIZE=0)" OFF)
option(NOXTLS_ED25519_READONLY_SMALL_BASE "Use the compact Ed25519 small base tables in flash (4.4 KiB, ~3x slower sign/keygen) instead of the default read-only comb tables (9.4 KiB)" OFF)
option(NOXTLS_ECC_P256_FLASH_PRECOMPUTE "Store the compact P-256 generator precompute table in flash/ROM" ON)
option(NOXTLS_ECC_SHARED_SCRATCH "Use externally serialized shared ECC/P-256 inversion scratch" OFF)
option(NOXTLS_ECC_P256_LOW_RAM_VERIFY "Use flash G precompute plus a compact runtime Q table for P-256 verification" ON)
option(NOXTLS_NRF52840_CC310_ECC "Use the direct nRF52840 CryptoCell 310 PKA for P-256" OFF)
option(NOXTLS_NRF53_CC312_P256_ACCEL "Use the nRF5340 CryptoCell 312 P-256 accelerator" OFF)
option(NOXTLS_NRF54_CRACEN_P256_ACCEL "Use the nRF54 CRACEN P-256 accelerator" OFF)
option(NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS "Compile ECC timing and accelerator performance diagnostics" OFF)
# PTS peripheral images run LE Secure Connections while a radio link is live.
# Keep this opt-in so product and host builds retain their selected optimization
# policy; the PTS fixture enables it before adding this subdirectory.
option(NOXTLS_PTS_PERIPHERAL_ECC_OPTIMIZED "Compile the PTS peripheral PKC target at -O2" OFF)

set(PKC_SOURCES
)
# The root CMakeLists expands the CC13xx umbrella; repeat it for consumers
# that add noxtls-lib directly.
if(NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL)
    set(NOXTLS_CFG_FEATURE_CC13XX_P256_ACCEL ON)
endif()
if(NOXTLS_CFG_FEATURE_CC13XX_P256_ACCEL AND
   (ESP_PLATFORM OR NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL OR NOXTLS_NRF52840_CC310_ECC OR
    NOXTLS_NRF53_CC312_P256_ACCEL OR NOXTLS_NRF54_CRACEN_P256_ACCEL))
    message(FATAL_ERROR "CC13xx requires exclusive platform P-256 accelerator selection")
endif()

if((NOXTLS_NRF52840_CC310_ECC AND NOXTLS_NRF53_CC312_P256_ACCEL) OR
   (NOXTLS_NRF52840_CC310_ECC AND NOXTLS_NRF54_CRACEN_P256_ACCEL) OR
   (NOXTLS_NRF53_CC312_P256_ACCEL AND NOXTLS_NRF54_CRACEN_P256_ACCEL))
    message(FATAL_ERROR
        "Select only one Nordic P-256 backend: nRF52 CC310, nRF53 CC312, or nRF54 CRACEN.")
endif()

# nRF54L CRACEN BA414EP: P-256 point multiply, ECDSA P-256 verify and Ed25519
# verify ports (noxtls_nrf54_port_pkc.c replaces the default ECC / ECDSA stubs).
set(_noxtls_pkc_nrf54 OFF)
set(_noxtls_pkc_nrf54_link OFF)
if(NOT ESP_PLATFORM AND (NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL OR NOXTLS_NRF54_CRACEN_P256_ACCEL))
    include(${NOXTLS_LIB_ROOT}/vendor/nordic/nrf54x/noxtls_nrf54_sources.cmake)
    if(NOXTLS_CFG_FEATURE_ECC)
        set(_noxtls_pkc_nrf54 ON)
        set(_noxtls_pkc_nrf54_link ON)
        list(APPEND PKC_SOURCES ${NOXTLS_NRF54_PORT_ECC_SOURCES})
    endif()
    if(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL AND NOXTLS_CFG_FEATURE_ED25519)
        set(_noxtls_pkc_nrf54_link ON)
        list(APPEND PKC_SOURCES ${NOXTLS_NRF54_PORT_ED25519_SOURCES})
    endif()
    if(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL AND NOXTLS_CFG_FEATURE_X25519)
        set(_noxtls_pkc_nrf54_link ON)
        list(APPEND PKC_SOURCES ${NOXTLS_NRF54_PORT_X25519_SOURCES})
    endif()
    if(NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL AND NOXTLS_CFG_FEATURE_BIGNUM)
        set(_noxtls_pkc_nrf54_link ON)
        list(APPEND PKC_SOURCES ${NOXTLS_NRF54_PORT_BN_SOURCES})
    endif()
endif()

# EFR32xG2x Secure Engine: P-256 / P-384 point multiply, ECDSA sign / verify and ECDH ports.
set(_noxtls_pkc_efr32 OFF)
if(NOT ESP_PLATFORM AND NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL AND NOXTLS_CFG_FEATURE_ECC)
    include(${NOXTLS_LIB_ROOT}/vendor/silabs/efr32xg2x/noxtls_efr32_sources.cmake)
    set(_noxtls_pkc_efr32 ON)
    list(APPEND PKC_SOURCES ${NOXTLS_EFR32_PORT_ECC_SOURCES})
endif()
# STM32WB5x PKA: P-256 point multiply (ECDH, key generation), ECDSA P-256 sign / verify and the
# modular exponentiation platform hook (noxtls_stm32wb_port_ecc.c replaces the default ECC /
# ECDSA stubs).
set(_noxtls_pkc_stm32wb OFF)
if(NOT ESP_PLATFORM AND NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL)
    include(${NOXTLS_LIB_ROOT}/vendor/st/stm32wb/noxtls_stm32wb_sources.cmake)
    set(_noxtls_pkc_stm32wb ON)
    if(NOXTLS_CFG_FEATURE_BIGNUM)
        list(APPEND PKC_SOURCES ${NOXTLS_STM32WB_PORT_BN_SOURCES})
    endif()
endif()
# ESP32-S31 ECC / ECDSA engines: P-192/256/384 point multiply, ECDSA sign + verify ports.
set(_noxtls_pkc_esp32s31 OFF)
if(NOT ESP_PLATFORM AND NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL AND NOXTLS_CFG_FEATURE_ECC)
    include(${NOXTLS_LIB_ROOT}/vendor/espressif/esp32s31/noxtls_esp32s31_sources.cmake)
    set(_noxtls_pkc_esp32s31 ON)
    list(APPEND PKC_SOURCES ${NOXTLS_ESP32S31_PORT_ECC_SOURCES})
endif()

# Multiprecision backend shared by classic PKC primitives.
# NOXTLS_CFG_ED25519_FIELD_MATH preserves legacy Ed25519-over-bignum builds.
if(NOXTLS_CFG_FEATURE_BIGNUM OR NOXTLS_CFG_ED25519_FIELD_MATH)
    list(APPEND PKC_SOURCES rsa/noxtls_bignum.c rsa/noxtls_bn_platform.c)
endif()
if(NOT NOXTLS_CFG_FEATURE_BIGNUM AND
   (NOXTLS_CFG_FEATURE_RSA OR
    NOXTLS_CFG_FEATURE_DSA OR
    NOXTLS_CFG_FEATURE_ECC OR
    NOXTLS_CFG_FEATURE_ECDSA OR
    NOXTLS_CFG_FEATURE_DH OR
    NOXTLS_CFG_FEATURE_X448 OR
    NOXTLS_CFG_FEATURE_ED448 OR
    NOXTLS_CFG_FEATURE_FALCON))
    message(FATAL_ERROR
        "NOXTLS_CFG_FEATURE_BIGNUM must be ON for RSA/DSA/ECC/ECDSA/DH/X448/ED448/FALCON.")
endif()
if(NOXTLS_CFG_FEATURE_RSA)
    list(APPEND PKC_SOURCES rsa/noxtls_rsa.c)
endif()
if(NOXTLS_CFG_FEATURE_KEYGEN_PCT)
    list(APPEND PKC_SOURCES ../selftest/noxtls_pct.c)
endif()
if(ESP_PLATFORM AND NOXTLS_CFG_FEATURE_PKC)
    set(_noxtls_esp32_bignum "${NOXTLS_ESP_IDF_DIR}/target/esp32/noxtls_esp32_bignum_mpi.c")
    if(EXISTS "${_noxtls_esp32_bignum}")
        list(APPEND PKC_SOURCES "${_noxtls_esp32_bignum}")
    endif()
endif()
if(NOXTLS_CFG_FEATURE_ECC)
    list(APPEND PKC_SOURCES ecc/noxtls_ecc.c)
    if(NOXTLS_CFG_FEATURE_CC13XX_P256_ACCEL)
        list(APPEND PKC_SOURCES ecc/noxtls_ecc_accel_cc13xx_port.c)
    elseif(ESP_PLATFORM)
        set(_noxtls_esp32_ecc "${NOXTLS_ESP_IDF_DIR}/target/esp32/noxtls_esp32_ecc_accel.c")
        if(EXISTS "${_noxtls_esp32_ecc}")
            list(APPEND PKC_SOURCES "${_noxtls_esp32_ecc}")
        else()
            list(APPEND PKC_SOURCES ecc/noxtls_ecc_accel_port.c)
        endif()
    elseif(NOXTLS_NRF52840_CC310_ECC OR NOXTLS_NRF53_CC312_P256_ACCEL)
        list(APPEND PKC_SOURCES ecc/noxtls_ecc_accel_nordic_cc31x.c)
    elseif(_noxtls_pkc_nrf54)
        # nRF54L CRACEN BA414EP port (added once below).
    elseif(_noxtls_pkc_efr32)
        # EFR32xG2x Secure Engine port (added once above).
    elseif(_noxtls_pkc_stm32wb)
        list(APPEND PKC_SOURCES ${NOXTLS_STM32WB_PORT_ECC_SOURCES})
    elseif(_noxtls_pkc_esp32s31)
        # ESP32-S31 ECC engine port (added once above).
    else()
        if(NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL AND NOXTLS_CFG_FEATURE_NOXV_P256_ACCEL)
            list(APPEND PKC_SOURCES ecc/noxtls_ecc_accel_noxv_port.c)
        else()
            list(APPEND PKC_SOURCES ecc/noxtls_ecc_accel_port.c)
        endif()
    endif()
endif()
if(NOXTLS_CFG_FEATURE_ECDSA)
    list(APPEND PKC_SOURCES ecdsa/noxtls_ecdsa.c)
    if(ESP_PLATFORM)
        set(_noxtls_esp32_ecdsa "${NOXTLS_ESP_IDF_DIR}/target/esp32/noxtls_esp32_ecdsa_accel.c")
        if(EXISTS "${_noxtls_esp32_ecdsa}")
            list(APPEND PKC_SOURCES "${_noxtls_esp32_ecdsa}")
        else()
            list(APPEND PKC_SOURCES ecdsa/noxtls_ecdsa_accel_port.c)
        endif()
    elseif(NOT _noxtls_pkc_nrf54 AND NOT _noxtls_pkc_efr32 AND NOT _noxtls_pkc_stm32wb AND NOT _noxtls_pkc_esp32s31)
        list(APPEND PKC_SOURCES ecdsa/noxtls_ecdsa_accel_port.c)
    endif()
endif()
if(NOXTLS_CFG_FEATURE_ATECC608 AND NOXTLS_CFG_FEATURE_ECC)
    # Opaque (secure element) ECC keys: ECDSA signing and ECDH through a crypto provider.
    list(APPEND PKC_SOURCES ecc/noxtls_ecc_opaque.c)
endif()
if(NOXTLS_CFG_FEATURE_ECDH)
    list(APPEND PKC_SOURCES ecdh/noxtls_ecdh.c)
    if(NOT _noxtls_pkc_efr32)
        list(APPEND PKC_SOURCES ecdh/noxtls_ecdh_accel_port.c)
    endif()
endif()
if(NOXTLS_CFG_FEATURE_DH)
    list(APPEND PKC_SOURCES dh/noxtls_dh.c dh/noxtls_ffdhe_params.c)
endif()
if(NOXTLS_CFG_FEATURE_X25519)
    list(APPEND PKC_SOURCES x25519/noxtls_x25519.c)
endif()
if(NOXTLS_CFG_FEATURE_X448)
    list(APPEND PKC_SOURCES x448/noxtls_x448.c)
endif()
if(NOXTLS_CFG_FEATURE_ED25519)
    list(APPEND PKC_SOURCES
        ed25519/noxtls_ed25519.c
        ed25519/noxtls_ed25519_fe.c
        ed25519/noxtls_ed25519_fe_arm.c
        ed25519/noxtls_ed25519_ge.c
        ed25519/noxtls_ed25519_sc.c
    )
endif()
if(NOXTLS_CFG_FEATURE_ED25519 OR NOXTLS_CFG_FEATURE_X25519)
    # Public-domain packed mul/sqr for ARMv7E-M/ARMv8-M Mainline. Shared by
    # both Ed25519 and X25519 packed uint32_t[8] field backends. Do not use a
    # generic ARM prefix here: for example, "arm64" is an Apple AArch64 target
    # and cannot assemble Cortex-M Thumb source.
    set(_noxtls_fe25519_armv7em_asm OFF)
    if(NOT APPLE)
        if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
            if(CMAKE_C_COMPILER MATCHES "(arm-none-eabi|arm-zephyr-eabi)" OR
               CMAKE_C_COMPILER_TARGET MATCHES "^arm.*-(none|zephyr)-eabi" OR
               CMAKE_SYSTEM_PROCESSOR MATCHES
                   "^(armv7e-m|armv8-m[.]main|cortex-m4|cortex-m7|cortex-m33|cortex-m35p|cortex-m55|cortex-m85)$")
                set(_noxtls_fe25519_armv7em_asm ON)
            endif()
        elseif(DEFINED ZEPHYR_BASE AND DEFINED CONFIG_ARM AND CONFIG_ARM AND
               NOT (DEFINED CONFIG_ARM64 AND CONFIG_ARM64))
            # Zephyr evaluates module CMakeLists.txt inside find_package(Zephyr)
            # before project() sets CMAKE_SIZEOF_VOID_P and CMAKE_C_COMPILER_ID.
            # noxtls_fe25519_armv7em.c guards its inline assembly on ARMv7E-M /
            # ARMv8-M Mainline + DSP + Thumb-2 + GNU and provides a non-empty
            # fallback translation unit otherwise.
            set(_noxtls_fe25519_armv7em_asm ON)
        endif()
    endif()
    if(_noxtls_fe25519_armv7em_asm)
        list(APPEND PKC_SOURCES
            ed25519/noxtls_fe25519_armv7em.c
        )
    endif()
endif()
if(NOXTLS_CFG_FEATURE_ED448)
    list(APPEND PKC_SOURCES ed448/noxtls_ed448.c)
endif()
if(NOXTLS_CFG_FEATURE_DSA)
    list(APPEND PKC_SOURCES dsa/noxtls_dsa.c)
endif()
if(NOXTLS_CFG_FEATURE_ML_KEM)
    list(APPEND PKC_SOURCES mlkem/noxtls_mlkem.c)
endif()
if(NOXTLS_CFG_FEATURE_HQC)
    list(APPEND PKC_SOURCES hqc/noxtls_hqc.c hqc/noxtls_hqc128.c
        hqc/noxtls_hqc192.c hqc/noxtls_hqc256.c)
endif()
if(NOXTLS_CFG_FEATURE_ML_DSA)
    list(APPEND PKC_SOURCES
        mldsa/noxtls_mldsa.c
        mldsa/noxtls_mldsa_internal.c
        mldsa/noxtls_mldsa_backend.c
        mldsa/noxtls_mldsa_sampling.c
        mldsa/noxtls_mldsa_packing.c
        mldsa/noxtls_mldsa_ntt.c
        mldsa/noxtls_mldsa_polyarith.c
        mldsa/noxtls_mldsa_polyvec.c
        mldsa/noxtls_mldsa_challenge.c
        mldsa/noxtls_mldsa_hint.c
        mldsa/noxtls_mldsa_sigcodec.c
    )
endif()
if(NOXTLS_CFG_FEATURE_SLH_DSA)
    list(APPEND PKC_SOURCES slhdsa/noxtls_slhdsa.c)
endif()
if(NOXTLS_CFG_FEATURE_FALCON)
    list(APPEND PKC_SOURCES
        falcon/noxtls_falcon.c
        falcon/noxtls_falcon_internal.c
    )
endif()
if(NOXTLS_CFG_FEATURE_LMS_HSS)
    list(APPEND PKC_SOURCES lms/noxtls_lms.c)
endif()
if(NOXTLS_CFG_FEATURE_XMSS)
    list(APPEND PKC_SOURCES
        xmss/noxtls_xmss.c
        xmss/noxtls_xmss_hash.c
        xmss/noxtls_xmss_wots.c
        xmss/noxtls_xmss_bds.c
    )
endif()
# Firmware package verification uses the CNSA SHA-384 digest profile. Keep the
# boot policy present whenever SHA-384 is enabled; individual signature
# backends remain gated by their normal NOXTLS_CFG_FEATURE_* switches.
if(NOXTLS_CFG_FEATURE_SHA384)
    list(APPEND PKC_SOURCES firmware/noxtls_firmware.c)
endif()
if(NOT PKC_SOURCES)
    message(FATAL_ERROR "NOXTLS_FEATURE_PKC is enabled but no PKC primitive sources are selected.")
endif()
if(USE_REF_ECC_POINT_MUL)
endif()

list(APPEND PKC_SOURCES noxtls_pkc_api_refs.c noxtls_pkc_rng.c)
if(NOXTLS_CFG_FEATURE_HPKE)
    list(APPEND PKC_SOURCES hpke/noxtls_hpke.c)
endif()
if(NOXTLS_CFG_FEATURE_ECIES)
    list(APPEND PKC_SOURCES ecies/noxtls_ecies.c)
endif()

add_library(noxtls_pkc STATIC ${PKC_SOURCES})
nox_noxtls_enable_sections("noxtls_pkc")

if(MSVC)
    # Disable Spectre mitigation warning C5045 for embedded targets.
    target_compile_options(noxtls_pkc PRIVATE /wd5045)
endif()

if(NOXTLS_PTS_PERIPHERAL_ECC_OPTIMIZED AND NOT MSVC)
    target_compile_options(noxtls_pkc PRIVATE -O2)
endif()

# Ensure noxtls_config.h at repo root is found (NOXTLS_LIB_ROOT is noxtls-lib/)
get_filename_component(_project_root "${NOXTLS_LIB_ROOT}/.." ABSOLUTE)
target_include_directories(noxtls_pkc PUBLIC
    ${_project_root}
    ${NOXTLS_LIB_ROOT}
    ${NOXTLS_LIB_ROOT}/pkc
    ${NOXTLS_LIB_ROOT}/pkc/rsa
    ${NOXTLS_LIB_ROOT}/pkc/ecc
    ${NOXTLS_LIB_ROOT}/pkc/ecdsa
    ${NOXTLS_LIB_ROOT}/pkc/ecdh
    ${NOXTLS_LIB_ROOT}/pkc/dh
    ${NOXTLS_LIB_ROOT}/pkc/x25519
    ${NOXTLS_LIB_ROOT}/pkc/x448
    ${NOXTLS_LIB_ROOT}/pkc/ed25519
    ${NOXTLS_LIB_ROOT}/pkc/ed448
    ${NOXTLS_LIB_ROOT}/pkc/dsa
    ${NOXTLS_LIB_ROOT}/pkc/mlkem
    ${NOXTLS_LIB_ROOT}/pkc/hqc
    ${NOXTLS_LIB_ROOT}/pkc/mldsa
    ${NOXTLS_LIB_ROOT}/pkc/slhdsa
    ${NOXTLS_LIB_ROOT}/pkc/falcon
    ${NOXTLS_LIB_ROOT}/pkc/lms
    ${NOXTLS_LIB_ROOT}/pkc/xmss
    ${NOXTLS_LIB_ROOT}/pkc/firmware
    ${NOXTLS_LIB_ROOT}/mdigest
)

if(NOXTLS_NRF52840_CC310_ECC)
    target_compile_definitions(noxtls_pkc PRIVATE NOXTLS_NRF52840_CC310_ECC=1)
endif()

target_link_libraries(noxtls_pkc PRIVATE
    noxtls_hash
    noxtls_common
    noxtls_drbg
)
if(NOXTLS_CFG_FEATURE_ECIES)
    target_include_directories(noxtls_pkc PUBLIC ${NOXTLS_LIB_ROOT}/pkc/ecies)
    target_link_libraries(noxtls_pkc PUBLIC noxtls_kdf noxtls_mac noxtls_encryption)
endif()
if(NOXTLS_CFG_FEATURE_HPKE)
    target_include_directories(noxtls_pkc PUBLIC ${NOXTLS_LIB_ROOT}/pkc/hpke)
    target_link_libraries(noxtls_pkc PUBLIC noxtls_kdf noxtls_mac noxtls_encryption)
endif()
if(_noxtls_pkc_nrf54_link)
    target_link_libraries(noxtls_pkc PUBLIC noxtls_nrf54)
endif()
if(_noxtls_pkc_efr32)
    target_link_libraries(noxtls_pkc PUBLIC noxtls_efr32)
endif()
if(_noxtls_pkc_stm32wb)
    target_link_libraries(noxtls_pkc PUBLIC noxtls_stm32wb)
endif()
if(NOXTLS_CFG_FEATURE_CC31X_DMA_ACCEL AND NOT ESP_PLATFORM)
    target_link_libraries(noxtls_pkc PUBLIC noxtls_cc31x)
endif()
if(_noxtls_pkc_esp32s31)
    target_include_directories(noxtls_pkc PRIVATE ${NOXTLS_ESP32S31_DRIVER_INCLUDES})
endif()
if(NOT WIN32)
    target_link_libraries(noxtls_pkc PRIVATE m)
endif()

if(NOXTLS_ECDSA_VERIFY_DEBUG)
    target_compile_definitions(noxtls_pkc PRIVATE NOXTLS_ECDSA_VERIFY_DEBUG)
endif()
if(NOXTLS_ECDSA_SIGN_SELF_VERIFY)
    target_compile_definitions(noxtls_pkc PRIVATE NOXTLS_ECDSA_SIGN_SELF_VERIFY=1)
else()
    target_compile_definitions(noxtls_pkc PRIVATE NOXTLS_ECDSA_SIGN_SELF_VERIFY=0)
endif()
if(NOXTLS_ECDSA_SIGN_SKIP_SELF_VERIFY_P256)
    target_compile_definitions(noxtls_pkc PRIVATE NOXTLS_ECDSA_SIGN_SKIP_SELF_VERIFY_P256=1)
else()
    target_compile_definitions(noxtls_pkc PRIVATE NOXTLS_ECDSA_SIGN_SKIP_SELF_VERIFY_P256=0)
endif()
if(NOXTLS_ECC_LADDER_ONLY)
    target_compile_definitions(noxtls_pkc PRIVATE NOXTLS_ECC_POINT_MUL_WINDOW_SIZE=0)
endif()
if(NOXTLS_ECC_P256_LOW_RAM_VERIFY AND NOT NOXTLS_ECC_P256_FLASH_PRECOMPUTE)
    # LOW_RAM_VERIFY defaults ON; it needs the flash generator table.
    message(WARNING "NOXTLS_ECC_P256_LOW_RAM_VERIFY requires NOXTLS_ECC_P256_FLASH_PRECOMPUTE=ON; disabling it")
    set(NOXTLS_ECC_P256_LOW_RAM_VERIFY OFF)
endif()
if(NOXTLS_ED25519_READONLY_SMALL_BASE)
    target_compile_definitions(noxtls_pkc PRIVATE
        NOXTLS_ED25519_SMALL_BASE=1 NOXTLS_ED25519_READONLY_SMALL_BASE=1)
endif()
if(NOXTLS_ECC_P256_FLASH_PRECOMPUTE)
    target_compile_definitions(noxtls_pkc PUBLIC NOXTLS_ECC_P256_FLASH_PRECOMPUTE=1)
else()
    target_compile_definitions(noxtls_pkc PUBLIC NOXTLS_ECC_P256_FLASH_PRECOMPUTE=0)
endif()
if(NOXTLS_ECC_P256_LOW_RAM_VERIFY)
    target_compile_definitions(noxtls_pkc PUBLIC NOXTLS_ECC_P256_LOW_RAM_VERIFY=1)
else()
    target_compile_definitions(noxtls_pkc PUBLIC NOXTLS_ECC_P256_LOW_RAM_VERIFY=0)
endif()
if(NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS)
    target_compile_definitions(noxtls_pkc PUBLIC NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS=1)
else()
    target_compile_definitions(noxtls_pkc PUBLIC NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS=0)
endif()

if(USE_REF_ECC_POINT_MUL)
endif()

if(NOXTLS_ECC_SHARED_SCRATCH)
    target_compile_definitions(noxtls_pkc PUBLIC NOXTLS_ECC_SHARED_SCRATCH=1)
endif()

# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# Host mock regression tests for ESP32-S31 PKA (ECC/ECDSA/RSA-MPI) and AES+DRBG ports.
if(NOT NOXTLS_CFG_FEATURE_ECC OR NOT NOXTLS_CFG_FEATURE_ECDSA OR NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL)
    return()
endif()

add_executable(test_esp32s31_ecc_port
    test_esp32s31_ecc_port.c
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/vendor/espressif/esp32s31/noxtls_esp32s31_port_ecc.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc/rsa/noxtls_bn_platform.c"
)
target_include_directories(test_esp32s31_ecc_port PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${NOXTLS_PROJECT_ROOT}"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/common"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc/ecc"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc/ecdsa"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc/rsa"
)
target_link_libraries(test_esp32s31_ecc_port PRIVATE noxtls_common)
add_test(NAME esp32s31_ecc_port_error_wipe COMMAND test_esp32s31_ecc_port)

if(NOXTLS_CFG_FEATURE_CTR_DRBG AND NOXTLS_CFG_FEATURE_AES)
    add_executable(test_esp32s31_drbg_aes_port
        test_esp32s31_drbg_aes_port.c
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/vendor/espressif/esp32s31/noxtls_esp32s31_port_aes.c"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/drbg/noxtls_drbg.c"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/drbg/noxtls_entropy.c"
    )
    target_compile_definitions(test_esp32s31_drbg_aes_port PRIVATE
        NOXTLS_PORT_AES_MODE_ACCEL=1
        NOXTLS_PORT_ENTROPY_ACCEL=0
    )
    target_include_directories(test_esp32s31_drbg_aes_port PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${NOXTLS_PROJECT_ROOT}"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/common"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/drbg"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption/aes"
    )
    target_link_libraries(test_esp32s31_drbg_aes_port PRIVATE noxtls_encryption noxtls_hash noxtls_common)
    if(WIN32)
        target_link_libraries(test_esp32s31_drbg_aes_port PRIVATE advapi32)
    endif()
    add_test(NAME esp32s31_drbg_aes_ecb_port COMMAND test_esp32s31_drbg_aes_port)
endif()

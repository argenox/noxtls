# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# Host regression tests for noxtls_esp32s31_port_ecc.c error-path output wiping.
if(NOT NOXTLS_CFG_FEATURE_ECC OR NOT NOXTLS_CFG_FEATURE_ECDSA OR NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL)
    return()
endif()

add_executable(test_esp32s31_ecc_port
    test_esp32s31_ecc_port.c
    "${CMAKE_SOURCE_DIR}/noxtls-lib/vendor/espressif/esp32s31/noxtls_esp32s31_port_ecc.c"
)
target_include_directories(test_esp32s31_ecc_port PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_SOURCE_DIR}"
    "${CMAKE_SOURCE_DIR}/noxtls-lib"
    "${CMAKE_SOURCE_DIR}/noxtls-lib/common"
    "${CMAKE_SOURCE_DIR}/noxtls-lib/pkc/ecc"
    "${CMAKE_SOURCE_DIR}/noxtls-lib/pkc/ecdsa"
)
target_link_libraries(test_esp32s31_ecc_port PRIVATE noxtls_common)
add_test(NAME esp32s31_ecc_port_error_wipe COMMAND test_esp32s31_ecc_port)

# SPDX-License-Identifier: Apache-2.0
# ESP-IDF component wrapper for NoxTLS (see ports/esp-idf/README.md).

get_filename_component(_noxtls_esp_idf_dir "${CMAKE_CURRENT_LIST_DIR}" ABSOLUTE)

# Registry package: library under lib_root/ inside this component directory.
# In-repo layout: this file is ports/esp-idf, library at ../../ .
if(EXISTS "${_noxtls_esp_idf_dir}/lib_root/noxtls-lib")
    set(NOXTLS_PROJECT_ROOT "${_noxtls_esp_idf_dir}/lib_root")
    set(NOXTLS_ESP_IDF_DIR "${_noxtls_esp_idf_dir}")
elseif(EXISTS "${_noxtls_esp_idf_dir}/../../noxtls-lib")
    get_filename_component(NOXTLS_PROJECT_ROOT "${_noxtls_esp_idf_dir}/../.." ABSOLUTE)
    set(NOXTLS_ESP_IDF_DIR "${_noxtls_esp_idf_dir}")
else()
    message(FATAL_ERROR
        "NoxTLS ESP-IDF port: library sources not found. Expected either "
        "${_noxtls_esp_idf_dir}/lib_root/noxtls-lib (registry component) or "
        "${_noxtls_esp_idf_dir}/../../noxtls-lib (in-repo ports/esp-idf layout).")
endif()

set(NOXTLS_ESP_IDF_DIR "${NOXTLS_ESP_IDF_DIR}" CACHE INTERNAL "")
set(NOXTLS_PROJECT_ROOT "${NOXTLS_PROJECT_ROOT}" CACHE PATH "" FORCE)

# Application projects set NOXTLS_APPLICATION_CONFIG_DIR to their main/ folder
# (containing a project-local noxtls_config.h). That must precede NOXTLS_PROJECT_ROOT
# so the library does not pick up the shared repo-root noxtls_config.h.
set(_noxtls_config_include_dirs "")

# IDF 5.x: explicit "newlib" component. IDF 6+ renamed it to esp_libc (default-required).
set(_noxtls_esp_idf_requires mbedtls)
if(EXISTS "${IDF_PATH}/components/newlib")
    list(APPEND _noxtls_esp_idf_requires newlib)
endif()

# esp-tls custom stack (ESP-IDF 6+) and FreeRTOS platform adapters. The shared port
# sources live in ports/common and ports/freertos (lib_root/ports in the registry package).
set(_noxtls_ports_dir "${NOXTLS_PROJECT_ROOT}/ports")
set(_noxtls_port_srcs
    "src/noxtls_esp_tls_stack.c"
    "${_noxtls_ports_dir}/common/noxtls_port_tls.c")
set(_noxtls_port_priv_includes "")
if(EXISTS "${IDF_PATH}/components/esp-tls/esp_tls_custom_stack.h")
    list(APPEND _noxtls_port_priv_includes "${IDF_PATH}/components/esp-tls/private_include")
endif()
if(EXISTS "${NOXTLS_PROJECT_ROOT}/noxtls-lib/common/noxtls_threading.h")
    list(APPEND _noxtls_port_srcs "${_noxtls_ports_dir}/freertos/noxtls_freertos_threading.c")
endif()

idf_component_register(
    SRCS
        "src/noxtls_esp_idf_glue.c"
        ${_noxtls_port_srcs}
    INCLUDE_DIRS
        "include"
        "${_noxtls_ports_dir}/common"
        "${_noxtls_ports_dir}/freertos"
        "${NOXTLS_PROJECT_ROOT}/utility"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/common"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/mdigest"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/mdigest/sha256"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption/aes"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption/aead"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption/sm4"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/drbg"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/certs"
        "${NOXTLS_PROJECT_ROOT}/noxtls-lib/tls"
    PRIV_INCLUDE_DIRS
        ${_noxtls_port_priv_includes}
    PRIV_REQUIRES
        esp-tls
        lwip
        bootloader_support
        esp_timer
        esp_system
        esp_hw_support
        freertos
    REQUIRES
        ${_noxtls_esp_idf_requires}
)

if(NOT CONFIG_NOXTLS)
    return()
endif()

if(CONFIG_ESP_TLS_CUSTOM_STACK AND NOT EXISTS "${IDF_PATH}/components/esp-tls/esp_tls_custom_stack.h")
    message(FATAL_ERROR "NoxTLS: the esp-tls custom stack needs ESP-IDF 6.0 or later")
endif()

set(NOXTLS_GENERATED_CONFIG_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated_noxtls_config")
file(MAKE_DIRECTORY "${NOXTLS_GENERATED_CONFIG_DIR}")

if(NOXTLS_APPLICATION_CONFIG_DIR AND
   EXISTS "${NOXTLS_APPLICATION_CONFIG_DIR}/noxtls_config.h")
    # Snapshot the application header into this component's build tree. Do not add
    # main/ to library include paths — ESP-IDF 5.x treats that as a cross-component
    # dependency (main would need to be in REQUIRES, which is circular).
    configure_file(
        "${NOXTLS_APPLICATION_CONFIG_DIR}/noxtls_config.h"
        "${NOXTLS_GENERATED_CONFIG_DIR}/noxtls_config.h"
        COPYONLY)
    list(APPEND _noxtls_config_include_dirs "${NOXTLS_GENERATED_CONFIG_DIR}")
else()
    # No application header: emit a standalone noxtls_config.h from menuconfig only.
    file(WRITE "${NOXTLS_GENERATED_CONFIG_DIR}/noxtls_config.h"
        "/* Generated from ESP-IDF sdkconfig (menuconfig). */\n"
        "#ifndef NOXTLS_CONFIG_H_\n"
        "#define NOXTLS_CONFIG_H_\n"
        "#include \"noxtls_config_features.h\"\n"
        "#include \"noxtls_esp_hw_accel.h\"\n"
        "#include \"noxtls_check_config.h\"\n"
        "#endif\n")
    list(APPEND _noxtls_config_include_dirs "${NOXTLS_GENERATED_CONFIG_DIR}")
endif()

# noxtls_check_config.h and other repo-root headers (not noxtls_config.h when app dir is set).
list(APPEND _noxtls_config_include_dirs "${NOXTLS_PROJECT_ROOT}")

target_include_directories(${COMPONENT_LIB} BEFORE PUBLIC ${_noxtls_config_include_dirs})

set(BUILD_APPLICATIONS OFF CACHE BOOL "" FORCE)
set(BUILD_TESTS        OFF CACHE BOOL "" FORCE)
set(BUILD_BOGO_SHIM    OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS  OFF CACHE BOOL "" FORCE)
set(NOXTLS_ECDSA_SIGN_SELF_VERIFY OFF CACHE BOOL "" FORCE)

set(NOXTLS_PROFILE "${CONFIG_NOXTLS_PROFILE}" CACHE STRING "" FORCE)
set(NOXTLS_SIDECHANNEL_PROFILE "${CONFIG_NOXTLS_SIDECHANNEL}" CACHE STRING "" FORCE)

include(${CMAKE_CURRENT_LIST_DIR}/noxtls_esp_idf_kconfig.cmake)

# Ensure all NoxTLS library targets created under add_subdirectory(${NOXTLS_PROJECT_ROOT})
# see the generated noxtls_config.h snapshot. Applying includes only to top-level
# wrapper libs (noxtls_hash/noxtls_tls/...) is not sufficient because leaf targets
# like noxtls_sha3 compile independently.
include_directories(BEFORE ${_noxtls_config_include_dirs})
if(EXISTS "${PROJECT_BINARY_DIR}/config")
    include_directories(BEFORE "${PROJECT_BINARY_DIR}/config")
endif()

add_subdirectory(${NOXTLS_PROJECT_ROOT} noxtls_build)

# After Kconfig -> cache and profile overrides in root CMakeLists (final NOXTLS_CFG_*).
include(${CMAKE_CURRENT_LIST_DIR}/noxtls_esp_idf_config_header.cmake)
include(${CMAKE_CURRENT_LIST_DIR}/noxtls_esp_idf_hw_accel_header.cmake)
noxtls_esp_idf_write_config_features_header(
    "${NOXTLS_GENERATED_CONFIG_DIR}/noxtls_config_features.h")
noxtls_esp_idf_write_hw_accel_header(
    "${NOXTLS_GENERATED_CONFIG_DIR}/noxtls_esp_hw_accel.h")

set(NOXTLS_ESP_IDF_LIBS
    noxtls_common
    noxtls_hash
    noxtls_encryption
    noxtls_drbg
    noxtls_pkc
    noxtls_utility
)

set(NOXTLS_ESP_IDF_CRYPTO_HAL_INCLUDE_DIRS
    "${IDF_PATH}/components/mbedtls/port/include"
    "${IDF_PATH}/components/mbedtls/mbedtls/include")

# HW accel .c files include mbedTLS port headers (sha/sha_core.h, aes/esp_aes.h) which
# pull in hal/*_types.h. IDF 5.x: components/hal/include. IDF 6+: esp_hal_security/include.
if(EXISTS "${IDF_PATH}/components/esp_hal_security/include/hal/sha_types.h")
    list(APPEND NOXTLS_ESP_IDF_CRYPTO_HAL_INCLUDE_DIRS
        "${IDF_PATH}/components/esp_hal_security/include")
elseif(EXISTS "${IDF_PATH}/components/hal/include/hal/sha_types.h")
    list(APPEND NOXTLS_ESP_IDF_CRYPTO_HAL_INCLUDE_DIRS
        "${IDF_PATH}/components/hal/include")
endif()

# aes/esp_aes.h includes esp_types.h (IDF 6+ no longer pulls this in transitively for us).
if(EXISTS "${IDF_PATH}/components/esp_common/include/esp_types.h")
    list(APPEND NOXTLS_ESP_IDF_CRYPTO_HAL_INCLUDE_DIRS
        "${IDF_PATH}/components/esp_common/include")
endif()
if(TARGET noxtls_certificates)
    list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_certificates)
endif()

if(TARGET noxtls_sha3)
    list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_sha3)
endif()

if(TARGET noxtls_mac)
    list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_mac)
endif()

if(TARGET noxtls_kdf)
    list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_kdf)
endif()

if(TARGET noxtls_pake)
    list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_pake)
endif()

if(TARGET noxtls_cert)
    list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_cert)
endif()

if(TARGET noxtls_tls)
    list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_tls)
endif()

if(TARGET noxtls_selftest)
  list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_selftest)
endif()
if(TARGET noxtls_psa)
  list(APPEND NOXTLS_ESP_IDF_LIBS noxtls_psa)
endif()

target_link_libraries(${COMPONENT_LIB} PUBLIC ${NOXTLS_ESP_IDF_LIBS})

foreach(_noxtls_lib IN LISTS NOXTLS_ESP_IDF_LIBS)
    if(TARGET ${_noxtls_lib})
        # add_subdirectory() libs only see ESP_PLATFORM as a CMake variable (for
        # source lists), not as a C macro — port .c files need -DESP_PLATFORM=1.
        target_compile_definitions(${_noxtls_lib} PUBLIC ESP_PLATFORM=1)
        if(CONFIG_NOXTLS_ESP_HW_AES)
            target_compile_definitions(${_noxtls_lib} PUBLIC NOXTLS_PORT_AES_MODE_ACCEL=1)
        endif()
        if(CONFIG_NOXTLS_ESP_HW_SHA)
            target_compile_definitions(${_noxtls_lib} PUBLIC NOXTLS_PORT_SHA512_ACCEL=1)
        endif()
        target_include_directories(${_noxtls_lib} BEFORE PUBLIC ${_noxtls_config_include_dirs})
        target_include_directories(${_noxtls_lib} BEFORE PUBLIC ${NOXTLS_ESP_IDF_CRYPTO_HAL_INCLUDE_DIRS})
        if(EXISTS "${PROJECT_BINARY_DIR}/config")
            target_include_directories(${_noxtls_lib} PRIVATE "${PROJECT_BINARY_DIR}/config")
        endif()
    endif()
endforeach()

# noxtls_time_mono_us() (noxtls_ct.c) uses esp_timer_get_time() on ESP-IDF.
if(TARGET noxtls_common)
    target_link_libraries(noxtls_common PRIVATE idf::esp_timer)
endif()

# Propagate sdkconfig HW toggles into NoxTLS static libs (belt-and-suspenders with sdkconfig.h).
if(TARGET noxtls_pkc)
    target_include_directories(noxtls_pkc BEFORE PUBLIC "${CMAKE_CURRENT_LIST_DIR}/include")
    target_link_libraries(noxtls_pkc PRIVATE mbedtls)
    if(CONFIG_NOXTLS_ESP_HW_ECC)
        target_compile_definitions(noxtls_pkc PUBLIC CONFIG_NOXTLS_ESP_HW_ECC=1)
    endif()
    if(CONFIG_NOXTLS_ESP_HW_ECDSA)
        target_compile_definitions(noxtls_pkc PUBLIC CONFIG_NOXTLS_ESP_HW_ECDSA=1)
    endif()
    if(CONFIG_NOXTLS_ESP_HW_MPI)
        target_compile_definitions(noxtls_pkc PUBLIC CONFIG_NOXTLS_ESP_HW_MPI=1)
    endif()
    if(CONFIG_MBEDTLS_HARDWARE_MPI)
        target_compile_definitions(noxtls_pkc PUBLIC CONFIG_MBEDTLS_HARDWARE_MPI=1)
    endif()
endif()

if(TARGET noxtls_encryption AND CONFIG_NOXTLS_ESP_HW_AES)
    target_compile_definitions(noxtls_encryption PUBLIC CONFIG_NOXTLS_ESP_HW_AES=1)
endif()

if(TARGET noxtls_hash AND CONFIG_NOXTLS_ESP_HW_SHA)
    target_compile_definitions(noxtls_hash PUBLIC CONFIG_NOXTLS_ESP_HW_SHA=1)
endif()

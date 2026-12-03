if(NOT TARGET noxtls_pkc OR NOT NOXTLS_CFG_FEATURE_SHA384)
    return()
endif()

add_library(noxtls_firmware_secure_boot_example STATIC verify_then_boot.c)
target_include_directories(noxtls_firmware_secure_boot_example PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${NOXTLS_PROJECT_ROOT}
    ${NOXTLS_LIB_ROOT})
target_link_libraries(noxtls_firmware_secure_boot_example PUBLIC
    noxtls_pkc noxtls_hash noxtls_common)

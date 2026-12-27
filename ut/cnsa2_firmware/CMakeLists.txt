if(NOT TARGET noxtls_pkc OR NOT NOXTLS_CFG_FEATURE_SHA384)
    return()
endif()

add_executable(noxtls_cnsa2_firmware_policy_test firmware_policy_test.c)
target_link_libraries(noxtls_cnsa2_firmware_policy_test PRIVATE
    noxtls_pkc noxtls_hash noxtls_common)
add_test(NAME noxtls_cnsa2_firmware_policy_test
    COMMAND noxtls_cnsa2_firmware_policy_test)
set_tests_properties(noxtls_cnsa2_firmware_policy_test PROPERTIES LABELS "cnsa2")

if(NOXTLS_CFG_FEATURE_ML_DSA)
    add_executable(noxtls_cnsa2_firmware_boot_sequence_test
        firmware_boot_sequence_test.c
        ../../applications/firmware_secure_boot/verify_then_boot.c)
    target_link_libraries(noxtls_cnsa2_firmware_boot_sequence_test PRIVATE
        noxtls_pkc noxtls_hash noxtls_common)
    add_test(NAME noxtls_cnsa2_firmware_boot_sequence_test
        COMMAND noxtls_cnsa2_firmware_boot_sequence_test)
    set_tests_properties(noxtls_cnsa2_firmware_boot_sequence_test PROPERTIES LABELS "cnsa2")
endif()

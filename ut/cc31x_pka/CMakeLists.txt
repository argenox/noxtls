# Host-mocked Nordic CryptoCell CC310 / CC312 clean-room PKA unit tests.

set(_cc31x_sources
    "${CMAKE_CURRENT_SOURCE_DIR}/test_cc31x_pka.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc/ecc/noxtls_ecc_accel_nordic_cc31x.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc/rsa/noxtls_bn_platform.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/common/noxtls_ct.c"
)

set(_cc31x_includes
    "${NOXTLS_PROJECT_ROOT}"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/common"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc/ecc"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/pkc/rsa"
)

add_executable(cc310_pka_mock_test ${_cc31x_sources})
target_include_directories(cc310_pka_mock_test PRIVATE ${_cc31x_includes})
target_compile_definitions(cc310_pka_mock_test PRIVATE
    NOXTLS_CC31X_HOST_MOCK=1
    NOXTLS_NRF52840_CC310_ECC=1
)
add_test(NAME cc310_pka_mock_test COMMAND cc310_pka_mock_test)

add_executable(cc312_pka_mock_test ${_cc31x_sources})
target_include_directories(cc312_pka_mock_test PRIVATE ${_cc31x_includes})
target_compile_definitions(cc312_pka_mock_test PRIVATE
    NOXTLS_CC31X_HOST_MOCK=1
    NOXTLS_NRF52840_CC310_ECC=0
)
add_test(NAME cc312_pka_mock_test COMMAND cc312_pka_mock_test)

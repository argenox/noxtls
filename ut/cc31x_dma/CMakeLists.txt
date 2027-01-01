# Host-mocked Nordic CryptoCell CC310 / CC312 clean-room bulk DMA unit tests.

set(_cc31x_dma_sources
    "${CMAKE_CURRENT_SOURCE_DIR}/test_cc31x_dma.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/vendor/nordic/cc31x/noxtls_cc31x_dma.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/vendor/nordic/cc31x/noxtls_cc31x_port_aes.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/vendor/nordic/cc31x/noxtls_cc31x_port_hash.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption/aead/noxtls_ghash.c"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/common/noxtls_ct.c"
)

set(_cc31x_dma_includes
    "${NOXTLS_PROJECT_ROOT}"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/common"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption/aes"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/encryption/aead"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/mdigest"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/mdigest/sha256"
    "${NOXTLS_PROJECT_ROOT}/noxtls-lib/vendor/nordic/cc31x"
)

add_executable(cc310_dma_mock_test ${_cc31x_dma_sources})
target_include_directories(cc310_dma_mock_test PRIVATE ${_cc31x_dma_includes})
target_compile_definitions(cc310_dma_mock_test PRIVATE
    NOXTLS_CC31X_HOST_MOCK=1
    NOXTLS_PORT_AES_CMAC_ACCEL=1
    NOXTLS_NRF52840_CC310_ECC=1
)
add_test(NAME cc310_dma_mock_test COMMAND cc310_dma_mock_test)

add_executable(cc312_dma_mock_test ${_cc31x_dma_sources})
target_include_directories(cc312_dma_mock_test PRIVATE ${_cc31x_dma_includes})
target_compile_definitions(cc312_dma_mock_test PRIVATE
    NOXTLS_CC31X_HOST_MOCK=1
    NOXTLS_PORT_AES_CMAC_ACCEL=1
    NOXTLS_NRF52840_CC310_ECC=0
)
add_test(NAME cc312_dma_mock_test COMMAND cc312_dma_mock_test)

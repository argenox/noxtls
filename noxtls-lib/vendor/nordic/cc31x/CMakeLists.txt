# Clean-room Nordic CryptoCell-310 (nRF52840) / CryptoCell-312 (nRF5340) bulk DMA driver.
include("${CMAKE_CURRENT_LIST_DIR}/../../../../cmake/nox_noxtls_sections.cmake")
set(NOXTLS_CC31X_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
include(${NOXTLS_CC31X_DIR}/noxtls_cc31x_sources.cmake)

add_library(noxtls_cc31x STATIC ${NOXTLS_CC31X_DMA_SOURCES})
nox_noxtls_enable_sections("noxtls_cc31x")
get_filename_component(_noxtls_cc31x_project_root "${NOXTLS_LIB_ROOT}/.." ABSOLUTE)
target_include_directories(noxtls_cc31x PUBLIC
  ${NOXTLS_CC31X_DIR}
  ${_noxtls_cc31x_project_root}
  ${NOXTLS_LIB_ROOT}
)
target_link_libraries(noxtls_cc31x PUBLIC noxtls_common)
if(NOXTLS_NRF52840_CC310_ECC)
  target_compile_definitions(noxtls_cc31x PUBLIC NOXTLS_NRF52840_CC310_ECC=1)
endif()
if(MSVC)
  target_compile_options(noxtls_cc31x PRIVATE /wd5045)
endif()

# Unified known-answer self-test (NOXTLS_CFG_FEATURE_SELFTEST).
# The module state (noxtls_selftest_state.c) is part of noxtls_common and the
# pairwise consistency tests (noxtls_pct.c) are part of noxtls_pkc.

include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/nox_noxtls_sections.cmake")

add_library(noxtls_selftest STATIC
    noxtls_selftest.c
    noxtls_selftest_sym.c
    noxtls_selftest_hash.c
    noxtls_selftest_pkc.c
    noxtls_selftest_pqc.c
)
nox_noxtls_enable_sections("noxtls_selftest")

if(MSVC)
    target_compile_options(noxtls_selftest PRIVATE /wd5045)
endif()

target_include_directories(noxtls_selftest PUBLIC
    ${NOXTLS_LIB_ROOT}
    ${NOXTLS_LIB_ROOT}/selftest
)

foreach(_noxtls_selftest_dep noxtls_pkc noxtls_kdf noxtls_mac noxtls_drbg noxtls_encryption
        noxtls_hash noxtls_sha3 noxtls_efr32 noxtls_common)
    if(TARGET ${_noxtls_selftest_dep})
        target_link_libraries(noxtls_selftest PUBLIC ${_noxtls_selftest_dep})
    endif()
endforeach()

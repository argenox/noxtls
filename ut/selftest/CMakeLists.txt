# Unified self-test API (NOXTLS_CFG_FEATURE_SELFTEST) and pairwise consistency
# tests (NOXTLS_CFG_FEATURE_KEYGEN_PCT).

if(TARGET noxtls_selftest)
    add_executable(noxtls_selftest_test selftest_test.c)
    target_link_libraries(noxtls_selftest_test PRIVATE noxtls_selftest)
    add_test(NAME noxtls_selftest_test COMMAND noxtls_selftest_test)

    # Fault injection is a test-only build option, so the self-test sources are
    # compiled again here with it enabled.
    set(_noxtls_st_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/selftest")
    add_executable(noxtls_selftest_fault_test selftest_test.c
        "${_noxtls_st_dir}/noxtls_selftest.c"
        "${_noxtls_st_dir}/noxtls_selftest_state.c"
        "${_noxtls_st_dir}/noxtls_selftest_sym.c"
        "${_noxtls_st_dir}/noxtls_selftest_hash.c"
        "${_noxtls_st_dir}/noxtls_selftest_pkc.c"
        "${_noxtls_st_dir}/noxtls_selftest_pqc.c")
    target_compile_definitions(noxtls_selftest_fault_test PRIVATE NOXTLS_SELFTEST_FAULT_INJECTION=1)
    target_include_directories(noxtls_selftest_fault_test PRIVATE "${_noxtls_st_dir}")
    foreach(_dep noxtls_pkc noxtls_kdf noxtls_mac noxtls_drbg noxtls_encryption noxtls_hash
            noxtls_sha3 noxtls_efr32 noxtls_common)
        if(TARGET ${_dep})
            target_link_libraries(noxtls_selftest_fault_test PRIVATE ${_dep})
        endif()
    endforeach()
    add_test(NAME noxtls_selftest_fault_test COMMAND noxtls_selftest_fault_test)
endif()

if(NOXTLS_CFG_FEATURE_KEYGEN_PCT AND TARGET noxtls_pkc)
    add_executable(noxtls_pct_test pct_test.c)
    target_link_libraries(noxtls_pct_test PRIVATE noxtls_pkc noxtls_common)
    add_test(NAME noxtls_pct_test COMMAND noxtls_pct_test)
    # A proven mismatch latches the module, so each case runs in its own process.
    add_test(NAME noxtls_pct_rsa_mismatch_test COMMAND noxtls_pct_test rsa)
    add_test(NAME noxtls_pct_ecc_mismatch_test COMMAND noxtls_pct_test ecc)
    if(NOXTLS_CFG_FEATURE_ML_KEM)
        add_test(NAME noxtls_pct_mlkem_mismatch_test COMMAND noxtls_pct_test mlkem)
        foreach(_case foreign dk_hash public)
            add_test(NAME noxtls_pct_mlkem_${_case}_test COMMAND noxtls_pct_test mlkem_${_case})
        endforeach()
    endif()
endif()

add_subdirectory(noctr)

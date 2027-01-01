# PSA Crypto API frontend (NOXTLS_CFG_FEATURE_PSA_CRYPTO).

if(TARGET noxtls_psa)
    foreach(_test keys symmetric asymmetric kdf)
        add_executable(noxtls_psa_${_test}_test psa_${_test}_test.c)
        target_link_libraries(noxtls_psa_${_test}_test PRIVATE noxtls_psa)
        if(TARGET noxtls_kdf)
            target_link_libraries(noxtls_psa_${_test}_test PRIVATE noxtls_kdf)
        endif()
        add_test(NAME noxtls_psa_${_test}_test COMMAND noxtls_psa_${_test}_test)
    endforeach()
endif()

# Size macros and key slot size of an RSA-8192 build, checked from any configuration.
if(TARGET noxtls_psa AND NOXTLS_CFG_RSA_MAX_KEY_SIZE STREQUAL "4096")
    add_executable(noxtls_psa_sizes_test psa_sizes_test.c)
    target_link_libraries(noxtls_psa_sizes_test PRIVATE noxtls_psa)
    target_compile_definitions(noxtls_psa_sizes_test PRIVATE NOXTLS_RSA_MAX_KEY_SIZE=8192U)
    add_test(NAME noxtls_psa_sizes_test COMMAND noxtls_psa_sizes_test)
endif()

# Volatile identifier exhaustion, reached with a small generation limit: the frontend
# sources are compiled again with it.
if(TARGET noxtls_psa)
    set(_noxtls_psa_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/psa")
    get_target_property(_noxtls_psa_sources noxtls_psa SOURCES)
    list(TRANSFORM _noxtls_psa_sources PREPEND "${_noxtls_psa_dir}/")
    get_target_property(_noxtls_psa_libs noxtls_psa LINK_LIBRARIES)
    add_executable(noxtls_psa_volatile_id_test psa_volatile_id_test.c ${_noxtls_psa_sources})
    target_include_directories(noxtls_psa_volatile_id_test PRIVATE
        "${_noxtls_psa_dir}" "${_noxtls_psa_dir}/include")
    target_link_libraries(noxtls_psa_volatile_id_test PRIVATE ${_noxtls_psa_libs})
    target_compile_definitions(noxtls_psa_volatile_id_test PRIVATE
        NOXTLS_PSA_KEY_SLOT_COUNT=2 NOXTLS_PSA_VOLATILE_GENERATION_MAX=3U)
    add_test(NAME noxtls_psa_volatile_id_test COMMAND noxtls_psa_volatile_id_test)
endif()

# Open operations and the random helper in the module error state.
if(TARGET noxtls_psa AND TARGET noxtls_selftest)
    add_executable(noxtls_psa_error_state_test psa_error_state_test.c)
    target_include_directories(noxtls_psa_error_state_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/psa")
    target_link_libraries(noxtls_psa_error_state_test PRIVATE noxtls_psa noxtls_selftest)
    add_test(NAME noxtls_psa_error_state_test COMMAND noxtls_psa_error_state_test)
endif()

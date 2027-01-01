# Self-test and PSA start-up with CTR_DRBG compiled out (issue 228): a second copy
# of the libraries with NOXTLS_FEATURE_CTR_DRBG=0 and the power-on self-test.

if(NOT TARGET noxtls_selftest OR NOT TARGET noxtls_psa OR NOXTLS_CONFIG_STATIC_MEMORY
   OR NOT NOXTLS_CFG_FEATURE_HMAC_DRBG)
    return()
endif()

set(_sources)
set(_includes)
set(_definitions)
set(_links)
foreach(_lib noxtls_common noxtls_utility noxtls_hash noxtls_sha3 noxtls_mac noxtls_kdf noxtls_encryption
             noxtls_drbg noxtls_pkc noxtls_selftest noxtls_psa)
    if(NOT TARGET ${_lib})
        continue()
    endif()
    get_target_property(_dir ${_lib} SOURCE_DIR)
    get_target_property(_srcs ${_lib} SOURCES)
    foreach(_src IN LISTS _srcs)
        if(_src MATCHES "\\.c$")
            get_filename_component(_abs "${_src}" ABSOLUTE BASE_DIR "${_dir}")
            list(APPEND _sources "${_abs}")
        endif()
    endforeach()
    foreach(_pair INCLUDE_DIRECTORIES:_includes COMPILE_DEFINITIONS:_definitions LINK_LIBRARIES:_links)
        string(REPLACE ":" ";" _pair "${_pair}")
        list(GET _pair 0 _property)
        list(GET _pair 1 _variable)
        get_target_property(_value ${_lib} ${_property})
        if(_value)
            list(APPEND ${_variable} ${_value})
        endif()
    endforeach()
endforeach()
list(REMOVE_DUPLICATES _sources)
list(REMOVE_DUPLICATES _includes)
list(REMOVE_DUPLICATES _definitions)
list(REMOVE_DUPLICATES _links)
list(FILTER _links EXCLUDE REGEX "noxtls_")

# Drop the settings this build replaces, so they are not defined twice.
set(_override "^NOXTLS_(FEATURE_CTR_DRBG|SELFTEST_POWER_ON|DRBG_DEFAULT_MECHANISM)(=|$)")
get_directory_property(_dir_definitions COMPILE_DEFINITIONS)
list(FILTER _dir_definitions EXCLUDE REGEX "${_override}")
set_directory_properties(PROPERTIES COMPILE_DEFINITIONS "${_dir_definitions}")
list(FILTER _definitions EXCLUDE REGEX "${_override}")

add_executable(selftest_noctr_test selftest_noctr_test.c ${_sources})
target_include_directories(selftest_noctr_test PRIVATE ${_includes})
target_compile_definitions(selftest_noctr_test PRIVATE ${_definitions}
    NOXTLS_FEATURE_CTR_DRBG=0 NOXTLS_SELFTEST_POWER_ON=1)
# Not target_link_libraries(): that would keep the link_libraries(noxtls_common) of the
# threading builds, a second copy of the library with other settings.
set_property(TARGET selftest_noctr_test PROPERTY LINK_LIBRARIES ${_links})
add_test(NAME selftest_noctr_test COMMAND selftest_noctr_test)

# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# Threading layer and platform hook tests (noxtls-lib/common/noxtls_threading.h).

add_executable(platform_hooks_test platform_hooks_test.c)
target_link_libraries(platform_hooks_test PRIVATE noxtls_cert noxtls_tls noxtls_common)
add_test(NAME platform_hooks_test COMMAND platform_hooks_test)

# Static allocators with the threading layer, each built from the common sources so
# that every configuration runs both.
find_package(Threads)
if(Threads_FOUND AND CMAKE_USE_PTHREADS_INIT)
    get_target_property(_common_dir noxtls_common SOURCE_DIR)
    get_target_property(_common_srcs noxtls_common SOURCES)
    set(_common_sources)
    foreach(_src IN LISTS _common_srcs)
        if(_src MATCHES "\\.c$")
            get_filename_component(_abs "${_src}" ABSOLUTE BASE_DIR "${_common_dir}")
            list(APPEND _common_sources "${_abs}")
        endif()
    endforeach()
    foreach(_mode static_memory static_buffers)
        set(_exe threading_${_mode}_startup_test)
        add_executable(${_exe} static_startup_test.c ${_common_sources})
        target_include_directories(${_exe} PRIVATE
            $<TARGET_PROPERTY:noxtls_common,INCLUDE_DIRECTORIES>)
        target_compile_definitions(${_exe} PRIVATE NOXTLS_FEATURE_THREADING=1 NOXTLS_THREADING_PTHREAD=1)
        # Only Threads: the sources are compiled here, not taken from noxtls_common.
        set_property(TARGET ${_exe} PROPERTY LINK_LIBRARIES Threads::Threads)
        add_test(NAME ${_exe} COMMAND ${_exe})
    endforeach()
    target_compile_definitions(threading_static_memory_startup_test PRIVATE NOXTLS_CONFIG_STATIC_MEMORY=1)
    target_compile_definitions(threading_static_buffers_startup_test PRIVATE NOXTLS_USE_STATIC_BUFFERS=1)
endif()

if(NOXTLS_CONFIG_STATIC_MEMORY OR NOT NOXTLS_CFG_FEATURE_TLS12 OR NOT NOXTLS_CFG_FEATURE_TLS13
   OR NOT NOXTLS_CFG_FEATURE_CERT)
    return()
endif()

find_package(Threads)
if(NOT Threads_FOUND)
    return()
endif()

set(_pki "${CMAKE_CURRENT_SOURCE_DIR}/../tls_loopback/loopback_pki.c")

# A second copy of the libraries with the threading layer and both adapters, so
# the feature is exercised by the default build too.
set(_sources)
set(_includes)
set(_definitions)
set(_links)
foreach(_lib noxtls_common noxtls_utility noxtls_hash noxtls_sha3 noxtls_mac noxtls_kdf noxtls_encryption
             noxtls_drbg noxtls_pkc noxtls_cert noxtls_certificates noxtls_tls noxtls_pake noxtls_atecc608)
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

# The opt-in ECC caches are shared mutable state too: exercise their lock here.
set(_thread_definitions NOXTLS_FEATURE_THREADING=1 NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE=1)
if(WIN32)
    list(APPEND _thread_definitions NOXTLS_THREADING_WIN32=1)
endif()
if(CMAKE_USE_PTHREADS_INIT)
    list(APPEND _thread_definitions NOXTLS_THREADING_PTHREAD=1)
endif()

add_library(noxtls_threaded STATIC ${_sources})
target_include_directories(noxtls_threaded PUBLIC ${_includes})
target_compile_definitions(noxtls_threaded PUBLIC ${_definitions} ${_thread_definitions})
target_link_libraries(noxtls_threaded PUBLIC ${_links} Threads::Threads)

add_executable(threading_stress_test threading_stress_test.c "${_pki}")
target_include_directories(threading_stress_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../tls_loopback")
target_link_libraries(threading_stress_test PRIVATE noxtls_threaded)

# The same test against the normal libraries, serialized by the application.
add_executable(threading_serial_test threading_stress_test.c "${_pki}")
target_include_directories(threading_serial_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../tls_loopback")
target_link_libraries(threading_serial_test PRIVATE noxtls_tls noxtls_cert noxtls_pkc noxtls_drbg
                      noxtls_common Threads::Threads)

# The tls12 and tls13 cases run loopback handshakes, so they need both roles, and the
# stores case uses the server-side ticket and session stores.
set(_thread_cases trust drbg ecc)
if(NOXTLS_CFG_FEATURE_TLS_SERVER)
    list(INSERT _thread_cases 0 stores)
endif()
if(NOXTLS_CFG_FEATURE_TLS_CLIENT AND NOXTLS_CFG_FEATURE_TLS_SERVER)
    list(INSERT _thread_cases 0 tls12 tls13)
endif()
foreach(_case ${_thread_cases})
    add_test(NAME threading_serial_${_case} COMMAND threading_serial_test serial ${_case})
    foreach(_adapter pthread win32)
        add_test(NAME threading_${_adapter}_${_case} COMMAND threading_stress_test ${_adapter} ${_case})
    endforeach()
    set_tests_properties(threading_serial_${_case} threading_pthread_${_case} threading_win32_${_case}
                         PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180 LABELS "threading")
endforeach()

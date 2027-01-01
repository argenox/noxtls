cmake_minimum_required(VERSION 3.10)

# Detect if building standalone or as part of main project
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    # Building standalone
    project(noxtls_speed C)
    set(BUILDING_STANDALONE TRUE)
    get_filename_component(LIB_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
    set(NOXTLS_LIB_ROOT "${LIB_ROOT}/noxtls-lib")
    # Pull in the NoxTLS libraries from the repository root (without tests/other apps)
    set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(BUILD_APPLICATIONS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${LIB_ROOT}" "${CMAKE_CURRENT_BINARY_DIR}/noxtls-lib-build" EXCLUDE_FROM_ALL)
else()
    # Building as part of main project
    set(BUILDING_STANDALONE FALSE)
    if(DEFINED NOXTLS_PROJECT_ROOT)
        set(LIB_ROOT "${NOXTLS_PROJECT_ROOT}")
    else()
        set(LIB_ROOT "${CMAKE_SOURCE_DIR}")
    endif()
    set(NOXTLS_LIB_ROOT "${LIB_ROOT}/noxtls-lib")
endif()

# Set C standard
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Compiler flags
if(MSVC)
    set(CMAKE_C_FLAGS_DEBUG "/Od /Zi")
    set(CMAKE_C_FLAGS_RELEASE "/O2 /DNDEBUG")
else()
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall")
    set(CMAKE_C_FLAGS_DEBUG "-O0 -g")
    set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")
endif()

add_executable(noxtls_speed
    noxtls_benchmark_main.c
    noxtls_bench_platform.c
)

set_target_properties(noxtls_speed PROPERTIES OUTPUT_NAME "noxtls-speed")

# App-local noxtls_config.h takes precedence over top-level (per project policy)
target_include_directories(noxtls_speed BEFORE PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_include_directories(noxtls_speed PRIVATE
    ${LIB_ROOT}
    ${NOXTLS_LIB_ROOT}
    ${NOXTLS_LIB_ROOT}/common
    ${NOXTLS_LIB_ROOT}/mdigest
    ${NOXTLS_LIB_ROOT}/mdigest/md5
    ${NOXTLS_LIB_ROOT}/mdigest/sha1
    ${NOXTLS_LIB_ROOT}/mdigest/sha256
    ${NOXTLS_LIB_ROOT}/mdigest/sha512
    ${NOXTLS_LIB_ROOT}/mdigest/sha3
    ${NOXTLS_LIB_ROOT}/encryption
    ${NOXTLS_LIB_ROOT}/pkc
    ${NOXTLS_LIB_ROOT}/pkc/rsa
    ${NOXTLS_LIB_ROOT}/pkc/ecc
    ${NOXTLS_LIB_ROOT}/pkc/ecdsa
    ${NOXTLS_LIB_ROOT}/pkc/ecdh
    ${NOXTLS_LIB_ROOT}/pkc/x25519
    ${NOXTLS_LIB_ROOT}/pkc/ed25519
    ${NOXTLS_LIB_ROOT}/pkc/mlkem
    ${NOXTLS_LIB_ROOT}/pkc/mldsa
    ${NOXTLS_LIB_ROOT}/drbg
)

if(NOT BUILDING_STANDALONE AND DEFINED NOXTLS_APPLICATIONS_BINARY_DIR)
    set_target_properties(noxtls_speed PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${NOXTLS_APPLICATIONS_BINARY_DIR}")
endif()

if(MSVC)
    target_compile_options(noxtls_speed PRIVATE /wd4710 /wd5045 /wd4668 /wd4820)
else()
    # noxtls_bench_platform.c passes uint8_t* to stdio; keep main strict with zero warnings
    set_source_files_properties(noxtls_bench_platform.c PROPERTIES COMPILE_OPTIONS "-Wno-pointer-sign")
endif()

set(_noxtls_speed_libs
    noxtls_pkc
    noxtls_encryption
    noxtls_hash
    noxtls_drbg
    noxtls_common
)
if(TARGET noxtls_sha3)
    list(APPEND _noxtls_speed_libs noxtls_sha3)
endif()
if(TARGET noxtls_mac)
    list(APPEND _noxtls_speed_libs noxtls_mac)
endif()

target_link_libraries(noxtls_speed PRIVATE ${_noxtls_speed_libs})

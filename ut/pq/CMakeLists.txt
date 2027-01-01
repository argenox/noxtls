# Post-quantum known-answer / round-trip tests (host ctest).
#
# Each suite is built and registered only when its NOXTLS_CFG_FEATURE_* option
# is ON.  The same sources are linked into the Cortex-M semihosting image under
# ut/pq/arm/ (see scripts/run_arm_tests.sh).
#
# Vector headers under ut/pq/vectors/ are generated from official NIST data by
# the scripts in ut/pq/tools/ (provenance is recorded in each header).

set(NOXTLS_PQ_UT_DIR "${CMAKE_CURRENT_SOURCE_DIR}")

set(NOXTLS_PQ_OFFICIAL_VECTOR_DIR "" CACHE PATH
    "Local root containing pinned NIST ACVP internalProjection.json files")
set(NOXTLS_PQ_OFFICIAL_VECTOR_MANIFEST
    "${NOXTLS_PQ_UT_DIR}/vectors/acvp-nist-v1.1.0.40.sha256" CACHE FILEPATH
    "SHA-256 lock for strict NIST ACVP vectors")

set(_noxtls_pq_official_vector_dir "")
set(_noxtls_pq_official_vector_manifest "")
set(_noxtls_pq_official_vector_output "")
if(NOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS)
    if(NOT NOXTLS_CFG_FEATURE_ML_KEM AND NOT NOXTLS_CFG_FEATURE_ML_DSA)
        message(FATAL_ERROR
            "NOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS requires NOXTLS_CFG_FEATURE_ML_KEM and/or NOXTLS_CFG_FEATURE_ML_DSA")
    endif()
    if(NOT NOXTLS_PQ_OFFICIAL_VECTOR_DIR)
        message(FATAL_ERROR
            "Strict official PQ vectors require -DNOXTLS_PQ_OFFICIAL_VECTOR_DIR=<local ACVP vector root>. "
            "Fetch the pinned corpus with: python -I ut/pq/tools/fetch_official_vectors.py --dest <dir>")
    endif()
    if(NOT IS_DIRECTORY "${NOXTLS_PQ_OFFICIAL_VECTOR_DIR}")
        message(FATAL_ERROR
            "NOXTLS_PQ_OFFICIAL_VECTOR_DIR does not exist: ${NOXTLS_PQ_OFFICIAL_VECTOR_DIR}")
    endif()
    if(NOT EXISTS "${NOXTLS_PQ_OFFICIAL_VECTOR_MANIFEST}")
        message(FATAL_ERROR
            "Strict official PQ vector digest lock is missing: ${NOXTLS_PQ_OFFICIAL_VECTOR_MANIFEST}")
    endif()

    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    get_filename_component(_noxtls_pq_official_vector_dir
        "${NOXTLS_PQ_OFFICIAL_VECTOR_DIR}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_BINARY_DIR}")
    get_filename_component(_noxtls_pq_official_vector_manifest
        "${NOXTLS_PQ_OFFICIAL_VECTOR_MANIFEST}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_BINARY_DIR}")
    set(_noxtls_pq_official_vector_output "${CMAKE_CURRENT_BINARY_DIR}/official-vectors")

    set(_noxtls_pq_official_verify_args
        --root "${_noxtls_pq_official_vector_dir}"
        --manifest "${_noxtls_pq_official_vector_manifest}")
    if(NOXTLS_CFG_FEATURE_ML_KEM)
        list(APPEND _noxtls_pq_official_verify_args --require mlkem)
    endif()
    if(NOXTLS_CFG_FEATURE_ML_DSA)
        list(APPEND _noxtls_pq_official_verify_args --require mldsa)
    endif()
    execute_process(
        COMMAND "${Python3_EXECUTABLE}" -I
            "${NOXTLS_PQ_UT_DIR}/tools/verify_official_vectors.py"
            ${_noxtls_pq_official_verify_args}
        RESULT_VARIABLE _noxtls_pq_official_verify_status
        OUTPUT_VARIABLE _noxtls_pq_official_verify_output
        ERROR_VARIABLE _noxtls_pq_official_verify_error)
    if(NOT _noxtls_pq_official_verify_status EQUAL 0)
        message(FATAL_ERROR
            "Strict official PQ vector verification failed. ${_noxtls_pq_official_verify_error}\n"
            "Download the pinned local inputs with: python -I ut/pq/tools/fetch_official_vectors.py --dest <dir>")
    endif()
    message(STATUS "${_noxtls_pq_official_verify_output}")
endif()

function(noxtls_add_pq_test name source)
    cmake_parse_arguments(PQ "" "" "GENERATED_INCLUDE_DIRS;VECTOR_TARGETS" ${ARGN})
    if(NOT EXISTS "${NOXTLS_PQ_UT_DIR}/${source}")
        return()
    endif()
    add_executable(${name}
        "${NOXTLS_PQ_UT_DIR}/${source}"
        "${NOXTLS_PQ_UT_DIR}/pq_test_common.c")
    if(PQ_GENERATED_INCLUDE_DIRS)
        target_include_directories(${name} BEFORE PRIVATE ${PQ_GENERATED_INCLUDE_DIRS})
    endif()
    target_include_directories(${name} PRIVATE
        "${NOXTLS_PQ_UT_DIR}"
        "${NOXTLS_PQ_UT_DIR}/vectors")
    if(PQ_VECTOR_TARGETS)
        add_dependencies(${name} ${PQ_VECTOR_TARGETS})
    endif()
    if(NOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS AND
       (name STREQUAL "pq_mlkem_kat" OR name STREQUAL "pq_mldsa_kat"))
        target_compile_definitions(${name} PRIVATE NOXTLS_PQ_STRICT_OFFICIAL_VECTORS=1)
    endif()
    target_link_libraries(${name} PRIVATE
        noxtls_pkc
        noxtls_drbg
        noxtls_hash
        noxtls_sha3
        noxtls_common)
    add_test(NAME ${name} COMMAND ${name})
    if(NOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS AND
       (name STREQUAL "pq_mlkem_kat" OR name STREQUAL "pq_mldsa_kat"))
        set_tests_properties(${name} PROPERTIES TIMEOUT 7200 LABELS "pq;official;pq_official")
    else()
        set_tests_properties(${name} PROPERTIES TIMEOUT 300 LABELS "pq")
    endif()
endfunction()

if(NOXTLS_CFG_FEATURE_HQC)
    set(NOXTLS_HQC_VECTOR_DIR "" CACHE PATH "Directory containing a generated full hqc_kat_vectors.h")
    noxtls_add_pq_test(pq_hqc_kat hqc_kat_test.c)
    if(NOXTLS_HQC_VECTOR_DIR)
        target_include_directories(pq_hqc_kat BEFORE PRIVATE "${NOXTLS_HQC_VECTOR_DIR}")
    endif()
endif()

if(NOXTLS_CFG_FEATURE_ML_KEM)
    if(NOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS)
        set(_noxtls_pq_mlkem_vectors "${_noxtls_pq_official_vector_output}/mlkem_kat_vectors.h")
        add_custom_command(OUTPUT "${_noxtls_pq_mlkem_vectors}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${_noxtls_pq_official_vector_output}"
            COMMAND "${Python3_EXECUTABLE}" -I
                "${NOXTLS_PQ_UT_DIR}/tools/verify_official_vectors.py"
                --root "${_noxtls_pq_official_vector_dir}"
                --manifest "${_noxtls_pq_official_vector_manifest}" --require mlkem
            COMMAND "${Python3_EXECUTABLE}" -I
                "${NOXTLS_PQ_UT_DIR}/tools/gen_mlkem_vectors.py"
                "${_noxtls_pq_official_vector_dir}" "${_noxtls_pq_mlkem_vectors}"
                --all --parameter-set ML-KEM-1024
                --source-revision d98cad66639bf9d0822129c4bcae7a169fcf9ca6
            DEPENDS
                "${NOXTLS_PQ_UT_DIR}/tools/verify_official_vectors.py"
                "${NOXTLS_PQ_UT_DIR}/tools/gen_mlkem_vectors.py"
                "${NOXTLS_PQ_UT_DIR}/tools/pqvec_common.py"
                "${_noxtls_pq_official_vector_manifest}"
                "${_noxtls_pq_official_vector_dir}/ML-KEM-keyGen-FIPS203/internalProjection.json"
                "${_noxtls_pq_official_vector_dir}/ML-KEM-encapDecap-FIPS203/internalProjection.json"
            VERBATIM)
        add_custom_target(pq_mlkem_official_vectors DEPENDS "${_noxtls_pq_mlkem_vectors}")
        noxtls_add_pq_test(pq_mlkem_kat mlkem_kat_test.c
            GENERATED_INCLUDE_DIRS "${_noxtls_pq_official_vector_output}"
            VECTOR_TARGETS pq_mlkem_official_vectors)
    else()
        noxtls_add_pq_test(pq_mlkem_kat mlkem_kat_test.c)
    endif()
endif()
if(NOXTLS_CFG_FEATURE_ML_DSA)
    if(NOXTLS_CFG_PQC_STRICT_OFFICIAL_VECTORS)
        set(_noxtls_pq_mldsa_vectors "${_noxtls_pq_official_vector_output}/mldsa_kat_vectors.h")
        add_custom_command(OUTPUT "${_noxtls_pq_mldsa_vectors}"
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${_noxtls_pq_official_vector_output}"
            COMMAND "${Python3_EXECUTABLE}" -I
                "${NOXTLS_PQ_UT_DIR}/tools/verify_official_vectors.py"
                --root "${_noxtls_pq_official_vector_dir}"
                --manifest "${_noxtls_pq_official_vector_manifest}" --require mldsa
            COMMAND "${Python3_EXECUTABLE}" -I
                "${NOXTLS_PQ_UT_DIR}/tools/gen_mldsa_vectors.py"
                "${_noxtls_pq_official_vector_dir}" "${_noxtls_pq_mldsa_vectors}"
                --all --parameter-set ML-DSA-87
                --source-revision d98cad66639bf9d0822129c4bcae7a169fcf9ca6
            DEPENDS
                "${NOXTLS_PQ_UT_DIR}/tools/verify_official_vectors.py"
                "${NOXTLS_PQ_UT_DIR}/tools/gen_mldsa_vectors.py"
                "${NOXTLS_PQ_UT_DIR}/tools/pqvec_common.py"
                "${_noxtls_pq_official_vector_manifest}"
                "${_noxtls_pq_official_vector_dir}/ML-DSA-keyGen-FIPS204/internalProjection.json"
                "${_noxtls_pq_official_vector_dir}/ML-DSA-sigGen-FIPS204/internalProjection.json"
                "${_noxtls_pq_official_vector_dir}/ML-DSA-sigVer-FIPS204/internalProjection.json"
            VERBATIM)
        add_custom_target(pq_mldsa_official_vectors DEPENDS "${_noxtls_pq_mldsa_vectors}")
        noxtls_add_pq_test(pq_mldsa_kat mldsa_kat_test.c
            GENERATED_INCLUDE_DIRS "${_noxtls_pq_official_vector_output}"
            VECTOR_TARGETS pq_mldsa_official_vectors)
    else()
        noxtls_add_pq_test(pq_mldsa_kat mldsa_kat_test.c)
        # Compile-time ML-DSA signing cache variants (levels 1 and 2).
        foreach(_mldsa_cache IN ITEMS 1 2)
            set(_mldsa_tgt pq_mldsa_cache${_mldsa_cache}_kat)
            noxtls_add_pq_test(${_mldsa_tgt} mldsa_kat_test.c)
            target_sources(${_mldsa_tgt} PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/pkc/mldsa/noxtls_mldsa.c")
            target_include_directories(${_mldsa_tgt} PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/pkc/mldsa")
            target_compile_definitions(${_mldsa_tgt} PRIVATE
                NOXTLS_MLDSA_SIGN_CACHE=${_mldsa_cache})
        endforeach()
    endif()
endif()
if(NOXTLS_CFG_FEATURE_FALCON)
    noxtls_add_pq_test(pq_falcon_kat falcon_kat_test.c)
endif()
# Cortex-M0+ and RV32 code generation of Falcon's software floating point: no
# branches or 64-bit shift helpers on secret values (issue #133).  Independent of
# the host configuration; skipped when neither cross toolchain is installed.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME falcon_ct_asm_check
        COMMAND "${Python3_EXECUTABLE}" -I "${NOXTLS_PQ_UT_DIR}/check_falcon_ct_asm.py"
                --root "${NOXTLS_PQ_UT_DIR}/../..")
    set_tests_properties(falcon_ct_asm_check PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300 LABELS "pq")
endif()
if(NOXTLS_CFG_FEATURE_SLH_DSA)
    noxtls_add_pq_test(pq_slhdsa_kat slhdsa_kat_test.c)
endif()
if(NOXTLS_CFG_FEATURE_LMS_HSS)
    noxtls_add_pq_test(pq_lms_kat lms_kat_test.c)
endif()
if(NOXTLS_CFG_FEATURE_LMS_HSS OR NOXTLS_CFG_FEATURE_XMSS)
    noxtls_add_pq_test(pq_hbs_api hbs_api_test.c)
endif()

# XMSS / XMSS^MT (RFC 8391, SP 800-208).  pq_xmss_kat (~1 min) runs the h/d = 5
# sets and one vector of each SHA-256 XMSS h = 10 set; NOXTLS_PQ_SLOW_TESTS=ON
# adds pq_xmss_kat_slow (label "slow", ~1 h: all h/d <= 10 vectors, the SHA-256
# h = 16 vectors and a full-lifetime traversal run).
option(NOXTLS_PQ_SLOW_TESTS "Register the slow PQ tests (ctest -L slow)" OFF)
if(NOXTLS_CFG_FEATURE_XMSS)
    noxtls_add_pq_test(pq_xmss_kat xmss_kat_test.c)
    set_tests_properties(pq_xmss_kat PROPERTIES TIMEOUT 900)
    if(NOXTLS_PQ_SLOW_TESTS)
        noxtls_add_pq_test(pq_xmss_kat_slow xmss_kat_test.c)
        target_compile_definitions(pq_xmss_kat_slow PRIVATE XMSS_T_SLOW=1)
        set_tests_properties(pq_xmss_kat_slow PROPERTIES TIMEOUT 14400 LABELS "pq;slow")
    endif()
endif()

# Audit regression tests: ML-KEM explicit-length encaps/decaps, Falcon non-NTRU
# key rejection, LMS/HSS and XMSS re-entrant sign guard.
if(NOXTLS_CFG_FEATURE_ML_KEM OR NOXTLS_CFG_FEATURE_FALCON OR NOXTLS_CFG_FEATURE_LMS_HSS OR NOXTLS_CFG_FEATURE_XMSS)
    noxtls_add_pq_test(pq_pqcurve_hardening pqcurve_hardening_test.c)
endif()

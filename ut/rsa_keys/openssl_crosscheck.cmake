# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# Check NoxTLS-written keys, OAEP ciphertext and PSS signature with the openssl CLI.
# Inputs: TEST_EXE, OPENSSL, WORK_DIR.
execute_process(COMMAND "${OPENSSL}" version OUTPUT_VARIABLE version)
if(NOT version MATCHES "^OpenSSL 3")
    message(STATUS "crosscheck skipped: needs OpenSSL 3")
    return()
endif()
file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}")

function(run)
    execute_process(COMMAND ${ARGN} WORKING_DIRECTORY "${WORK_DIR}"
                    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "command failed (${rc}): ${ARGN}\n${out}\n${err}")
    endif()
    set(LAST_OUT "${out}" PARENT_SCOPE)
endfunction()

execute_process(COMMAND "${TEST_EXE}" --artifacts "${WORK_DIR}" RESULT_VARIABLE rc)
if(rc EQUAL 77)
    message(STATUS "crosscheck skipped: features disabled")
    return()
elseif(NOT rc EQUAL 0)
    message(FATAL_ERROR "artifact generation failed (${rc})")
endif()

foreach(key rsa ec ed25519 x448)
    run("${OPENSSL}" pkey -in ${key}.pem -outform DER -out ${key}.der)
    run("${OPENSSL}" pkey -in ${key}.enc.pem -passin pass:secret -outform DER -out ${key}.enc.der)
    run("${CMAKE_COMMAND}" -E compare_files ${key}.der ${key}.enc.der)
endforeach()
foreach(key rsa ec)
    run("${OPENSSL}" pkey -in ${key}.trad.pem -check -noout)
endforeach()
run("${OPENSSL}" pkey -pubin -in rsa.pub.pem -noout)
run("${OPENSSL}" pkeyutl -decrypt -inkey rsa.pem -in oaep.bin -out oaep.out
    -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha384
    -pkeyopt rsa_oaep_label:6c6162656c)
run("${CMAKE_COMMAND}" -E compare_files msg.bin oaep.out)
run("${OPENSSL}" dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:17
    -verify rsa.pub.pem -signature pss.bin msg.bin)
message(STATUS "openssl cross-check passed")

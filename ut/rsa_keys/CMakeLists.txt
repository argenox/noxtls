# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# RSA-OAEP / PSS, RSASSA-PSS certificates, key serialization, PEM and ASN.1 tests.
# Tests of a disabled feature report "skipped". Vectors: gen_vectors.py.

add_executable(rsa_keys_test rsa_keys_test.c)
target_link_libraries(rsa_keys_test PRIVATE
    noxtls_cert noxtls_certificates noxtls_utility noxtls_pkc noxtls_hash noxtls_encryption noxtls_common)

foreach(test_name
    rsa_oaep_openssl rsa_oaep_roundtrip rsa_oaep_bad_padding rsa_pss_salt rsa_8192
    x509_rsassa_pss x509_rsassa_pss_negative public_key_parse pem_bundle base64url asn1_reader
    key_write key_write_pq key_write_encrypted pem_legacy)
    add_test(NAME ${test_name} COMMAND rsa_keys_test ${test_name})
    set_tests_properties(${test_name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180 LABELS "rsa_keys")
endforeach()

find_program(NOXTLS_OPENSSL_EXECUTABLE openssl)
if(NOXTLS_OPENSSL_EXECUTABLE)
    add_test(NAME rsa_keys_openssl_crosscheck
             COMMAND "${CMAKE_COMMAND}"
                     "-DTEST_EXE=$<TARGET_FILE:rsa_keys_test>"
                     "-DOPENSSL=${NOXTLS_OPENSSL_EXECUTABLE}"
                     "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/openssl_crosscheck"
                     -P "${CMAKE_CURRENT_SOURCE_DIR}/openssl_crosscheck.cmake")
    set_tests_properties(rsa_keys_openssl_crosscheck PROPERTIES TIMEOUT 120 LABELS "rsa_keys;openssl"
                         SKIP_REGULAR_EXPRESSION "crosscheck skipped")
endif()

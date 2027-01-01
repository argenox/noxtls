# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# Certificate/CSR/CRL writers, signers, CA issuance, OCSP, CMS and COSE_Sign1. Tests of a
# feature that is configured off report "skipped". Shares the ut/tls_loopback fixture.
if(NOT NOXTLS_CFG_HAVE_CERT_WRITE)
    return()
endif()

add_executable(x509_ca_test x509_ca_test.c "${NOXTLS_LB_DIR}/lb_alloc.c")
target_link_libraries(x509_ca_test PRIVATE noxtls_lb_fixture noxtls_utility)

foreach(test_name x509_ca_dn x509_ca_cert_writer x509_ca_legacy_time x509_ca_csr_signers x509_ca_mldsa
        x509_ca_legacy_csr_rsa x509_ca_issue x509_ca_crl x509_ca_ocsp x509_ca_cms x509_ca_cose_rfc9052
        x509_ca_cose_roundtrip
        x509_ca_pss x509_ca_issue_limits x509_ca_cms_enveloped x509_ca_pkcs12
        x509_ca_serial_limits
        x509_ca_issue_empty_usage x509_ca_cms_signed_attrs
        x509_ca_cms_auth_enveloped x509_ca_kdf_budget
        x509_ca_cms_auth_attrs x509_ca_issue_names
        x509_ca_cms_consistency)
    add_test(NAME ${test_name} COMMAND x509_ca_test ${test_name})
    set_tests_properties(${test_name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300 LABELS "x509_ca")
endforeach()

find_program(NOXTLS_OPENSSL_EXECUTABLE openssl)
if(NOXTLS_OPENSSL_EXECUTABLE)
    add_test(NAME x509_ca_openssl_interop
             COMMAND "${CMAKE_COMMAND}"
                     "-DTEST_EXE=$<TARGET_FILE:x509_ca_test>"
                     "-DOPENSSL=${NOXTLS_OPENSSL_EXECUTABLE}"
                     "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/openssl_interop"
                     "-DCA=${NOXTLS_CFG_FEATURE_X509_CA}"
                     "-DOCSP=${NOXTLS_CFG_FEATURE_OCSP}"
                     "-DCMS=${NOXTLS_CFG_FEATURE_CMS}"
                     "-DOAEP=${NOXTLS_CFG_FEATURE_RSA_OAEP}"
                     "-DPSS=${NOXTLS_CFG_FEATURE_X509_RSASSA_PSS}"
                     "-DPKCS12=${NOXTLS_CFG_FEATURE_PKCS12}"
                     -P "${CMAKE_CURRENT_SOURCE_DIR}/openssl_interop.cmake")
    set_tests_properties(x509_ca_openssl_interop PROPERTIES TIMEOUT 600 LABELS "x509_ca;openssl")
endif()

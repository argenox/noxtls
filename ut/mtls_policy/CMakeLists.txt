# Mutual-TLS certificate policy tests: raw X.509 extension lookup and
# per-context client-certificate verification for TLS 1.2 servers.
add_executable(x509_extension_lookup_test x509_extension_lookup_test.c)
target_include_directories(x509_extension_lookup_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(x509_extension_lookup_test PRIVATE noxtls_common noxtls_cert)
add_test(NAME x509_extension_lookup_test COMMAND x509_extension_lookup_test)

# A loopback test: it needs both the client and the server role.
if(TARGET noxtls_tls AND NOXTLS_CFG_FEATURE_TLS12 AND
   NOXTLS_CFG_FEATURE_TLS_CLIENT AND NOXTLS_CFG_FEATURE_TLS_SERVER)
    add_executable(tls12_client_verify_policy_test tls12_client_verify_policy_test.c)
    target_include_directories(tls12_client_verify_policy_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(tls12_client_verify_policy_test PRIVATE noxtls_common noxtls_tls noxtls_cert noxtls_pkc)
    add_test(NAME tls12_client_verify_policy_test COMMAND tls12_client_verify_policy_test)
endif()

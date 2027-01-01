# SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
# End-to-end TLS loopback regression tests: both endpoints in one process over an
# in-memory link. Each scenario is registered as its own ctest (separate process),
# so library-global state (session caches, trust store) cannot leak between them.
# lb_alloc.c replaces noxtls_memory.c in these executables to check for leaks,
# double frees and heap overruns.

set(NOXTLS_LB_DIR "${CMAKE_CURRENT_SOURCE_DIR}" CACHE INTERNAL "Shared loopback fixture directory")

add_library(noxtls_lb_fixture STATIC
    lb_fixture.c
    loopback_pki.c
)
target_include_directories(noxtls_lb_fixture PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../.."
    "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib"
)
target_compile_definitions(noxtls_lb_fixture PUBLIC NOXTLS_TEST_ALLOCATOR_FAULT_INJECTION=1)
target_link_libraries(noxtls_lb_fixture PUBLIC noxtls_tls noxtls_cert noxtls_pkc noxtls_drbg noxtls_common)

# noxtls_lb_add_suite(<exe> <source> <test names...>)
function(noxtls_lb_add_suite exe source)
    # lb_alloc.c is an object of the executable (not an archive member) so its
    # noxtls_malloc/noxtls_free definitions always win over libnoxtls_common.
    add_executable(${exe} ${source} "${NOXTLS_LB_DIR}/lb_alloc.c")
    target_link_libraries(${exe} PRIVATE noxtls_lb_fixture)
    foreach(test_name ${ARGN})
        add_test(NAME ${test_name} COMMAND ${exe} ${test_name})
        set_tests_properties(${test_name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "tls_loopback")
    endforeach()
endfunction()

# Asynchronous private-key operations in the crypto provider.
if(NOXTLS_CFG_FEATURE_ASYNC_PRIVATE_KEY AND NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND
   NOXTLS_CFG_FEATURE_RSA AND NOXTLS_CFG_FEATURE_ECDSA)
    set(_async_cases async_tls13_server_rsa async_tls13_client_rsa async_tls13_client_ecdsa
        async_tls12_server_rsa async_tls12_client_rsa async_tls12_client_ecdsa
        async_tls12_blocking_server async_tls12_blocking_client async_tls12_rsa_decrypt
        async_abandoned async_failure)
    if(NOXTLS_CFG_FEATURE_DTLS)
        list(APPEND _async_cases async_dtls13_server_rsa)
    endif()
    if(NOXTLS_CFG_FEATURE_TLS13_POST_HANDSHAKE_AUTH)
        list(APPEND _async_cases async_tls13_pha_rsa async_tls13_pha_ecdsa)
        if(NOXTLS_CFG_FEATURE_DTLS)
            list(APPEND _async_cases async_dtls13_pha_ecdsa)
        endif()
    endif()
    noxtls_lb_add_suite(tls_async_test tls_async_test.c ${_async_cases})
endif()

# Signature scheme and suite preference regressions.
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_RSA AND NOXTLS_CFG_FEATURE_ECDSA)
    set(_sigalg_cases tls13_server_signature_schemes tls13_client_certificate_schemes
        tls13_rsa_pss_key_types tls13_prefer_chacha20_flag)
    if(NOXTLS_CFG_FEATURE_FALCON)
        list(APPEND _sigalg_cases tls13_falcon_authentication)
    endif()
    noxtls_lb_add_suite(sigalg_regression_test sigalg_regression_test.c ${_sigalg_cases})
endif()

# Optional protocol features (tls_features_test.c): one ctest per enabled feature.
set(_feature_cases "")
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_ECDHE_MLKEM)
    list(APPEND _feature_cases tls13_ecdhe_mlkem)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS_ECDHE_BRAINPOOL)
    list(APPEND _feature_cases tls_brainpool_groups)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS_CERTIFICATE_AUTHORITIES)
    list(APPEND _feature_cases tls_certificate_authorities)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_POST_HANDSHAKE_AUTH)
    list(APPEND _feature_cases tls13_post_handshake_auth)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS_PEEK)
    list(APPEND _feature_cases tls_pending_peek)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_OCSP_STAPLING)
    list(APPEND _feature_cases tls13_ocsp_stapling)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_MAX_FRAGMENT_LENGTH)
    list(APPEND _feature_cases tls13_max_fragment_length)
endif()
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS12_RECORD_SIZE_LIMIT)
    list(APPEND _feature_cases tls12_record_size_limit)
endif()
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_DTLS AND NOXTLS_CFG_FEATURE_DTLS12_NONBLOCKING)
    list(APPEND _feature_cases dtls12_nonblocking_handshake)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_DTLS AND NOXTLS_CFG_FEATURE_TLS_UNIFIED_DTLS)
    list(APPEND _feature_cases unified_dtls_connection)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_DUAL_IDENTITY)
    list(APPEND _feature_cases tls13_dual_identity)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_RAW_PUBLIC_KEY)
    list(APPEND _feature_cases tls13_raw_public_key)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_CERT_COMPRESSION)
    list(APPEND _feature_cases tls13_certificate_compression)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_DTLS AND NOXTLS_CFG_FEATURE_DTLS_SRTP)
    list(APPEND _feature_cases dtls_srtp)
endif()
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS12_RECORD_SIZE_LIMIT)
    list(APPEND _feature_cases tls12_combined_features)
endif()
if(_feature_cases)
    noxtls_lb_add_suite(tls_features_test tls_features_test.c ${_feature_cases})
endif()

# Interoperability of the optional features with the openssl CLI over localhost.
set(_feature_interop_cases "")
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_ECDHE_MLKEM)
    list(APPEND _feature_interop_cases client_secp256r1mlkem768 server_secp256r1mlkem768
         client_secp384r1mlkem1024 server_secp384r1mlkem1024)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_OCSP_STAPLING)
    list(APPEND _feature_interop_cases client_ocsp server_ocsp)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_MAX_FRAGMENT_LENGTH)
    list(APPEND _feature_interop_cases client_mfl server_mfl)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS_ECDHE_BRAINPOOL)
    list(APPEND _feature_interop_cases client_bp13 server_bp13)
    if(NOXTLS_CFG_FEATURE_TLS12)
        list(APPEND _feature_interop_cases client_bp12 server_bp12)
    endif()
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_TLS13_POST_HANDSHAKE_AUTH)
    list(APPEND _feature_interop_cases client_pha server_pha)
endif()
if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_RSA)
    list(APPEND _feature_interop_cases client_cvsha384 client_cvnomatch)
endif()
if(_feature_interop_cases AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    find_program(NOXTLS_OPENSSL_EXECUTABLE openssl)
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(NOXTLS_OPENSSL_EXECUTABLE AND Python3_Interpreter_FOUND)
        add_executable(feature_interop_peer feature_interop_peer.c "${NOXTLS_LB_DIR}/lb_alloc.c")
        target_link_libraries(feature_interop_peer PRIVATE noxtls_lb_fixture)
        if(WIN32)
            target_link_libraries(feature_interop_peer PRIVATE ws2_32)
        endif()
        foreach(case_name ${_feature_interop_cases})
            add_test(NAME feature_interop_${case_name}
                     COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/feature_openssl_interop.py"
                             --openssl "${NOXTLS_OPENSSL_EXECUTABLE}"
                             --peer "$<TARGET_FILE:feature_interop_peer>"
                             --case ${case_name})
            set_tests_properties(feature_interop_${case_name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 90
                                 LABELS "openssl_interop")
        endforeach()
        # The same with another socket taking any port picked before a server starts.
        list(GET _feature_interop_cases 0 case_name)
        add_test(NAME interop_port_race_feature
                 COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/interop_port_race.py"
                         "${CMAKE_CURRENT_SOURCE_DIR}/feature_openssl_interop.py"
                         --openssl "${NOXTLS_OPENSSL_EXECUTABLE}"
                         --peer "$<TARGET_FILE:feature_interop_peer>"
                         --case ${case_name})
        set_tests_properties(interop_port_race_feature PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 90
                             LABELS "openssl_interop")
    endif()
endif()

if(NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_HQC)
    set(_hqc_cases tls13_hqc_key_exchange)
    if(NOXTLS_CFG_FEATURE_DTLS)
        list(APPEND _hqc_cases dtls13_hqc_key_exchange)
    endif()
    noxtls_lb_add_suite(hqc_loopback_test hqc_loopback_test.c ${_hqc_cases})
endif()

if(NOXTLS_CFG_FEATURE_TLS13)
    noxtls_lb_add_suite(tls13_loopback_test tls13_loopback_test.c
        tls13_x25519_aes128gcm
        tls13_p256_aes256gcm
        tls13_p384_chacha20
        tls13_prefer_chacha20
        tls13_aes128ccm
        tls13_aes128ccm8
        tls13_ecdsa_chain
        tls13_rsa_pss_server
        tls13_ed25519_server
        tls13_missing_intermediate
        tls13_hostname_san_wildcard
        tls13_hostname_mismatch
        tls13_untrusted_ca
        tls13_mtls_ecdsa
        tls13_peer_cert_retention
        tls13_mtls_rsa_client
        tls13_mtls_optional_no_cert
        tls13_mtls_required_missing
        tls13_mtls_untrusted_client
        tls13_resumption_ticket
        tls13_resumption_bad_ticket
        tls13_resumption_long_ticket
        tls13_early_data
        tls13_early_data_multi_record
        tls13_key_update
        tls13_exporter_channel_binding
        tls13_data_small_reads
        tls13_data_interleaved
        tls13_fragmented_transport
        tls13_record_size_limit
        tls13_server_close
        tls13_alloc_failure_sweep
    )
endif()

if(NOXTLS_CFG_FEATURE_TLS12 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    noxtls_lb_add_suite(tls12_loopback_test tls12_loopback_test.c
        tls12_exporter_rfc5705
        tls12_ecdhe_ecdsa_aes128gcm
        tls12_ecdhe_ecdsa_aes256gcm
        tls12_ecdhe_ecdsa_chacha20
        tls12_ecdhe_ecdsa_aes128ccm
        tls12_ecdhe_ecdsa_aes128cbc_sha256
        tls12_ecdhe_ecdsa_aes256cbc_sha384
        tls12_ecdhe_rsa_aes128gcm
        tls12_ecdhe_rsa_aes256gcm
        tls12_ecdhe_rsa_chacha20
        tls12_ecdhe_rsa_aes128cbc_sha
        tls12_default_negotiation
        tls12_hostname_mismatch
        tls12_untrusted_ca
        tls12_missing_intermediate
        tls12_mtls_ecdsa
        tls12_mtls_rsa
        tls12_mtls_peer_certificate
        tls12_mtls_required_missing
        tls12_ticket_resumption
        tls12_ticket_bound_to_server_name
        tls12_ccs_refused_after_handshake
        tls12_session_export_import
        tls12_secure_renegotiation_info
        tls12_ocsp_stapling_handshake
        tls12_max_fragment_length
        tls12_data_small_reads
        tls12_data_interleaved
        tls12_fragmented_transport
        tls12_alloc_failure_sweep
        tls12_mtls_ecdsa_cv_sha256_prf_sha384
        tls12_mtls_rsa_cv_sha256_prf_sha384
        tls12_mtls_ecdsa_cbc_sha384
        tls12_mtls_ecdsa_cv_same_hash
        tls12_mtls_optional_no_cert
        tls12_ems_on
        tls12_ems_off
        tls12_ems_resumption
        tls12_ems_resumption_upgrade
        tls10_rsa_cbc_handshake
        tls11_rsa_cbc_handshake
        tls12_alloc_failure_sweep_mtls
        tls12_client_hello_no_legacy_offer
        tls12_server_rejects_legacy_only_client
        tls12_server_rejects_sha1_signature_algorithms
        tls12_client_rejects_unoffered_suite
        tls12_client_rejects_sha1_server_key_exchange
        unified_client_rejects_unoffered_tls12_suite
        tls12_legacy_static_rsa_cbc
    )
endif()

if(NOXTLS_CFG_FEATURE_DTLS AND NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13)
    if(NOXTLS_CONFIG_STATIC_MEMORY)
        # Static memory covers the DTLS 1.3 connection; DTLS 1.2 stays a heap-configuration test.
        noxtls_lb_add_suite(dtls_loopback_test dtls_loopback_test.c
            dtls13_ecdsa_handshake_data
            dtls13_chacha20_handshake_data
            dtls13_forged_first_client_hello
            dtls13_retransmit_record_numbers
            dtls13_key_update_before_final_ack
        )
    else()
        noxtls_lb_add_suite(dtls_loopback_test dtls_loopback_test.c
            dtls13_ecdsa_handshake_data
            dtls13_chacha20_handshake_data
            dtls13_forged_first_client_hello
            dtls13_retransmit_record_numbers
            dtls13_key_update_before_final_ack
            dtls12_ecdsa_gcm_handshake_data
            dtls12_mtls_sha384_handshake_data
            dtls12_forged_first_client_hello
        )
    endif()
endif()

if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    noxtls_lb_add_suite(unified_loopback_test unified_loopback_test.c
        unified_tls13_negotiation
        unified_downgrade_to_tls12_server
        unified_downgrade_extensionless_server_hello
        unified_downgrade_coalesced_server_hello
        tls12_client_coalesced_server_hello
        tls12_client_broken_server_flight
        tls12_public_skx_reader_coalesced
        unified_tls12_client_auto_server
        unified_tls13_fixed_both
        unified_version_mismatch
        unified_mtls_ecdsa_client
        unified_tls13_resumption
        unified_tls12_resumption
        unified_tls12_resumption_bound_to_server_name
        unified_maximum_record_payload
        unified_fragmented_transport
        unified_server_fixed_version
        unified_allow_ok_p384
        unified_allow_ok_p256
        unified_allow_bad_suite
        unified_allow_bad_sig
        unified_handshake_reentry_after_want_write
        unified_r2_policy_and_version_floor
    )
endif()

# Server session state: stateless tickets and session cache callbacks.
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    set(_session_cases "")
    if(NOXTLS_CFG_FEATURE_TLS_STATELESS_TICKETS)
        list(APPEND _session_cases session_stateless_rotation session_stateless_app_key
            session_ticket_key_count session_ticket_key_age)
    endif()
    if(NOXTLS_CFG_FEATURE_TLS_SESSION_CACHE_CALLBACKS)
        list(APPEND _session_cases session_cache_callbacks)
    endif()
    if(NOXTLS_CFG_FEATURE_DTLS12_CID)
        list(APPEND _session_cases session_dtls12_cid)
    endif()
    if(NOXTLS_CFG_FEATURE_TLS_CONTEXT_SERIALIZATION)
        list(APPEND _session_cases session_context_save_load session_context_generation)
    endif()
    if(_session_cases)
        noxtls_lb_add_suite(session_test session_test.c ${_session_cases})
    endif()
endif()

# Session resumption of the NoxTLS client against openssl s_server.
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    find_program(NOXTLS_OPENSSL_EXECUTABLE openssl)
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(NOXTLS_OPENSSL_EXECUTABLE AND Python3_Interpreter_FOUND)
        add_executable(session_interop_peer session_interop_peer.c lb_alloc.c)
        target_link_libraries(session_interop_peer PRIVATE noxtls_lb_fixture)
        if(WIN32)
            target_link_libraries(session_interop_peer PRIVATE ws2_32)
        endif()
        foreach(case_name tls13_resume tls13_resume_client_cert tls12_resume)
            add_test(NAME session_interop_${case_name}
                     COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/session_openssl_interop.py"
                             --openssl "${NOXTLS_OPENSSL_EXECUTABLE}"
                             --peer "$<TARGET_FILE:session_interop_peer>"
                             --pki "${CMAKE_CURRENT_SOURCE_DIR}/loopback_pki.c"
                             --work-dir "${CMAKE_CURRENT_BINARY_DIR}/session_interop"
                             --case ${case_name})
            set_tests_properties(session_interop_${case_name} PROPERTIES TIMEOUT 90 LABELS "openssl_interop")
        endforeach()
        add_test(NAME interop_port_race_session
                 COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/interop_port_race.py"
                         "${CMAKE_CURRENT_SOURCE_DIR}/session_openssl_interop.py"
                         --openssl "${NOXTLS_OPENSSL_EXECUTABLE}"
                         --peer "$<TARGET_FILE:session_interop_peer>"
                         --pki "${CMAKE_CURRENT_SOURCE_DIR}/loopback_pki.c"
                         --work-dir "${CMAKE_CURRENT_BINARY_DIR}/session_interop_race"
                         --case tls13_resume)
        set_tests_properties(interop_port_race_session PROPERTIES TIMEOUT 90 LABELS "openssl_interop")
    endif()
endif()

# TLS 1.3 / DTLS 1.3 peer-input limits, ticket binding and client-certificate trust.
if(NOXTLS_CFG_FEATURE_DTLS AND NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13)
    noxtls_lb_add_suite(tls13_hardening_test tls13_hardening_test.c
        tls13_mtls_empty_trust_store
        tls13_mtls_client_auth_eku
        tls12_mtls_empty_trust_store
        tls12_session_stores_clear
        tls13_record_size_limit_minimum
        tls13_key_update_flood
        tls13_nst_duplicate_extensions
        tls13_server_hello_extension_count
        tls13_extension_placement
        tls13_ticket_binding
        tls13_context_free_wipes
        tls13_provider_certificate_verify
        tls13_short_client_hello
        dtls13_unauthenticated_datagrams
        tls13_r2_early_data_optin_and_replay
        tls13_r2_plaintext_alert_and_empty_records
        tls13_extension_messages
        tls13_r2_nst_role_and_validation
        tls13_r2_mtls_resumption_binding
        tls13_r2_server_hello_validation
        tls13_r2_record_seq_and_aead_limits
        tls13_r2_alpn_and_extensions_strict
        dtls13_r2_cid_epoch_and_stateless
        dtls13_psk_cookie_before_binder
    )
endif()

# TLS / DTLS security and debugging fixes (server name, hybrid secret, KeyUpdate, key log).
set(_sec_cases sec_hybrid_secret_order sec_keylog_callback)
if(NOXTLS_CFG_FEATURE_TLS13)
    list(APPEND _sec_cases sec_tls13_name_required sec_tls13_hostname_mismatch_code)
    list(APPEND _sec_cases sec_tls13_key_update_limit)
    list(APPEND _sec_cases sec_tls13_fragmented_server_hello sec_tls13_offered_groups)
    if(NOXTLS_CFG_FEATURE_DTLS)
        list(APPEND _sec_cases sec_dtls13_key_update_limit)
    endif()
endif()
if(NOXTLS_CFG_FEATURE_TLS12 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    list(APPEND _sec_cases sec_tls12_name_required sec_tls12_hostname_mismatch_code)
endif()
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    list(APPEND _sec_cases sec_unified_name_required)
    list(APPEND _sec_cases sec_role_checks sec_psk_client_auth)
endif()
if(NOXTLS_CFG_FEATURE_DTLS AND NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND
   NOT NOXTLS_CONFIG_STATIC_MEMORY)
    list(APPEND _sec_cases sec_dtls_reassembly_cap sec_dtls13_bad_client_hello sec_dtls12_bad_client_hello
        sec_dtls13_client_ignores_alert sec_dtls12_client_ignores_alert)
    list(APPEND _sec_cases sec_dtls13_truncated_record sec_dtls13_anti_amplification_wait sec_dtls13_new_cid_ack
        sec_dtls13_lost_fragment_ack sec_dtls13_record_size_limit_fragments
        sec_dtls13_key_update_retransmit)
endif()
if(NOXTLS_CFG_FEATURE_TLS12 OR NOXTLS_CFG_FEATURE_TLS13)
    noxtls_lb_add_suite(tls_security_test tls_security_test.c ${_sec_cases})
endif()

# The record dump is a compile-time option: build the record layer of this test with it.
if(NOXTLS_CFG_FEATURE_TLS13 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    add_executable(tls_record_dump_test tls_security_test.c "${NOXTLS_LB_DIR}/lb_alloc.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../noxtls-lib/tls/noxtls_tls_common.c")
    target_compile_definitions(tls_record_dump_test PRIVATE NOXTLS_TLS_RECORD_DUMP=1)
    target_link_libraries(tls_record_dump_test PRIVATE noxtls_lb_fixture)
    add_test(NAME sec_record_dump COMMAND tls_record_dump_test sec_record_dump)
    set_tests_properties(sec_record_dump PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "tls_loopback")
endif()

# Pre-shared keys: TLS 1.2 / DTLS 1.2 PSK suites and the TLS 1.3 server PSK lookup.
set(_psk_cases "")
if(NOXTLS_CFG_FEATURE_TLS12_PSK AND NOXTLS_CFG_FEATURE_TLS13 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    list(APPEND _psk_cases
        psk_tls12_suite_table psk_tls12_psk psk_tls12_dhe_psk psk_tls12_dhe_psk_group_limit psk_tls12_ecdhe_psk psk_tls12_rsa_psk
        psk_tls12_default_negotiation psk_tls12_callbacks_and_hint psk_tls12_wrong_key
        psk_tls12_unknown_identity psk_tls12_callback_errors psk_tls12_malformed_client_key_exchange
        psk_tls12_malformed_server_key_exchange psk_tls12_server_policy psk_tls12_no_resumption
        psk_tls12_client_auth_opt_in
        psk_tls12_fragmented_transport psk_tls12_api_arguments psk_tls12_alloc_failure_sweep
        psk_unified_tls12 psk_unified_no_downgrade)
    if(NOXTLS_CFG_FEATURE_DTLS)
        list(APPEND _psk_cases
            psk_dtls12_psk_ccm8 psk_dtls12_dhe_psk psk_dtls12_ecdhe_psk psk_dtls12_all_suites
            psk_dtls12_datagram_loss psk_dtls12_failures)
    endif()
endif()
if(NOXTLS_CFG_FEATURE_TLS13_PSK_CALLBACK AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    list(APPEND _psk_cases
        psk_tls13_multi_identity psk_tls13_rejection psk_tls13_static_and_callback psk_unified_tls13)
    if(NOXTLS_CFG_FEATURE_DTLS)
        list(APPEND _psk_cases psk_dtls13_multi_identity)
    endif()
endif()
if(_psk_cases)
    noxtls_lb_add_suite(psk_loopback_test psk_loopback_test.c ${_psk_cases})
endif()

# TLS 1.2 / DTLS 1.2 PSK interoperability with the openssl CLI over localhost.
if(NOXTLS_CFG_FEATURE_TLS12_PSK AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    find_program(NOXTLS_OPENSSL_EXECUTABLE openssl)
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(NOXTLS_OPENSSL_EXECUTABLE AND Python3_Interpreter_FOUND)
        add_executable(psk_interop_peer psk_interop_peer.c)
        target_link_libraries(psk_interop_peer PRIVATE noxtls_tls noxtls_cert noxtls_pkc noxtls_drbg noxtls_common)
        if(WIN32)
            target_link_libraries(psk_interop_peer PRIVATE ws2_32)
        endif()
        set(_psk_interop_cases
            client_tls_psk_aes128gcm client_tls_psk_aes128ccm8 client_tls_psk_aes256gcm
            client_tls_dhe_psk_aes128gcm client_tls_ecdhe_psk_chacha20
            client_dtls_psk_aes128ccm8 client_dtls_psk_aes128gcm client_dtls_ecdhe_psk_chacha20
            server_tls_psk_aes128gcm server_tls_psk_aes128ccm server_tls_psk_chacha20
            server_tls_dhe_psk_aes128ccm8 server_tls_ecdhe_psk_chacha20
            server_dtls_psk_aes128ccm8 server_dtls_psk_aes256ccm8 server_dtls_dhe_psk_aes128gcm)
        if(NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES)
            list(APPEND _psk_interop_cases
                client_tls_psk_aes128cbc server_tls_psk_aes256cbc client_tls_ecdhe_psk_aes256cbc
                server_tls_ecdhe_psk_aes128cbc server_dtls_dhe_psk_aes128cbc)
        endif()
        foreach(case_name ${_psk_interop_cases})
            add_test(NAME psk_interop_${case_name}
                     COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/psk_openssl_interop.py"
                             --openssl "${NOXTLS_OPENSSL_EXECUTABLE}"
                             --peer "$<TARGET_FILE:psk_interop_peer>"
                             --case ${case_name})
            set_tests_properties(psk_interop_${case_name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 90
                                 LABELS "openssl_interop")
        endforeach()
        # Both roles, TCP and UDP, with another socket taking any port picked in advance.
        foreach(case_name client_tls_dhe_psk_aes128gcm server_tls_dhe_psk_aes128ccm8
                          client_dtls_psk_aes128gcm server_dtls_psk_aes128ccm8)
            add_test(NAME interop_port_race_psk_${case_name}
                     COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/interop_port_race.py"
                             "${CMAKE_CURRENT_SOURCE_DIR}/psk_openssl_interop.py"
                             --openssl "${NOXTLS_OPENSSL_EXECUTABLE}"
                             --peer "$<TARGET_FILE:psk_interop_peer>"
                             --case ${case_name})
            set_tests_properties(interop_port_race_psk_${case_name} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 90
                                 LABELS "openssl_interop")
        endforeach()
    endif()
endif()

# NoxTLS <-> OpenSSL interoperability over localhost TCP (applications/tlscurl as the
# NoxTLS client, applications/https_server as the NoxTLS server). Registered only when
# the openssl CLI, Python 3 and both applications are available. The applications are
# added after ut/ by the root CMakeLists, so registration is deferred to the end of
# the top-level directory.
find_program(NOXTLS_OPENSSL_EXECUTABLE openssl)
find_package(Python3 COMPONENTS Interpreter QUIET)
set(NOXTLS_LB_INTEROP_CASES
    client_tls13
    client_tls13_hrr
    client_tls13_chacha20
    client_tls13_aes256
    client_tls12_gcm
    client_tls12_chacha20
    client_tls12_ems_sha384
    client_tls13_alpn
    client_tls12_alpn
    client_tls13_spki_pin
    server_tls13
    server_tls13_chacha20
    server_tls13_p256
    server_tls13_rsa
    server_tls13_resumption
    server_tls12_rsa
    server_tls12_rsa_chacha20
    server_tls12_session_id_resumption
    server_tls12_ticket_resumption
    server_tls12_ems_sha384
    server_tls12_mtls_rsa_pss_sha384
    server_tls12_mtls_rsa_pkcs1_sha384
    server_tls12_mtls_ecdsa_sha256_prf_sha384
    server_tls12_mtls_no_resumption
    client_tls12_cbc_only_server
    client_tls12_sha1_only_server
    server_tls12_cbc_only_client
    server_tls12_sha1_only_client
    CACHE INTERNAL "openssl_interop.py cases registered as ctests")

# The legacy-policy cases expect a refusal by default and a working handshake when the
# corresponding opt-in is enabled.
set(NOXTLS_LB_INTEROP_FLAGS "")
if(NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES)
    list(APPEND NOXTLS_LB_INTEROP_FLAGS --legacy-suites)
endif()
if(NOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES AND NOXTLS_CFG_FEATURE_SHA1)
    list(APPEND NOXTLS_LB_INTEROP_FLAGS --sha1-sigs)
endif()
set(NOXTLS_LB_INTEROP_FLAGS "${NOXTLS_LB_INTEROP_FLAGS}" CACHE INTERNAL "openssl_interop.py build-policy flags")

function(noxtls_lb_register_interop src_dir bin_dir python openssl)
    if(NOT (TARGET tlscurl AND TARGET https_server))
        message(STATUS "OpenSSL interop tests skipped: tlscurl/https_server not built")
        return()
    endif()
    foreach(case_name ${NOXTLS_LB_INTEROP_CASES})
        add_test(NAME interop_${case_name}
                 COMMAND "${python}" "${src_dir}/openssl_interop.py"
                         --openssl "${openssl}"
                         --tlscurl "$<TARGET_FILE:tlscurl>"
                         --https-server "$<TARGET_FILE:https_server>"
                         --pki "${src_dir}/loopback_pki.c"
                         --work-dir "${bin_dir}/interop"
                         --case ${case_name}
                         ${NOXTLS_LB_INTEROP_FLAGS})
        set_tests_properties(interop_${case_name} PROPERTIES TIMEOUT 90 LABELS "openssl_interop")
    endforeach()
    # One case per server program with another socket taking any port picked in advance.
    foreach(case_name client_tls13 server_tls13)
        add_test(NAME interop_port_race_${case_name}
                 COMMAND "${python}" "${src_dir}/interop_port_race.py" "${src_dir}/openssl_interop.py"
                         --openssl "${openssl}"
                         --tlscurl "$<TARGET_FILE:tlscurl>"
                         --https-server "$<TARGET_FILE:https_server>"
                         --pki "${src_dir}/loopback_pki.c"
                         --work-dir "${bin_dir}/interop_race"
                         --case ${case_name}
                         ${NOXTLS_LB_INTEROP_FLAGS})
        set_tests_properties(interop_port_race_${case_name} PROPERTIES TIMEOUT 90 LABELS "openssl_interop")
    endforeach()
endfunction()

if(NOXTLS_OPENSSL_EXECUTABLE AND Python3_Interpreter_FOUND AND BUILD_APPLICATIONS AND NOT NOXTLS_CONFIG_STATIC_MEMORY AND
   NOT (CMAKE_VERSION VERSION_LESS 3.19))
    # DEFER evaluates its arguments when the call runs: bake the current values in.
    cmake_language(EVAL CODE "cmake_language(DEFER DIRECTORY [[${CMAKE_SOURCE_DIR}]] CALL noxtls_lb_register_interop [[${CMAKE_CURRENT_SOURCE_DIR}]] [[${CMAKE_CURRENT_BINARY_DIR}]] [[${Python3_EXECUTABLE}]] [[${NOXTLS_OPENSSL_EXECUTABLE}]])")
endif()

# An empty handshake record is answered with one fatal alert (tls_empty_record_test.c).
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_ECDH AND NOXTLS_CFG_FEATURE_ECDSA AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    set(_empty_cases "")
    set(_empty_protos tls12)
    if(NOXTLS_CFG_FEATURE_TLS13)
        list(APPEND _empty_protos tls13)
    endif()
    foreach(_proto ${_empty_protos})
        foreach(_end client_blocking client_poll server_blocking server_poll)
            list(APPEND _empty_cases empty_record_${_proto}_${_end})
        endforeach()
    endforeach()
    foreach(_end client_resume_blocking client_resume_poll server_resume_blocking server_resume_poll)
        list(APPEND _empty_cases empty_record_tls12_${_end})
    endforeach()
    if(NOXTLS_CFG_FEATURE_DTLS)
        list(APPEND _empty_cases empty_record_dtls12_client_blocking empty_record_dtls12_server_blocking)
        if(NOXTLS_CFG_FEATURE_DTLS12_NONBLOCKING)
            list(APPEND _empty_cases empty_record_dtls12_client_poll empty_record_dtls12_server_poll)
        endif()
    endif()
    # The same positions with the peer's fatal alert: it is never answered.
    foreach(_case ${_empty_cases})
        string(REPLACE empty_record_ peer_alert_ _alert_case ${_case})
        list(APPEND _alert_cases ${_alert_case})
    endforeach()
    if(NOXTLS_CFG_FEATURE_TLS13)
        list(APPEND _alert_cases peer_alert_tls13_split_client_hello peer_alert_tls13_split_server_hello)
        if(NOXTLS_CFG_FEATURE_DTLS)
            list(APPEND _alert_cases peer_alert_dtls13_client peer_alert_dtls13_server
                peer_alert_dtls13_server_no_cookie)
        endif()
    endif()
    # Plaintext alerts after the handshake keys, and split ClientHellos (issue 320).
    if(NOXTLS_CFG_FEATURE_TLS13)
        foreach(_end client_blocking client_poll server_blocking server_poll)
            list(APPEND _alert_cases plain_alert_tls13_${_end})
        endforeach()
        list(APPEND _alert_cases split_hello_tls13_accept split_hello_accept_auto split_hello_unified
            split_hello_tls13_connect first_record_tls13_client wrong_message_tls13_client
            wrong_message_tls13_server)
        if(NOXTLS_CFG_FEATURE_DTLS)
            list(APPEND _alert_cases plain_alert_dtls13_client plain_alert_dtls13_server)
        endif()
    endif()
    # Record size limits on receive (issue 325).
    foreach(_end client_blocking client_poll server_blocking server_poll)
        list(APPEND _alert_cases record_limits_tls12_${_end})
        if(NOXTLS_CFG_FEATURE_TLS13)
            list(APPEND _alert_cases record_limits_tls13_${_end})
        endif()
    endforeach()
    # DTLS records too short for a handshake fragment are discarded.
    if(NOXTLS_CFG_FEATURE_DTLS)
        list(APPEND _short_cases dtls_short_record_dtls12_client_blocking dtls_short_record_dtls12_server_blocking)
        if(NOXTLS_CFG_FEATURE_DTLS12_NONBLOCKING)
            list(APPEND _short_cases dtls_short_record_dtls12_client_poll dtls_short_record_dtls12_server_poll)
        endif()
        if(NOXTLS_CFG_FEATURE_TLS13)
            list(APPEND _short_cases dtls_short_record_dtls13_client dtls_short_record_dtls13_server)
        endif()
    endif()
    noxtls_lb_add_suite(tls_empty_record_test tls_empty_record_test.c ${_empty_cases} ${_alert_cases} ${_short_cases})
endif()

# TLS 1.2 / DTLS 1.2 issue tracker regressions (tls12_issues_test.c).
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_RSA AND NOXTLS_CFG_FEATURE_ECDSA AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    set(_tls12_issue_cases tls12_issue_accept_nonblocking_no_alert tls12_issue_rpk_handshake tls12_issue_client_rpk
        tls12_issue_provider_rsa_pss tls12_issue_ecdhe_helper_ecdsa tls12_issue_accept_auto_nonblocking
        tls12_issue_poll_accept_alerts tls12_issue_session_trust
        tls12_issue_certificate_alerts tls12_issue_finish_alerts)
    if(NOXTLS_CFG_FEATURE_DH)
        list(APPEND _tls12_issue_cases tls12_issue_ffdhe_offered_group tls12_issue_ffdhe_max_group tls12_issue_ffdhe_alerts)
        if(NOXTLS_CFG_FEATURE_ECDH AND NOXTLS_CFG_FEATURE_ECDSA)
            list(APPEND _tls12_issue_cases tls12_issue_ske_alerts tls12_issue_ske_helper_alerts
                tls12_issue_cke_helper_alerts
                tls12_issue_helper_record_limits)
        endif()
        if(NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES)
            list(APPEND _tls12_issue_cases tls12_issue_legacy_suites_run)
        endif()
        if(NOXTLS_CFG_FEATURE_ARIA AND NOXTLS_CFG_FEATURE_ARIA_CAMELLIA_AEAD)
            list(APPEND _tls12_issue_cases tls12_issue_aria_gcm)
        endif()
    endif()
    if(NOXTLS_CFG_FEATURE_TLS10 OR NOXTLS_CFG_FEATURE_TLS11)
        list(APPEND _tls12_issue_cases tls12_issue_3des_old_versions)
    endif()
    if(NOXTLS_CFG_FEATURE_DTLS AND NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES)
        list(APPEND _tls12_issue_cases tls12_issue_dtls_static_rsa)
    endif()
    if(NOXTLS_CFG_FEATURE_TLS13)
        list(APPEND _tls12_issue_cases tls12_issue_downgrade_ems)
    endif()
    if(NOXTLS_CFG_RSA_MAX_KEY_SIZE STREQUAL "8192")
        list(APPEND _tls12_issue_cases tls12_issue_rsa_large_keys)
    endif()
    noxtls_lb_add_suite(tls12_issues_test tls12_issues_test.c ${_tls12_issue_cases})
endif()

# Audit regression tests: TLS 1.2 / DTLS 1.2 record, heartbeat, resumption and renegotiation hardening.
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13)
    noxtls_lb_add_suite(tls12_audit_test tls12_audit_test.c
        tls12_heartbeat_relabel_fatal
        tls12_heartbeat_shaped_app_data
        tls12_forged_handshake_record_closes
        tls12_forged_alert_record_closes
        tls12_failed_resumption_discards_session
        tls12_reneg_requires_verify_data
        tls12_reneg_correct_verify_data_proceeds
        tls12_reneg_peer_alert
        tls12_dhe_context_free_wipes
        tls12_ecdhe_recv_skx_empty_record
        tls_extension_lists_bounded
        unified_no_tls12_retry_after_tls13_failure
        dtls12_accept_idle_returns
        tls12_downgrade_canary_rejected
        tls12_ccs_rejects_pre_ccs_appdata_and_handles_alert
        tls12_abbreviated_resume_param_mismatch_fatal
        tls12_server_resume_sni_suite_ems_policy
        tls12_ocsp_verification_policy
        tls12_reneg_cipher_switch_and_encrypted_alerts
        tls12_mtls_custom_policy_enforces_client_auth_eku
        tls12_ch_ext_budget_sh_strict_and_no_unsigned_ske
        tls12_unknown_suite_and_post_hs_handshake_rejected
    )
endif()

# Record-layer and DTLS retransmission regressions (security audit, record batch). Tests whose
# feature is compiled out exit 77 (skipped). The DTLS cases read context fields that a
# build without DTLS does not have.
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOXTLS_CFG_FEATURE_DTLS)
    noxtls_lb_add_suite(record_layer_audit_test record_layer_audit_test.c
        dtls12_forged_seq_keeps_replay_window
        dtls12_send_failure_consumes_seq
        dtls13_send_failure_consumes_seq
        dtls12_lost_datagram_retransmit_bounded
        dtls12_hvr_retransmit_amplification
        dtls13_hrr_retransmit_amplification
        dtls_cookie_bound_to_peer_identity
        dtls12_handshake_with_peer_identity
        tls12_empty_heartbeat_record_rejected
        tls10_cbc_record_split
        tls12_cbc_mte_all_padding_lengths
    )
endif()

# Client ALPN, TLS 1.2 client policy, SPKI pins and (with NOXTLS_FEATURE_TLS_APP_CALLBACKS)
# the application callbacks.
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    set(_app_cases
        tls_app_alpn_tls13
        tls_app_alpn_tls12
        tls_app_alpn_no_overlap
        tls_app_alpn_unoffered
        tls_app_alpn_unified
        tls_app_alpn_setter_validation
        tls_app_tls12_client_policy
        tls_app_unified_policy_tls12
        tls_app_tls12_policy_no_global_resume
        tls_app_unified_downgrade
        tls_app_spki_pin_helpers
    )
    if(NOXTLS_CFG_FEATURE_DTLS)
        list(APPEND _app_cases tls_app_alpn_dtls)
    endif()
    if(NOXTLS_CFG_FEATURE_TLS_APP_CALLBACKS)
        list(APPEND _app_cases
            tls_app_verify_accept_reject
            tls_app_verify_time_report
            tls_app_verify_override tls_app_verify_override_limits tls_app_verify_override_coverage
            tls_app_verify_date_override
            tls_app_verify_server
            tls_app_ca_lookup
            tls_app_spki_pins
            tls_app_cert_select
            tls_app_alpn_select
            tls_app_unified_hooks
        )
        if(NOXTLS_CFG_FEATURE_DTLS)
            list(APPEND _app_cases tls_app_dtls_hooks)
        endif()
    endif()
    noxtls_lb_add_suite(tls_app_test tls_app_test.c ${_app_cases})
endif()

# Automatic TLS version negotiation (noxtls_tls_auto.c) coverage suite.
if(NOXTLS_CFG_FEATURE_TLS12 AND NOXTLS_CFG_FEATURE_TLS13 AND NOT NOXTLS_CONFIG_STATIC_MEMORY)
    noxtls_lb_add_suite(tls_auto_cov_test tls_auto_cov_test.c
        tls_auto_tls13_nonblocking
        tls_auto_tls12_nonblocking
        tls_auto_tls11_nonblocking
        tls_auto_tls10_nonblocking
        tls_auto_tls13_no_ctx_and_policy
        tls_auto_errors_and_malformed
    )
    noxtls_lb_add_suite(tls_branch_cov_test tls_branch_cov_test.c
        tls_branch_hqc
        tls_branch_psk
        tls_branch_unified
        tls_branch_kex_and_dtls
        tls_branch_record_and_wire_errors
    )
endif()

/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* This file is part of the NoxTLS Library.
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from Argenox Technologies LLC.
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
* File:    tls13_hardening_test.c
* Summary: TLS 1.3 / DTLS 1.3 regression tests for peer-input limits, ticket binding,
*          client-certificate trust and context hygiene
*****************************************************************************/
/** @file tls13_hardening_test.c
 * @brief Regression tests for: client chain validation with an empty trust store (TLS 1.3 and
 * TLS 1.2), the RFC 8449 record_size_limit minimum, the post-handshake message bound, ticket
 * binding to the issuing server configuration and suite allowlist, the ticket-store clear APIs,
 * the context wipe at free, the crypto-provider CertificateVerify path, a short ClientHello and
 * unauthenticated DTLS 1.3 datagrams. Run with a test name to run one case.
 */
#include "lb_fixture.h"
#include "noxtls_dtls13_stateless.h"

#include <string.h>

static int small_exchange(lb_pair_t *pair)
{
    static const uint8_t c2s[] = "client hello data";
    static const uint8_t s2c[] = "server reply data!";
    LB_RUN(lb_transfer(pair, 1, c2s, sizeof(c2s), TLS_MAX_RECORD_SIZE, sizeof(c2s)));
    LB_RUN(lb_transfer(pair, 0, s2c, sizeof(s2c), TLS_MAX_RECORD_SIZE, sizeof(s2c)));
    return 0;
}

/* ---- Client certificate chain validation with an empty global store --------------------- */

static x509_certificate_t s_anchor_ec;
static x509_certificate_t s_anchor_rsa;
static x509_certificate_chain_t s_anchors;

/** Parse both loopback roots into an anchor list that does not use the global trust store. */
static int anchors_init(void)
{
    unsigned prev = lb_alloc_set_owner(LB_OWNER_GLOBAL);
    int rc = 0;

    (void)noxtls_x509_certificate_init(&s_anchor_ec);
    (void)noxtls_x509_certificate_init(&s_anchor_rsa);
    if((noxtls_x509_certificate_chain_init(&s_anchors) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_certificate_parse_der(&s_anchor_ec, lb_ec_root_cert, lb_ec_root_cert_len) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_certificate_parse_der(&s_anchor_rsa, lb_rsa_root_cert, lb_rsa_root_cert_len) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_certificate_chain_add(&s_anchors, &s_anchor_ec) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_certificate_chain_add(&s_anchors, &s_anchor_rsa) != NOXTLS_RETURN_SUCCESS)) {
        rc = 1;
    }
    (void)lb_alloc_set_owner(prev);
    return rc;
}

static void anchors_free(void)
{
    unsigned prev = lb_alloc_set_owner(LB_OWNER_GLOBAL);
    (void)noxtls_x509_certificate_chain_free(&s_anchors);
    (void)noxtls_x509_certificate_free(&s_anchor_ec);
    (void)noxtls_x509_certificate_free(&s_anchor_rsa);
    (void)lb_alloc_set_owner(prev);
}

static void policy_from_anchors(noxtls_x509_verify_policy_t *policy)
{
    memset(policy, 0, sizeof(*policy));
    policy->trust_anchors = &s_anchors;
    policy->time_mode = NOXTLS_X509_TIME_SYSTEM;
}

/**
 * mode 0: no server-side policy (must fail: empty global store);
 * mode 1: explicit client verify policy (must pass);
 * mode 2: explicit chain-validation opt-out (must pass).
 */
static int tls13_mtls_empty_store_case(int mode)
{
    noxtls_x509_verify_policy_t client_side;
    noxtls_x509_verify_policy_t server_side;
    lb_pair_t pair;
    lb_cfg_t cfg;
    int hs;

    lb_trust_clear();
    policy_from_anchors(&client_side);
    policy_from_anchors(&server_side);
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    /* The client verifies the server against its own policy, so only the server's
     * client-certificate decision depends on the (empty) global store. */
    noxtls_tls13_set_server_verify_policy(pair.client.t13, &client_side);
    if(mode == 1) {
        noxtls_tls13_set_client_verify_policy(pair.server.t13, &server_side);
    } else if(mode == 2) {
        noxtls_tls13_set_client_chain_verify_disabled(pair.server.t13, 1);
    } else {
        /* default: global store */
    }
    hs = lb_pair_handshake(&pair);
    if(mode == 0) {
        LB_CHECK(hs != 0);
        LB_CHECK(pair.server.done == 0);
    } else {
        LB_CHECK_EQ(hs, 0);
        LB_RUN(small_exchange(&pair));
    }
    lb_pair_free(&pair);
    return 0;
}

static int t_tls13_mtls_empty_trust_store(void)
{
    size_t base;
    base = lb_alloc_live_bytes();
    LB_RUN(anchors_init());
    LB_RUN(tls13_mtls_empty_store_case(0));
    LB_RUN(tls13_mtls_empty_store_case(1));
    LB_RUN(tls13_mtls_empty_store_case(2));
    anchors_free();
    return lb_expect_no_leak(base, "mtls empty store");
}

/* An explicit mTLS policy cannot substitute serverAuth for the mandatory clientAuth purpose. */
static int t_tls13_mtls_client_auth_eku(void)
{
    noxtls_x509_verify_policy_t client_side;
    noxtls_x509_verify_policy_t server_side;
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(anchors_init());
    policy_from_anchors(&client_side);
    policy_from_anchors(&server_side);
    server_side.required_eku = X509_EKU_SERVER_AUTH;
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.client_auth = 2;

    /* The RSA server certificate chains directly to a trusted root but has only serverAuth. */
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls13_set_server_verify_policy(pair.client.t13, &client_side);
    noxtls_tls13_set_client_verify_policy(pair.server.t13, &server_side);
    LB_CHECK_OK(noxtls_tls13_set_client_cert(pair.client.t13, lb_rsa_server_cert,
                                              lb_rsa_server_cert_len, &g_lb_keys.rsa_server));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK(pair.server.done == 0);
    lb_pair_free(&pair);

    /* Zero remains a supported policy value and accepts a proper clientAuth identity. */
    server_side.required_eku = 0U;
    cfg.client_cert = LB_AUTH_RSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls13_set_server_verify_policy(pair.client.t13, &client_side);
    noxtls_tls13_set_client_verify_policy(pair.server.t13, &server_side);
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(small_exchange(&pair));
    lb_pair_free(&pair);

    anchors_free();
    return lb_expect_no_leak(base, "mtls clientAuth EKU");
}

#if NOXTLS_FEATURE_TLS12
/* TLS 1.2: without a client verify policy the server checks the client chain against the global
 * store, which here lacks the client's root (the client still verifies the RSA server through it). */
static int t_tls12_mtls_empty_trust_store(void)
{
    noxtls_x509_verify_policy_t server_side;
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(anchors_init());
    /* Global store holds only the RSA root: the client accepts the RSA server, but the ECDSA
     * client certificate (issued under the EC root) has no anchor on the server side. */
    {
        const uint8_t *ders[1] = { lb_rsa_root_cert };
        uint32_t lens[1];
        lens[0] = lb_rsa_root_cert_len;
        LB_RUN(lb_trust_set(ders, lens, 1U));
    }
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = LB_AUTH_RSA;
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    lb_pair_free(&pair);

    /* An explicit server-side policy with the EC root accepts the same client. */
    policy_from_anchors(&server_side);
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_client_verify_policy(pair.server.t12, &server_side);
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(small_exchange(&pair));
    lb_pair_free(&pair);
    lb_trust_clear();
    anchors_free();
    return lb_expect_no_leak(base, "tls12 mtls store");
}
#endif

/* ---- RFC 8449 record_size_limit minimum ------------------------------------------------ */

static int t_record_size_limit_minimum(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.record_size_limit = 63U;   /* below the RFC 8449 minimum: illegal_parameter */
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK(pair.server.done == 0);
    lb_pair_free(&pair);

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.record_size_limit = 64U;   /* the minimum itself is accepted */
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(small_exchange(&pair));
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "record_size_limit");
}

/* ---- Post-handshake message bound ------------------------------------------------------- */

static int t_key_update_flood(void)
{
    static const uint8_t msg[] = "after key updates";
    uint8_t buf[64];
    uint32_t len = sizeof(buf);
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t i;
    noxtls_return_t rc;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(small_exchange(&pair));
    /* 32 KeyUpdates then data: accepted, and data resets the run. */
    for(i = 0U; i < 32U; i++) {
        LB_CHECK_OK(noxtls_tls13_send_key_update(pair.server.t13, 0U));
    }
    (void)lb_end_flush(&pair.server);
    LB_RUN(lb_transfer(&pair, 0, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
    /* 33 in a row without application data: the receiver aborts. */
    for(i = 0U; i < 33U; i++) {
        LB_CHECK_OK(noxtls_tls13_send_key_update(pair.server.t13, 0U));
    }
    (void)lb_end_flush(&pair.server);
    rc = lb_recv_some(&pair, &pair.client, buf, &len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(lb_field_state(&pair.client) != TLS_STATE_CONNECTED);
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "key update flood");
}

/* ---- Ticket binding, suite allowlist and store clear ------------------------------------ */

/** Full handshake under cfg that leaves a resumption ticket in *session. */
/** 0-RTT opt-in of the server that issues the next ticket_connection() ticket (0 = none). */
static uint32_t s_issuer_early_data = 0U;

static int ticket_connection(const lb_cfg_t *cfg, noxtls_tls13_session_t *session)
{
    static const uint8_t msg[] = "ticket please";
    lb_pair_t pair;

    LB_RUN(lb_pair_init(&pair, cfg));
    if(s_issuer_early_data != 0U) {
        LB_CHECK_OK(noxtls_tls13_set_max_early_data_size(pair.server.t13, s_issuer_early_data));
    }
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(lb_transfer(&pair, 0, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
    LB_CHECK(lb_field_tls13_ticket_stored(pair.client.t13) != 0);
    memset(session, 0, sizeof(*session));
    LB_CHECK_OK(noxtls_tls13_session_export(pair.client.t13, session));
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);
    return 0;
}

/** Resume with cfg; *psk receives whether the server resumed. The handshake must succeed. */
static int resume_connection(lb_cfg_t *cfg, const noxtls_tls13_session_t *session, int *psk)
{
    lb_pair_t pair;

    cfg->tls13_session = session;
    LB_RUN(lb_pair_init(&pair, cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    *psk = lb_field_tls13_psk_in_use(pair.server.t13);
    LB_RUN(small_exchange(&pair));
    lb_pair_free(&pair);
    return 0;
}

static int t_ticket_binding(void)
{
    static const uint16_t k_aes128gcm = TLS_CIPHER_SUITE_AES_128_GCM_SHA256;
    static const uint16_t k_aes256gcm = TLS_CIPHER_SUITE_AES_256_GCM_SHA384;
    noxtls_tls13_session_t session;
    lb_cfg_t cfg;
    int psk = 0;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(lb_trust_all_roots());

    /* Control: the issuing configuration resumes. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(ticket_connection(&cfg, &session));
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(resume_connection(&cfg, &session, &psk));
    LB_CHECK_EQ(psk, 1);

    /* A server context with another certificate does not resume it. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(ticket_connection(&cfg, &session));
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.server_auth = LB_AUTH_RSA;
    LB_RUN(resume_connection(&cfg, &session, &psk));
    LB_CHECK_EQ(psk, 0);

    /* A server whose allowlist excludes the ticket's suite does not resume it. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.server_suites = &k_aes128gcm;
    cfg.server_suite_count = 1U;
    LB_RUN(ticket_connection(&cfg, &session));
    LB_CHECK_EQ(session.ticket_cipher_suite, k_aes128gcm);
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.server_suites = &k_aes256gcm;
    cfg.server_suite_count = 1U;
    LB_RUN(resume_connection(&cfg, &session, &psk));
    LB_CHECK_EQ(psk, 0);

    /* After the store is cleared the ticket is gone. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(ticket_connection(&cfg, &session));
    noxtls_tls13_psk_ticket_store_clear();
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(resume_connection(&cfg, &session, &psk));
    LB_CHECK_EQ(psk, 0);

    lb_trust_clear();
    return lb_expect_no_leak(base, "ticket binding");
}

#if NOXTLS_FEATURE_TLS12
static int t_tls12_session_stores_clear(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t round;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(lb_trust_ec_root());
    for(round = 0U; round < 2U; round++) {
        lb_cfg_default(&cfg, LB_PROTO_TLS12);
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
        LB_CHECK_EQ(lb_field_tls12_resumed(pair.server.t12), (round == 0U) ? 0 : 1);
        LB_RUN(small_exchange(&pair));
        lb_pair_free(&pair);
    }
    noxtls_tls12_session_stores_clear();
    LB_CHECK_EQ(noxtls_tls12_client_session_has_ticket(), 0);
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(lb_field_tls12_resumed(pair.server.t12), 0);
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "tls12 store clear");
}
#endif

/* ---- Context wipe at free ---------------------------------------------------------------- */

static int ctx_all_zero(const tls13_context_t *ctx)
{
    const uint8_t *p = (const uint8_t *)ctx;
    size_t i;
    for(i = 0U; i < sizeof(*ctx); i++) {
        if(p[i] != 0U) {
            lb_log("context byte %lu not wiped", (unsigned long)i);
            return 1;
        }
    }
    return 0;
}

static int t_context_free_wipes(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(small_exchange(&pair));
    LB_CHECK_OK(noxtls_tls13_context_free(pair.client.t13));
    pair.client.initialized = 0;
    LB_CHECK_OK(noxtls_tls13_context_free(pair.server.t13));
    pair.server.initialized = 0;
    LB_RUN(ctx_all_zero(pair.client.t13));
    LB_RUN(ctx_all_zero(pair.server.t13));
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "context wipe");
}

/* ---- Crypto provider CertificateVerify -------------------------------------------------- */

static uint32_t s_provider_calls;
static int s_provider_fail;

static noxtls_return_t provider_rsa_sign_pss(noxtls_crypto_provider_ctx_t prov_ctx,
                                             noxtls_crypto_key_handle_t key,
                                             const uint8_t *message, uint32_t message_len,
                                             uint8_t *signature, uint32_t *signature_len,
                                             noxtls_crypto_hash_algo_t hash_algo)
{
    (void)prov_ctx;
    s_provider_calls += 1U;
    if(s_provider_fail != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_rsa_sign_pss((const rsa_key_t *)key, message, message_len, signature, signature_len,
                               (noxtls_hash_algos_t)hash_algo);
}

static int provider_case(int fail, int expect_ok)
{
    static noxtls_crypto_provider_ops_t ops;
    static noxtls_crypto_provider_t provider;
    lb_pair_t pair;
    lb_cfg_t cfg;
    int hs;

    memset(&ops, 0, sizeof(ops));
    ops.rsa_sign_pss = provider_rsa_sign_pss;
    provider.ctx = NULL;
    provider.ops = &ops;
    s_provider_calls = 0U;
    s_provider_fail = fail;
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.server_auth = LB_AUTH_RSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    /* The software key stays loaded: it must not be used once a provider key is registered. */
    noxtls_tls13_set_crypto_provider_server(pair.server.t13, &provider, &g_lb_keys.rsa_server);
    hs = lb_pair_handshake(&pair);
    LB_CHECK(s_provider_calls >= 1U);
    if(expect_ok != 0) {
        LB_CHECK_EQ(hs, 0);
        LB_RUN(small_exchange(&pair));
    } else {
        LB_CHECK(hs != 0);
    }
    lb_pair_free(&pair);
    return 0;
}

static int t_provider_certificate_verify(void)
{
    size_t base;
    base = lb_alloc_live_bytes();
    LB_RUN(lb_trust_all_roots());
    LB_RUN(provider_case(0, 1));
    LB_RUN(provider_case(1, 0));   /* no silent fallback to the software key */
    lb_trust_clear();
    return lb_expect_no_leak(base, "provider");
}

/* ---- Short ClientHello ------------------------------------------------------------------ */

/** ClientHello records ending right after the session id (and one byte later). */
static int short_client_hello_case(uint32_t extra)
{
    uint8_t rec[5U + 4U + 2U + 32U + 1U + 1U];
    uint32_t body = 2U + 32U + 1U + extra;
    uint32_t rec_len = 5U + 4U + body;
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc = NOXTLS_RETURN_WANT_READ;
    uint32_t steps;

    memset(rec, 0, sizeof(rec));
    rec[0] = TLS_RECORD_HANDSHAKE;
    rec[1] = 0x03U;
    rec[2] = 0x01U;
    rec[3] = (uint8_t)((4U + body) >> 8U);
    rec[4] = (uint8_t)(4U + body);
    rec[5] = TLS_HANDSHAKE_CLIENT_HELLO;
    rec[6] = 0U;
    rec[7] = 0U;
    rec[8] = (uint8_t)body;
    rec[9] = 0x03U;
    rec[10] = 0x03U;
    lb_fill_pattern(&rec[11], 32U, 7U);
    rec[43] = 0U;           /* legacy_session_id length 0 */
    rec[44] = 0x13U;        /* one byte of cipher_suites length when extra == 1 */

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_io_send(&pair.link->client_port, rec, rec_len), (int32_t)rec_len);
    for(steps = 0U; (steps < 8U) && ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)); steps++) {
        rc = lb_end_step(&pair.server);
    }
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    lb_pair_free(&pair);
    return 0;
}

static int t_short_client_hello(void)
{
    size_t base = lb_alloc_live_bytes();
    LB_RUN(short_client_hello_case(0U));
    LB_RUN(short_client_hello_case(1U));
    return lb_expect_no_leak(base, "short client hello");
}

/* ---- DTLS 1.3: unauthenticated datagrams are discarded --------------------------------- */

#if NOXTLS_FEATURE_DTLS
static int inject_garbage(lb_pair_t *pair, int to_client)
{
    lb_port_t *from = (to_client != 0) ? &pair->link->server_port : &pair->link->client_port;
    /* DTLSPlaintext alert (fatal handshake_failure), epoch 0. */
    static const uint8_t plain_alert[] = {
        TLS_RECORD_ALERT, 0xFEU, 0xFDU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x07U,
        0x00U, 0x02U, 0x02U, 0x28U
    };
    /* DTLSPlaintext ACK claiming a range. */
    static const uint8_t plain_ack[] = {
        TLS_RECORD_ACK, 0xFEU, 0xFDU, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x09U,
        0x00U, 0x04U, 0x00U, 0x00U, 0x00U, 0x00U
    };
    /* DTLSPlaintext handshake fragment (NewSessionTicket header). */
    static const uint8_t plain_hs[] = {
        TLS_RECORD_HANDSHAKE, 0xFEU, 0xFDU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x40U,
        0x00U, 0x0CU, 0x04U, 0x00U, 0x00U, 0x10U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U
    };
    /* Exactly one record header (13 bytes), no body. */
    static const uint8_t header_only[] = {
        TLS_RECORD_APPLICATION_DATA, 0xFEU, 0xFDU, 0x00U, 0x03U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U,
        0x00U, 0x20U
    };
    /* One-byte datagram. */
    static const uint8_t one_byte[] = { 0x16U };
    /* Unified-header ciphertext (epoch 3, 16-bit seq, length) with garbage body. */
    uint8_t garbage[5U + 40U];

    garbage[0] = 0x2FU;
    garbage[1] = 0x12U;
    garbage[2] = 0x34U;
    garbage[3] = 0x00U;
    garbage[4] = 40U;
    lb_fill_pattern(&garbage[5], 40U, 99U);
    LB_CHECK(lb_io_send(from, plain_alert, sizeof(plain_alert)) > 0);
    LB_CHECK(lb_io_send(from, plain_ack, sizeof(plain_ack)) > 0);
    LB_CHECK(lb_io_send(from, garbage, sizeof(garbage)) > 0);
    LB_CHECK(lb_io_send(from, plain_hs, sizeof(plain_hs)) > 0);
    LB_CHECK(lb_io_send(from, header_only, sizeof(header_only)) > 0);
    LB_CHECK(lb_io_send(from, one_byte, sizeof(one_byte)) > 0);
    return 0;
}

static int t_dtls13_unauthenticated_datagrams(void)
{
    static const uint8_t c2s[] = "client data after garbage";
    static const uint8_t s2c[] = "server data after garbage";
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(small_exchange(&pair));

    LB_RUN(inject_garbage(&pair, 1));
    LB_RUN(lb_transfer(&pair, 0, s2c, sizeof(s2c), TLS_MAX_RECORD_SIZE, sizeof(s2c)));
    LB_CHECK_EQ(lb_field_state(&pair.client), TLS_STATE_CONNECTED);

    LB_RUN(inject_garbage(&pair, 0));
    LB_RUN(lb_transfer(&pair, 1, c2s, sizeof(c2s), TLS_MAX_RECORD_SIZE, sizeof(c2s)));
    LB_CHECK_EQ(lb_field_state(&pair.server), TLS_STATE_CONNECTED);
    LB_CHECK_EQ(lb_field_state(&pair.client), TLS_STATE_CONNECTED);

    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "dtls13 garbage");
}
#endif

/* ---- Round 2 Security Audit Regression Tests (NX-B01..B16, B22, B23, B43, B45, B46, B48) ---- */

static int r2_send_raw_record(lb_pair_t *pair, int to_client, uint8_t rec_type,
                              uint16_t ver, const uint8_t *body, uint32_t body_len)
{
    uint8_t hdr[5];
    lb_port_t *from = (to_client != 0) ? &pair->link->server_port : &pair->link->client_port;
    hdr[0] = rec_type;
    hdr[1] = (uint8_t)(ver >> 8U);
    hdr[2] = (uint8_t)(ver & 0xFFU);
    hdr[3] = (uint8_t)(body_len >> 8U);
    hdr[4] = (uint8_t)(body_len & 0xFFU);
    LB_CHECK_EQ(lb_io_send(from, hdr, 5U), 5);
    if((body != NULL) && (body_len > 0U)) {
        LB_CHECK_EQ(lb_io_send(from, body, body_len), (int32_t)body_len);
    }
    return 0;
}

/* NX-B01: 0-RTT is disabled by default without server opt-in, accepts once with opt-in,
 * and single-use anti-replay rejects replayed 0-RTT tickets. */
static int t_r2_early_data_optin_and_replay(void)
{
#if NOXTLS_TLS13_PSK_TICKET_STORE_MAX == 0U
    return LB_SKIP;
#else
    noxtls_tls13_session_t session;
    lb_pair_t pair;
    lb_cfg_t cfg;
    static const uint8_t early[] = "0-RTT round2 payload";
    uint8_t buf[64];
    uint32_t len = sizeof(buf);
    noxtls_return_t rc;
    size_t base = lb_alloc_live_bytes();

    noxtls_tls13_psk_ticket_store_clear();
    LB_RUN(lb_trust_ec_root());

    /* 1a. Ticket issued without early_data (RFC 8446 4.2.10): client MUST NOT offer early_data. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(ticket_connection(&cfg, &session));
    LB_CHECK_EQ(session.max_early_data_size, 0U);

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.tls13_session = &session;
    LB_RUN(lb_pair_init(&pair, &cfg));
    rc = lb_end_step(&pair.client);
    LB_CHECK((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    LB_CHECK(noxtls_tls13_send_early_data(pair.client.t13, early, sizeof(early)) != NOXTLS_RETURN_SUCCESS);
    (void)lb_end_flush(&pair.client);
    pair.client.last_rc = NOXTLS_RETURN_SUCCESS;
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(lb_field_tls13_early_accepted(pair.client.t13), 0);
    LB_CHECK_EQ(pair.server.t13->client_offered_early_data, 0U);
    LB_CHECK_EQ(pair.server.t13->early_data_accepted, 0U);
    LB_RUN(small_exchange(&pair));
    lb_pair_free(&pair);

    /* 1b. Issue 0-RTT ticket and attempt 0-RTT WITHOUT resuming server opt-in -> must reject 0-RTT. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    s_issuer_early_data = 16384U;
    LB_RUN(ticket_connection(&cfg, &session));
    s_issuer_early_data = 0U;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.tls13_session = &session;
    LB_RUN(lb_pair_init(&pair, &cfg));
    rc = lb_end_step(&pair.client);
    LB_CHECK((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    LB_CHECK_OK(noxtls_tls13_send_early_data(pair.client.t13, early, sizeof(early)));
    (void)lb_end_flush(&pair.client);
    pair.client.last_rc = NOXTLS_RETURN_SUCCESS;
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(lb_field_tls13_early_accepted(pair.client.t13), 0);
    LB_CHECK_EQ(pair.server.t13->early_data_accepted, 0U);
    LB_RUN(small_exchange(&pair));
    lb_pair_free(&pair);

    /* 2. Issue fresh ticket, opt in on server -> first 0-RTT succeeds; exact replay MUST fail 0-RTT & PSK. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    s_issuer_early_data = 16384U;
    LB_RUN(ticket_connection(&cfg, &session));
    s_issuer_early_data = 0U;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.tls13_session = &session;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls13_set_max_early_data_size(pair.server.t13, 16384U));
    rc = lb_end_step(&pair.client);
    LB_CHECK((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    LB_CHECK_OK(noxtls_tls13_send_early_data(pair.client.t13, early, sizeof(early)));
    (void)lb_end_flush(&pair.client);
    pair.client.last_rc = NOXTLS_RETURN_SUCCESS;
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(lb_field_tls13_early_accepted(pair.client.t13), 1);
    LB_CHECK_EQ(pair.server.t13->early_data_accepted, 1U);
    len = sizeof(buf);
    LB_CHECK_OK(lb_recv_some(&pair, &pair.server, buf, &len));
    LB_CHECK_EQ(len, sizeof(early));
    LB_CHECK(memcmp(buf, early, sizeof(early)) == 0);
    lb_pair_free(&pair);

    /* Replay exact same ticket against an opted-in server -> single-use ticket already consumed! */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.tls13_session = &session;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls13_set_max_early_data_size(pair.server.t13, 16384U));
    rc = lb_end_step(&pair.client);
    LB_CHECK((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    LB_CHECK_OK(noxtls_tls13_send_early_data(pair.client.t13, early, sizeof(early)));
    (void)lb_end_flush(&pair.client);
    pair.client.last_rc = NOXTLS_RETURN_SUCCESS;
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(lb_field_tls13_psk_in_use(pair.server.t13), 0);
    LB_CHECK_EQ(lb_field_tls13_early_accepted(pair.client.t13), 0);
    LB_CHECK_EQ(pair.server.t13->early_data_accepted, 0U);
    lb_pair_free(&pair);

    noxtls_tls13_psk_ticket_store_clear();
    lb_trust_clear();
    return lb_expect_no_leak(base, "r2 early data opt-in & replay");
#endif
}

/* NX-B11 & NX-B15: reject plaintext outer alerts once encrypted, and reject 0-length handshake/alert records. */
static int t_r2_plaintext_alert_and_empty_records(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint8_t buf[32];
    uint32_t len = sizeof(buf);
    static const uint8_t close_alert[2] = { TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY };
    noxtls_return_t rc;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());

    /* 1. Plaintext outer alert on an established TLS 1.3 connection must abort fatally (not graceful close). */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(r2_send_raw_record(&pair, 1, TLS_RECORD_ALERT, TLS_VERSION_1_2, close_alert, 2U));
    rc = noxtls_tls13_recv(pair.client.t13, buf, &len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK(pair.client.t13->base.base.state != TLS_STATE_CONNECTED);
    lb_pair_free(&pair);

    /* 2. Zero-length TLS_RECORD_HANDSHAKE and TLS_RECORD_ALERT records rejected at record layer. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(r2_send_raw_record(&pair, 0, TLS_RECORD_HANDSHAKE, TLS_VERSION_1_2, NULL, 0U));
    {
        tls_record_t rec;
        memset(&rec, 0, sizeof(rec));
        rc = noxtls_tls_recv_record(&pair.server.t13->base.base, &rec);
        LB_CHECK_EQ(rc, NOXTLS_RETURN_TLS_EMPTY_HANDSHAKE_RECORD);
    }
    LB_RUN(r2_send_raw_record(&pair, 0, TLS_RECORD_ALERT, TLS_VERSION_1_2, NULL, 0U));
    {
        tls_record_t rec;
        memset(&rec, 0, sizeof(rec));
        rc = noxtls_tls_recv_record(&pair.server.t13->base.base, &rec);
        LB_CHECK((rc == NOXTLS_RETURN_BAD_DATA) || (rc == NOXTLS_RETURN_FAILED));
    }
    lb_pair_free(&pair);

    lb_trust_clear();
    return lb_expect_no_leak(base, "r2 plaintext alert & empty records");
}

/* NX-B12: Server rejects NewSessionTicket from client; client rejects malformed NST (lifetime > 7d). */
static int t_r2_nst_role_and_validation(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint8_t nst_msg[4U + 4U + 4U + 1U + 2U + 4U + 2U];
    uint8_t enc_buf[128];
    uint32_t enc_len = sizeof(enc_buf);
    uint8_t rx_buf[32];
    uint32_t rx_len = sizeof(rx_buf);
    noxtls_return_t rc;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());

    /* Build a minimal well-formed NewSessionTicket (body = 17 bytes). */
    memset(nst_msg, 0, sizeof(nst_msg));
    nst_msg[0] = TLS_HANDSHAKE_NEW_SESSION_TICKET;
    nst_msg[3] = 17U;
    nst_msg[7] = 60U;   /* ticket_lifetime = 60 */
    nst_msg[12] = 0U;   /* nonce_len = 0 */
    nst_msg[13] = 0U;
    nst_msg[14] = 4U;   /* ticket_len = 4 */
    nst_msg[15] = 0xAAU; nst_msg[16] = 0xBBU; nst_msg[17] = 0xCCU; nst_msg[18] = 0xDDU;
    nst_msg[19] = 0U; nst_msg[20] = 0U; /* extensions_len = 0 */

    /* 1. Client sends encrypted NewSessionTicket to server -> server MUST reject with unexpected_message. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_OK(noxtls_tls13_encrypt_record(pair.client.t13, TLS_RECORD_HANDSHAKE,
                                            nst_msg, sizeof(nst_msg), enc_buf, &enc_len));
    LB_RUN(r2_send_raw_record(&pair, 0, TLS_RECORD_APPLICATION_DATA, TLS_VERSION_1_2, enc_buf, enc_len));
    rc = noxtls_tls13_recv(pair.server.t13, rx_buf, &rx_len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK(pair.server.t13->base.base.state != TLS_STATE_CONNECTED);
    lb_pair_free(&pair);

    /* 2. Server sends NST with lifetime > 604800s -> client MUST reject. */
    nst_msg[4] = 0x00U; nst_msg[5] = 0x09U; nst_msg[6] = 0x3AU; nst_msg[7] = 0x81U; /* 604801 */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    enc_len = sizeof(enc_buf);
    LB_CHECK_OK(noxtls_tls13_encrypt_record(pair.server.t13, TLS_RECORD_HANDSHAKE,
                                            nst_msg, sizeof(nst_msg), enc_buf, &enc_len));
    LB_RUN(r2_send_raw_record(&pair, 1, TLS_RECORD_APPLICATION_DATA, TLS_VERSION_1_2, enc_buf, enc_len));
    rx_len = sizeof(rx_buf);
    rc = noxtls_tls13_recv(pair.client.t13, rx_buf, &rx_len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    lb_pair_free(&pair);

    lb_trust_clear();
    return lb_expect_no_leak(base, "r2 NST role & validation");
}

/* ---- #283: an extension in a message RFC 8446 4.2 does not list it for ----------------------- */

/* Encrypt handshake message @p msg under @p from's write keys and queue it for the peer. */
static int ext_send_forged(lb_pair_t *pair, tls13_context_t *from, int from_server, const uint8_t *msg,
                           uint32_t len)
{
    static uint8_t inner[2048];
    static uint8_t sealed[2100];
    uint32_t sealed_len = sizeof(sealed);

    LB_CHECK(len < sizeof(inner));
    memcpy(inner, msg, len);
    inner[len] = TLS_RECORD_HANDSHAKE;
    LB_CHECK_OK(noxtls_tls13_encrypt_record(from, TLS_RECORD_APPLICATION_DATA, inner, len + 1U, sealed,
                                            &sealed_len));
    LB_RUN(r2_send_raw_record(pair, from_server, TLS_RECORD_APPLICATION_DATA, TLS_VERSION_1_2, sealed, sealed_len));
    return 0;
}

static int ext_expect_alert(lb_end_t *end, noxtls_return_t rc, uint8_t expected, const char *what)
{
    noxtls_tls_alert_info_t alert;

    memset(&alert, 0, sizeof(alert));
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(end), &alert);
    if((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_WANT_READ) || (alert.valid == 0U) ||
       (alert.description != expected)) {
        lb_log("%s: rc %d, alert %u (valid %u)", what, (int)rc, (unsigned)alert.description, (unsigned)alert.valid);
        return 1;
    }
    return 0;
}

static int ext_expect_illegal(lb_end_t *end, noxtls_return_t rc, const char *what)
{
    return ext_expect_alert(end, rc, TLS_ALERT_ILLEGAL_PARAMETER, what);
}

/* oid_filters appended to a genuine ClientHello. */
static int ext_client_hello(void)
{
    static uint8_t hello[4096];
    static const uint8_t oid_filters[6] = { 0x00U, 0x30U, 0x00U, 0x02U, 0x00U, 0x00U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t off;
    uint32_t ext_at;
    uint32_t len;
    uint32_t n;
    int result;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    (void)lb_end_step(&pair.client);
    (void)lb_end_flush(&pair.client);
    len = (uint32_t)lb_io_recv(&pair.link->server_port, hello, sizeof(hello) - sizeof(oid_filters));
    off = 5U + 4U + 2U + 32U;
    off += 1U + hello[off];
    off += 2U + (((uint32_t)hello[off] << 8U) | hello[off + 1U]);
    off += 1U + hello[off];
    ext_at = off;
    LB_CHECK((off + 2U) < len);
    LB_CHECK_EQ(5U + (((uint32_t)hello[3] << 8U) | hello[4]), len); /* one record, nothing after */
    memcpy(&hello[len], oid_filters, sizeof(oid_filters));
    len += (uint32_t)sizeof(oid_filters);
    n = len - 5U;
    hello[3] = (uint8_t)(n >> 8U);
    hello[4] = (uint8_t)n;
    n -= 4U;
    hello[7] = (uint8_t)(n >> 8U);
    hello[8] = (uint8_t)n;
    n = len - ext_at - 2U;
    hello[ext_at] = (uint8_t)(n >> 8U);
    hello[ext_at + 1U] = (uint8_t)n;
    LB_CHECK_EQ(lb_io_send(&pair.link->client_port, hello, len), (int32_t)len);
    result = ext_expect_illegal(&pair.server, lb_end_step(&pair.server), "ClientHello");
    lb_pair_free(&pair);
    return result;
}

/* Lets the server's first protected record (EncryptedExtensions) out, keeping the keys that
 * sealed it, and discards the rest of the flight. */
static struct
{
    const tls13_context_t *server;
    uint32_t protected_records;
    uint8_t key[sizeof(((tls13_context_t *)0)->server_write_key)];
    uint8_t iv[sizeof(((tls13_context_t *)0)->server_write_iv)];
} s_ext;

static int32_t ext_server_send(void *user, const uint8_t *data, uint32_t len)
{
    if((len > 0U) && (data[0] == TLS_RECORD_APPLICATION_DATA)) {
        s_ext.protected_records++;
        if(s_ext.protected_records == 1U) {
            memcpy(s_ext.key, s_ext.server->server_write_key, sizeof(s_ext.key));
            memcpy(s_ext.iv, s_ext.server->server_write_iv, sizeof(s_ext.iv));
        }
    }
    if(s_ext.protected_records > 1U) {
        return (int32_t)len;
    }
    return lb_io_send(user, data, len);
}

/* The server answers the ClientHello up to EncryptedExtensions, then sends @p msg. */
static int ext_from_server_alert(const uint8_t *msg, uint32_t len, uint8_t expected, const char *what)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc = NOXTLS_RETURN_WANT_READ;
    uint32_t i;
    int result;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    (void)lb_end_step(&pair.client);
    (void)lb_end_flush(&pair.client);
    memset(&s_ext, 0, sizeof(s_ext));
    s_ext.server = pair.server.t13;
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&pair.server.t13->base.base, ext_server_send, lb_io_recv,
                                            &pair.link->server_port));
    LB_CHECK_EQ(noxtls_tls13_accept(pair.server.t13), NOXTLS_RETURN_WANT_READ);
    memcpy(pair.server.t13->server_write_key, s_ext.key, sizeof(s_ext.key));
    memcpy(pair.server.t13->server_write_iv, s_ext.iv, sizeof(s_ext.iv));
    pair.server.t13->server_seq_num = 1U; /* what follows EncryptedExtensions */
    LB_RUN(ext_send_forged(&pair, pair.server.t13, 1, msg, len));
    for(i = 0U; (i < 8U) && (rc == NOXTLS_RETURN_WANT_READ); i++) {
        rc = lb_end_step(&pair.client);
    }
    result = ext_expect_alert(&pair.client, rc, expected, what);
    lb_pair_free(&pair);
    return result;
}

static int ext_from_server(const uint8_t *msg, uint32_t len, const char *what)
{
    return ext_from_server_alert(msg, len, TLS_ALERT_ILLEGAL_PARAMETER, what);
}

/* A Certificate message with @p leaf whose entry carries an empty extension of type @p type. */
static uint32_t ext_certificate_list(uint8_t *out, const uint8_t *leaf, uint32_t leaf_len,
                                     const uint16_t *types, uint32_t count)
{
    const uint32_t list = 3U + leaf_len + 2U + (count * 4U);
    const uint32_t body = 1U + 3U + list;
    uint32_t n = 0U;

    out[n++] = TLS_HANDSHAKE_CERTIFICATE;
    out[n++] = 0U;
    out[n++] = (uint8_t)(body >> 8U);
    out[n++] = (uint8_t)body;
    out[n++] = 0U; /* certificate_request_context */
    out[n++] = 0U;
    out[n++] = (uint8_t)(list >> 8U);
    out[n++] = (uint8_t)list;
    out[n++] = 0U;
    out[n++] = (uint8_t)(leaf_len >> 8U);
    out[n++] = (uint8_t)leaf_len;
    memcpy(&out[n], leaf, leaf_len);
    n += leaf_len;
    out[n++] = 0U;
    out[n++] = (uint8_t)(count * 4U);
    for(uint32_t i = 0U; i < count; i++) {
        out[n++] = (uint8_t)(types[i] >> 8U);
        out[n++] = (uint8_t)types[i];
        out[n++] = 0U;
        out[n++] = 0U;
    }
    return n;
}

static uint32_t ext_certificate(uint8_t *out, const uint8_t *leaf, uint32_t leaf_len, uint16_t type)
{
    return ext_certificate_list(out, leaf, leaf_len, &type, 1U);
}

/* The client reads the server flight by hand and answers with a forged Certificate. */
static int ext_from_client_alert(uint16_t type, uint8_t expected)
{
    static uint8_t msg[1500];
    lb_pair_t pair;
    lb_cfg_t cfg;
    tls13_context_t *c;
    noxtls_return_t rc;
    uint32_t len;
    int result;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    c = pair.client.t13;
    (void)lb_end_step(&pair.client);
    (void)lb_end_flush(&pair.client);
    (void)lb_end_step(&pair.server);
    (void)lb_end_flush(&pair.server);
    LB_CHECK_OK(noxtls_tls13_recv_server_hello(c));
    LB_CHECK_OK(noxtls_tls13_recv_encrypted_extensions(c));
    LB_CHECK_OK(noxtls_tls13_recv_certificate_request(c));
    LB_CHECK_OK(noxtls_tls13_recv_certificate(c));
    LB_CHECK_OK(noxtls_tls13_recv_certificate_verify(c));
    LB_CHECK_OK(noxtls_tls13_recv_finished(c));
    len = ext_certificate(msg, lb_ec_client_cert, lb_ec_client_cert_len, type);
    LB_RUN(ext_send_forged(&pair, c, 0, msg, len));
    rc = lb_end_step(&pair.server);
    result = ext_expect_alert(&pair.server, rc, expected, "client Certificate");
    lb_pair_free(&pair);
    return result;
}

static int ext_from_client(void)
{
    return ext_from_client_alert(TLS_EXTENSION_KEY_SHARE, TLS_ALERT_ILLEGAL_PARAMETER);
}

/* A NewSessionTicket carrying one extension of type @p type; @p refused: the client must abort. */
static int ext_new_session_ticket(uint16_t type, int refused)
{
    uint8_t nst[] = { TLS_HANDSHAKE_NEW_SESSION_TICKET, 0U, 0U, 21U, 0U, 0U, 0U, 60U, 0U, 0U, 0U, 0U, 0U,
                      0U, 4U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0U, 4U, 0U, 0U, 0U, 0U };
    uint8_t rx[32];
    uint32_t rx_len = sizeof(rx);
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    int result;

    nst[21] = (uint8_t)(type >> 8U);
    nst[22] = (uint8_t)type;
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(ext_send_forged(&pair, pair.server.t13, 1, nst, (uint32_t)sizeof(nst)));
    rc = noxtls_tls13_recv(pair.client.t13, rx, &rx_len);
    if(refused != 0) {
        result = ext_expect_illegal(&pair.client, rc, "NewSessionTicket");
    } else {
        result = (pair.client.t13->base.base.state == TLS_STATE_CONNECTED) ? 0 : 1;
    }
    lb_pair_free(&pair);
    return result;
}

/* A NewSessionTicket with @p count empty extensions of the given types. */
static int ext_new_session_ticket_list(const uint16_t *types, uint32_t count, int refused)
{
    static const uint8_t head[] = { TLS_HANDSHAKE_NEW_SESSION_TICKET, 0U, 0U, 0U, 0U, 0U, 0U, 60U,
                                    0U, 0U, 0U, 0U, 0U, 0U, 4U, 0xAAU, 0xBBU, 0xCCU, 0xDDU };
    static uint8_t nst[sizeof(head) + 2U + (40U * 4U)];
    uint32_t n = (uint32_t)sizeof(head);
    uint32_t i;
    uint8_t rx[32];
    uint32_t rx_len = sizeof(rx);
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    int result;

    LB_CHECK(count <= 40U);
    memcpy(nst, head, sizeof(head));
    nst[n++] = 0U;
    nst[n++] = (uint8_t)(count * 4U);
    for(i = 0U; i < count; i++) {
        nst[n++] = (uint8_t)(types[i] >> 8U);
        nst[n++] = (uint8_t)types[i];
        nst[n++] = 0U;
        nst[n++] = 0U;
    }
    nst[3] = (uint8_t)(n - 4U);
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_RUN(ext_send_forged(&pair, pair.server.t13, 1, nst, n));
    rc = noxtls_tls13_recv(pair.client.t13, rx, &rx_len);
    if(refused != 0) {
        result = ext_expect_illegal(&pair.client, rc, "NewSessionTicket list");
    } else {
        result = (pair.client.t13->base.base.state == TLS_STATE_CONNECTED) ? 0 : 1;
    }
    lb_pair_free(&pair);
    return result;
}

/* #295: a duplicate after the 32nd distinct extension type must not be missed. */
static int t_nst_duplicate_extensions(void)
{
    uint16_t types[34];
    uint32_t i;
    int failures = 0;

    LB_RUN(lb_trust_all_roots());
    for(i = 0U; i < 34U; i++) {
        types[i] = (uint16_t)(0xFA00U + i);
    }
    failures += ext_new_session_ticket_list(types, 32U, 0);
    failures += ext_new_session_ticket_list(types, 33U, 1); /* more than can be checked */
    types[33] = types[32];
    failures += ext_new_session_ticket_list(types, 34U, 1); /* the duplicate of the issue */
    types[31] = types[0];
    failures += ext_new_session_ticket_list(types, 32U, 1);
    LB_CHECK_EQ(failures, 0);
    lb_trust_clear();
    return 0;
}

/* #283: repeated, TLS 1.2 only and unsolicited extensions (RFC 8446 4.2 and 4.4.2). */
static int t_extension_placement(void)
{
    /* CertificateRequest: signature_algorithms, then an unknown type twice. */
    static const uint8_t cr_dup[] = { TLS_HANDSHAKE_CERTIFICATE_REQUEST, 0U, 0U, 19U, 0U, 0U, 16U,
                                      0x00U, 0x0DU, 0x00U, 0x04U, 0x00U, 0x02U, 0x04U, 0x03U,
                                      0xFAU, 0xFAU, 0x00U, 0x00U, 0xFAU, 0xFAU, 0x00U, 0x00U };
    /* CertificateRequest: signature_algorithms, then renegotiation_info. */
    static const uint8_t cr_tls12[] = { TLS_HANDSHAKE_CERTIFICATE_REQUEST, 0U, 0U, 15U, 0U, 0U, 12U,
                                        0x00U, 0x0DU, 0x00U, 0x04U, 0x00U, 0x02U, 0x04U, 0x03U,
                                        0xFFU, 0x01U, 0x00U, 0x00U };
    static const uint16_t twice[2] = { 0xFAFAU, 0xFAFAU };
    static const uint16_t status[1] = { TLS_EXTENSION_STATUS_REQUEST };
    static const uint16_t sct[1] = { TLS_EXTENSION_SIGNED_CERTIFICATE_TIMESTAMP };
    static uint8_t cert[1500];
    uint32_t len;
    int failures = 0;

    LB_RUN(lb_trust_all_roots());
    failures += ext_from_server(cr_dup, (uint32_t)sizeof(cr_dup), "CertificateRequest duplicate");
    failures += ext_from_server(cr_tls12, (uint32_t)sizeof(cr_tls12), "CertificateRequest TLS 1.2 type");
    len = ext_certificate_list(cert, lb_ec_server_cert, lb_ec_server_cert_len, twice, 2U);
    failures += ext_from_server(cert, len, "server Certificate duplicate");
    len = ext_certificate_list(cert, lb_ec_server_cert, lb_ec_server_cert_len, status, 1U);
    failures += ext_from_server_alert(cert, len, TLS_ALERT_UNSUPPORTED_EXTENSION, "unsolicited status_request");
    len = ext_certificate_list(cert, lb_ec_server_cert, lb_ec_server_cert_len, sct, 1U);
    failures += ext_from_server_alert(cert, len, TLS_ALERT_UNSUPPORTED_EXTENSION, "unsolicited SCT");
    failures += ext_from_client_alert(TLS_EXTENSION_STATUS_REQUEST, TLS_ALERT_UNSUPPORTED_EXTENSION);
    failures += ext_from_client_alert(TLS_EXTENSION_SIGNED_CERTIFICATE_TIMESTAMP, TLS_ALERT_UNSUPPORTED_EXTENSION);
    failures += ext_new_session_ticket(TLS_EXTENSION_RENEGOTIATION_INFO, 1);
    LB_CHECK_EQ(failures, 0);
    lb_trust_clear();
    return 0;
}

/* A ServerHello without supported_versions and with @p count unknown extensions. */
static int server_hello_with_extensions(uint32_t count, noxtls_return_t expected)
{
    static uint8_t sh[64U + (200U * 4U)];
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t off = 4U;
    uint32_t i;
    noxtls_return_t rc;

    LB_CHECK(count <= 200U);
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    rc = lb_end_step(&pair.client);
    LB_CHECK((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    (void)lb_end_flush(&pair.client);
    memset(sh, 0, sizeof(sh));
    sh[off++] = 0x03U; sh[off++] = 0x03U; /* legacy_version */
    lb_fill_pattern(&sh[off], 32U, 7U); off += 32U;
    sh[off++] = 0U;                       /* session_id */
    sh[off++] = 0xC0U; sh[off++] = 0x2FU; /* a TLS 1.2 suite */
    sh[off++] = 0x00U;                    /* compression_method */
    sh[off++] = (uint8_t)((count * 4U) >> 8U);
    sh[off++] = (uint8_t)(count * 4U);
    for(i = 0U; i < count; i++) {
        sh[off++] = 0xFAU;
        sh[off++] = (uint8_t)i;
        sh[off++] = 0U;
        sh[off++] = 0U;
    }
    sh[0] = TLS_HANDSHAKE_SERVER_HELLO;
    sh[2] = (uint8_t)((off - 4U) >> 8U);
    sh[3] = (uint8_t)(off - 4U);
    LB_RUN(r2_send_raw_record(&pair, 1, TLS_RECORD_HANDSHAKE, TLS_VERSION_1_2, sh, off));
    rc = noxtls_tls13_recv_server_hello(pair.client.t13);
    lb_pair_free(&pair);
    LB_CHECK_EQ(rc, expected);
    return 0;
}

/* #298: the ServerHello extension list is bounded like every other extension block. */
static int t_server_hello_extension_count(void)
{
    LB_RUN(lb_trust_ec_root());
    LB_RUN(server_hello_with_extensions(TLS_MAX_EXTENSIONS_PER_BLOCK, NOXTLS_RETURN_NEGOTIATED_TLS12));
    LB_RUN(server_hello_with_extensions(TLS_MAX_EXTENSIONS_PER_BLOCK + 1U,
                                        NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER));
    lb_trust_clear();
    return 0;
}

static int t_extension_messages(void)
{
    /* CertificateRequest: signature_algorithms, then an empty key_share. */
    static const uint8_t cr[] = { TLS_HANDSHAKE_CERTIFICATE_REQUEST, 0U, 0U, 15U, 0U, 0U, 12U,
                                  0x00U, 0x0DU, 0x00U, 0x04U, 0x00U, 0x02U, 0x04U, 0x03U,
                                  0x00U, 0x33U, 0x00U, 0x00U };
    static uint8_t cert[1500];
    uint32_t cert_len;
    int failures = 0;

    LB_RUN(lb_trust_all_roots());
    failures += ext_client_hello();
    failures += ext_from_server(cr, (uint32_t)sizeof(cr), "CertificateRequest");
    cert_len = ext_certificate(cert, lb_ec_server_cert, lb_ec_server_cert_len, TLS_EXTENSION_KEY_SHARE);
    failures += ext_from_server(cert, cert_len, "server Certificate");
    failures += ext_from_client();
    failures += ext_new_session_ticket(TLS_EXTENSION_KEY_SHARE, 1);
    failures += ext_new_session_ticket(0xFAFAU, 0); /* unknown extensions are still ignored */
    LB_CHECK_EQ(failures, 0);
    lb_trust_clear();
    return 0;
}

/* NX-B13: PSK resumption skips CertificateRequest and binds client_auth policy in ticket_binding. */
static int t_r2_mtls_resumption_binding(void)
{
#if NOXTLS_TLS13_PSK_TICKET_STORE_MAX == 0U
    return LB_SKIP;
#else
    noxtls_tls13_session_t anon_session;
    noxtls_tls13_session_t mtls_session;
    lb_cfg_t cfg;
    int psk = 0;
    size_t base = lb_alloc_live_bytes();

    noxtls_tls13_psk_ticket_store_clear();
    LB_RUN(lb_trust_all_roots());

    /* Ticket issued WITHOUT client auth MUST NOT resume on a server requiring client auth. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(ticket_connection(&cfg, &anon_session));

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(resume_connection(&cfg, &anon_session, &psk));
    LB_CHECK_EQ(psk, 0);

    /* Ticket issued WITH mTLS resumes cleanly on a matching mTLS server (skipping CertificateRequest). */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(ticket_connection(&cfg, &mtls_session));

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(resume_connection(&cfg, &mtls_session, &psk));
    LB_CHECK_EQ(psk, 1);

    noxtls_tls13_psk_ticket_store_clear();
    lb_trust_clear();
    return lb_expect_no_leak(base, "r2 mTLS resumption binding");
#endif
}

/* NX-B14: ServerHello with supported_versions == 0x0303 or unsolicited PSK is rejected with illegal_parameter. */
static int t_r2_server_hello_validation(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint8_t sh[96];
    uint32_t off;
    noxtls_return_t rc;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());

    /* Case 1: ServerHello advertising supported_versions == 0x0303 (forbidden by RFC 8446 §4.2.1). */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    rc = lb_end_step(&pair.client);
    LB_CHECK((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    (void)lb_end_flush(&pair.client);

    memset(sh, 0, sizeof(sh));
    off = 4U;
    sh[off++] = 0x03U; sh[off++] = 0x03U; /* legacy_version */
    lb_fill_pattern(&sh[off], 32U, 3U); off += 32U; /* random */
    sh[off++] = 0U; /* session_id_len */
    sh[off++] = 0x13U; sh[off++] = 0x01U; /* TLS_AES_128_GCM_SHA256 */
    sh[off++] = 0x00U; /* compression_method */
    sh[off++] = 0x00U; sh[off++] = 0x06U; /* extensions_len = 6 */
    sh[off++] = 0x00U; sh[off++] = 0x2BU; /* supported_versions */
    sh[off++] = 0x00U; sh[off++] = 0x02U;
    sh[off++] = 0x03U; sh[off++] = 0x03U; /* TLS 1.2 inside supported_versions -> illegal_parameter */
    sh[0] = TLS_HANDSHAKE_SERVER_HELLO;
    sh[3] = (uint8_t)(off - 4U);
    LB_RUN(r2_send_raw_record(&pair, 1, TLS_RECORD_HANDSHAKE, TLS_VERSION_1_2, sh, off));
    rc = lb_end_step(&pair.client);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_NEGOTIATED_TLS12);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    lb_pair_free(&pair);

    /* Case 2: ServerHello with unsolicited pre_shared_key extension when client did not offer PSK. */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    rc = lb_end_step(&pair.client);
    LB_CHECK((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    (void)lb_end_flush(&pair.client);

    memset(sh, 0, sizeof(sh));
    off = 4U;
    sh[off++] = 0x03U; sh[off++] = 0x03U;
    lb_fill_pattern(&sh[off], 32U, 5U); off += 32U;
    sh[off++] = 0U;
    sh[off++] = 0x13U; sh[off++] = 0x01U;
    sh[off++] = 0x00U;
    sh[off++] = 0x00U; sh[off++] = 0x0CU; /* extensions_len = 12 */
    sh[off++] = 0x00U; sh[off++] = 0x2BU; sh[off++] = 0x00U; sh[off++] = 0x02U;
    sh[off++] = 0x03U; sh[off++] = 0x04U; /* supported_versions = 1.3 */
    sh[off++] = 0x00U; sh[off++] = 0x29U; sh[off++] = 0x00U; sh[off++] = 0x02U;
    sh[off++] = 0x00U; sh[off++] = 0x00U; /* unsolicited pre_shared_key */
    sh[0] = TLS_HANDSHAKE_SERVER_HELLO;
    sh[3] = (uint8_t)(off - 4U);
    LB_RUN(r2_send_raw_record(&pair, 1, TLS_RECORD_HANDSHAKE, TLS_VERSION_1_2, sh, off));
    rc = lb_end_step(&pair.client);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    lb_pair_free(&pair);

    lb_trust_clear();
    return lb_expect_no_leak(base, "r2 ServerHello validation");
}

/* NX-B04 & NX-B48: AEAD confidentiality limit, 48-bit DTLS sequence wrap, and unknown TLS 1.2 suite fail-closed. */
static int t_r2_record_seq_and_aead_limits(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    static const uint8_t pt[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t out[128];
    uint32_t out_len = sizeof(out);
    noxtls_return_t rc;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());

    /* 1. TLS 1.3 AES-128-GCM AEAD confidentiality limit (2^23 records). */
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    pair.client.t13->client_seq_num = ((uint64_t)1U << 23U);
    out_len = sizeof(out);
    rc = noxtls_tls13_encrypt_record(pair.client.t13, TLS_RECORD_APPLICATION_DATA,
                                     pt, sizeof(pt), out, &out_len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    lb_pair_free(&pair);

#if NOXTLS_FEATURE_DTLS
    /* 2. DTLS 1.3 48-bit sequence number wrap guard. */
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    pair.client.t13->base.write_seq_num = DTLS_SEQ_NUM_MASK;
    rc = noxtls_tls13_send(pair.client.t13, pt, sizeof(pt));
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    lb_pair_free(&pair);
#endif

#if NOXTLS_FEATURE_TLS12
    /* 3. NX-B48: TLS 1.2 unknown cipher suite fails closed with NOXTLS_RETURN_NOT_SUPPORTED. */
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    pair.client.t12->cipher_suite = 0xFFFFU;
    out_len = sizeof(out);
    rc = noxtls_tls12_encrypt_record(pair.client.t12, TLS_RECORD_APPLICATION_DATA,
                                     pt, sizeof(pt), out, &out_len);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_NOT_SUPPORTED);
    lb_pair_free(&pair);
#endif

    lb_trust_clear();
    return lb_expect_no_leak(base, "r2 record seq & AEAD limits");
}

/* NX-B46: ALPN embedded-NUL matching, ALPN protocol cap, trailing bytes & 0-byte key_share. */
static int t_r2_alpn_and_extensions_strict(void)
{
    size_t base = lb_alloc_live_bytes();

    /* 1. ALPN with embedded NUL ("h2\0evil") MUST NOT match server protocol "h2". */
    {
        /* Extension list: type=0x0010 (ALPN), len=10, list_len=8, entry_len=7, "h2\0evil". */
        static const uint8_t alpn_nul_ext[] = {
            0x00U, 0x0EU,
            0x00U, 0x10U, 0x00U, 0x0AU,
            0x00U, 0x08U, 0x07U, 'h', '2', 0x00U, 'e', 'v', 'i', 'l'
        };
        static const uint8_t proto_h2[] = "h2";
        const uint8_t *srv[1] = { proto_h2 };
        uint8_t selected[16];
        uint16_t selected_len = 0U;
        tls_extensions_t exts;
        noxtls_tls_alpn_status_t st;

        LB_CHECK_OK(noxtls_tls_parse_extensions(alpn_nul_ext, sizeof(alpn_nul_ext), &exts));
        st = noxtls_tls_alpn_server_process(&exts, srv, 1U, selected, sizeof(selected), &selected_len);
        LB_CHECK_EQ(st, NOXTLS_TLS_ALPN_STATUS_NO_OVERLAP);
        LB_CHECK_EQ(selected_len, 0U);
        (void)noxtls_tls_extensions_free(&exts);
    }

    /* 2. ALPN with > 64 protocols is rejected. */
    {
        uint8_t many_alpn[2U + 65U * 2U];
        tls_alpn_extension_t alpn;
        uint32_t i;
        many_alpn[0] = 0U;
        many_alpn[1] = (uint8_t)(65U * 2U);
        for(i = 0U; i < 65U; i++) {
            many_alpn[2U + i * 2U] = 1U;
            many_alpn[2U + i * 2U + 1U] = 'a';
        }
        LB_CHECK_EQ(noxtls_tls_parse_extension_alpn(many_alpn, sizeof(many_alpn), &alpn), NOXTLS_RETURN_BAD_DATA);
    }

    /* 3. Trailing bytes in supported_groups and supported_versions rejected. */
    {
        static const uint8_t sg_trail[] = { 0x00U, 0x02U, 0x00U, 0x1DU, 0x99U };
        static const uint8_t sv_trail[] = { 0x02U, 0x03U, 0x04U, 0x99U };
        tls_supported_groups_extension_t sg;
        tls_supported_versions_extension_t sv;
        LB_CHECK_EQ(noxtls_tls_parse_extension_supported_groups(sg_trail, sizeof(sg_trail), &sg), NOXTLS_RETURN_BAD_DATA);
        LB_CHECK_EQ(noxtls_tls_parse_extension_supported_versions(sv_trail, sizeof(sv_trail), &sv), NOXTLS_RETURN_BAD_DATA);
    }

    /* 4. 0-byte key_share entry rejected by noxtls_tls_parse_extensions(). */
    {
        static const uint8_t empty_ks[] = {
            0x00U, 0x0AU,
            0x00U, 0x33U, 0x00U, 0x06U,
            0x00U, 0x04U, 0x00U, 0x1DU, 0x00U, 0x00U
        };
        tls_extensions_t exts;
        LB_CHECK_EQ(noxtls_tls_parse_extensions(empty_ks, sizeof(empty_ks), &exts), NOXTLS_RETURN_BAD_DATA);
    }

    return lb_expect_no_leak(base, "r2 ALPN & extensions strict");
}

#if NOXTLS_FEATURE_DTLS
/* NX-B02, NX-B05, NX-B07, NX-B08, NX-B45: DTLS 1.3 CID spare-promotion guard, mismatched epoch drop,
 * standalone dtls_context_t recv, plaintext ACK rejection, and stateless HRR validation. */
static int t_r2_dtls13_cid_epoch_and_stateless(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    static const uint8_t cid_active[4] = { 0x11U, 0x22U, 0x33U, 0x44U };
    static const uint8_t cid_spare[4]  = { 0x55U, 0x66U, 0x77U, 0x88U };
    uint8_t forged_spare[1U + 4U + 2U + 2U + 32U];
    uint8_t forged_nocid[1U + 2U + 2U + 32U];
    uint8_t forged_bad_epoch[1U + 4U + 2U + 2U + 32U];
    static const uint8_t ok_msg[] = "after forged cid and epoch";
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    /* Enable CID negotiation on server before handshake (client offers CID extension by default). */
    LB_CHECK_OK(noxtls_dtls13_set_own_connection_id(pair.server.t13, cid_active, sizeof(cid_active)));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(pair.server.t13->own_connection_id_len, sizeof(cid_active));
    LB_CHECK_EQ(pair.server.t13->base.own_connection_id_len, sizeof(cid_active));
    /* Install a spare CID on the server (simulating NewConnectionId issued to client). */
    memcpy(pair.server.t13->own_spare_connection_ids[0], cid_spare, sizeof(cid_spare));
    pair.server.t13->own_spare_connection_id_lens[0] = (uint8_t)sizeof(cid_spare);
    pair.server.t13->own_spare_connection_id_count = 1U;

    /* 1. NX-B02: Forged ciphertext carrying spare CID MUST NOT promote spare CID to active CID. */
    memset(forged_spare, 0xA5U, sizeof(forged_spare));
    forged_spare[0] = 0x3FU; /* unified header: C=1, S=1, L=1, epoch_bits=3 */
    memcpy(&forged_spare[1], cid_spare, 4U);
    forged_spare[5] = 0x00U; forged_spare[6] = 0x05U;
    forged_spare[7] = 0x00U; forged_spare[8] = 32U;
    LB_CHECK(lb_io_send(&pair.link->client_port, forged_spare, sizeof(forged_spare)) > 0);

    /* 2. NX-B02: Ciphertext with C=0 when own_connection_id_len > 0 MUST be dropped. */
    memset(forged_nocid, 0x5AU, sizeof(forged_nocid));
    forged_nocid[0] = 0x2FU; /* C=0, S=1, L=1, epoch_bits=3 */
    forged_nocid[1] = 0x00U; forged_nocid[2] = 0x06U;
    forged_nocid[3] = 0x00U; forged_nocid[4] = 32U;
    LB_CHECK(lb_io_send(&pair.link->client_port, forged_nocid, sizeof(forged_nocid)) > 0);

    /* 3. NX-B05: Mismatched epoch (epoch_bits=1) MUST be silently dropped without incrementing integrity_failures. */
    {
        uint64_t fail_before = pair.server.t13->base.integrity_failures;
        memset(forged_bad_epoch, 0x33U, sizeof(forged_bad_epoch));
        forged_bad_epoch[0] = 0x3DU; /* C=1, S=1, L=1, epoch_bits=1 (epoch 1 mismatch) */
        memcpy(&forged_bad_epoch[1], cid_active, 4U);
        forged_bad_epoch[5] = 0x00U; forged_bad_epoch[6] = 0x07U;
        forged_bad_epoch[7] = 0x00U; forged_bad_epoch[8] = 32U;
        LB_CHECK(lb_io_send(&pair.link->client_port, forged_bad_epoch, sizeof(forged_bad_epoch)) > 0);

        /* Transfer real client->server data so server drains the forged datagrams first. */
        LB_RUN(lb_transfer(&pair, 1, ok_msg, sizeof(ok_msg), TLS_MAX_RECORD_SIZE, sizeof(ok_msg)));
        /* Active CID MUST still be cid_active (NOT promoted to cid_spare). */
        LB_CHECK(memcmp(pair.server.t13->own_connection_id, cid_active, sizeof(cid_active)) == 0);
        LB_CHECK_EQ(pair.server.t13->own_spare_connection_id_count, 1U);
        /* Only the 1 bad-MAC forged_spare (with matching epoch) should count, NOT mismatched epoch/C=0! */
        LB_CHECK(pair.server.t13->base.integrity_failures <= fail_before + 1U);
    }

    lb_pair_free(&pair);

    /* 4. NX-B45: Stateless DTLS 1.3 ClientHello parser rejects missing 0xFEFC and duplicate extensions. */
    {
        /* Minimal DTLS 1.3 ClientHello datagram with duplicate supported_versions (and one without 0xFEFC). */
        uint8_t dgram[128];
        uint32_t o = 0U;
        dtls13_ch_view_t view;

        /* Record header (13 bytes) */
        memset(dgram, 0, sizeof(dgram));
        dgram[0] = TLS_RECORD_HANDSHAKE;
        dgram[1] = 0xFEU; dgram[2] = 0xFDU; /* DTLS 1.2 legacy record version */
        o = 13U;
        /* Handshake header (12 bytes) */
        dgram[o] = TLS_HANDSHAKE_CLIENT_HELLO;
        o += 12U;
        /* Body: legacy_version (2), random (32), sid_len (1)=0, cookie_len (1)=0,
         * suites (2+2), comp (1+1)=1,0, exts_len (2) + exts */
        dgram[o++] = 0xFEU; dgram[o++] = 0xFDU;
        o += 32U;
        dgram[o++] = 0U; /* sid_len */
        dgram[o++] = 0U; /* cookie_len */
        dgram[o++] = 0U; dgram[o++] = 2U; dgram[o++] = 0x13U; dgram[o++] = 0x01U; /* suites */
        dgram[o++] = 1U; dgram[o++] = 0U; /* comp */
        /* Exts: supported_versions offering ONLY 0xFEFD (DTLS 1.2, NOT 0xFEFC DTLS 1.3) */
        dgram[o++] = 0U; dgram[o++] = 7U;
        dgram[o++] = 0U; dgram[o++] = 0x2BU; dgram[o++] = 0U; dgram[o++] = 3U;
        dgram[o++] = 2U; dgram[o++] = 0xFEU; dgram[o++] = 0xFDU;
        {
            uint32_t hs_body = o - 25U;
            uint32_t rec_len = o - 13U;
            dgram[11] = (uint8_t)(rec_len >> 8U); dgram[12] = (uint8_t)(rec_len & 0xFFU);
            dgram[16] = (uint8_t)(hs_body & 0xFFU);
            dgram[24] = (uint8_t)(hs_body & 0xFFU);
        }
        LB_CHECK_EQ(dtls13_parse_client_hello_datagram(dgram, o, &view), NOXTLS_RETURN_BAD_DATA);

        /* Now offer 0xFEFC twice (duplicate extension) -> MUST also be rejected! */
        o -= 9U;
        dgram[o++] = 0U; dgram[o++] = 14U;
        dgram[o++] = 0U; dgram[o++] = 0x2BU; dgram[o++] = 0U; dgram[o++] = 3U;
        dgram[o++] = 2U; dgram[o++] = 0xFEU; dgram[o++] = 0xFCU;
        dgram[o++] = 0U; dgram[o++] = 0x2BU; dgram[o++] = 0U; dgram[o++] = 3U;
        dgram[o++] = 2U; dgram[o++] = 0xFEU; dgram[o++] = 0xFCU;
        {
            uint32_t hs_body = o - 25U;
            uint32_t rec_len = o - 13U;
            dgram[11] = (uint8_t)(rec_len >> 8U); dgram[12] = (uint8_t)(rec_len & 0xFFU);
            dgram[16] = (uint8_t)(hs_body & 0xFFU);
            dgram[24] = (uint8_t)(hs_body & 0xFFU);
        }
        LB_CHECK_EQ(dtls13_parse_client_hello_datagram(dgram, o, &view), NOXTLS_RETURN_BAD_DATA);
    }

    lb_trust_clear();
    return lb_expect_no_leak(base, "r2 dtls13 cid/epoch/stateless");
}

static int dtls13_psk_wrong_key_cookie_case(uint8_t ke_mode)
{
    static const uint8_t psk_id[] = "coap-device";
    static const uint8_t server_psk[16] = {
        0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1AU, 0x1BU, 0x1CU, 0x1DU, 0x1EU, 0x1FU
    };
    static const uint8_t wrong_psk[16] = {
        0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU, 0x00U, 0x11U,
        0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U, 0x99U
    };
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    uint64_t before_ch2;
    size_t base = lb_alloc_live_bytes();

    /* 1. Wrong PSK with DTLS 1.3 cookie exchange enabled (default):
     *    CH1 MUST elicit HRR with cookie (no PSK oracle, never 0 bytes), and
     *    CH2 (validated cookie + wrong PSK binder) MUST send DECRYPT_ERROR
     *    and return NOXTLS_RETURN_FAILED (never NOXTLS_RETURN_TIMEOUT). */
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    cfg.server_auth = LB_AUTH_NONE;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(tls13_set_external_psk(pair.client.t13, psk_id, (uint16_t)(sizeof(psk_id) - 1U),
                                       wrong_psk, (uint16_t)sizeof(wrong_psk), ke_mode));
    LB_CHECK_OK(tls13_set_external_psk(pair.server.t13, psk_id, (uint16_t)(sizeof(psk_id) - 1U),
                                       server_psk, (uint16_t)sizeof(server_psk), ke_mode));

    /* Client sends CH1 without cookie (may fragment if ML-KEM key shares are enabled). */
    (void)lb_end_step(&pair.client);
    LB_CHECK(pair.link->to_server.dgram_count >= 1U);

    /* Server MUST answer CH1 with HRR + cookie without verifying PSK binder yet. */
    rc = lb_end_step(&pair.server);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_TIMEOUT);
    LB_CHECK_EQ(pair.server.t13->sent_hrr, 1U);
    LB_CHECK_EQ(pair.server.t13->base.validated, 0U);
    LB_CHECK(pair.link->to_client.dgram_count >= 1U);
    LB_CHECK(pair.link->to_client.total > 0U);
    LB_CHECK_EQ(pair.link->to_client.data[pair.link->to_client.rd], TLS_RECORD_HANDSHAKE);
    LB_CHECK_EQ(pair.server.t13->base.base.last_alert_sent.valid, 0U);

    /* Client consumes HRR and sends CH2 with cookie + wrong PSK binder. */
    (void)lb_end_step(&pair.client);
    LB_CHECK(pair.link->to_server.dgram_count >= 1U);

    /* Server validates cookie, verifies PSK binder, emits DECRYPT_ERROR and fails. */
    before_ch2 = pair.link->to_client.total;
    rc = lb_end_step(&pair.server);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_FAILED);
    LB_CHECK_EQ(pair.server.t13->base.validated, 1U);
    LB_CHECK_EQ(pair.server.t13->base.base.state, TLS_STATE_CLOSED);
    LB_CHECK_EQ(pair.server.t13->base.base.last_alert_sent.valid, 1U);
    LB_CHECK_EQ(pair.server.t13->base.base.last_alert_sent.level, TLS_ALERT_LEVEL_FATAL);
    LB_CHECK_EQ(pair.server.t13->base.base.last_alert_sent.description, TLS_ALERT_DECRYPT_ERROR);
    LB_CHECK(pair.link->to_client.total > before_ch2);
    LB_CHECK_EQ(pair.link->to_client.data[pair.link->to_client.rd], TLS_RECORD_ALERT);
    lb_pair_free(&pair);

    /* 2. Valid PSK with DTLS 1.3 cookie exchange enabled still succeeds cleanly. */
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    cfg.server_auth = LB_AUTH_NONE;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(tls13_set_external_psk(pair.client.t13, psk_id, (uint16_t)(sizeof(psk_id) - 1U),
                                       server_psk, (uint16_t)sizeof(server_psk), ke_mode));
    LB_CHECK_OK(tls13_set_external_psk(pair.server.t13, psk_id, (uint16_t)(sizeof(psk_id) - 1U),
                                       server_psk, (uint16_t)sizeof(server_psk), ke_mode));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(pair.server.t13->sent_hrr, 1U);
    LB_CHECK_EQ(pair.server.t13->psk_in_use, 1U);
    LB_RUN(small_exchange(&pair));
    lb_pair_free(&pair);

    /* 3. Cookie exchange disabled: wrong PSK on CH1 fails immediately with DECRYPT_ERROR. */
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    cfg.server_auth = LB_AUTH_NONE;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_dtls13_set_cookie_exchange(pair.server.t13, 0U));
    LB_CHECK_OK(tls13_set_external_psk(pair.client.t13, psk_id, (uint16_t)(sizeof(psk_id) - 1U),
                                       wrong_psk, (uint16_t)sizeof(wrong_psk), ke_mode));
    LB_CHECK_OK(tls13_set_external_psk(pair.server.t13, psk_id, (uint16_t)(sizeof(psk_id) - 1U),
                                       server_psk, (uint16_t)sizeof(server_psk), ke_mode));
    (void)lb_end_step(&pair.client);
    rc = lb_end_step(&pair.server);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_FAILED);
    LB_CHECK_EQ(pair.server.t13->sent_hrr, 0U);
    LB_CHECK_EQ(pair.server.t13->base.base.state, TLS_STATE_CLOSED);
    LB_CHECK_EQ(pair.server.t13->base.base.last_alert_sent.valid, 1U);
    LB_CHECK_EQ(pair.server.t13->base.base.last_alert_sent.description, TLS_ALERT_DECRYPT_ERROR);
    lb_pair_free(&pair);

    return lb_expect_no_leak(base, "dtls13 psk cookie before binder");
}

static int t_dtls13_psk_cookie_before_binder(void)
{
    LB_RUN(dtls13_psk_wrong_key_cookie_case(TLS13_PSK_KE_MODE_PSK_DHE_KE));
    LB_RUN(dtls13_psk_wrong_key_cookie_case(TLS13_PSK_KE_MODE_PSK_KE));
    return 0;
}
#endif

static const lb_test_case_t k_cases[] = {
    { "tls13_mtls_empty_trust_store", t_tls13_mtls_empty_trust_store },
    { "tls13_mtls_client_auth_eku", t_tls13_mtls_client_auth_eku },
#if NOXTLS_FEATURE_TLS12
    { "tls12_mtls_empty_trust_store", t_tls12_mtls_empty_trust_store },
    { "tls12_session_stores_clear", t_tls12_session_stores_clear },
#endif
    { "tls13_record_size_limit_minimum", t_record_size_limit_minimum },
    { "tls13_key_update_flood", t_key_update_flood },
    { "tls13_ticket_binding", t_ticket_binding },
    { "tls13_context_free_wipes", t_context_free_wipes },
    { "tls13_provider_certificate_verify", t_provider_certificate_verify },
    { "tls13_short_client_hello", t_short_client_hello },
#if NOXTLS_FEATURE_DTLS
    { "dtls13_unauthenticated_datagrams", t_dtls13_unauthenticated_datagrams },
#endif
    { "tls13_r2_early_data_optin_and_replay", t_r2_early_data_optin_and_replay },
    { "tls13_r2_plaintext_alert_and_empty_records", t_r2_plaintext_alert_and_empty_records },
    { "tls13_extension_messages", t_extension_messages },
    { "tls13_server_hello_extension_count", t_server_hello_extension_count },
    { "tls13_extension_placement", t_extension_placement },
    { "tls13_nst_duplicate_extensions", t_nst_duplicate_extensions },
    { "tls13_r2_nst_role_and_validation", t_r2_nst_role_and_validation },
    { "tls13_r2_mtls_resumption_binding", t_r2_mtls_resumption_binding },
    { "tls13_r2_server_hello_validation", t_r2_server_hello_validation },
    { "tls13_r2_record_seq_and_aead_limits", t_r2_record_seq_and_aead_limits },
    { "tls13_r2_alpn_and_extensions_strict", t_r2_alpn_and_extensions_strict },
#if NOXTLS_FEATURE_DTLS
    { "dtls13_r2_cid_epoch_and_stateless", t_r2_dtls13_cid_epoch_and_stateless },
    { "dtls13_psk_cookie_before_binder", t_dtls13_psk_cookie_before_binder },
#endif
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "tls13_hardening", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

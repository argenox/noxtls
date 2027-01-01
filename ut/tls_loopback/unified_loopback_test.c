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
* File:    unified_loopback_test.c
* Summary: End-to-end tests of the version-negotiating noxtls_tls_connection_* API
*****************************************************************************/
/** @file unified_loopback_test.c
 * @brief TLS 1.3 negotiation, client downgrade to a TLS 1.2-only server,
 * fixed-version endpoints, resumption, mutual TLS and record payload limits
 * through the unified connection API.
 */
#include "lb_fixture.h"

#include "encryption/aes/noxtls_aes_gcm.h"
#include "mdigest/noxtls_sha.h"
#include "noxtls_tls_kdf.h"
#include "noxtls_tls_key_exchange.h"

#include <stdlib.h>
#include <string.h>

static uint8_t s_payload[65536U + 64U];

static int exchange(lb_pair_t *pair, uint32_t size, uint32_t rx_chunk)
{
    lb_fill_pattern(s_payload, size, size);
    LB_RUN(lb_transfer(pair, 1, s_payload, size, TLS_MAX_RECORD_SIZE, rx_chunk));
    lb_fill_pattern(s_payload, size, size + 7U);
    LB_RUN(lb_transfer(pair, 0, s_payload, size, TLS_MAX_RECORD_SIZE, rx_chunk));
    return 0;
}

/** Handshake with cfg, check version on both sides, exchange data, close and free. */
static int run_unified(const lb_cfg_t *cfg, uint16_t expect_version)
{
    lb_pair_t pair;
    const uint8_t *der = NULL;
    uint32_t der_len = 0U;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    LB_RUN(lb_pair_init(&pair, cfg));
    if(cfg->unified_client_version == 0U) {
        LB_CHECK_EQ(noxtls_tls_connection_get_version(pair.client.uni), 0U);
    }
    if(lb_pair_handshake(&pair) != 0) {
        lb_log("handshake failed: client rc=%d server rc=%d", (int)pair.client.last_rc, (int)pair.server.last_rc);
        lb_pair_free(&pair);
        return 1;
    }
    LB_CHECK_EQ(lb_end_version(&pair.client), expect_version);
    LB_CHECK_EQ(lb_end_version(&pair.server), expect_version);
    LB_CHECK(lb_end_cipher_suite(&pair.client) != 0U);
    LB_CHECK_EQ(lb_end_cipher_suite(&pair.client), lb_end_cipher_suite(&pair.server));
    /* The authenticated server leaf stays available to the client after the handshake. */
    LB_CHECK_OK(noxtls_tls_connection_get_peer_certificate(pair.client.uni, &der, &der_len));
    LB_CHECK_EQ(der_len, lb_rsa_server_cert_len);
    LB_CHECK(memcmp(der, lb_rsa_server_cert, der_len) == 0);
    LB_RUN(exchange(&pair, 1U, 64U));
    LB_RUN(exchange(&pair, 5000U, 5000U));
    LB_RUN(exchange(&pair, 65536U, 777U));
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "unified session");
}

/**
 * server_version TLS_VERSION_1_2 selects a TLS 1.2-only server built on the
 * noxtls_tls12_* API (see t_server_fixed_version for why not init_version).
 */
static void cfg_unified(lb_cfg_t *cfg, uint16_t client_version, uint16_t server_version)
{
    lb_cfg_default(cfg, LB_PROTO_UNIFIED);
    cfg->server_auth = LB_AUTH_RSA;
    cfg->sni = "rsa.test";
    cfg->unified_client_version = client_version;
    if(server_version == TLS_VERSION_1_2) {
        cfg->server_proto_override = 1;
        cfg->server_proto = LB_PROTO_TLS12;
    } else {
        cfg->unified_server_version = server_version;
    }
}

/*
 * noxtls_tls_connection_init_version(server, TLS_VERSION_1_2) is documented as "only that
 * version is used": accept() must negotiate TLS 1.2 even when the ClientHello offers 1.3.
 */
static int t_server_fixed_version(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint16_t version;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
    cfg.server_auth = LB_AUTH_RSA;
    cfg.sni = "rsa.test";
    cfg.unified_server_version = TLS_VERSION_1_2;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    version = lb_end_version(&pair.server);
    LB_CHECK_EQ(lb_end_version(&pair.client), version);
    LB_RUN(exchange(&pair, 100U, 100U));
    lb_pair_free(&pair);
    LB_RUN(lb_expect_no_leak(base, "fixed version"));
    LB_CHECK_EQ(version, TLS_VERSION_1_2);
    return 0;
}

/* ---- client allow-lists (cipher suites, groups, signature algorithms) ---- */

static int run_restricted(const uint16_t *suites, uint32_t ns, const uint16_t *groups, uint32_t ng,
                          const uint16_t *sigs, uint32_t nsig, int expect_ok, uint16_t expect_suite)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    lb_log("restricted case ns=%u ng=%u nsig=%u expect_ok=%d", (unsigned)ns, (unsigned)ng, (unsigned)nsig, expect_ok);
    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
    cfg.server_auth = LB_AUTH_RSA;
    cfg.sni = "rsa.test";
    cfg.unified_client_version = TLS_VERSION_1_2;
    cfg.unified_server_version = TLS_VERSION_1_2;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls_connection_set_client_cipher_suites(pair.client.uni, suites, ns));
    LB_CHECK_OK(noxtls_tls_connection_set_client_groups(pair.client.uni, groups, ng));
    LB_CHECK_OK(noxtls_tls_connection_set_client_signature_algorithms(pair.client.uni, sigs, nsig));
    if(expect_ok != 0) {
        LB_RUN(lb_pair_handshake(&pair));
        LB_CHECK_EQ(lb_end_cipher_suite(&pair.client), expect_suite);
        LB_RUN(exchange(&pair, 64U, 64U));
    } else {
        g_lb_quiet = 1;
        LB_CHECK(lb_pair_handshake(&pair) != 0);
        g_lb_quiet = 0;
    }
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "client allow-lists");
}

/* Each case runs in its own process: TLS 1.2 session resumption would skip the key exchange. */
static const uint16_t k_al_suite[] = { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384 };
static const uint16_t k_al_ecdsa_suite[] = { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 };
static const uint16_t k_al_p384[] = { TLS_NAMED_GROUP_SECP384R1 };
static const uint16_t k_al_p256[] = { TLS_NAMED_GROUP_SECP256R1 };
static const uint16_t k_al_sigs[] = { 0x0501U, 0x0805U };
static const uint16_t k_al_sig_ecdsa[] = { 0x0503U };

static int t_allow_ok_p384(void)
{
    return run_restricted(k_al_suite, 1U, k_al_p384, 1U, k_al_sigs, 2U, 1, TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
}

static int t_allow_ok_p256(void)
{
    return run_restricted(k_al_suite, 1U, k_al_p256, 1U, k_al_sigs, 2U, 1, TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
}

static int t_allow_bad_suite(void)
{
    return run_restricted(k_al_ecdsa_suite, 1U, k_al_p384, 1U, k_al_sigs, 2U, 0, 0U);
}

static int t_allow_bad_sig(void)
{
    return run_restricted(k_al_suite, 1U, k_al_p384, 1U, k_al_sig_ecdsa, 1U, 0, 0U);
}

static int t_tls13_negotiation(void)
{
    lb_cfg_t cfg;
    cfg_unified(&cfg, 0U, 0U);
    return run_unified(&cfg, TLS_VERSION_1_3);
}

static int t_downgrade_to_tls12_server(void)
{
    lb_cfg_t cfg;
    cfg_unified(&cfg, 0U, TLS_VERSION_1_2);
    return run_unified(&cfg, TLS_VERSION_1_2);
}

static int t_tls12_client_auto_server(void)
{
    lb_cfg_t cfg;
    cfg_unified(&cfg, TLS_VERSION_1_2, 0U);
    return run_unified(&cfg, TLS_VERSION_1_2);
}

static int t_tls13_fixed_both(void)
{
    lb_cfg_t cfg;
    cfg_unified(&cfg, TLS_VERSION_1_3, TLS_VERSION_1_3);
    return run_unified(&cfg, TLS_VERSION_1_3);
}

static int t_version_mismatch(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    /* A TLS 1.3-only client must not complete against a TLS 1.2-only server. */
    cfg_unified(&cfg, TLS_VERSION_1_3, TLS_VERSION_1_2);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK(!((pair.client.done != 0) && (pair.server.done != 0)));
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "version mismatch");
}

static int t_mtls_ecdsa_client(void)
{
    uint32_t i;
    for(i = 0U; i < 2U; i++) {
        lb_cfg_t cfg;
        cfg_unified(&cfg, 0U, (i == 0U) ? 0U : TLS_VERSION_1_2);
        cfg.client_auth = 2;
        cfg.client_cert = LB_AUTH_ECDSA;
        if(run_unified(&cfg, (i == 0U) ? TLS_VERSION_1_3 : TLS_VERSION_1_2) != 0) {
            lb_log("mTLS over %s failed", (i == 0U) ? "TLS 1.3" : "TLS 1.2");
            return 1;
        }
        lb_trust_clear();
    }
    return 0;
}

static int t_tls13_resumption(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_tls13_session_t session;
    const uint8_t *identity = NULL;
    uint16_t identity_len = 0U;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    cfg_unified(&cfg, 0U, 0U);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(noxtls_tls_connection_is_resumed(pair.client.uni), 0);
    LB_RUN(exchange(&pair, 100U, 100U));
    LB_CHECK_OK(noxtls_tls_connection_get_session_identity(pair.client.uni, &identity, &identity_len));
    LB_CHECK(identity_len > 0U);
    LB_CHECK_OK(noxtls_tls13_session_export(lb_field_unified_tls13(pair.client.uni), &session));
    lb_pair_free(&pair);

    cfg_unified(&cfg, 0U, 0U);
    cfg.tls13_session = &session;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(lb_end_version(&pair.client), TLS_VERSION_1_3);
    LB_CHECK(noxtls_tls_connection_is_resumed(pair.client.uni) != 0);
    LB_CHECK(noxtls_tls_connection_is_resumed(pair.server.uni) != 0);
    LB_CHECK_OK(noxtls_tls_connection_get_resumption_identity(pair.server.uni, &identity, &identity_len));
    LB_CHECK_EQ(identity_len, session.ticket_identity_len);
    LB_RUN(exchange(&pair, 3000U, 1000U));
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "unified resumption");
}

static int t_tls12_resumption(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t round;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    for(round = 0U; round < 2U; round++) {
        cfg_unified(&cfg, 0U, TLS_VERSION_1_2);
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_RUN(lb_pair_handshake(&pair));
        LB_CHECK_EQ(lb_end_version(&pair.client), TLS_VERSION_1_2);
        LB_CHECK_EQ(noxtls_tls_connection_is_resumed(pair.client.uni), (round == 0U) ? 0 : 1);
        LB_CHECK_EQ(lb_field_tls12_resumed(pair.server.t12), (round == 0U) ? 0 : 1);
        LB_RUN(exchange(&pair, 1000U, 1000U));
        LB_RUN(lb_close_and_observe(&pair, 0));
        lb_pair_free(&pair);
    }
    return lb_expect_no_leak(base, "unified tls12 resumption");
}

/* The ticket offered by the TLS 1.3 ClientHello of a downgrading client stays bound to its name. */
static int t_tls12_resumption_bound_to_server_name(void)
{
    static const char *const names[] = { "rsa.test", "rsa.test", "server.test" };
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t round;

    LB_RUN(lb_trust_all_roots());
    for(round = 0U; round < 3U; round++) {
        cfg_unified(&cfg, 0U, TLS_VERSION_1_2);
        cfg.sni = names[round];
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_RUN(lb_pair_handshake(&pair));
        LB_CHECK_EQ(noxtls_tls_connection_is_resumed(pair.client.uni), (round == 1U) ? 1 : 0);
        lb_pair_free(&pair);
    }
    return 0;
}

static int t_maximum_record_payload(void)
{
    uint32_t i;
    for(i = 0U; i < 2U; i++) {
        lb_pair_t pair;
        lb_cfg_t cfg;
        size_t base;
        LB_RUN(lb_trust_all_roots());
        base = lb_alloc_live_bytes();
        cfg_unified(&cfg, 0U, (i == 0U) ? 0U : TLS_VERSION_1_2);
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_OK(noxtls_tls_connection_set_maximum_record_payload(pair.client.uni, 1024U));
        if(pair.server.uni != NULL) {
            LB_CHECK_OK(noxtls_tls_connection_set_maximum_record_payload(pair.server.uni, 1024U));
        }
        LB_CHECK(noxtls_tls_connection_set_maximum_record_payload(pair.client.uni, 1000U) != NOXTLS_RETURN_SUCCESS);
        LB_RUN(lb_pair_handshake(&pair));
        LB_RUN(exchange(&pair, 20000U, 20000U));
        LB_RUN(exchange(&pair, 3000U, 10U));
        lb_pair_free(&pair);
        LB_RUN(lb_expect_no_leak(base, "record payload"));
        lb_trust_clear();
    }
    return 0;
}

static int t_fragmented_transport(void)
{
    lb_cfg_t cfg;
    cfg_unified(&cfg, 0U, TLS_VERSION_1_2);
    cfg.max_chunk = 3U;
    cfg.block_every = 5U;
    LB_RUN(run_unified(&cfg, TLS_VERSION_1_2));
    lb_trust_clear();
    cfg_unified(&cfg, 0U, 0U);
    cfg.max_chunk = 3U;
    cfg.block_every = 5U;
    return run_unified(&cfg, TLS_VERSION_1_3);
}

/*
 * KNOWN ISSUE (reported, TLS stream): noxtls_tls_connection_handshake() is documented
 * to return SUCCESS / WANT_READ / WANT_WRITE and to be called again until SUCCESS. When
 * the final flight cannot be written in one go (slow link), unified_poll_result() turns
 * the version context's SUCCESS into WANT_WRITE; the next call re-enters
 * noxtls_tls13_connect() on a CONNECTED context, which restarts the handshake with a new
 * ClientHello, so the connection never completes. This test drives the API strictly by
 * its contract (no CONNECTED-state workaround) and reports SKIP while the issue exists.
 */
static int t_handshake_reentry_after_want_write(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    int hs;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    cfg_unified(&cfg, 0U, 0U);
    cfg.max_chunk = 3U;
    g_lb_strict_unified = 1;
    LB_RUN(lb_pair_init(&pair, &cfg));
    hs = lb_pair_handshake(&pair);
    g_lb_strict_unified = 0;
    if(hs == 0) {
        LB_RUN(exchange(&pair, 1000U, 1000U));
    }
    lb_pair_free(&pair);
    LB_RUN(lb_expect_no_leak(base, "re-entry"));
    LB_CHECK_EQ(hs, 0);
    return 0;
}

/* NX-B16, NX-B22, NX-B46: Unified min_version floor (rejects TLS 1.0/1.1), fixed TLS 1.2
 * supported_versions check, force_cert_verify_fail & verify policy on TLS 1.2, and
 * pre-handshake getter guards. */
static int t_r2_unified_policy_and_version_floor(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    const uint8_t *der = NULL;
    uint32_t der_len = 0U;
    uint8_t ekm[16];
    noxtls_return_t rc;
    size_t base;

    base = lb_alloc_live_bytes();
    LB_RUN(lb_trust_all_roots());

    /* 1. Default unified server rejects a TLS 1.0 ClientHello (min_version defaults to TLS 1.2). */
    {
        uint8_t ch10[5U + 4U + 2U + 32U + 1U + 4U + 2U];
        uint32_t body = 2U + 32U + 1U + 4U + 2U;
        memset(ch10, 0, sizeof(ch10));
        ch10[0] = TLS_RECORD_HANDSHAKE;
        ch10[1] = 0x03U; ch10[2] = 0x01U;
        ch10[3] = 0U; ch10[4] = (uint8_t)(4U + body);
        ch10[5] = TLS_HANDSHAKE_CLIENT_HELLO;
        ch10[8] = (uint8_t)body;
        ch10[9] = 0x03U; ch10[10] = 0x01U; /* TLS 1.0 */
        lb_fill_pattern(&ch10[11], 32U, 11U);
        ch10[43] = 0U;
        ch10[44] = 0U; ch10[45] = 2U; ch10[46] = 0x00U; ch10[47] = 0x2FU;
        ch10[48] = 1U; ch10[49] = 0U;

        cfg_unified(&cfg, 0U, 0U);
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_EQ(lb_io_send(&pair.link->client_port, ch10, sizeof(ch10)), (int32_t)sizeof(ch10));
        rc = noxtls_tls_connection_accept(pair.server.uni);
        LB_CHECK_EQ(rc, NOXTLS_RETURN_NOT_SUPPORTED);
        lb_pair_free(&pair);
    }

    /* 2. Fixed TLS 1.2 unified server rejects a TLS 1.3-only ClientHello (no 0x0303 in supported_versions). */
    {
        uint8_t ch13_only[5U + 4U + 2U + 32U + 1U + 4U + 2U + 2U + 7U];
        uint32_t body = 2U + 32U + 1U + 4U + 2U + 2U + 7U;
        uint32_t o = 0U;
        memset(ch13_only, 0, sizeof(ch13_only));
        ch13_only[o++] = TLS_RECORD_HANDSHAKE;
        ch13_only[o++] = 0x03U; ch13_only[o++] = 0x01U;
        ch13_only[o++] = 0U; ch13_only[o++] = (uint8_t)(4U + body);
        ch13_only[o++] = TLS_HANDSHAKE_CLIENT_HELLO;
        ch13_only[o++] = 0U; ch13_only[o++] = 0U; ch13_only[o++] = (uint8_t)body;
        ch13_only[o++] = 0x03U; ch13_only[o++] = 0x03U;
        lb_fill_pattern(&ch13_only[o], 32U, 13U); o += 32U;
        ch13_only[o++] = 0U;
        ch13_only[o++] = 0U; ch13_only[o++] = 2U; ch13_only[o++] = 0x13U; ch13_only[o++] = 0x01U;
        ch13_only[o++] = 1U; ch13_only[o++] = 0U;
        ch13_only[o++] = 0U; ch13_only[o++] = 7U;
        ch13_only[o++] = 0U; ch13_only[o++] = 0x2BU; ch13_only[o++] = 0U; ch13_only[o++] = 3U;
        ch13_only[o++] = 2U; ch13_only[o++] = 0x03U; ch13_only[o++] = 0x04U; /* TLS 1.3 only */

        lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
        cfg.server_auth = LB_AUTH_RSA;
        cfg.unified_server_version = TLS_VERSION_1_2;
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_EQ(lb_io_send(&pair.link->client_port, ch13_only, o), (int32_t)o);
        rc = noxtls_tls_connection_accept(pair.server.uni);
        LB_CHECK_EQ(rc, NOXTLS_RETURN_NOT_SUPPORTED);
        lb_pair_free(&pair);
    }

    /* 3. force_cert_verify_fail MUST fail closed on fixed TLS 1.2 client as well as TLS 1.3. */
    {
        cfg_unified(&cfg, TLS_VERSION_1_2, TLS_VERSION_1_2);
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_OK(noxtls_tls_connection_set_force_cert_verify_fail(pair.client.uni, 1));
        g_lb_quiet = 1;
        LB_CHECK(lb_pair_handshake(&pair) != 0);
        g_lb_quiet = 0;
        lb_pair_free(&pair);
    }

    /* 4. Pre-completion handshake_complete guard on getters/exporters mid-handshake. */
    {
        cfg_unified(&cfg, 0U, 0U);
        LB_RUN(lb_pair_init(&pair, &cfg));
        rc = noxtls_tls_connection_handshake(pair.client.uni);
        LB_CHECK((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
        LB_CHECK_EQ(noxtls_tls_connection_get_version(pair.client.uni), 0U);
        LB_CHECK_EQ(noxtls_tls_connection_get_cipher_suite(pair.client.uni), 0U);
        LB_CHECK(noxtls_tls_connection_get_peer_certificate(pair.client.uni, &der, &der_len) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK(noxtls_tls_connection_export_keying_material(
            pair.client.uni, (const uint8_t *)"EXPORTER-test", 13U, NULL, 0U, 0, ekm, sizeof(ekm)) != NOXTLS_RETURN_SUCCESS);
        lb_pair_free(&pair);
    }

    lb_trust_clear();
    return lb_expect_no_leak(base, "r2 unified policy & version floor");
}

/* ---- #324: a TLS 1.2 ServerHello without an extensions block ---------------- */

/*
 * A minimal TLS 1.2 server (ECDHE_RSA_WITH_AES_128_GCM_SHA256) built on the primitives: the
 * library's own server always writes an extensions block, which RFC 5246 7.4.1.3 does not
 * require.
 */
typedef struct
{
    lb_port_t *port;
    noxtls_sha_ctx_t transcript;
    uint8_t client_random[32];
    uint8_t server_random[32];
    uint8_t master[48];
    uint8_t keys[40];       /* client key, server key, client IV, server IV */
    tls_ecdhe_context_t ecdhe;
    uint32_t pack;          /* 0: a record per message; else the flight in records of this size */
    uint8_t flight[4096];
    uint32_t flight_len;
    uint32_t junk;          /* bytes of junk behind the ServerHello in its record */
} bare_server_t;

/* Read exactly one record; returns its payload length, or -1. */
static int32_t bare_read(bare_server_t *s, uint8_t *type, uint8_t *body, uint32_t cap)
{
    uint8_t header[5];
    uint32_t len;

    if(lb_io_recv(s->port, header, 5U) != 5) {
        return -1;
    }
    len = ((uint32_t)header[3] << 8U) | (uint32_t)header[4];
    if((len > cap) || (lb_io_recv(s->port, body, len) != (int32_t)len)) {
        return -1;
    }
    *type = header[0];
    return (int32_t)len;
}

static int bare_write(bare_server_t *s, uint8_t type, const uint8_t *body, uint32_t len)
{
    static uint8_t rec[4096];

    LB_CHECK((len + 5U) <= sizeof(rec));
    rec[0] = type;
    rec[1] = 3U;
    rec[2] = 3U;
    rec[3] = (uint8_t)(len >> 8U);
    rec[4] = (uint8_t)len;
    memcpy(&rec[5], body, len);
    LB_CHECK_EQ(lb_io_send(s->port, rec, len + 5U), (long)(len + 5U));
    return 0;
}

/* Send the handshake message @p msg (its 4-byte header is filled in) and hash it. */
static int bare_handshake(bare_server_t *s, uint8_t type, uint8_t *msg, uint32_t body_len)
{
    msg[0] = type;
    msg[1] = 0U;
    msg[2] = (uint8_t)(body_len >> 8U);
    msg[3] = (uint8_t)body_len;
    LB_CHECK_OK(noxtls_sha_update(&s->transcript, msg, 4U + body_len));
    LB_CHECK((s->flight_len + 4U + body_len + s->junk) <= sizeof(s->flight));
    memcpy(&s->flight[s->flight_len], msg, 4U + body_len);
    s->flight_len += 4U + body_len;
    if(type == TLS_HANDSHAKE_SERVER_HELLO) {
        memset(&s->flight[s->flight_len], 0xEE, s->junk);
        s->flight_len += s->junk;
    }
    if(s->pack != 0U) {
        return 0;
    }
    s->flight_len = 0U;
    return bare_write(s, TLS_RECORD_HANDSHAKE, s->flight, 4U + body_len + ((type == TLS_HANDSHAKE_SERVER_HELLO) ? s->junk : 0U));
}

/* ServerHello without extensions, Certificate, ServerKeyExchange, ServerHelloDone. */
static int bare_first_flight(bare_server_t *s, const char *sentinel)
{
    static uint8_t in[4096];
    static uint8_t msg[2048];
    static uint8_t signed_data[64U + 69U];
    uint32_t point_len = 100U;
    uint32_t sig_len = 512U;
    uint8_t type = 0U;
    int32_t got = bare_read(s, &type, in, (uint32_t)sizeof(in));

    LB_CHECK(got > 38);
    LB_CHECK_EQ(type, TLS_RECORD_HANDSHAKE);
    LB_CHECK_OK(noxtls_sha_init(&s->transcript, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_sha_update(&s->transcript, in, (uint32_t)got));
    memcpy(s->client_random, &in[6], 32U);

    lb_fill_pattern(s->server_random, 32U, 0x324U);
    if(sentinel != NULL) {
        memcpy(&s->server_random[24], sentinel, 8U);
    }
    msg[4] = 3U;
    msg[5] = 3U;
    memcpy(&msg[6], s->server_random, 32U);
    msg[38] = 0U;           /* no session id */
    msg[39] = 0xC0U;
    msg[40] = 0x2FU;
    msg[41] = 0U;           /* null compression; the message ends here */
    LB_RUN(bare_handshake(s, TLS_HANDSHAKE_SERVER_HELLO, msg, 38U));

    msg[4] = 0U;
    msg[5] = (uint8_t)((lb_rsa_server_cert_len + 3U) >> 8U);
    msg[6] = (uint8_t)(lb_rsa_server_cert_len + 3U);
    msg[7] = 0U;
    msg[8] = (uint8_t)(lb_rsa_server_cert_len >> 8U);
    msg[9] = (uint8_t)lb_rsa_server_cert_len;
    memcpy(&msg[10], lb_rsa_server_cert, lb_rsa_server_cert_len);
    LB_RUN(bare_handshake(s, TLS_HANDSHAKE_CERTIFICATE, msg, lb_rsa_server_cert_len + 6U));

    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&s->ecdhe, TLS_NAMED_GROUP_SECP256R1));
    LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&s->ecdhe));
    LB_CHECK_OK(noxtls_tls_ecdhe_get_public_key_encoded(&s->ecdhe, &msg[8], &point_len));
    LB_CHECK_EQ(point_len, 65U);
    msg[4] = 3U;            /* named_curve */
    msg[5] = 0U;
    msg[6] = 0x17U;
    msg[7] = (uint8_t)point_len;
    memcpy(signed_data, s->client_random, 32U);
    memcpy(&signed_data[32], s->server_random, 32U);
    memcpy(&signed_data[64], &msg[4], 4U + point_len);
    msg[8U + point_len] = 0x04U;    /* rsa_pkcs1_sha256 */
    msg[9U + point_len] = 0x01U;
    LB_CHECK_OK(noxtls_rsa_sign(&g_lb_keys.rsa_server, signed_data, 68U + point_len, &msg[12U + point_len],
                                &sig_len, NOXTLS_HASH_SHA_256));
    msg[10U + point_len] = (uint8_t)(sig_len >> 8U);
    msg[11U + point_len] = (uint8_t)sig_len;
    LB_RUN(bare_handshake(s, TLS_HANDSHAKE_SERVER_KEY_EXCHANGE, msg, 8U + point_len + sig_len));
    LB_RUN(bare_handshake(s, TLS_HANDSHAKE_SERVER_HELLO_DONE, msg, 0U));
    for(got = 0; got < (int32_t)s->flight_len; got += (int32_t)s->pack) {
        uint32_t left = s->flight_len - (uint32_t)got;
        LB_RUN(bare_write(s, TLS_RECORD_HANDSHAKE, &s->flight[got], (left < s->pack) ? left : s->pack));
    }
    s->flight_len = 0U;
    return 0;
}

static void bare_nonce(uint8_t nonce[12], const uint8_t *iv, const uint8_t *explicit_part)
{
    memcpy(nonce, iv, 4U);
    memcpy(&nonce[4], explicit_part, 8U);
}

/* ClientKeyExchange, ChangeCipherSpec, Finished; answer with our own. */
static int bare_second_flight(bare_server_t *s)
{
    static uint8_t in[512];
    uint8_t seed[64];
    uint8_t hash[32];
    uint8_t verify[12];
    uint8_t plain[16];
    uint8_t record[40];
    uint8_t aad[13] = { 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, TLS_RECORD_HANDSHAKE, 3U, 3U, 0U, 16U };
    uint8_t nonce[12];
    ecc_point_t peer;
    noxtls_sha_ctx_t copy;
    uint8_t type = 0U;
    int32_t got = bare_read(s, &type, in, (uint32_t)sizeof(in));
    static const uint8_t ccs[1] = { 1U };

    LB_CHECK_EQ(got, 70);
    LB_CHECK_EQ(in[0], TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE);
    LB_CHECK_OK(noxtls_sha_update(&s->transcript, in, 70U));
    LB_CHECK_OK(noxtls_tls_decode_ecc_point_uncompressed(&in[5], 65U, &peer, s->ecdhe.curve_type));
    LB_CHECK_OK(noxtls_tls_ecdhe_compute_shared_secret(&s->ecdhe, &peer));
    memcpy(seed, s->client_random, 32U);
    memcpy(&seed[32], s->server_random, 32U);
    LB_CHECK_OK(noxtls_tls12_prf(NOXTLS_HASH_SHA_256, s->ecdhe.shared_secret, 32U,
                                 (const uint8_t *)"master secret", 13U, seed, 64U, s->master, 48U));
    memcpy(seed, s->server_random, 32U);
    memcpy(&seed[32], s->client_random, 32U);
    LB_CHECK_OK(noxtls_tls12_prf(NOXTLS_HASH_SHA_256, s->master, 48U, (const uint8_t *)"key expansion", 13U,
                                 seed, 64U, s->keys, 40U));

    LB_CHECK_EQ(bare_read(s, &type, in, (uint32_t)sizeof(in)), 1);
    LB_CHECK_EQ(type, TLS_RECORD_CHANGE_CIPHER_SPEC);
    LB_CHECK_EQ(bare_read(s, &type, in, (uint32_t)sizeof(in)), 40);
    LB_CHECK_EQ(type, TLS_RECORD_HANDSHAKE);
    bare_nonce(nonce, &s->keys[32], in);
    LB_CHECK_OK(noxtls_aes_gcm_decrypt(&s->keys[0], NOXTLS_AES_128_BIT, nonce, aad, 13U, &in[8], 16U, &in[24],
                                       plain));
    LB_CHECK_EQ(noxtls_sha_clone(&copy, &s->transcript), NOXTLS_RETURN_SUCCESS);
    LB_CHECK_OK(noxtls_sha_finish(&copy, hash));
    LB_CHECK_OK(noxtls_tls12_prf(NOXTLS_HASH_SHA_256, s->master, 48U, (const uint8_t *)"client finished", 15U,
                                 hash, 32U, verify, 12U));
    LB_CHECK(memcmp(&plain[4], verify, 12U) == 0);
    LB_CHECK_OK(noxtls_sha_update(&s->transcript, plain, 16U));

    LB_CHECK_OK(noxtls_sha_finish(&s->transcript, hash));
    LB_CHECK_OK(noxtls_tls12_prf(NOXTLS_HASH_SHA_256, s->master, 48U, (const uint8_t *)"server finished", 15U,
                                 hash, 32U, verify, 12U));
    plain[0] = TLS_HANDSHAKE_FINISHED;
    plain[1] = 0U;
    plain[2] = 0U;
    plain[3] = 12U;
    memcpy(&plain[4], verify, 12U);
    memset(record, 0, 8U);
    bare_nonce(nonce, &s->keys[36], record);
    LB_CHECK_OK(noxtls_aes_gcm_encrypt(&s->keys[16], NOXTLS_AES_128_BIT, nonce, aad, 13U, plain, 16U,
                                       &record[8], &record[24]));
    LB_RUN(bare_write(s, TLS_RECORD_CHANGE_CIPHER_SPEC, ccs, 1U));
    return bare_write(s, TLS_RECORD_HANDSHAKE, record, 40U);
}

/*
 * A client offering TLS 1.3 and 1.2 reaches the TLS 1.2 handshake through an extensionless
 * ServerHello. With the RFC 8446 4.1.3 downgrade sentinel in it, it refuses instead.
 */
static int run_bare(lb_proto_t client, const char *sentinel, uint32_t pack)
{
    static bare_server_t server;
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;

    cfg_unified(&cfg, 0U, TLS_VERSION_1_2);
    cfg.proto = client;
    LB_RUN(lb_trust_all_roots());
    LB_RUN(lb_pair_init(&pair, &cfg));
    memset(&server, 0, sizeof(server));
    server.port = &pair.link->server_port;
    server.pack = pack;
    rc = lb_end_step(&pair.client);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_WANT_READ);
    LB_RUN(bare_first_flight(&server, sentinel));
    rc = lb_end_step(&pair.client);
    if(sentinel != NULL) {
        LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
        LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
        if(client == LB_PROTO_UNIFIED) {
            (void)noxtls_tls_get_last_alert_sent(&pair.client.uni->base, &sent);
            if(sent.valid == 0U) {
                (void)noxtls_tls_get_last_alert_sent(&pair.client.uni->ver.tls12.base.base, &sent);
            }
        } else {
            (void)noxtls_tls_get_last_alert_sent(lb_end_base(&pair.client), &sent);
        }
        LB_CHECK_EQ(sent.description, TLS_ALERT_ILLEGAL_PARAMETER);
    } else {
        LB_CHECK_EQ(rc, NOXTLS_RETURN_WANT_READ);
        LB_RUN(bare_second_flight(&server));
        LB_CHECK_OK(lb_end_step(&pair.client));
        LB_CHECK_EQ(lb_end_version(&pair.client), TLS_VERSION_1_2);
        LB_CHECK_EQ(lb_end_cipher_suite(&pair.client), TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
    }
    (void)noxtls_tls_ecdhe_context_free(&server.ecdhe);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

static int t_extensionless_server_hello(void)
{
    LB_RUN(run_bare(LB_PROTO_UNIFIED, NULL, 0U));
    LB_RUN(run_bare(LB_PROTO_UNIFIED, "DOWNGRD\x01", 0U));
    LB_RUN(run_bare(LB_PROTO_UNIFIED, "DOWNGRD\x00", 0U));
    return 0;
}

/*
 * #327: the whole flight in one record, and cut into records of 100 and 7 bytes, so messages
 * share records and are split over them. OpenSSL sends a record per message.
 */
static int run_coalesced(lb_proto_t client)
{
    int failed = 0;

    failed += run_bare(client, NULL, sizeof(((bare_server_t *)0)->flight));
    failed += run_bare(client, NULL, 100U);
    failed += run_bare(client, NULL, 7U);
    failed += run_bare(client, "DOWNGRD\x01", sizeof(((bare_server_t *)0)->flight));
    LB_CHECK_EQ(failed, 0);
    return 0;
}

/* The native TLS 1.2 client does not look for the sentinel: it offers no TLS 1.3. */
static int t_coalesced_tls12_client(void)
{
    int failed = 0;

    failed += run_bare(LB_PROTO_TLS12, NULL, 0U);
    failed += run_bare(LB_PROTO_TLS12, NULL, sizeof(((bare_server_t *)0)->flight));
    failed += run_bare(LB_PROTO_TLS12, NULL, 100U);
    failed += run_bare(LB_PROTO_TLS12, NULL, 7U);
    LB_CHECK_EQ(failed, 0);
    return 0;
}

static int t_coalesced_downgrade(void) { return run_coalesced(LB_PROTO_UNIFIED); }

/* The client's last alert, on whichever context raised it. */
static uint8_t bare_client_alert(lb_pair_t *pair, lb_proto_t client)
{
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };

    if(client == LB_PROTO_UNIFIED) {
        (void)noxtls_tls_get_last_alert_sent(&pair->client.uni->base, &sent);
        if(sent.valid == 0U) {
            (void)noxtls_tls_get_last_alert_sent(&pair->client.uni->ver.tls12.base.base, &sent);
        }
    } else {
        (void)noxtls_tls_get_last_alert_sent(lb_end_base(&pair->client), &sent);
    }
    return (sent.valid != 0U) ? sent.description : 0U;
}

/*
 * A flight that cannot be cut into messages: bytes behind the ServerHello that start none
 * (@p junk), or another record type, or the peer's alert, inside a split message.
 */
static int run_broken_flight(lb_proto_t client, uint32_t junk, uint8_t interrupt, uint8_t expect)
{
    static bare_server_t server;
    static const uint8_t alert[2] = { TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE };
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    uint32_t cut;

    cfg_unified(&cfg, 0U, TLS_VERSION_1_2);
    cfg.proto = client;
    LB_RUN(lb_trust_all_roots());
    LB_RUN(lb_pair_init(&pair, &cfg));
    memset(&server, 0, sizeof(server));
    server.port = &pair.link->server_port;
    server.junk = junk;
    LB_CHECK_EQ(lb_end_step(&pair.client), NOXTLS_RETURN_WANT_READ);
    if(interrupt == 0U) {
        LB_RUN(bare_first_flight(&server, NULL));
    } else {
        /* Keep the flight back and send only its start: ServerHello and part of Certificate. */
        server.pack = (uint32_t)sizeof(server.flight);
        LB_RUN(bare_first_flight(&server, NULL));
        cut = lb_link_pending(pair.link, 1);
        LB_CHECK(cut > 200U);
        pair.link->to_client.wr = pair.link->to_client.rd;
        {
            static uint8_t start[105];
            memcpy(start, &pair.link->to_client.data[pair.link->to_client.rd], sizeof(start));
            start[3] = 0U;
            start[4] = 100U;
            LB_CHECK_EQ(lb_io_send(server.port, start, (uint32_t)sizeof(start)), (long)sizeof(start));
        }
        LB_RUN(bare_write(&server, interrupt, alert, 2U));
    }
    rc = lb_end_step(&pair.client);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(bare_client_alert(&pair, client), expect);
    (void)noxtls_tls_ecdhe_context_free(&server.ecdhe);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

/* A TLS 1.3 ServerHello must still fill its record: keys change after it. */
static int run_tls13_exact_fill(void)
{
    static uint8_t rec[2048];
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    uint32_t len;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_trust_ec_root());
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls13_connect(pair.client.t13), NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(noxtls_tls13_accept(pair.server.t13), NOXTLS_RETURN_WANT_READ);
    len = ((uint32_t)pair.link->to_client.data[pair.link->to_client.rd + 3U] << 8U) |
          (uint32_t)pair.link->to_client.data[pair.link->to_client.rd + 4U];
    LB_CHECK((len + 9U) <= sizeof(rec));
    memcpy(rec, &pair.link->to_client.data[pair.link->to_client.rd], 5U + len);
    memset(&rec[5U + len], 0, 4U);
    rec[5U + len] = TLS_HANDSHAKE_ENCRYPTED_EXTENSIONS;
    rec[3] = (uint8_t)((len + 4U) >> 8U);
    rec[4] = (uint8_t)(len + 4U);
    pair.link->to_client.wr = pair.link->to_client.rd;
    LB_CHECK_EQ(lb_io_send(&pair.link->server_port, rec, len + 9U), (long)(len + 9U));
    rc = noxtls_tls13_connect(pair.client.t13);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(bare_client_alert(&pair, LB_PROTO_TLS13), TLS_ALERT_DECODE_ERROR);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

/* #328: the public ECDHE reader takes its message from the same stream as the steps. */
static int t_public_skx_reader(void)
{
    static bare_server_t server;
    static tls_ecdhe_context_t ecdhe;
    lb_pair_t pair;
    lb_cfg_t cfg;

    cfg_unified(&cfg, 0U, TLS_VERSION_1_2);
    cfg.proto = LB_PROTO_TLS12;
    LB_RUN(lb_trust_all_roots());
    LB_RUN(lb_pair_init(&pair, &cfg));
    memset(&server, 0, sizeof(server));
    server.port = &pair.link->server_port;
    server.pack = (uint32_t)sizeof(server.flight);
    LB_CHECK_OK(noxtls_tls12_send_client_hello(pair.client.t12));
    LB_RUN(bare_first_flight(&server, NULL));
    LB_CHECK_OK(noxtls_tls12_recv_server_hello(pair.client.t12));
    LB_CHECK_OK(noxtls_tls12_recv_certificate(pair.client.t12));
    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&ecdhe, TLS_NAMED_GROUP_SECP256R1));
    LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&ecdhe));
    LB_CHECK_OK(noxtls_tls12_ecdhe_recv_server_key_exchange(pair.client.t12, &ecdhe));
    LB_CHECK_OK(noxtls_tls12_recv_server_hello_done(pair.client.t12));
    (void)noxtls_tls_ecdhe_context_free(&ecdhe);
    (void)noxtls_tls_ecdhe_context_free(&server.ecdhe);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

static int t_broken_flights(void)
{
    int failed = 0;
    uint32_t i;
    static const lb_proto_t k_clients[] = { LB_PROTO_TLS12, LB_PROTO_UNIFIED };

    for(i = 0U; i < 2U; i++) {
        failed += run_broken_flight(k_clients[i], 7U, 0U, TLS_ALERT_DECODE_ERROR);
        failed += run_broken_flight(k_clients[i], 0U, TLS_RECORD_CHANGE_CIPHER_SPEC, TLS_ALERT_UNEXPECTED_MESSAGE);
        failed += run_broken_flight(k_clients[i], 0U, TLS_RECORD_ALERT, 0U);
    }
    failed += run_tls13_exact_fill();
    LB_CHECK_EQ(failed, 0);
    return 0;
}

static const lb_test_case_t k_cases[] = {
    { "unified_downgrade_extensionless_server_hello", t_extensionless_server_hello },
    { "unified_downgrade_coalesced_server_hello", t_coalesced_downgrade },
    { "tls12_client_coalesced_server_hello", t_coalesced_tls12_client },
    { "tls12_client_broken_server_flight", t_broken_flights },
    { "tls12_public_skx_reader_coalesced", t_public_skx_reader },
    { "unified_tls13_negotiation", t_tls13_negotiation },
    { "unified_downgrade_to_tls12_server", t_downgrade_to_tls12_server },
    { "unified_tls12_client_auto_server", t_tls12_client_auto_server },
    { "unified_tls13_fixed_both", t_tls13_fixed_both },
    { "unified_version_mismatch", t_version_mismatch },
    { "unified_mtls_ecdsa_client", t_mtls_ecdsa_client },
    { "unified_tls13_resumption", t_tls13_resumption },
    { "unified_tls12_resumption", t_tls12_resumption },
    { "unified_tls12_resumption_bound_to_server_name", t_tls12_resumption_bound_to_server_name },
    { "unified_maximum_record_payload", t_maximum_record_payload },
    { "unified_fragmented_transport", t_fragmented_transport },
    { "unified_server_fixed_version", t_server_fixed_version },
    { "unified_allow_ok_p384", t_allow_ok_p384 },
    { "unified_allow_ok_p256", t_allow_ok_p256 },
    { "unified_allow_bad_suite", t_allow_bad_suite },
    { "unified_allow_bad_sig", t_allow_bad_sig },
    { "unified_handshake_reentry_after_want_write", t_handshake_reentry_after_want_write },
    { "unified_r2_policy_and_version_floor", t_r2_unified_policy_and_version_floor },
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "unified_loopback", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

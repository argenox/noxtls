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
* File:    tls_security_test.c
* Summary: Regression tests for TLS / DTLS security and debugging fixes
*****************************************************************************/
/** @file tls_security_test.c
 * @brief Server name requirement, hostname mismatch code, hybrid key schedule input,
 * automatic KeyUpdate, DTLS pre-cookie input, role checks, PSK under client
 * authentication, key log and record dump. Run with a test name to run one case.
 */
#include "lb_fixture.h"
#include "noxtls_tls13_config.h"

#include <string.h>

/** Handshake that must fail on the client with @p want. */
static int client_fails_with(const lb_cfg_t *cfg, noxtls_return_t want)
{
    lb_pair_t pair;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_pair_init(&pair, cfg));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK(pair.client.done == 0);
    LB_CHECK_EQ(pair.client.last_rc, want);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "failed handshake");
}

/* ---- Server name (#122, #121) ------------------------------------------- */

static int name_required(lb_proto_t proto)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    size_t base;

    /* The unified server of the fixture uses the RSA chain. */
    LB_RUN(lb_trust_all_roots());
    lb_cfg_default(&cfg, proto);
    cfg.sni = NULL;
    LB_RUN(client_fails_with(&cfg, NOXTLS_RETURN_SERVER_NAME_REQUIRED));

    /* Explicit opt-out: the same handshake succeeds. */
    base = lb_alloc_live_bytes();
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(proto == LB_PROTO_TLS13) {
        noxtls_tls13_set_no_hostname_check(pair.client.t13, 1);
    } else if(proto == LB_PROTO_TLS12) {
        noxtls_tls12_set_no_hostname_check(pair.client.t12, 1);
    } else {
        LB_CHECK_OK(noxtls_tls_connection_set_no_hostname_check(pair.client.uni, 1));
    }
    LB_RUN(lb_pair_handshake(&pair));
    lb_pair_free(&pair);
    LB_RUN(lb_expect_no_leak(base, "opt-out handshake"));
    lb_trust_clear();
    return 0;
}

static int hostname_mismatch_code(lb_proto_t proto)
{
    lb_cfg_t cfg;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    cfg.sni = "evil.test";
    LB_RUN(client_fails_with(&cfg, NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH));
    lb_trust_clear();
    return 0;
}

#if NOXTLS_FEATURE_TLS13
static int t_tls13_name_required(void) { return name_required(LB_PROTO_TLS13); }
static int t_tls13_mismatch_code(void) { return hostname_mismatch_code(LB_PROTO_TLS13); }
#endif
#if NOXTLS_FEATURE_TLS12 && !NOXTLS_CONFIG_STATIC_MEMORY
static int t_tls12_name_required(void) { return name_required(LB_PROTO_TLS12); }
static int t_tls12_mismatch_code(void) { return hostname_mismatch_code(LB_PROTO_TLS12); }
#endif
#if NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_TLS13 && !NOXTLS_CONFIG_STATIC_MEMORY
static int t_unified_name_required(void) { return name_required(LB_PROTO_UNIFIED); }
#endif

/* ---- Hybrid key schedule input (#137) ----------------------------------- */

static int t_hybrid_secret(void)
{
#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_ML_KEM
    uint8_t ecdh[32];
    uint8_t kem[32];
    uint8_t out[64];
    uint32_t out_len = (uint32_t)sizeof(out);

    memset(ecdh, 0x11, sizeof(ecdh));
    memset(kem, 0x22, sizeof(kem));
    /* draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 is ML-KEM secret || X25519 secret. */
    LB_CHECK_OK(noxtls_tls13_hybrid_secret(TLS_NAMED_GROUP_X25519_MLKEM768, ecdh, 32U, kem, 32U,
                                           out, &out_len));
    LB_CHECK_EQ(out_len, 64);
    LB_CHECK(memcmp(out, kem, 32U) == 0);
    LB_CHECK(memcmp(&out[32], ecdh, 32U) == 0);
    out_len = 63U;
    LB_CHECK_EQ(noxtls_tls13_hybrid_secret(TLS_NAMED_GROUP_X25519_MLKEM768, ecdh, 32U, kem, 32U,
                                           out, &out_len), NOXTLS_RETURN_BUFFER_TOO_SMALL);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- Automatic KeyUpdate (#127) ------------------------------------------ */

#if NOXTLS_FEATURE_TLS13
/** Move both ends' view of the client-to-server and server-to-client record numbers. */
static void set_record_numbers(lb_pair_t *pair, uint64_t c2s, uint64_t s2c)
{
    tls13_context_t *ends[2];
    uint32_t i;

    ends[0] = pair->client.t13;
    ends[1] = pair->server.t13;
    for(i = 0U; i < 2U; i++) {
        ends[i]->client_seq_num = c2s;
        ends[i]->server_seq_num = s2c;
    }
#if NOXTLS_FEATURE_DTLS
    if((pair->cfg.proto == LB_PROTO_DTLS13)) {
        for(i = 0U; i < 2U; i++) {
            dtls_context_t *d = &ends[i]->base;
            uint32_t low = (uint32_t)(d->read_connection_epoch & 3U);
            uint64_t rd = (i == 0U) ? s2c : c2s;

            d->write_seq_num = (i == 0U) ? c2s : s2c;
            d->read_seq_num = rd;
            d->highest_recv_seq[low] = rd - 1U;
            d->highest_recv_seq_valid[low] = 1U;
            d->replay_windows[low].last_seq = rd - 1U;
            d->replay_windows[low].window_bitmap = 1U;
        }
    }
#endif
}

static uint64_t write_number(lb_end_t *end)
{
#if NOXTLS_FEATURE_DTLS
    if(end->proto == LB_PROTO_DTLS13) {
        return end->t13->base.write_seq_num;
    }
#endif
    return (end->role == TLS_ROLE_CLIENT) ? end->t13->client_seq_num : end->t13->server_seq_num;
}

/** Records on both sides of the AEAD limit must keep flowing. */
static int key_update_at_limit(lb_proto_t proto)
{
    static uint8_t payload[64];
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint64_t limit;
    uint32_t i;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    lb_fill_pattern(payload, (uint32_t)sizeof(payload), 7U);
    LB_RUN(lb_transfer(&pair, 1, payload, 64U, 64U, 64U));
    LB_RUN(lb_transfer(&pair, 0, payload, 64U, 64U, 64U));
    /* AES-GCM: RFC 8446 5.5 / RFC 9147 4.5.3 limit used by the library (2^23 records). */
    limit = (uint64_t)1U << 23U;
    if((NOXTLS_TLS13_AEAD_RECORD_LIMIT > 0U) && ((uint64_t)NOXTLS_TLS13_AEAD_RECORD_LIMIT < limit)) {
        limit = (uint64_t)NOXTLS_TLS13_AEAD_RECORD_LIMIT;
    }
    LB_CHECK(noxtls_tls13_key_update_threshold(pair.client.t13->cipher_suite,
                                              (proto == LB_PROTO_DTLS13) ? 1 : 0) < limit);

    /* Only the client sends a lot: it updates its own key and keeps going past the limit. */
    set_record_numbers(&pair, limit - 2U, 10U);
    for(i = 0U; i < 6U; i++) {
        LB_RUN(lb_transfer(&pair, 1, payload, 64U, 64U, 64U));
        if(proto == LB_PROTO_DTLS13) {
            /* DTLS switches keys on the peer's ACK, which the client has to read. */
            uint8_t none[64];
            uint32_t none_len = (uint32_t)sizeof(none);
            (void)lb_end_recv(&pair.client, none, &none_len);
        }
    }
    LB_CHECK(write_number(&pair.client) < 10U);

    /* Both directions close to the limit: update_requested replaces the peer's key too. */
    /* DTLS: ACK records use record numbers too, so leave it a little room below the limit. */
    set_record_numbers(&pair, limit - ((proto == LB_PROTO_DTLS13) ? 8U : 2U),
                       limit - ((proto == LB_PROTO_DTLS13) ? 8U : 2U));
    for(i = 0U; i < 6U; i++) {
        LB_RUN(lb_transfer(&pair, 1, payload, 64U, 64U, 64U));
        LB_RUN(lb_transfer(&pair, 0, payload, 64U, 64U, 64U));
    }
    LB_CHECK(write_number(&pair.client) < 10U);
    LB_CHECK(write_number(&pair.server) < 10U);
    LB_CHECK(pair.client.t13->key_update_requested == 0U);

    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "key update at limit");
}

static int t_tls13_key_update_limit(void) { return key_update_at_limit(LB_PROTO_TLS13); }
#if NOXTLS_FEATURE_DTLS
static int t_dtls13_key_update_limit(void) { return key_update_at_limit(LB_PROTO_DTLS13); }
#endif
#endif

/* ---- DTLS before authentication (#126, #130) ----------------------------- */

#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_TLS13 && !NOXTLS_CONFIG_STATIC_MEMORY
/** A claimed length above the hello-phase cap reserves nothing. */
static int t_dtls_reassembly_cap(void)
{
    static dtls_context_t ctx;
    dtls_handshake_fragment_t frag;
    uint8_t byte = 0U;
    uint8_t *msg = NULL;
    uint32_t len = 0U;
    size_t base = lb_alloc_live_bytes();
    size_t before;
    uint32_t i;

    LB_CHECK_OK(noxtls_dtls_context_init(&ctx, TLS_ROLE_SERVER, DTLS_VERSION_1_2));
    before = lb_alloc_live_bytes();
    memset(&frag, 0, sizeof(frag));
    frag.msg_type = TLS_HANDSHAKE_CLIENT_HELLO;
    frag.length = 65000U;
    frag.fragment_length = 1U;
    frag.data = &byte;
    /* The next expected message and out-of-order ones. */
    for(i = 0U; i < 4U; i++) {
        frag.message_seq = (uint16_t)i;
        LB_CHECK_OK(noxtls_dtls_reassemble_handshake(&ctx, &frag, &msg, &len));
        LB_CHECK(msg == NULL);
    }
    LB_CHECK_EQ(lb_alloc_live_bytes(), before);
    /* Any message type before the cookie exchange. */
    frag.msg_type = TLS_HANDSHAKE_CERTIFICATE;
    frag.message_seq = 0U;
    LB_CHECK_OK(noxtls_dtls_reassemble_handshake(&ctx, &frag, &msg, &len));
    LB_CHECK_EQ(lb_alloc_live_bytes(), before);
    /* At the cap the message is reassembled. */
    frag.msg_type = TLS_HANDSHAKE_CLIENT_HELLO;
    frag.length = NOXTLS_DTLS_HELLO_REASSEMBLY_MAX_BYTES;
    LB_CHECK_OK(noxtls_dtls_reassemble_handshake(&ctx, &frag, &msg, &len));
    LB_CHECK(lb_alloc_live_bytes() > before);
    (void)noxtls_dtls_context_free(&ctx);
    return lb_expect_no_leak(base, "reassembly cap");
}

/** One plaintext record (epoch 0) with a high record number, as a spoofer would send it. */
static uint32_t plain_record(uint8_t *out, uint8_t type, const uint8_t *body, uint32_t body_len)
{
    memset(out, 0, 13U);
    out[0] = type;
    out[1] = 0xFEU;
    out[2] = 0xFDU;
    out[9] = 0x03U; /* sequence_number 0x0300 */
    out[11] = (uint8_t)(body_len >> 8U);
    out[12] = (uint8_t)body_len;
    memcpy(&out[13], body, body_len);
    return 13U + body_len;
}

static uint32_t plain_client_hello(uint8_t *out, const uint8_t *body, uint32_t body_len)
{
    uint8_t hs[128];

    memset(hs, 0, sizeof(hs));
    hs[0] = TLS_HANDSHAKE_CLIENT_HELLO;
    hs[3] = (uint8_t)body_len;
    hs[11] = (uint8_t)body_len;
    memcpy(&hs[12], body, body_len);
    return plain_record(out, TLS_RECORD_HANDSHAKE, hs, 12U + body_len);
}

/** ClientHellos that cannot be used, then the real one: the server must still accept it. */
static int dtls_server_drops_bad_hello(lb_proto_t proto)
{
    /* Well formed, but offering only the NULL suite and no extensions. */
    static const uint8_t unusable[] = {
        0xFE, 0xFD,
        1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
        0, 0,            /* session id, cookie */
        0, 2, 0, 0,      /* cipher_suites */
        1, 0             /* compression_methods */
    };
    static const uint8_t truncated[] = { 0xFE, 0xFD, 9, 9, 9, 9 };
    static const uint8_t alert[] = { 2, 40 };
    uint8_t dgram[160];
    uint32_t len;
    uint32_t variant;
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    for(variant = 0U; variant < 3U; variant++) {
        LB_RUN(lb_pair_init(&pair, &cfg));
        if(variant == 0U) {
            len = plain_client_hello(dgram, unusable, (uint32_t)sizeof(unusable));
        } else if(variant == 1U) {
            len = plain_client_hello(dgram, truncated, (uint32_t)sizeof(truncated));
        } else {
            len = plain_record(dgram, TLS_RECORD_ALERT, alert, (uint32_t)sizeof(alert));
        }
        LB_CHECK(lb_io_send(&pair.link->client_port, dgram, len) == (int32_t)len);
        /* The server reads it before the client has said anything. */
        LB_CHECK(lb_end_step(&pair.server) != NOXTLS_RETURN_SUCCESS);
        /* Never an alert. A DTLS 1.2 server asks a cookie-less hello for its cookie first
         * (HelloVerifyRequest), whatever the hello offers. */
        if((proto == LB_PROTO_DTLS12) && (variant == 0U)) {
            LB_CHECK((lb_link_pending(pair.link, 1) != 0U) &&
                     (pair.link->to_client.data[pair.link->to_client.rd] == TLS_RECORD_HANDSHAKE));
        } else {
            LB_CHECK_EQ(lb_link_pending(pair.link, 1), 0);
        }
        if(lb_pair_handshake(&pair) != 0) {
            lb_log("variant %u: client rc %d, server rc %d", variant, (int)pair.client.last_rc,
                   (int)pair.server.last_rc);
            return 1;
        }
        lb_pair_free(&pair);
    }
    lb_trust_clear();
    return lb_expect_no_leak(base, "dropped ClientHello");
}

/** Plaintext alerts before ServerHello do not abort a DTLS client. */
static int dtls_client_ignores_alert(lb_proto_t proto)
{
    static const uint8_t alert[] = { 2, 40 };
    uint8_t dgram[32];
    uint32_t len;
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    len = plain_record(dgram, TLS_RECORD_ALERT, alert, (uint32_t)sizeof(alert));
    LB_CHECK(lb_io_send(&pair.link->server_port, dgram, len) == (int32_t)len);
    LB_RUN(lb_pair_handshake(&pair));
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "ignored alert");
}

static int t_dtls13_bad_hello(void) { return dtls_server_drops_bad_hello(LB_PROTO_DTLS13); }
static int t_dtls12_bad_hello(void) { return dtls_server_drops_bad_hello(LB_PROTO_DTLS12); }
static int t_dtls13_client_alert(void) { return dtls_client_ignores_alert(LB_PROTO_DTLS13); }
static int t_dtls12_client_alert(void) { return dtls_client_ignores_alert(LB_PROTO_DTLS12); }
#endif

/* ---- Role checks and PSK under client authentication (#131) -------------- */

#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_TLS12 && !NOXTLS_CONFIG_STATIC_MEMORY
static uint32_t s_io_calls;

static int32_t counting_send(void *user, const uint8_t *data, uint32_t len)
{
    (void)user;
    (void)data;
    s_io_calls++;
    return (int32_t)len;
}

static int32_t counting_recv(void *user, uint8_t *data, uint32_t len)
{
    (void)user;
    (void)data;
    (void)len;
    s_io_calls++;
    return -1;
}

static int t_role_checks(void)
{
    static tls13_context_t server13;
    static tls12_context_t server12;
    uint8_t out[64];
    uint32_t out_len = (uint32_t)sizeof(out);
    size_t base = lb_alloc_live_bytes();

    LB_CHECK_OK(noxtls_tls13_context_init(&server13, TLS_ROLE_SERVER));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&server13.base.base, counting_send, counting_recv, NULL));
    s_io_calls = 0U;
    LB_CHECK_EQ(noxtls_tls13_recv_finished(&server13), NOXTLS_RETURN_FAILED);
    LB_CHECK_EQ(noxtls_tls13_send_finished(&server13), NOXTLS_RETURN_FAILED);
    LB_CHECK(server13.hs != NULL);
    LB_CHECK_EQ(noxtls_tls13_encrypt_record_early(&server13, TLS_CIPHER_SUITE_AES_128_GCM_SHA256,
                                                  TLS_RECORD_APPLICATION_DATA, out, 4U, out, &out_len),
                NOXTLS_RETURN_FAILED);
    LB_CHECK_EQ(s_io_calls, 0); /* refused before anything was read or sent */
    (void)noxtls_tls13_context_free(&server13);
    LB_CHECK_OK(noxtls_tls12_context_init(&server12, TLS_ROLE_SERVER));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&server12.base.base, counting_send, counting_recv, NULL));
    LB_CHECK_EQ(noxtls_tls12_recv_finished(&server12), NOXTLS_RETURN_FAILED);
    LB_CHECK_EQ(s_io_calls, 0);
    (void)noxtls_tls12_context_free(&server12);
    return lb_expect_no_leak(base, "role checks");
}

/** External PSK against a server that requires a client certificate. */
static int psk_with_client_auth(int allow, int client_has_cert)
{
    static const uint8_t identity[] = "device-1";
    static const uint8_t key[32] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base = lb_alloc_live_bytes();
    int failed;

    LB_RUN(lb_trust_all_roots());
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.client_auth = 2;
    cfg.client_cert = (client_has_cert != 0) ? LB_AUTH_ECDSA : LB_AUTH_NONE;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(tls13_set_external_psk(pair.client.t13, identity, 8U, key, 32U,
                                       (uint8_t)TLS13_PSK_KE_MODE_PSK_DHE_KE));
    LB_CHECK_OK(tls13_set_external_psk(pair.server.t13, identity, 8U, key, 32U,
                                       (uint8_t)TLS13_PSK_KE_MODE_PSK_DHE_KE));
    noxtls_tls13_set_psk_satisfies_client_auth(pair.server.t13, allow);
    failed = lb_pair_handshake(&pair);
    if(allow != 0) {
        LB_CHECK_EQ(failed, 0);
        LB_CHECK(lb_field_tls13_psk_in_use(pair.server.t13) != 0);
    } else if(client_has_cert != 0) {
        /* The PSK is ignored and the client authenticates with its certificate. */
        LB_CHECK_EQ(failed, 0);
        LB_CHECK(lb_field_tls13_psk_in_use(pair.server.t13) == 0);
    } else {
        LB_CHECK(failed != 0);
        LB_CHECK(pair.server.done == 0);
    }
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "psk client auth");
}

static int t_psk_client_auth(void)
{
    LB_RUN(psk_with_client_auth(0, 0));
    LB_RUN(psk_with_client_auth(0, 1));
    return psk_with_client_auth(1, 0);
}
#endif

/* ---- Key log and record dump (#119) --------------------------------------- */

#if NOXTLS_FEATURE_KEYLOG && !NOXTLS_CONFIG_STATIC_MEMORY
#define KEYLOG_LINES 16U

typedef struct
{
    char line[KEYLOG_LINES][240];
    uint32_t count;
} keylog_t;

static void keylog_collect(void *user, const char *line)
{
    keylog_t *log = (keylog_t *)user;

    if((log->count < KEYLOG_LINES) && (strlen(line) < sizeof(log->line[0]))) {
        strcpy(log->line[log->count], line);
        log->count++;
    }
}

/** Both ends must log the same secret for @p label: 64 hex digits of random, then the secret. */
static int keylog_agrees(const keylog_t *client, const keylog_t *server, const char *label,
                         size_t secret_hex)
{
    const size_t n = strlen(label);
    uint32_t i;
    uint32_t j;

    for(i = 0U; i < client->count; i++) {
        const char *line = client->line[i];
        if((strncmp(line, label, n) != 0) || (line[n] != ' ')) {
            continue;
        }
        LB_CHECK_EQ(strlen(line), n + 1U + 64U + 1U + secret_hex);
        LB_CHECK(line[n + 65U] == ' ');
        LB_CHECK(strspn(&line[n + 1U], "0123456789ABCDEF") == 64U);
        LB_CHECK(strspn(&line[n + 66U], "0123456789ABCDEF") == secret_hex);
        for(j = 0U; j < server->count; j++) {
            if(strcmp(line, server->line[j]) == 0) {
                return 0;
            }
        }
        lb_log("server has no matching %s", label);
        return 1;
    }
    lb_log("client did not log %s", label);
    return 1;
}

static int keylog_session(lb_proto_t proto)
{
    static keylog_t client;
    static keylog_t server;
    static const uint16_t suite = TLS_CIPHER_SUITE_AES_128_GCM_SHA256;
    lb_pair_t pair;
    lb_cfg_t cfg;

    memset(&client, 0, sizeof(client));
    memset(&server, 0, sizeof(server));
    LB_RUN(lb_trust_all_roots());
    lb_cfg_default(&cfg, proto);
    if(proto == LB_PROTO_TLS13) {
        cfg.server_suites = &suite;
        cfg.server_suite_count = 1U;
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(proto == LB_PROTO_UNIFIED) {
        LB_CHECK_OK(noxtls_tls_connection_set_keylog_callback(pair.client.uni, keylog_collect, &client));
        LB_CHECK_OK(noxtls_tls_connection_set_keylog_callback(pair.server.uni, keylog_collect, &server));
    } else {
        LB_CHECK_OK(noxtls_tls_set_keylog_callback(lb_end_base(&pair.client), keylog_collect, &client));
        LB_CHECK_OK(noxtls_tls_set_keylog_callback(lb_end_base(&pair.server), keylog_collect, &server));
    }
    LB_RUN(lb_pair_handshake(&pair));
    if(proto == LB_PROTO_TLS12) {
        LB_RUN(keylog_agrees(&client, &server, "CLIENT_RANDOM", 96U));
    } else {
        const size_t hex = (proto == LB_PROTO_TLS13) ? 64U : 96U;
        const size_t len = (proto == LB_PROTO_TLS13) ? hex :
                           ((lb_end_cipher_suite(&pair.client) == TLS_CIPHER_SUITE_AES_256_GCM_SHA384) ? 96U : 64U);
        LB_RUN(keylog_agrees(&client, &server, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", len));
        LB_RUN(keylog_agrees(&client, &server, "SERVER_HANDSHAKE_TRAFFIC_SECRET", len));
        LB_RUN(keylog_agrees(&client, &server, "CLIENT_TRAFFIC_SECRET_0", len));
        LB_RUN(keylog_agrees(&client, &server, "SERVER_TRAFFIC_SECRET_0", len));
        LB_RUN(keylog_agrees(&client, &server, "EXPORTER_SECRET", len));
    }
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}
#endif

static int t_keylog_callback(void)
{
#if NOXTLS_FEATURE_KEYLOG && !NOXTLS_CONFIG_STATIC_MEMORY
#if NOXTLS_FEATURE_TLS13
    LB_RUN(keylog_session(LB_PROTO_TLS13));
#if NOXTLS_FEATURE_TLS12
    LB_RUN(keylog_session(LB_PROTO_UNIFIED));
#endif
#endif
#if NOXTLS_FEATURE_TLS12
    LB_RUN(keylog_session(LB_PROTO_TLS12));
#endif
    return 0;
#else
    return LB_SKIP;
#endif
}

/** Built into tls_record_dump_test with NOXTLS_TLS_RECORD_DUMP=1; skipped elsewhere. */
static int t_record_dump(void)
{
#if defined(NOXTLS_TLS_RECORD_DUMP) && NOXTLS_TLS_RECORD_DUMP && NOXTLS_FEATURE_TLS13
    static const char path[] = "sec_record_dump.log";
    static char text[65536];
    lb_pair_t pair;
    lb_cfg_t cfg;
    FILE *fp;
    size_t n;

    (void)remove(path);
    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls_set_record_dump_file((const uint8_t *)path);
    LB_RUN(lb_pair_handshake(&pair));
    noxtls_tls_set_record_dump_file(NULL);
    lb_pair_free(&pair);
    lb_trust_clear();
    fp = fopen(path, "rb");
    LB_CHECK(fp != NULL);
    n = fread(text, 1U, sizeof(text) - 1U, fp);
    text[n] = '\0';
    (void)fclose(fp);
    (void)remove(path);
    LB_CHECK(strstr(text, "SEND ") != NULL);
    LB_CHECK(strstr(text, "RECV ") != NULL);
    LB_CHECK(strstr(text, " 160301") != NULL || strstr(text, " 160303") != NULL);
#if NOXTLS_FEATURE_DTLS
    /* DTLS: the datagrams holding protected records (unified header, 0x2x) show too. */
    (void)remove(path);
    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls_set_record_dump_file((const uint8_t *)path);
    LB_RUN(lb_pair_handshake(&pair));
    noxtls_tls_set_record_dump_file(NULL);
    lb_pair_free(&pair);
    lb_trust_clear();
    fp = fopen(path, "rb");
    LB_CHECK(fp != NULL);
    n = fread(text, 1U, sizeof(text) - 1U, fp);
    text[n] = '\0';
    (void)fclose(fp);
    (void)remove(path);
    {
        uint32_t protected_sent = 0U;
        uint32_t protected_received = 0U;
        const char *line = text;

        while((line != NULL) && (*line != '\0')) {
            const char *hex = strchr(line, ' ');

            hex = (hex != NULL) ? strchr(hex + 1, ' ') : NULL;
            if((hex != NULL) && (hex[1] == '2')) {
                if(strncmp(line, "SEND ", 5U) == 0) {
                    protected_sent++;
                } else {
                    protected_received++;
                }
            }
            line = strchr(line, '\n');
            line = (line != NULL) ? (line + 1) : NULL;
        }
        LB_CHECK(protected_sent >= 4U);
        LB_CHECK(protected_received >= 4U);
    }
#endif
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- Coverage findings (#160, #161, #167, #168, #169) --------------------- */

#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_TLS12 && !NOXTLS_CONFIG_STATIC_MEMORY
/** A truncated protected datagram is discarded; retransmission completes the handshake. */
static int t_dtls13_truncated_record(void)
{
    uint32_t keep;

    LB_RUN(lb_trust_ec_root());
    /* Too short for a record at all, and too short for a DTLSCiphertext with its tag. */
    for(keep = 8U; keep <= 15U; keep += 7U) {
        lb_pair_t pair;
        lb_cfg_t cfg;
        lb_pipe_t *pipe;
        uint32_t slot;
        uint32_t len;
        uint32_t round;
        size_t base = lb_alloc_live_bytes();

        lb_cfg_default(&cfg, LB_PROTO_DTLS13);
        LB_RUN(lb_pair_init(&pair, &cfg));
        pipe = &pair.link->to_client;
        /* Run until the server's protected flight is queued. */
        for(round = 0U; round < 8U; round++) {
            (void)lb_end_step(&pair.client);
            (void)lb_end_step(&pair.server);
            if(pipe->dgram_count > 1U) {
                break;
            }
        }
        LB_CHECK(pipe->dgram_count > 1U);
        slot = (pipe->dgram_head + pipe->dgram_count - 1U) % LB_DGRAM_SLOTS;
        len = pipe->dgram_len[slot];
        LB_CHECK(len > keep);
        LB_CHECK((pipe->data[pipe->wr - len] & 0xE0U) == 0x20U); /* DTLSCiphertext */
        pipe->dgram_len[slot] = keep;
        pipe->wr -= len - keep;
        LB_RUN(lb_pair_handshake(&pair));
        lb_pair_free(&pair);
        LB_RUN(lb_expect_no_leak(base, "truncated record"));
    }
    lb_trust_clear();
    return 0;
}

/** Without the cookie exchange the server stays within 3x the bytes received and waits. The
 * client's ACK of the partial flight shows it has the handshake keys, so the address counts as
 * validated and the rest of the flight goes out (RFC 9147 5.1, 7). */
static const uint16_t s_x25519_only[] = {TLS_NAMED_GROUP_X25519};

static int anti_amplification_case(uint16_t mtu, int lose_first_ack)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t i;
    uint32_t dropped = 0U;

    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    cfg.server_auth = LB_AUTH_RSA;
    /* A small ClientHello, so that the flight does not fit three times its size. */
    cfg.client_groups = s_x25519_only;
    cfg.client_group_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_dtls13_set_cookie_exchange(pair.server.t13, 0U));
    if(mtu != 0U) {
        LB_CHECK_OK(noxtls_dtls_set_mtu(&pair.client.t13->base, mtu));
        LB_CHECK_OK(noxtls_dtls_set_mtu(&pair.server.t13->base, mtu));
    }
    (void)lb_end_step(&pair.client);
    for(i = 0U; i < 3U; i++) {
        LB_CHECK_EQ(lb_end_step(&pair.server), NOXTLS_RETURN_TIMEOUT);
        LB_CHECK(pair.link->to_client.total <= 3U * pair.link->to_server.total);
        LB_CHECK(pair.server.t13->base.base.state != TLS_STATE_CLOSED);
        LB_CHECK_EQ(pair.server.t13->base.base.last_alert_sent.valid, 0U);
    }
    if(lose_first_ack != 0) {
        /* Run the client until it sends its ACK, and lose that datagram. */
        for(i = 0U; (i < 100U) && (dropped == 0U); i++) {
            (void)lb_end_step(&pair.client);
            if(pair.link->to_server.dgram_count > 0U) {
                pair.link->to_server.dgram_count = 0U;
                pair.link->to_server.rd = pair.link->to_server.wr;
                dropped = 1U;
            }
            lb_io_advance_ms(50U);
        }
        LB_CHECK_EQ(dropped, 1U);
        /* It was an ACK, not the Finished: the client is still waiting for the server. */
        LB_CHECK(pair.client.t13->base.base.state == TLS_STATE_HANDSHAKING);
    }
    LB_RUN(lb_pair_handshake(&pair));
    lb_pair_free(&pair);
    return 0;
}

static int t_dtls13_anti_amplification_wait(void)
{
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_all_roots());
    LB_RUN(anti_amplification_case(0U, 0));
    /* Many records per flight, and the first ACK lost. */
    LB_RUN(anti_amplification_case(256U, 0));
    LB_RUN(anti_amplification_case(256U, 1));
    LB_RUN(anti_amplification_case(0U, 1));
    lb_trust_clear();
    return lb_expect_no_leak(base, "anti-amplification");
}

/** A lost fragment of the server flight: the client ACKs what arrived and only the rest is
 * sent again (RFC 9147 7). */
static int t_dtls13_lost_fragment_ack(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    lb_pipe_t *pipe;
    uint64_t flight_bytes;
    uint64_t before;
    uint32_t round;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_all_roots());
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    cfg.server_auth = LB_AUTH_RSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_dtls13_set_cookie_exchange(pair.server.t13, 0U));
    noxtls_dtls_mark_validated(&pair.server.t13->base);
    LB_CHECK_OK(noxtls_dtls_set_mtu(&pair.server.t13->base, 256U));
    pipe = &pair.link->to_client;
    (void)lb_end_step(&pair.client);
    (void)lb_end_step(&pair.server);
    LB_CHECK(pipe->dgram_count > 4U);
    flight_bytes = pipe->total;
    /* Lose the last datagram (Finished, with nothing after it to show the gap). */
    pipe->wr -= pipe->dgram_len[(pipe->dgram_head + pipe->dgram_count - 1U) % LB_DGRAM_SLOTS];
    pipe->dgram_count--;
    before = pipe->total;
    for(round = 0U; (round < 40U) && (pipe->total == before); round++) {
        (void)lb_end_step(&pair.client);
        (void)lb_end_step(&pair.server);
        lb_io_advance_ms(20U);
    }
    /* The ACK brought the retransmission well before the server's own 1 s timer. */
    LB_CHECK(pipe->total > before);
    LB_CHECK((pipe->total - before) < (flight_bytes / 3U));
    LB_RUN(lb_pair_handshake(&pair));
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "lost fragment");
}

/** DTLS 1.3 handshake fragments honour the peer's record_size_limit (RFC 8449), not only
 * the MTU. */
static int t_dtls13_record_size_limit_fragments(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    const lb_pipe_t *pipe;
    uint32_t i;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_all_roots());
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    cfg.server_auth = LB_AUTH_RSA;
    cfg.record_size_limit = 200U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_dtls13_set_cookie_exchange(pair.server.t13, 0U));
    noxtls_dtls_mark_validated(&pair.server.t13->base);
    pipe = &pair.link->to_client;
    (void)lb_end_step(&pair.client);
    (void)lb_end_step(&pair.server);
    LB_CHECK(pipe->dgram_count > 3U);
    for(i = 0U; i < pipe->dgram_count; i++) {
        /* Unified header (at most 5 bytes), limited inner plaintext, AEAD tag. The first
         * datagrams hold the plaintext ServerHello and ChangeCipherSpec. */
        const uint32_t len = pipe->dgram_len[(pipe->dgram_head + i) % LB_DGRAM_SLOTS];
        LB_CHECK((i == 0U) || (len <= (5U + 200U + 16U)));
    }
    LB_RUN(lb_pair_handshake(&pair));
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "record size limit fragments");
}

static void drop_queued(lb_pipe_t *pipe)
{
    pipe->dgram_count = 0U;
    pipe->rd = pipe->wr;
}

/** DTLS 1.3 KeyUpdate: the sending keys change only on the ACK, a lost KeyUpdate is sent again,
 * and after a lost ACK the peer still accepts the KeyUpdate under the old keys (RFC 9147 8). */
static int key_update_loss_case(int lose_ack)
{
    static const uint8_t ping[] = "after key update";
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint8_t buf[64];
    uint32_t len;
    uint32_t i;
    uint16_t epoch;

    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_RUN(lb_transfer(&pair, 1, ping, sizeof(ping), sizeof(ping), sizeof(ping)));
    LB_RUN(lb_transfer(&pair, 0, ping, sizeof(ping), sizeof(ping), sizeof(ping)));
    epoch = pair.client.t13->base.epoch;
    LB_CHECK_OK(noxtls_tls13_send_key_update(pair.client.t13, 0U));
    LB_CHECK_EQ(pair.client.t13->base.epoch, epoch);
    /* A second call is served by the pending KeyUpdate. */
    LB_CHECK_OK(noxtls_tls13_send_key_update(pair.client.t13, 0U));
    LB_CHECK_EQ(pair.client.t13->base.epoch, epoch);
    if(lose_ack != 0) {
        len = sizeof(buf);
        (void)lb_end_recv(&pair.server, buf, &len);
        LB_CHECK(pair.link->to_client.dgram_count > 0U);
        drop_queued(&pair.link->to_client);
    } else {
        drop_queued(&pair.link->to_server);
    }
    /* Application data keeps flowing under the old keys meanwhile (when the peer did not
     * switch yet, or still keeps them). */
    LB_CHECK_OK(lb_end_send(&pair.client, ping, sizeof(ping)));
    len = sizeof(buf);
    LB_CHECK_OK(lb_end_recv(&pair.server, buf, &len));
    LB_CHECK_EQ(len, sizeof(ping));
    for(i = 0U; (i < 200U) && (pair.client.t13->base.epoch == epoch); i++) {
        lb_io_advance_ms(100U);
        len = sizeof(buf);
        (void)lb_end_recv(&pair.client, buf, &len);
        len = sizeof(buf);
        (void)lb_end_recv(&pair.server, buf, &len);
    }
    LB_CHECK_EQ(pair.client.t13->base.epoch, epoch + 1U);
    LB_CHECK_EQ(pair.client.t13->base.flight_buffer_len, 0U);
    LB_RUN(lb_transfer(&pair, 1, ping, sizeof(ping), sizeof(ping), sizeof(ping)));
    LB_RUN(lb_transfer(&pair, 0, ping, sizeof(ping), sizeof(ping), sizeof(ping)));
    lb_pair_free(&pair);
    return 0;
}

static int t_dtls13_key_update_retransmit(void)
{
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());
    LB_RUN(key_update_loss_case(0));
    LB_RUN(key_update_loss_case(1));
    lb_trust_clear();
    return lb_expect_no_leak(base, "key update retransmit");
}

/** The ACK of an immediate NewConnectionId already uses the new connection ID. */
static int t_dtls13_new_cid_ack(void)
{
    static const uint8_t cid[4] = { 0xC0U, 0xC1U, 0xC2U, 0xC3U };
    static const uint8_t cid2[4] = { 0xD0U, 0xD1U, 0xD2U, 0xD3U };
    uint8_t buf[64];
    uint32_t len;
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_dtls13_set_own_connection_id(pair.server.t13, cid, 4U));
    LB_RUN(lb_pair_handshake(&pair));
    /* Drain what the handshake left (ACKs, NewSessionTicket). */
    len = (uint32_t)sizeof(buf);
    (void)lb_end_recv(&pair.client, buf, &len);
    len = (uint32_t)sizeof(buf);
    (void)lb_end_recv(&pair.server, buf, &len);
    LB_CHECK_OK(noxtls_dtls13_send_new_connection_id(pair.server.t13, cid2, 4U, 0U));
    len = (uint32_t)sizeof(buf);
    (void)lb_end_recv(&pair.client, buf, &len);
    len = (uint32_t)sizeof(buf);
    (void)lb_end_recv(&pair.server, buf, &len);
    LB_CHECK_EQ(pair.client.t13->peer_connection_id[0], 0xD0U);
    LB_CHECK_EQ(pair.server.t13->cid_new_outstanding, 0U);
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "new connection id");
}
#endif

#if NOXTLS_FEATURE_TLS13
/** A ServerHello split over records, also arriving in small pieces, is reassembled. */
static int t_tls13_fragmented_server_hello(void)
{
    static uint8_t flight[32768];
    uint32_t chunk;

    LB_RUN(lb_trust_ec_root());
    for(chunk = 0U; chunk <= 7U; chunk += 7U) {
        lb_pair_t pair;
        lb_cfg_t cfg;
        lb_pipe_t *pipe;
        uint32_t total;
        uint32_t sh_len;
        uint32_t off = 0U;
        uint32_t done = 0U;
        uint32_t guard = 0U;
        size_t base = lb_alloc_live_bytes();

        lb_cfg_default(&cfg, LB_PROTO_TLS13);
        cfg.max_chunk = chunk;
        LB_RUN(lb_pair_init(&pair, &cfg));
        pipe = &pair.link->to_client;
        /* The client sends its ClientHello; then only the server runs, until its whole first
         * record (the ServerHello) is queued. */
        for(done = 0U; done < 4000U; done++) { /* also a post-quantum ClientHello in 7-byte writes */
            (void)lb_end_step(&pair.client);
            (void)lb_end_flush(&pair.client);
        }
        done = 0U;
        while((guard++ < 100000U) && ((lb_link_pending(pair.link, 1) < 5U) ||
              (lb_link_pending(pair.link, 1) <
               (5U + (((uint32_t)pipe->data[pipe->rd + 3U] << 8U) | (uint32_t)pipe->data[pipe->rd + 4U]))))) {
            (void)lb_end_step(&pair.server);
            (void)lb_end_flush(&pair.server);
        }
        total = pipe->wr - pipe->rd;
        LB_CHECK((total > 5U) && (total < (sizeof(flight) - 1024U)));
        memcpy(flight, &pipe->data[pipe->rd], total);
        LB_CHECK_EQ(flight[0], TLS_RECORD_HANDSHAKE);
        sh_len = ((uint32_t)flight[3] << 8U) | (uint32_t)flight[4];
        LB_CHECK((sh_len > 32U) && ((5U + sh_len) <= total));
        /* Records of 3, 1, then 32 bytes of the ServerHello at a time. */
        pipe->wr = pipe->rd;
        while(done < sh_len) {
            uint32_t n = (done == 0U) ? 3U : ((done == 3U) ? 1U : 32U);
            uint8_t *out = &pipe->data[pipe->wr];
            if(n > (sh_len - done)) {
                n = sh_len - done;
            }
            out[0] = TLS_RECORD_HANDSHAKE;
            out[1] = flight[1];
            out[2] = flight[2];
            out[3] = 0U;
            out[4] = (uint8_t)n;
            memcpy(&out[5], &flight[5U + done], n);
            pipe->wr += 5U + n;
            done += n;
        }
        off = 5U + sh_len;
        memcpy(&pipe->data[pipe->wr], &flight[off], total - off);
        pipe->wr += total - off;
        LB_RUN(lb_pair_handshake(&pair));
        lb_pair_free(&pair);
        LB_RUN(lb_expect_no_leak(base, "fragmented ServerHello"));
    }
    lb_trust_clear();
    return 0;
}

/** supported_groups of the ClientHello record at @p ch: 1 when @p group is listed. */
static int client_hello_offers(const uint8_t *ch, uint32_t len, uint16_t group)
{
    uint32_t pos = 5U + 4U + 2U + 32U;
    uint32_t end;

    pos += 1U + (uint32_t)ch[pos];                                    /* session id */
    pos += 2U + (((uint32_t)ch[pos] << 8U) | (uint32_t)ch[pos + 1U]); /* suites */
    pos += 1U + (uint32_t)ch[pos];                                    /* compression */
    end = pos + 2U + (((uint32_t)ch[pos] << 8U) | (uint32_t)ch[pos + 1U]);
    pos += 2U;
    while(((pos + 4U) <= end) && (end <= len)) {
        uint32_t type = ((uint32_t)ch[pos] << 8U) | (uint32_t)ch[pos + 1U];
        uint32_t ext_len = ((uint32_t)ch[pos + 2U] << 8U) | (uint32_t)ch[pos + 3U];
        if(type == TLS_EXTENSION_SUPPORTED_GROUPS) {
            uint32_t i;
            for(i = 6U; (i + 1U) < (4U + ext_len); i += 2U) {
                if((((uint32_t)ch[pos + i] << 8U) | (uint32_t)ch[pos + i + 1U]) == group) {
                    return 1;
                }
            }
            return 0;
        }
        pos += 4U + ext_len;
    }
    return -1;
}

/** Only groups with a client key share implementation are offered. */
static int t_tls13_offered_groups(void)
{
    static const uint16_t wanted[] = {
        TLS_NAMED_GROUP_FFDHE2048, TLS_NAMED_GROUP_MLKEM512, TLS_NAMED_GROUP_X25519,
        TLS_NAMED_GROUP_X25519_MLKEM512, TLS_NAMED_GROUP_X25519_MLKEM1024
    };
    uint32_t variant;

    LB_RUN(lb_trust_ec_root());
    for(variant = 0U; variant < 2U; variant++) {
        lb_pair_t pair;
        lb_cfg_t cfg;
        const uint8_t *ch;
        uint32_t len;
        uint32_t i;

        lb_cfg_default(&cfg, LB_PROTO_TLS13);
        if(variant == 1U) {
            cfg.client_groups = wanted;
            cfg.client_group_count = 5U;
        }
        LB_RUN(lb_pair_init(&pair, &cfg));
        (void)lb_end_step(&pair.client);
        (void)lb_end_flush(&pair.client);
        ch = &pair.link->to_server.data[pair.link->to_server.rd];
        len = lb_link_pending(pair.link, 0);
        LB_CHECK(len > 64U);
        LB_CHECK_EQ(client_hello_offers(ch, len, TLS_NAMED_GROUP_X25519), 1);
        for(i = 0U; i < 5U; i++) {
            if(wanted[i] != TLS_NAMED_GROUP_X25519) {
                LB_CHECK_EQ(client_hello_offers(ch, len, wanted[i]), 0);
            }
        }
        LB_RUN(lb_pair_handshake(&pair));
        lb_pair_free(&pair);
    }
    {
        /* Nothing the client could answer with: refused before anything is sent. */
        lb_pair_t pair;
        lb_cfg_t cfg;

        lb_cfg_default(&cfg, LB_PROTO_TLS13);
        cfg.client_groups = wanted;
        cfg.client_group_count = 2U;
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_EQ(lb_end_step(&pair.client), NOXTLS_RETURN_NOT_SUPPORTED);
        LB_CHECK_EQ(lb_link_pending(pair.link, 0), 0);
        lb_pair_free(&pair);
    }
    lb_trust_clear();
    return 0;
}
#endif

static const lb_test_case_t k_cases[] = {
#if NOXTLS_FEATURE_TLS13
    { "sec_tls13_name_required", t_tls13_name_required },
    { "sec_tls13_hostname_mismatch_code", t_tls13_mismatch_code },
    { "sec_tls13_key_update_limit", t_tls13_key_update_limit },
#if NOXTLS_FEATURE_DTLS
    { "sec_dtls13_key_update_limit", t_dtls13_key_update_limit },
#endif
#endif
#if NOXTLS_FEATURE_TLS12 && !NOXTLS_CONFIG_STATIC_MEMORY
    { "sec_tls12_name_required", t_tls12_name_required },
    { "sec_tls12_hostname_mismatch_code", t_tls12_mismatch_code },
#endif
#if NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_TLS13 && !NOXTLS_CONFIG_STATIC_MEMORY
    { "sec_unified_name_required", t_unified_name_required },
#endif
#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_TLS13 && !NOXTLS_CONFIG_STATIC_MEMORY
    { "sec_dtls_reassembly_cap", t_dtls_reassembly_cap },
    { "sec_dtls13_bad_client_hello", t_dtls13_bad_hello },
    { "sec_dtls12_bad_client_hello", t_dtls12_bad_hello },
    { "sec_dtls13_client_ignores_alert", t_dtls13_client_alert },
    { "sec_dtls12_client_ignores_alert", t_dtls12_client_alert },
#endif
#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_TLS12 && !NOXTLS_CONFIG_STATIC_MEMORY
    { "sec_role_checks", t_role_checks },
    { "sec_psk_client_auth", t_psk_client_auth },
#endif
    { "sec_keylog_callback", t_keylog_callback },
    { "sec_record_dump", t_record_dump },
#if NOXTLS_FEATURE_TLS13
    { "sec_tls13_fragmented_server_hello", t_tls13_fragmented_server_hello },
    { "sec_tls13_offered_groups", t_tls13_offered_groups },
#endif
#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_TLS12 && !NOXTLS_CONFIG_STATIC_MEMORY
    { "sec_dtls13_truncated_record", t_dtls13_truncated_record },
    { "sec_dtls13_anti_amplification_wait", t_dtls13_anti_amplification_wait },
    { "sec_dtls13_new_cid_ack", t_dtls13_new_cid_ack },
    { "sec_dtls13_lost_fragment_ack", t_dtls13_lost_fragment_ack },
    { "sec_dtls13_record_size_limit_fragments", t_dtls13_record_size_limit_fragments },
    { "sec_dtls13_key_update_retransmit", t_dtls13_key_update_retransmit },
#endif
    { "sec_hybrid_secret_order", t_hybrid_secret },
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "tls_security", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

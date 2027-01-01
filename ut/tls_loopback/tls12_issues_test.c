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
* File:    tls12_issues_test.c
* Summary: TLS 1.2 / DTLS 1.2 regression tests for issue tracker defects
*****************************************************************************/
/** @file tls12_issues_test.c
 * @brief One case per defect: FFDHE group choice, cipher suites that negotiated but could
 * not run, 3DES gating, alerts on a non-blocking accept, DTLS static RSA, raw public keys
 * and extended master secret after a TLS 1.3 to 1.2 fallback.
 */
#include "lb_fixture.h"
#include "noxtls_config.h"

#include <string.h>

#include "noxtls_tls.h"
#include "noxtls_tls_key_exchange.h"
#if NOXTLS_FEATURE_RSA && (NOXTLS_RSA_MAX_KEY_SIZE >= 8192U)
#include "rsa_large_pki.h"
#endif

/** Handshake with one server suite, data both ways; returns 0 on success. */
static int suite_works(lb_proto_t proto, uint16_t suite, lb_auth_t auth, uint16_t version)
{
    uint16_t suites[1];
    uint8_t data[300];
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;

    suites[0] = suite;
    lb_cfg_default(&cfg, proto);
    cfg.server_auth = auth;
    cfg.tls12_version = version;
    cfg.server_suites = suites;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_client_cipher_suites(pair.client.t12, suites, 1U);
    failed = lb_pair_handshake(&pair);
    if(failed == 0) {
        lb_fill_pattern(data, (uint32_t)sizeof(data), suite);
        failed = lb_transfer(&pair, 1, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data));
        failed += lb_transfer(&pair, 0, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data));
        if(lb_end_cipher_suite(&pair.server) != suite) {
            failed++;
        }
    }
    if(failed != 0) {
        lb_log("suite 0x%04X version 0x%04X: client %d server %d", (unsigned)suite, (unsigned)version,
               (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return (failed != 0) ? 1 : 0;
}

/* ---- #188: the client follows the server's FFDHE group --------------------- */

#if NOXTLS_FEATURE_DH && NOXTLS_FEATURE_RSA
static int ffdhe_case_limit(uint16_t suite, uint16_t group, uint16_t max_bits, noxtls_return_t expect_client)
{
    static uint16_t groups[1];
    uint16_t suites[1];
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;

    groups[0] = group;
    suites[0] = suite;
    /* A resumed session has no ServerKeyExchange. */
    noxtls_tls12_session_stores_clear();
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = LB_AUTH_RSA;
    cfg.server_suites = suites;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_client_groups(pair.client.t12, groups, 1U);
    LB_CHECK_OK(noxtls_tls12_set_client_max_dhe_bits(pair.client.t12, max_bits));
    failed = lb_pair_handshake(&pair);
    if(expect_client != NOXTLS_RETURN_SUCCESS) {
        failed = ((failed != 0) && (pair.client.last_rc == expect_client)) ? 0 : 1;
    }
    if(failed != 0) {
        lb_log("suite 0x%04X group %u limit %u: client %d server %d", (unsigned)suite, (unsigned)group,
               (unsigned)max_bits, (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return failed;
}

static int ffdhe_case(uint16_t suite, uint16_t group)
{
    return ffdhe_case_limit(suite, group, 0U, NOXTLS_RETURN_SUCCESS);
}

static int t_ffdhe_offered_group(void)
{
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    LB_CHECK_EQ(ffdhe_case(TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256, TLS_NAMED_GROUP_FFDHE3072), 0);
    LB_CHECK_EQ(ffdhe_case_limit(TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256, TLS_NAMED_GROUP_FFDHE4096,
                                 4096U, NOXTLS_RETURN_SUCCESS), 0);
    LB_CHECK_EQ(ffdhe_case(TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_NAMED_GROUP_FFDHE2048), 0);
    noxtls_tls12_session_stores_clear();
    return lb_expect_no_leak(base, "ffdhe groups");
}

/* #293: the client bounds the size of the server's group. */
static int t_ffdhe_max_group(void)
{
    const uint16_t suite = TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256;
    static tls12_context_t probe;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    /* Default limit: ffdhe2048 and ffdhe3072 only. */
    LB_CHECK_EQ(ffdhe_case(suite, TLS_NAMED_GROUP_FFDHE2048), 0);
    LB_CHECK_EQ(ffdhe_case(suite, TLS_NAMED_GROUP_FFDHE3072), 0);
    LB_CHECK_EQ(ffdhe_case_limit(suite, TLS_NAMED_GROUP_FFDHE4096, 0U, NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS), 0);
    LB_CHECK_EQ(ffdhe_case_limit(suite, TLS_NAMED_GROUP_FFDHE8192, 0U, NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS), 0);
    /* Raising and lowering the limit. */
    LB_CHECK_EQ(ffdhe_case_limit(suite, TLS_NAMED_GROUP_FFDHE4096, 4096U, NOXTLS_RETURN_SUCCESS), 0);
    LB_CHECK_EQ(ffdhe_case_limit(suite, TLS_NAMED_GROUP_FFDHE3072, 2048U, NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS), 0);
    LB_CHECK_EQ(noxtls_tls12_set_client_max_dhe_bits(NULL, 3072U), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls12_set_client_max_dhe_bits(&probe, 2047U), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls12_set_client_max_dhe_bits(&probe, 8193U), NOXTLS_RETURN_INVALID_PARAM);
    noxtls_tls12_session_stores_clear();
    return lb_expect_no_leak(base, "ffdhe max group");
}
#endif

/* ---- #299: a refused DHE_RSA group is reported with one fatal alert ------- */

#if NOXTLS_FEATURE_DH && NOXTLS_FEATURE_RSA
#define SKE_INTACT     0
#define SKE_BAD_PRIME  1
#define SKE_BAD_G      2

static struct
{
    int tamper;
    uint32_t alerts;
    uint8_t alert;
} s_dhe;

static int32_t dhe_client_send(void *user, const uint8_t *data, uint32_t len)
{
    if((len == 7U) && (data[0] == TLS_RECORD_ALERT) && (data[5] == TLS_ALERT_LEVEL_FATAL)) {
        s_dhe.alerts++;
        s_dhe.alert = data[6];
    }
    return lb_io_send(user, data, len);
}

/* Damages the prime or the generator of the ServerKeyExchange on the wire. */
static int32_t dhe_server_send(void *user, const uint8_t *data, uint32_t len)
{
    static uint8_t record[4096];

    if((s_dhe.tamper != SKE_INTACT) && (len > 16U) && (len <= sizeof(record)) &&
       (data[0] == TLS_RECORD_HANDSHAKE) && (data[5] == TLS_HANDSHAKE_SERVER_KEY_EXCHANGE)) {
        const uint32_t p_len = ((uint32_t)data[9] << 8U) | data[10];

        memcpy(record, data, len);
        if(s_dhe.tamper == SKE_BAD_PRIME) {
            record[11U + 20U] ^= 1U;
        } else {
            const uint32_t g_len = ((uint32_t)data[11U + p_len] << 8U) | data[12U + p_len];

            /* g = 1, whatever the width of the encoding. */
            memset(&record[11U + p_len + 2U], 0, g_len);
            record[11U + p_len + 2U + g_len - 1U] = 1U;
        }
        return lb_io_send(user, record, len);
    }
    return lb_io_send(user, data, len);
}

/* @p wire_group, when non-zero, replaces the first group of the ClientHello on the wire, so a
 * client with no FFDHE offer of its own gets that group from the server. */
static int dhe_alert_case(uint16_t suite, uint16_t offer, uint16_t wire_group, int tamper, uint8_t alert)
{
    static uint16_t groups[1];
    static uint8_t hello[4096];
    uint16_t suites[1];
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;

    suites[0] = suite;
    noxtls_tls12_session_stores_clear();
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = LB_AUTH_RSA;
    cfg.server_suites = suites;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_client_cipher_suites(pair.client.t12, suites, 1U);
    if(offer != 0U) {
        groups[0] = offer;
        noxtls_tls12_set_client_groups(pair.client.t12, groups, 1U);
    }
    memset(&s_dhe, 0, sizeof(s_dhe));
    s_dhe.tamper = tamper;
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(lb_end_base(&pair.client), dhe_client_send, lb_io_recv,
                                            &pair.link->client_port));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(lb_end_base(&pair.server), dhe_server_send, lb_io_recv,
                                            &pair.link->server_port));
    if(wire_group != 0U) {
        uint32_t len;
        uint32_t off = 5U + 4U + 2U + 32U;

        (void)lb_end_step(&pair.client);
        (void)lb_end_flush(&pair.client);
        len = (uint32_t)lb_io_recv(&pair.link->server_port, hello, sizeof(hello));
        off += 1U + hello[off];
        off += 2U + (((uint32_t)hello[off] << 8U) | hello[off + 1U]);
        off += 1U + hello[off];
        off += 2U;
        while((off + 8U) <= len) {
            if((hello[off] == 0U) && (hello[off + 1U] == TLS_EXTENSION_SUPPORTED_GROUPS)) {
                hello[off + 6U] = (uint8_t)(wire_group >> 8U);
                hello[off + 7U] = (uint8_t)wire_group;
            }
            off += 4U + (((uint32_t)hello[off + 2U] << 8U) | hello[off + 3U]);
        }
        LB_CHECK_EQ(lb_io_send(&pair.link->client_port, hello, len), (int32_t)len);
    }
    failed = lb_pair_handshake(&pair);
    failed = ((failed != 0) && (s_dhe.alerts == 1U) && (s_dhe.alert == alert)) ? 0 : 1;
    if(failed != 0) {
        lb_log("suite 0x%04X offer %u wire %u tamper %d: client %d alert %u x%u", (unsigned)suite,
               (unsigned)offer, (unsigned)wire_group, tamper, (int)pair.client.last_rc,
               (unsigned)s_dhe.alert, (unsigned)s_dhe.alerts);
    }
    lb_pair_free(&pair);
    return failed;
}

static int t_ffdhe_alerts(void)
{
    const uint16_t aes128 = TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256;
    const uint16_t aes256 = TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    /* Too large, and below the floor of the suite. */
    LB_CHECK_EQ(dhe_alert_case(aes128, TLS_NAMED_GROUP_FFDHE4096, 0U, SKE_INTACT,
                               TLS_ALERT_INSUFFICIENT_SECURITY), 0);
    LB_CHECK_EQ(dhe_alert_case(aes256, 0U, TLS_NAMED_GROUP_FFDHE2048, SKE_INTACT,
                               TLS_ALERT_INSUFFICIENT_SECURITY), 0);
    /* Not the offered group, not an RFC 7919 prime, unusable generator. */
    LB_CHECK_EQ(dhe_alert_case(aes128, TLS_NAMED_GROUP_FFDHE2048, TLS_NAMED_GROUP_FFDHE3072, SKE_INTACT,
                               TLS_ALERT_ILLEGAL_PARAMETER), 0);
    LB_CHECK_EQ(dhe_alert_case(aes128, TLS_NAMED_GROUP_FFDHE2048, 0U, SKE_BAD_PRIME,
                               TLS_ALERT_ILLEGAL_PARAMETER), 0);
    LB_CHECK_EQ(dhe_alert_case(aes128, TLS_NAMED_GROUP_FFDHE2048, 0U, SKE_BAD_G,
                               TLS_ALERT_ILLEGAL_PARAMETER), 0);
    noxtls_tls12_session_stores_clear();
    return lb_expect_no_leak(base, "ffdhe alerts");
}
#endif

/* ---- #300: every ServerKeyExchange failure is reported with one alert ------- */

#if NOXTLS_FEATURE_DH && NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_ECDH && NOXTLS_FEATURE_ECDSA
typedef enum
{
    SKE_FLIP_LAST,     /* damage the signature */
    SKE_SET_BYTE,      /* body[at] = value */
    SKE_CUT,           /* keep the first at bytes of the body */
    SKE_SIG_LEN,       /* signature length one more than present; at = body offset of the length */
    SKE_HS_TYPE,       /* handshake type = value */
    SKE_RECORD_TYPE,   /* record type = value */
    SKE_POINT_LEN,     /* X25519: drop the last byte of the key and say so */
    SKE_EMPTY_RECORD,  /* a handshake record without a byte in place of the message */
    SKE_PEER_ALERT,    /* the server's alert in place of the message */
    SKE_KEY_USAGE,     /* the server certificate may not sign */
    SKE_BAD_DH_PUBLIC  /* DHE: dh_Ys = 1, signed again with the server's key */
} ske_op_t;

/* The record layer refuses an empty handshake record before the ServerKeyExchange reader
 * sees it: only the failure is checked, with at most one alert. */
#define SKE_NOT_OUR_ALERT 0xFFU

/* Who reads the ServerKeyExchange. */
#define SKE_VIA_POLL    0
#define SKE_VIA_CONNECT 1
#define SKE_VIA_STEPS   2 /* noxtls_tls12_recv_server_key_exchange() */
#define SKE_VIA_HELPER  3 /* noxtls_tls12_ecdhe_recv_server_key_exchange() */

static struct
{
    ske_op_t op;
    uint32_t at;
    uint8_t value;
    lb_pair_t *pair;
    uint32_t alerts;
    uint8_t alert;
} s_ske;

static int32_t ske_client_send(void *user, const uint8_t *data, uint32_t len)
{
    if((len == 7U) && (data[0] == TLS_RECORD_ALERT) && (data[5] == TLS_ALERT_LEVEL_FATAL)) {
        s_ske.alerts++;
        s_ske.alert = data[6];
    }
    return lb_io_send(user, data, len);
}

#define SKE_DH_SIG 0x80000000U

static int32_t ske_server_send(void *user, const uint8_t *data, uint32_t len)
{
    static uint8_t rec[4096];
    uint32_t n = len;
    uint32_t body;
    uint32_t at = s_ske.at;

    if((len <= 9U) || (len > sizeof(rec)) || (data[0] != TLS_RECORD_HANDSHAKE) ||
       (data[5] != TLS_HANDSHAKE_SERVER_KEY_EXCHANGE)) {
        return lb_io_send(user, data, len);
    }
    memcpy(rec, data, len);
    body = len - 9U;
    if(s_ske.op == SKE_EMPTY_RECORD) {
        rec[3] = 0U;
        rec[4] = 0U;
        return (lb_io_send(user, rec, 5U) == 5) ? (int32_t)len : -1;
    }
    if(s_ske.op == SKE_PEER_ALERT) {
        static const uint8_t alert[] = { TLS_RECORD_ALERT, 3U, 3U, 0U, 2U, TLS_ALERT_LEVEL_FATAL,
                                         TLS_ALERT_HANDSHAKE_FAILURE };
        return (lb_io_send(user, alert, sizeof(alert)) == (int32_t)sizeof(alert)) ? (int32_t)len : -1;
    }
    if(s_ske.op == SKE_KEY_USAGE) {
        return lb_io_send(user, data, len); /* The test changes the client's view of the certificate. */
    }
    if(s_ske.op == SKE_BAD_DH_PUBLIC) {
        static uint8_t to_sign[64U + 1024U];
        const tls12_context_t *server = s_ske.pair->server.t12;
        uint32_t params = 9U;
        uint32_t signature_len = 512U;

        for(uint32_t v = 0U; v < 2U; v++) { /* dh_p and dh_g stay */
            params += 2U + (((uint32_t)rec[params] << 8U) | rec[params + 1U]);
        }
        rec[params++] = 0U;
        rec[params++] = 1U;
        rec[params++] = 1U; /* dh_Ys */
        params -= 9U;
        memcpy(to_sign, server->client_random, 32U);
        memcpy(&to_sign[32], server->server_random, 32U);
        memcpy(&to_sign[64], &rec[9], params);
        rec[9U + params] = 0x04U; /* rsa_pkcs1_sha256 */
        rec[9U + params + 1U] = 0x01U;
        if(noxtls_rsa_sign((const rsa_key_t *)server->server_private_rsa, to_sign, 64U + params,
                           &rec[9U + params + 4U], &signature_len, NOXTLS_HASH_SHA_256) !=
           NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        rec[9U + params + 2U] = (uint8_t)(signature_len >> 8U);
        rec[9U + params + 3U] = (uint8_t)signature_len;
        body = params + 4U + signature_len;
    }
    if((at & SKE_DH_SIG) != 0U) {
        /* Behind dh_p, dh_g and dh_Ys, whatever their widths. */
        uint32_t off = 9U;

        for(uint32_t v = 0U; v < 3U; v++) {
            off += 2U + (((uint32_t)rec[off] << 8U) | rec[off + 1U]);
        }
        at = (at & ~SKE_DH_SIG) + (off - 9U);
    }
    switch(s_ske.op) {
        case SKE_FLIP_LAST:
            rec[len - 1U] ^= 1U;
            break;
        case SKE_SET_BYTE:
            rec[9U + at] = s_ske.value;
            break;
        case SKE_CUT:
            body = at;
            break;
        case SKE_SIG_LEN:
            rec[9U + at + 1U]++;
            break;
        case SKE_HS_TYPE:
            rec[5] = s_ske.value;
            break;
        case SKE_RECORD_TYPE:
            rec[0] = s_ske.value;
            break;
        case SKE_BAD_DH_PUBLIC:
        case SKE_EMPTY_RECORD:
        case SKE_PEER_ALERT:
        case SKE_KEY_USAGE:
            break; /* handled above */
        case SKE_POINT_LEN:
        default:
            rec[9U + 3U] = 31U;
            memmove(&rec[9U + 4U + 31U], &rec[9U + 4U + 32U], len - (9U + 4U + 32U));
            body--;
            break;
    }
    n = body + 9U;
    rec[3] = (uint8_t)((body + 4U) >> 8U);
    rec[4] = (uint8_t)(body + 4U);
    rec[7] = (uint8_t)(body >> 8U);
    rec[8] = (uint8_t)body;
    return (lb_io_send(user, rec, n) == (int32_t)n) ? (int32_t)len : -1;
}

/* A blocking client on one thread: run the server whenever the client has nothing to read. */
static int32_t ske_blocking_recv(void *user, uint8_t *data, uint32_t len)
{
    uint32_t i;
    int32_t n = lb_io_recv(user, data, len);

    for(i = 0U; (i < 16U) && (n <= 0); i++) {
        (void)lb_end_step(&s_ske.pair->server);
        (void)lb_end_flush(&s_ske.pair->server);
        n = lb_io_recv(user, data, len);
    }
    return (n > 0) ? n : 0;
}

typedef struct
{
    const char *what;
    uint16_t suite;
    uint16_t group; /* The only group the client offers. */
    ske_op_t op;
    uint32_t at;
    uint8_t value;
    uint8_t alert;
} ske_case_t;

/* The client's flight by hand, up to the ServerKeyExchange, which @p via then reads. */
static int ske_read_by_hand(const ske_case_t *c, int via, noxtls_return_t *rc)
{
    tls12_context_t *client = s_ske.pair->client.t12;
    tls_ecdhe_context_t ecdhe;
    uint32_t i;

    LB_CHECK_OK(noxtls_tls12_send_client_hello(client));
    for(i = 0U; i < 4U; i++) {
        (void)lb_end_step(&s_ske.pair->server);
        (void)lb_end_flush(&s_ske.pair->server);
    }
    LB_CHECK_OK(noxtls_tls12_recv_server_hello(client));
    LB_CHECK_OK(noxtls_tls12_recv_certificate(client));
    if(c->op == SKE_KEY_USAGE) {
        x509_certificate_t *leaf = (x509_certificate_t *)client->server_cert_parsed;

        LB_CHECK(leaf != NULL);
        leaf->ext_flags |= X509_EXT_FLAG_KEY_USAGE;
        leaf->key_usage_bits = 0U;
    }
    if(via == SKE_VIA_STEPS) {
        *rc = noxtls_tls12_recv_server_key_exchange(client);
        return 0;
    }
    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&ecdhe, c->group));
    LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&ecdhe));
    *rc = noxtls_tls12_ecdhe_recv_server_key_exchange(client, &ecdhe);
    (void)noxtls_tls_ecdhe_context_free(&ecdhe);
    return 0;
}

static int ske_case(const ske_case_t *c, int via)
{
    static uint16_t groups[1];
    uint16_t suites[1];
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    groups[0] = c->group;
    suites[0] = c->suite;
    noxtls_tls12_session_stores_clear();
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = (c->suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) ?
                      LB_AUTH_ECDSA : LB_AUTH_RSA;
    cfg.server_suites = suites;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_client_cipher_suites(pair.client.t12, suites, 1U);
    noxtls_tls12_set_client_groups(pair.client.t12, groups, 1U);
    memset(&s_ske, 0, sizeof(s_ske));
    s_ske.op = c->op;
    s_ske.at = c->at;
    s_ske.value = c->value;
    s_ske.pair = &pair;
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(lb_end_base(&pair.client), ske_client_send,
                                            (via == SKE_VIA_CONNECT) ? ske_blocking_recv : lb_io_recv,
                                            &pair.link->client_port));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(lb_end_base(&pair.server), ske_server_send, lb_io_recv,
                                            &pair.link->server_port));
    if((via == SKE_VIA_STEPS) || (via == SKE_VIA_HELPER)) {
        LB_RUN(ske_read_by_hand(c, via, &rc));
        failed = (rc != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    } else if(via == SKE_VIA_CONNECT) {
        LB_CHECK_OK(noxtls_tls_set_io_mode(lb_end_base(&pair.client), TLS_IO_MODE_BLOCKING));
        rc = noxtls_tls12_connect(pair.client.t12);
        failed = (rc != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    } else {
        failed = lb_pair_handshake(&pair);
        rc = pair.client.last_rc;
    }
    /* An expected alert of 0: the client fails without sending one. */
    if(c->alert == SKE_NOT_OUR_ALERT) {
        failed = ((failed != 0) && (s_ske.alerts <= 1U)) ? 0 : 1;
    } else {
        failed = ((failed != 0) && (s_ske.alerts == ((c->alert != 0U) ? 1U : 0U)) && (s_ske.alert == c->alert)) ? 0 : 1;
    }
    if(failed != 0) {
        lb_log("%s (via %d): client %d, alert %u x%u, expected %u", c->what, via,
               (int)rc, (unsigned)s_ske.alert, (unsigned)s_ske.alerts, (unsigned)c->alert);
    }
    lb_pair_free(&pair);
    return failed;
}

#define SKE_RSA    TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256
#define SKE_ECDSA  TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
#define SKE_DHE    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256
#define SKE_P256   TLS_NAMED_GROUP_SECP256R1
#define SKE_FF     TLS_NAMED_GROUP_FFDHE2048
/* Body offsets: ECDHE P-256 is type, curve(2), length, point(65), scheme(2), length(2), signature;
 * DHE is dh_p, dh_g, dh_Ys, scheme(2), length(2), signature. */
#define SKE_EC_SIG   (4U + 65U)
/* SKE_DH_SIG plus an offset from the signature scheme of a DHE message. */

static int t_ske_alerts(void)
{
    static const ske_case_t cases[] = {
        { "ecdhe bad signature", SKE_RSA, SKE_P256, SKE_FLIP_LAST, 0U, 0U, TLS_ALERT_DECRYPT_ERROR },
        { "ecdsa bad signature", SKE_ECDSA, SKE_P256, SKE_FLIP_LAST, 0U, 0U, TLS_ALERT_DECRYPT_ERROR },
        { "ecdsa bad DER", SKE_ECDSA, SKE_P256, SKE_SET_BYTE, SKE_EC_SIG + 4U, 0x31U, TLS_ALERT_DECRYPT_ERROR },
        { "ecdhe signature length", SKE_RSA, SKE_P256, SKE_SIG_LEN, SKE_EC_SIG + 2U, 0U, TLS_ALERT_DECODE_ERROR },
        { "ecdhe empty", SKE_RSA, SKE_P256, SKE_CUT, 0U, 0U, TLS_ALERT_DECODE_ERROR },
        { "ecdhe short curve", SKE_RSA, SKE_P256, SKE_CUT, 2U, 0U, TLS_ALERT_DECODE_ERROR },
        { "ecdhe no key length", SKE_RSA, SKE_P256, SKE_CUT, 3U, 0U, TLS_ALERT_DECODE_ERROR },
        { "ecdhe short key", SKE_RSA, SKE_P256, SKE_CUT, 10U, 0U, TLS_ALERT_DECODE_ERROR },
        { "ecdhe no signature", SKE_RSA, SKE_P256, SKE_CUT, SKE_EC_SIG, 0U, TLS_ALERT_DECODE_ERROR },
        { "ecdhe curve type", SKE_RSA, SKE_P256, SKE_SET_BYTE, 0U, 1U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "ecdhe unknown curve", SKE_RSA, SKE_P256, SKE_SET_BYTE, 1U, 0xFFU, TLS_ALERT_ILLEGAL_PARAMETER },
        { "ecdhe curve not offered", SKE_RSA, SKE_P256, SKE_SET_BYTE, 2U, 24U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "ecdhe bad point", SKE_RSA, SKE_P256, SKE_SET_BYTE, 4U, 5U, TLS_ALERT_ILLEGAL_PARAMETER },
#if NOXTLS_FEATURE_X25519
        { "x25519 key length", SKE_RSA, TLS_NAMED_GROUP_X25519, SKE_POINT_LEN, 0U, 0U,
          TLS_ALERT_ILLEGAL_PARAMETER },
#endif
        { "ecdhe scheme not offered", SKE_RSA, SKE_P256, SKE_SET_BYTE, SKE_EC_SIG, 1U,
          TLS_ALERT_ILLEGAL_PARAMETER },
        { "ecdhe scheme of another key", SKE_RSA, SKE_P256, SKE_SET_BYTE, SKE_EC_SIG + 1U, 3U,
          TLS_ALERT_ILLEGAL_PARAMETER },
        { "wrong message", SKE_RSA, SKE_P256, SKE_HS_TYPE, 0U, 14U, TLS_ALERT_UNEXPECTED_MESSAGE },
        { "wrong record type", SKE_RSA, SKE_P256, SKE_RECORD_TYPE, 0U, TLS_RECORD_APPLICATION_DATA,
          TLS_ALERT_UNEXPECTED_MESSAGE },
        { "dhe bad signature", SKE_DHE, SKE_FF, SKE_FLIP_LAST, 0U, 0U, TLS_ALERT_DECRYPT_ERROR },
        { "dhe signature length", SKE_DHE, SKE_FF, SKE_SIG_LEN, SKE_DH_SIG + 2U, 0U, TLS_ALERT_DECODE_ERROR },
        { "dhe short prime", SKE_DHE, SKE_FF, SKE_CUT, 100U, 0U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "dhe no generator", SKE_DHE, SKE_FF, SKE_CUT, 259U, 0U, TLS_ALERT_DECODE_ERROR },
        { "dhe no signature", SKE_DHE, SKE_FF, SKE_CUT, SKE_DH_SIG, 0U, TLS_ALERT_DECODE_ERROR },
        { "dhe scheme not offered", SKE_DHE, SKE_FF, SKE_SET_BYTE, SKE_DH_SIG, 1U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "empty record", SKE_RSA, SKE_P256, SKE_EMPTY_RECORD, 0U, 0U, SKE_NOT_OUR_ALERT },
        { "dhe public value 1, signed", SKE_DHE, SKE_FF, SKE_BAD_DH_PUBLIC, 0U, 0U,
          TLS_ALERT_ILLEGAL_PARAMETER },
        { "the server's alert", SKE_RSA, SKE_P256, SKE_PEER_ALERT, 0U, 0U, 0U },
    };
    static const ske_case_t usage = { "certificate may not sign", SKE_RSA, SKE_P256, SKE_KEY_USAGE, 0U, 0U,
                                      TLS_ALERT_UNSUPPORTED_CERTIFICATE };
    uint32_t i;
    int failures = 0;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    for(i = 0U; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
        failures += ske_case(&cases[i], SKE_VIA_POLL);
        failures += ske_case(&cases[i], SKE_VIA_CONNECT);
    }
    failures += ske_case(&usage, SKE_VIA_STEPS);
    noxtls_tls12_session_stores_clear();
    LB_CHECK_EQ(failures, 0);
    return lb_expect_no_leak(base, "ske alerts");
}

/* #302: the public ECDHE reader reports the same way. */
static int t_ske_helper_alerts(void)
{
    static const ske_case_t cases[] = {
        { "bad signature", SKE_RSA, SKE_P256, SKE_FLIP_LAST, 0U, 0U, TLS_ALERT_DECRYPT_ERROR },
        { "ecdsa bad signature", SKE_ECDSA, SKE_P256, SKE_FLIP_LAST, 0U, 0U, TLS_ALERT_DECRYPT_ERROR },
        { "signature length", SKE_RSA, SKE_P256, SKE_SIG_LEN, SKE_EC_SIG + 2U, 0U, TLS_ALERT_DECODE_ERROR },
        { "empty record", SKE_RSA, SKE_P256, SKE_EMPTY_RECORD, 0U, 0U, SKE_NOT_OUR_ALERT },
        { "empty", SKE_RSA, SKE_P256, SKE_CUT, 0U, 0U, TLS_ALERT_DECODE_ERROR },
        { "short curve", SKE_RSA, SKE_P256, SKE_CUT, 2U, 0U, TLS_ALERT_DECODE_ERROR },
        { "no key length", SKE_RSA, SKE_P256, SKE_CUT, 3U, 0U, TLS_ALERT_DECODE_ERROR },
        { "short key", SKE_RSA, SKE_P256, SKE_CUT, 10U, 0U, TLS_ALERT_DECODE_ERROR },
        { "no signature", SKE_RSA, SKE_P256, SKE_CUT, SKE_EC_SIG, 0U, TLS_ALERT_DECODE_ERROR },
        { "curve type", SKE_RSA, SKE_P256, SKE_SET_BYTE, 0U, 1U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "another curve", SKE_RSA, SKE_P256, SKE_SET_BYTE, 2U, 24U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "bad point", SKE_RSA, SKE_P256, SKE_SET_BYTE, 4U, 5U, TLS_ALERT_ILLEGAL_PARAMETER },
#if NOXTLS_FEATURE_X25519
        { "x25519 key length", SKE_RSA, TLS_NAMED_GROUP_X25519, SKE_POINT_LEN, 0U, 0U,
          TLS_ALERT_ILLEGAL_PARAMETER },
#endif
        { "scheme not offered", SKE_RSA, SKE_P256, SKE_SET_BYTE, SKE_EC_SIG, 1U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "wrong message", SKE_RSA, SKE_P256, SKE_HS_TYPE, 0U, 14U, TLS_ALERT_UNEXPECTED_MESSAGE },
        { "wrong record type", SKE_RSA, SKE_P256, SKE_RECORD_TYPE, 0U, TLS_RECORD_APPLICATION_DATA,
          TLS_ALERT_UNEXPECTED_MESSAGE },
        { "certificate may not sign", SKE_RSA, SKE_P256, SKE_KEY_USAGE, 0U, 0U,
          TLS_ALERT_UNSUPPORTED_CERTIFICATE },
        { "the server's alert", SKE_RSA, SKE_P256, SKE_PEER_ALERT, 0U, 0U, 0U },
    };
    uint32_t i;
    int failures = 0;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    for(i = 0U; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
        failures += ske_case(&cases[i], SKE_VIA_HELPER);
    }
    noxtls_tls12_session_stores_clear();
    LB_CHECK_EQ(failures, 0);
    return lb_expect_no_leak(base, "ske helper alerts");
}

/* ---- #314: the public ECDHE ClientKeyExchange reader ------------------------ */

#define CKE_KEEP 0xFFFFFFFFU

typedef struct
{
    const char *name;
    uint16_t group;
    uint32_t length;        /* record body length, or CKE_KEEP */
    uint32_t at;            /* byte of the record body set to value, or CKE_KEEP */
    uint8_t value;
    uint8_t type;           /* record type */
    uint8_t alert;          /* expected alert; 0: none */
    int ok;
} cke_case_t;

/* One ClientKeyExchange, as sent by the client helper and then changed, read by the server
 * helper. Returns 0 when the result and the alert are the expected ones. */
static int cke_case(const cke_case_t *tc)
{
    static uint8_t rec[512];
    static tls_ecdhe_context_t client_key;
    static tls_ecdhe_context_t server_key;
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    int32_t got;
    uint32_t body;
    int failed = 0;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&client_key, tc->group));
    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&server_key, tc->group));
    LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&client_key));
    LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&server_key));
    LB_CHECK_OK(noxtls_tls12_ecdhe_send_client_key_exchange(pair.client.t12, &client_key));
    memset(rec, 0, sizeof(rec));
    got = lb_io_recv(&pair.link->server_port, rec, (uint32_t)sizeof(rec));
    LB_CHECK(got > 9);
    body = (uint32_t)got - 5U;
    if(tc->length != CKE_KEEP) {
        body = tc->length;
        if(body >= 4U) {
            rec[5U + 3U] = (uint8_t)(body - 4U); /* the handshake length agrees */
        }
    }
    if(tc->at != CKE_KEEP) {
        rec[5U + tc->at] = tc->value;
    }
    rec[0] = tc->type;
    rec[3] = (uint8_t)(body >> 8U);
    rec[4] = (uint8_t)body;
    LB_CHECK_EQ(lb_io_send(&pair.link->client_port, rec, 5U + body), (long)(5U + body));

    rc = noxtls_tls12_ecdhe_recv_client_key_exchange(pair.server.t12, &server_key);
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(&pair.server), &sent);
    if(((rc == NOXTLS_RETURN_SUCCESS) != (tc->ok != 0)) || (sent.valid != ((tc->alert != 0U) ? 1U : 0U)) ||
       ((tc->alert != 0U) && ((sent.level != TLS_ALERT_LEVEL_FATAL) || (sent.description != tc->alert)))) {
        lb_log("%s: rc=%d alert sent=%u/%u (expected %u)", tc->name, (int)rc, sent.valid, sent.description,
               tc->alert);
        failed = 1;
    }
    (void)noxtls_tls_ecdhe_context_free(&client_key);
    (void)noxtls_tls_ecdhe_context_free(&server_key);
    lb_pair_free(&pair);
    return failed;
}

/* #328: a plaintext record above 2^14 bytes is record_overflow in the public ECDHE readers too. */
static int helper_oversize(int client_reads)
{
    static uint8_t rec[5U + 16385U];
    static tls_ecdhe_context_t ecdhe;
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    lb_end_t *end;
    noxtls_return_t rc;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    end = (client_reads != 0) ? &pair.client : &pair.server;
    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&ecdhe, SKE_P256));
    memset(rec, 0, sizeof(rec));
    rec[0] = TLS_RECORD_HANDSHAKE;
    rec[1] = 3U;
    rec[2] = 3U;
    rec[3] = 0x40U;
    rec[4] = 0x01U;
    rec[5] = (client_reads != 0) ? (uint8_t)TLS_HANDSHAKE_SERVER_KEY_EXCHANGE :
             (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE;
    rec[7] = 0x3FU;     /* the handshake length fills the record */
    rec[8] = 0xFDU;
    LB_CHECK_EQ(lb_io_send((client_reads != 0) ? &pair.link->server_port : &pair.link->client_port, rec,
                           (uint32_t)sizeof(rec)), (long)sizeof(rec));
    rc = (client_reads != 0) ? noxtls_tls12_ecdhe_recv_server_key_exchange(pair.client.t12, &ecdhe) :
                               noxtls_tls12_ecdhe_recv_client_key_exchange(pair.server.t12, &ecdhe);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_RECORD_OVERFLOW);
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(end), &sent);
    LB_CHECK_EQ(sent.valid, 1);
    LB_CHECK_EQ(sent.description, TLS_ALERT_RECORD_OVERFLOW);
    (void)noxtls_tls_ecdhe_context_free(&ecdhe);
    lb_pair_free(&pair);
    return 0;
}

static int t_helper_record_limits(void)
{
    int failed = 0;

    LB_RUN(lb_trust_all_roots());
    failed += helper_oversize(1);
    failed += helper_oversize(0);
    LB_CHECK_EQ(failed, 0);
    return 0;
}

static int t_cke_helper_alerts(void)
{
    /* Body: type, 24-bit length, key length (byte 4), key (from byte 5). */
    static const cke_case_t cases[] = {
        { "valid", SKE_P256, CKE_KEEP, CKE_KEEP, 0U, TLS_RECORD_HANDSHAKE, 0U, 1 },
        { "empty record", SKE_P256, 0U, CKE_KEEP, 0U, TLS_RECORD_HANDSHAKE, TLS_ALERT_UNEXPECTED_MESSAGE, 0 },
        { "short message", SKE_P256, 2U, CKE_KEEP, 0U, TLS_RECORD_HANDSHAKE, TLS_ALERT_DECODE_ERROR, 0 },
        { "no key length", SKE_P256, 4U, CKE_KEEP, 0U, TLS_RECORD_HANDSHAKE, TLS_ALERT_DECODE_ERROR, 0 },
        { "short key", SKE_P256, 40U, CKE_KEEP, 0U, TLS_RECORD_HANDSHAKE, TLS_ALERT_DECODE_ERROR, 0 },
        { "trailing byte", SKE_P256, 71U, CKE_KEEP, 0U, TLS_RECORD_HANDSHAKE, TLS_ALERT_DECODE_ERROR, 0 },
        { "handshake length", SKE_P256, CKE_KEEP, 3U, 1U, TLS_RECORD_HANDSHAKE, TLS_ALERT_DECODE_ERROR, 0 },
        { "wrong message", SKE_P256, CKE_KEEP, 0U, 15U, TLS_RECORD_HANDSHAKE, TLS_ALERT_UNEXPECTED_MESSAGE, 0 },
        { "wrong record type", SKE_P256, CKE_KEEP, CKE_KEEP, 0U, TLS_RECORD_APPLICATION_DATA,
          TLS_ALERT_UNEXPECTED_MESSAGE, 0 },
        { "bad point format", SKE_P256, CKE_KEEP, 5U, 5U, TLS_RECORD_HANDSHAKE, TLS_ALERT_ILLEGAL_PARAMETER, 0 },
        { "the client's alert", SKE_P256, 2U, 0U, TLS_ALERT_LEVEL_FATAL, TLS_RECORD_ALERT, 0U, 0 },
#if NOXTLS_FEATURE_X25519
        { "x25519 key length", TLS_NAMED_GROUP_X25519, 36U, 4U, 31U, TLS_RECORD_HANDSHAKE,
          TLS_ALERT_ILLEGAL_PARAMETER, 0 },
#endif
    };
    uint32_t i;
    int failures = 0;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    for(i = 0U; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
        failures += cke_case(&cases[i]);
    }
    LB_CHECK_EQ(failures, 0);
    return lb_expect_no_leak(base, "cke helper alerts");
}
#endif

/* ---- #189 / #190: listed suites that negotiate must also run --------------- */

#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_DH
static int t_legacy_suites_run(void)
{
    static const uint16_t suites[] = {
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256,
#if NOXTLS_FEATURE_ARIA
        TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384,
        TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256,
        TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384,
#endif
    };
    int bad = 0;
    uint32_t i;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    for(i = 0U; i < (uint32_t)(sizeof(suites) / sizeof(suites[0])); i++) {
        bad += suite_works(LB_PROTO_TLS12, suites[i], LB_AUTH_RSA, 0U);
    }
    LB_CHECK_EQ(bad, 0);
    return lb_expect_no_leak(base, "legacy suites");
}
#endif

/* ---- #196: ARIA-GCM (RFC 6209) ---------------------------------------------- */

#if NOXTLS_FEATURE_ARIA && NOXTLS_FEATURE_ARIA_CAMELLIA_AEAD && NOXTLS_FEATURE_RSA && \
    NOXTLS_FEATURE_DH && NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_ECDH
static int t_aria_gcm(void)
{
    int bad = 0;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    /* RFC 6209 section 6 code points. */
    bad += suite_works(LB_PROTO_TLS12, 0xC052U, LB_AUTH_RSA, 0U);
    bad += suite_works(LB_PROTO_TLS12, 0xC053U, LB_AUTH_RSA, 0U);
    bad += suite_works(LB_PROTO_TLS12, 0xC05CU, LB_AUTH_ECDSA, 0U);
    bad += suite_works(LB_PROTO_TLS12, 0xC05DU, LB_AUTH_ECDSA, 0U);
    bad += suite_works(LB_PROTO_TLS12, 0xC060U, LB_AUTH_RSA, 0U);
    bad += suite_works(LB_PROTO_TLS12, 0xC061U, LB_AUTH_RSA, 0U);
    LB_CHECK_EQ(bad, 0);
    LB_CHECK_EQ(TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256, 0xC052U);
    LB_CHECK_EQ(TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256, 0xC05CU);
    LB_CHECK_EQ(TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256, 0xC060U);
    return lb_expect_no_leak(base, "aria-gcm");
}
#endif

/* ---- #191: 3DES selection and record protection agree ----------------------- */

#if (NOXTLS_FEATURE_TLS10 || NOXTLS_FEATURE_TLS11) && NOXTLS_FEATURE_RSA
static int t_3des_old_versions(void)
{
    static const uint16_t versions[] = {
#if NOXTLS_FEATURE_TLS10
        TLS_VERSION_1_0,
#endif
#if NOXTLS_FEATURE_TLS11
        TLS_VERSION_1_1,
#endif
    };
    uint32_t i;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    for(i = 0U; i < (uint32_t)(sizeof(versions) / sizeof(versions[0])); i++) {
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_DES
        LB_CHECK_EQ(suite_works(LB_PROTO_TLS12, TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA, LB_AUTH_RSA,
                                versions[i]), 0);
#else
        lb_pair_t pair;
        lb_cfg_t cfg;
        uint16_t suites[1] = { TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA };

        /* Without the legacy option 3DES is refused at the ClientHello, not at the Finished. */
        lb_cfg_default(&cfg, LB_PROTO_TLS12);
        cfg.server_auth = LB_AUTH_RSA;
        cfg.tls12_version = versions[i];
        cfg.server_suites = suites;
        cfg.server_suite_count = 1U;
        LB_RUN(lb_pair_init(&pair, &cfg));
        noxtls_tls12_set_client_cipher_suites(pair.client.t12, suites, 1U);
        LB_CHECK_OK(noxtls_tls12_send_client_hello(pair.client.t12));
        LB_CHECK(noxtls_tls12_recv_client_hello(pair.server.t12) != NOXTLS_RETURN_SUCCESS);
        lb_pair_free(&pair);
#endif
    }
    return lb_expect_no_leak(base, "3des");
}
#endif

/* ---- #192: no alert while waiting on a non-blocking transport -------------- */

#if NOXTLS_FEATURE_RSA
/** 1 when an alert record is queued towards the given side. */
static int alert_queued(const lb_pair_t *pair, int to_client)
{
    const lb_pipe_t *p = (to_client != 0) ? &pair->link->to_client : &pair->link->to_server;
    uint32_t o = p->rd;

    while((o + 5U) <= p->wr) {
        if(p->data[o] == TLS_RECORD_ALERT) {
            return 1;
        }
        o += 5U + (((uint32_t)p->data[o + 3U] << 8U) | (uint32_t)p->data[o + 4U]);
    }
    return 0;
}

static int accept_waits_quietly(int client_auth)
{
    lb_pair_t pair;
    lb_cfg_t cfg;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = LB_AUTH_RSA;
    cfg.client_auth = client_auth;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_send_client_hello(pair.client.t12));
    LB_CHECK_EQ(noxtls_tls12_accept(pair.server.t12), NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(alert_queued(&pair, 1), 0);
    lb_pair_free(&pair);
    return 0;
}

static int t_accept_nonblocking_no_alert(void)
{
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    LB_RUN(accept_waits_quietly(0));
    LB_RUN(accept_waits_quietly(1));
    return lb_expect_no_leak(base, "non-blocking accept");
}
#endif

/* ---- #221: tls_accept_auto() resumes on a non-blocking transport ------------ */

/**
 * Handshake through tls_accept_auto() with the flights arriving one at a time. @p by_poll
 * continues with noxtls_tls12_accept_poll() after the first call.
 */
static int accept_auto_case(uint16_t version, uint32_t block_every, int by_poll)
{
    uint8_t data[64];
    lb_pair_t pair;
    lb_cfg_t cfg;
    tls_context_t base_ctx;
    const void *ctx11 = NULL;
    tls12_context_t *ctx12;
    uint16_t negotiated = 0U;
    noxtls_return_t server_rc = NOXTLS_RETURN_WANT_READ;
    noxtls_return_t client_rc = NOXTLS_RETURN_WANT_READ;
    uint32_t waits = 0U;
    uint32_t i;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.tls12_version = version;
    cfg.block_every = block_every;
    if(version != TLS_VERSION_1_2) {
        /* TLS 1.0 / 1.1 have RSA key exchange suites only. */
        cfg.server_auth = LB_AUTH_RSA;
        cfg.sni = "rsa.test";
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    ctx12 = pair.server.t12;
    if(version == TLS_VERSION_1_1) {
        ctx11 = pair.server.t12;
    }
    LB_CHECK_OK(noxtls_tls_context_init(&base_ctx, TLS_ROLE_SERVER, TLS_VERSION_1_2));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&base_ctx, lb_io_send, lb_io_recv, &pair.link->server_port));
    LB_CHECK_OK(noxtls_tls_set_io_mode(&base_ctx, TLS_IO_MODE_NON_BLOCKING));
    for(i = 0U; (i < 400U) && ((server_rc != NOXTLS_RETURN_SUCCESS) || (client_rc != NOXTLS_RETURN_SUCCESS)); i++) {
        if(client_rc != NOXTLS_RETURN_SUCCESS) {
            client_rc = lb_end_step(&pair.client);
            (void)lb_end_flush(&pair.client);
        }
        if(server_rc != NOXTLS_RETURN_SUCCESS) {
            if((by_poll != 0) && (waits != 0U)) {
                server_rc = noxtls_tls12_accept_poll(ctx12);
                negotiated = version;
            } else {
                server_rc = tls_accept_auto(&base_ctx, NULL, ctx11, ctx12, NULL, &negotiated);
            }
            (void)lb_end_flush(&pair.server);
            if(server_rc == NOXTLS_RETURN_WANT_READ) {
                waits++;
            }
        }
        LB_CHECK((server_rc == NOXTLS_RETURN_SUCCESS) || (server_rc == NOXTLS_RETURN_WANT_READ) ||
                 (server_rc == NOXTLS_RETURN_WANT_WRITE));
    }
    LB_CHECK_EQ(server_rc, NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(client_rc, NOXTLS_RETURN_SUCCESS);
    LB_CHECK(waits > 0U);
    LB_CHECK_EQ(negotiated, version);
    lb_fill_pattern(data, (uint32_t)sizeof(data), version);
    LB_RUN(lb_transfer(&pair, 1, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data)));
    (void)noxtls_tls_context_free(&base_ctx);
    lb_pair_free(&pair);
    return 0;
}

#if NOXTLS_FEATURE_TLS13
/* #223: a TLS 1.3 handshake started by tls_accept_auto() continues through it too. */
static int accept_auto_tls13_case(uint32_t block_every)
{
    static tls12_context_t ctx12;
    uint8_t data[64];
    lb_pair_t pair;
    lb_cfg_t cfg;
    tls_context_t base_ctx;
    uint16_t negotiated = 0U;
    noxtls_return_t server_rc = NOXTLS_RETURN_WANT_READ;
    noxtls_return_t client_rc = NOXTLS_RETURN_WANT_READ;
    uint32_t waits = 0U;
    uint32_t i;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.block_every = block_every;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_context_init(&ctx12, TLS_ROLE_SERVER));
    LB_CHECK_OK(noxtls_tls_context_init(&base_ctx, TLS_ROLE_SERVER, TLS_VERSION_1_2));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&base_ctx, lb_io_send, lb_io_recv, &pair.link->server_port));
    LB_CHECK_OK(noxtls_tls_set_io_mode(&base_ctx, TLS_IO_MODE_NON_BLOCKING));
    for(i = 0U; (i < 4000U) && ((server_rc != NOXTLS_RETURN_SUCCESS) || (client_rc != NOXTLS_RETURN_SUCCESS)); i++) {
        /* The server goes first, so its first call sees no ClientHello yet. */
        if(server_rc != NOXTLS_RETURN_SUCCESS) {
            server_rc = tls_accept_auto(&base_ctx, NULL, NULL, &ctx12, pair.server.t13, &negotiated);
            (void)lb_end_flush(&pair.server);
            if(server_rc == NOXTLS_RETURN_WANT_READ) {
                waits++;
            }
        }
        if(client_rc != NOXTLS_RETURN_SUCCESS) {
            client_rc = lb_end_step(&pair.client);
            (void)lb_end_flush(&pair.client);
        }
        LB_CHECK((server_rc == NOXTLS_RETURN_SUCCESS) || (server_rc == NOXTLS_RETURN_WANT_READ) ||
                 (server_rc == NOXTLS_RETURN_WANT_WRITE));
    }
    LB_CHECK_EQ(server_rc, NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(client_rc, NOXTLS_RETURN_SUCCESS);
    LB_CHECK(waits > 1U);
    LB_CHECK_EQ(negotiated, TLS_VERSION_1_3);
    lb_fill_pattern(data, (uint32_t)sizeof(data), 13U);
    LB_RUN(lb_transfer(&pair, 1, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data)));
    (void)noxtls_tls_context_free(&base_ctx);
    (void)noxtls_tls12_context_free(&ctx12);
    lb_pair_free(&pair);
    return 0;
}
#endif

static int t_accept_auto_nonblocking(void)
{
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    LB_RUN(accept_auto_case(TLS_VERSION_1_2, 0U, 0));
    LB_RUN(accept_auto_case(TLS_VERSION_1_2, 0U, 1));
    LB_RUN(accept_auto_case(TLS_VERSION_1_2, 3U, 0));
#if NOXTLS_FEATURE_TLS13
    LB_RUN(accept_auto_tls13_case(0U));
    LB_RUN(accept_auto_tls13_case(3U));
#endif
#if NOXTLS_FEATURE_TLS11
    LB_RUN(accept_auto_case(TLS_VERSION_1_1, 0U, 0));
#endif
    return lb_expect_no_leak(base, "accept auto");
}

/* ---- #193: DTLS 1.2 static RSA --------------------------------------------- */

#if NOXTLS_FEATURE_DTLS && NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_RSA
static int t_dtls12_static_rsa(void)
{
    int bad = 0;
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    bad += suite_works(LB_PROTO_DTLS12, TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA, LB_AUTH_RSA, 0U);
    bad += suite_works(LB_PROTO_DTLS12, TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256, LB_AUTH_RSA, 0U);
    bad += suite_works(LB_PROTO_DTLS12, TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384, LB_AUTH_RSA, 0U);
    LB_CHECK_EQ(bad, 0);
    return lb_expect_no_leak(base, "dtls static rsa");
}
#endif

/* ---- #194: raw public keys -------------------------------------------------- */

#if NOXTLS_FEATURE_RSA || NOXTLS_FEATURE_ECDSA
/** SubjectPublicKeyInfo of a DER certificate. */
static const uint8_t *cert_spki(const uint8_t *der, uint32_t *out_len)
{

    static uint8_t spki[600];
    uint32_t i;
    uint32_t pos = 0U;
    uint32_t end;


    /* Certificate, tbsCertificate, then version, serial, signature, issuer, validity, subject. */
    for(i = 0U; i < 9U; i++) {
        uint32_t hdr = 2U;
        uint32_t body = der[pos + 1U];
        if((body & 0x80U) != 0U) {
            uint32_t n = body & 0x7FU;
            uint32_t k;
            body = 0U;
            for(k = 0U; k < n; k++) {
                body = (body << 8U) | der[pos + 2U + k];
            }
            hdr += n;
        }
        if(i < 2U) {
            pos += hdr;          /* enter Certificate and tbsCertificate */
        } else if(i < 8U) {
            pos += hdr + body;   /* skip the fields before subjectPublicKeyInfo */
        } else {
            end = hdr + body;
            if(end > sizeof(spki)) {
                *out_len = 0U;
                return NULL;
            }
            memcpy(spki, &der[pos], end);
            *out_len = end;
        }
    }
    return spki;
}

/* Pinned key of the client in rpk_case(). */
#define RPK_PIN_MATCH 0
#define RPK_PIN_NONE  1
#define RPK_PIN_WRONG 2

/**
 * One TLS 1.2 handshake with a client that accepts raw public keys. @p server_rpk selects
 * whether the server sends its key or its certificate.
 */
static int rpk_case(lb_auth_t auth, uint16_t suite, int server_rpk, int pin)
{
    const uint8_t *cert = (auth == LB_AUTH_RSA) ? lb_rsa_server_cert : lb_ec_server_cert;
    uint16_t suites[1];
    uint32_t spki_len = 0U;
    const uint8_t *spki = cert_spki(cert, &spki_len);
    static uint8_t wrong[600];
    uint8_t data[64];
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;

    LB_CHECK(spki != NULL);
    memcpy(wrong, spki, spki_len);
    wrong[spki_len - 1U] ^= 1U;
    suites[0] = suite;
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = auth;
    cfg.send_chain = (server_rpk != 0) ? 0 : 1;
    cfg.sni = (server_rpk != 0) ? NULL : ((auth == LB_AUTH_RSA) ? "rsa.test" : "server.test");
    cfg.server_suites = suites;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_client_cipher_suites(pair.client.t12, suites, 1U);
    if(server_rpk != 0) {
        noxtls_tls12_set_server_use_rpk(pair.server.t12, 1);
        lb_field_tls12_set_server_cert(pair.server.t12, spki, spki_len);
        if(auth == LB_AUTH_ECDSA) {
            noxtls_tls12_set_server_ecdsa_leaf_certificate(pair.server.t12, spki, spki_len);
        }
    }
    noxtls_tls12_set_client_accept_server_rpk(pair.client.t12, 1);
    if(pin != RPK_PIN_NONE) {
        LB_CHECK_OK(noxtls_tls12_set_expected_peer_raw_public_key(pair.client.t12,
                                                                  (pin == RPK_PIN_WRONG) ? wrong : spki,
                                                                  spki_len));
    }
    failed = lb_pair_handshake(&pair);
    if((server_rpk != 0) && (pin != RPK_PIN_MATCH)) {
        LB_CHECK(failed != 0);
        LB_CHECK_EQ(pair.client.last_rc, NOXTLS_RETURN_CERT_VERIFY_FAILED);
        /* The server reads the client's alert. */
        LB_CHECK(pair.server.done == 0);
    } else {
        LB_CHECK_EQ(failed, 0);
        LB_CHECK_EQ(pair.client.t12->server_cert_is_rpk, (server_rpk != 0) ? 1 : 0);
        lb_fill_pattern(data, (uint32_t)sizeof(data), suite);
        LB_RUN(lb_transfer(&pair, 0, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data),
                           (uint32_t)sizeof(data)));
    }
    lb_pair_free(&pair);
    return 0;
}

static int rpk_cases(lb_auth_t auth, uint16_t suite)
{
    LB_RUN(rpk_case(auth, suite, 1, RPK_PIN_MATCH));
    LB_RUN(rpk_case(auth, suite, 1, RPK_PIN_WRONG));
    LB_RUN(rpk_case(auth, suite, 1, RPK_PIN_NONE));
    /* RPK offered, the server sends its certificate: X.509 verification as usual. */
    LB_RUN(rpk_case(auth, suite, 0, RPK_PIN_NONE));
    LB_RUN(rpk_case(auth, suite, 0, RPK_PIN_WRONG));
    return 0;
}

/* #243: an imported session resumes only under the pin and verify policy it was made with. */
enum { SP_PIN, SP_OTHER_PIN, SP_POLICY, SP_PLAIN };

static int session_trust_case(int trust, noxtls_tls12_session_t *io, int import, int expect_resumed)
{
    static uint8_t other[600];
    static x509_certificate_chain_t anchors;
    static noxtls_x509_verify_policy_t policy;
    uint32_t spki_len = 0U;
    const uint8_t *spki = cert_spki(lb_ec_server_cert, &spki_len);
    const int rpk = ((trust == SP_PIN) || (trust == SP_OTHER_PIN)) ? 1 : 0;
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;
    int result = 0;

    LB_CHECK(spki != NULL);
    memcpy(other, spki, spki_len);
    other[spki_len - 1U] ^= 1U;
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.send_chain = (rpk != 0) ? 0 : 1;
    cfg.sni = "server.test"; /* one name, so only the trust differs */
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(rpk != 0) {
        noxtls_tls12_set_server_use_rpk(pair.server.t12, 1);
        lb_field_tls12_set_server_cert(pair.server.t12, spki, spki_len);
        noxtls_tls12_set_server_ecdsa_leaf_certificate(pair.server.t12, spki, spki_len);
        noxtls_tls12_set_client_accept_server_rpk(pair.client.t12, 1);
        LB_CHECK_OK(noxtls_tls12_set_expected_peer_raw_public_key(pair.client.t12,
                                                                  (trust == SP_OTHER_PIN) ? other : spki, spki_len));
    }
    if(trust == SP_POLICY) {
        /* No usable anchor for this server: a full handshake must fail. */
        LB_CHECK_OK(noxtls_x509_certificate_chain_init(&anchors));
        LB_CHECK_OK(noxtls_x509_certificate_chain_add_der_nocopy(&anchors, lb_ec_client_cert, lb_ec_client_cert_len));
        memset(&policy, 0, sizeof(policy));
        policy.trust_anchors = &anchors;
        noxtls_tls12_set_client_verify_policy(pair.client.t12, &policy);
    }
    if(import != 0) {
        LB_CHECK_OK(noxtls_tls12_session_import(pair.client.t12, io));
    }
    failed = lb_pair_handshake(&pair);
    if(expect_resumed != 0) {
        result = ((failed == 0) && (lb_field_tls12_resumed(pair.client.t12) == 1)) ? 0 : 1;
    } else if((trust == SP_OTHER_PIN) || (trust == SP_POLICY)) {
        /* The full handshake ran and applied the check. */
        result = ((failed != 0) && (pair.client.last_rc != NOXTLS_RETURN_SUCCESS)) ? 0 : 1;
    } else {
        result = ((failed == 0) && (lb_field_tls12_resumed(pair.client.t12) == 0)) ? 0 : 1;
    }
    if((result == 0) && (failed == 0)) {
        LB_CHECK_OK(noxtls_tls12_session_export(pair.client.t12, io));
    }
    if(result != 0) {
        lb_log("session trust %d import %d: client %d server %d", trust, import, (int)pair.client.last_rc,
               (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    if(trust == SP_POLICY) {
        (void)noxtls_x509_certificate_chain_free(&anchors);
    }
    return result;
}

static int t_session_trust(void)
{
    static noxtls_tls12_session_t pinned;
    static noxtls_tls12_session_t plain;
    static noxtls_tls12_session_t copy;
    size_t base;
    int failures = 0;

    LB_RUN(lb_trust_all_roots());
    noxtls_tls12_session_stores_clear();
    base = lb_alloc_live_bytes();
    failures += session_trust_case(SP_PIN, &pinned, 0, 0);
    copy = pinned;
    failures += session_trust_case(SP_PIN, &copy, 1, 1);
    copy = pinned;
    failures += session_trust_case(SP_OTHER_PIN, &copy, 1, 0);
    failures += session_trust_case(SP_PLAIN, &plain, 0, 0);
    copy = plain;
    failures += session_trust_case(SP_PLAIN, &copy, 1, 1);
    copy = plain;
    failures += session_trust_case(SP_PIN, &copy, 1, 0);
    copy = plain;
    failures += session_trust_case(SP_POLICY, &copy, 1, 0);
    LB_CHECK_EQ(failures, 0);
    noxtls_tls12_session_stores_clear();
    return lb_expect_no_leak(base, "session trust");
}

static int t_rpk_handshake(void)
{
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    LB_CHECK_EQ(noxtls_tls12_set_expected_peer_raw_public_key(NULL, NULL, 0U), NOXTLS_RETURN_NULL);
#if NOXTLS_FEATURE_ECDSA
    LB_RUN(rpk_cases(LB_AUTH_ECDSA, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256));
#endif
#if NOXTLS_FEATURE_RSA
    LB_RUN(rpk_cases(LB_AUTH_RSA, TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
#if NOXTLS_FEATURE_DH
    LB_RUN(rpk_cases(LB_AUTH_RSA, TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256));
#endif
#endif
    return lb_expect_no_leak(base, "raw public key");
}

/* ---- #222: the server negotiates client_certificate_type (RFC 7250) --------- */

/* What the server pins in client_rpk_case(). */
#define CRPK_PIN_MATCH 0
#define CRPK_PIN_NONE  1
#define CRPK_PIN_WRONG 2

/* Expected outcome of client_rpk_case(). */
#define CRPK_OK_RPK     0 /* handshake completes with the client's raw public key */
#define CRPK_OK_X509    1 /* handshake completes with X.509 (or no client authentication) */
#define CRPK_BAD_KEY    2 /* the server refuses a key other than the pinned one */
#define CRPK_NOT_OFFER  3 /* the server pinned a key and the client did not offer one */

/**
 * One TLS 1.2 handshake with the client key @p key. @p offer makes the client offer a raw
 * public key and send its SubjectPublicKeyInfo in place of its certificate when @p send_spki
 * is set. @p client_auth is the lb_cfg_t value (0 none, 1 request, 2 require). The protocol is
 * s_crpk_proto (TLS 1.2 or DTLS 1.2), with a caller-polled DTLS handshake when s_crpk_poll is set.
 */
static lb_proto_t s_crpk_proto = LB_PROTO_TLS12;
static int s_crpk_poll = 0;

static int client_rpk_case(lb_auth_t key, int offer, int send_spki, int pin, int client_auth, int expect)
{
    const uint8_t *cert = (key == LB_AUTH_RSA) ? lb_rsa_client_cert : lb_ec_client_cert;
    static uint8_t spki[600];
    static uint8_t wrong[600];
    uint32_t spki_len = 0U;
    const uint8_t *view = cert_spki(cert, &spki_len);
    uint8_t data[64];
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;

    LB_CHECK(view != NULL);
    memcpy(spki, view, spki_len);
    memcpy(wrong, view, spki_len);
    wrong[spki_len - 1U] ^= 1U;
    lb_cfg_default(&cfg, s_crpk_proto);
    cfg.dtls12_poll = s_crpk_poll;
    cfg.client_cert = key;
    cfg.client_auth = client_auth;
    LB_RUN(lb_pair_init(&pair, &cfg));
#if NOXTLS_FEATURE_DTLS
    if(s_crpk_poll != 0) {
        /* A caller-polled DTLS server binds its cookie to the peer's address. */
        static const uint8_t client_address[] = {127, 0, 0, 1};
        LB_CHECK_OK(noxtls_dtls_set_peer_identity(&pair.server.t12->base, client_address,
                                                  sizeof(client_address)));
    }
#endif
    if(offer != 0) {
        noxtls_tls12_set_client_offer_client_rpk(pair.client.t12, 1);
    }
    if(send_spki != 0) {
        /* The client's credential is the bare key, as for noxtls_tls12_set_server_use_rpk(). */
        pair.client.t12->own_client_cert = spki;
        pair.client.t12->own_client_cert_len = spki_len;
    }
    if(pin != CRPK_PIN_NONE) {
        LB_CHECK_OK(noxtls_tls12_set_expected_peer_raw_public_key(pair.server.t12,
                                                                  (pin == CRPK_PIN_WRONG) ? wrong : spki,
                                                                  spki_len));
    }
    failed = lb_pair_handshake(&pair);
    if((expect == CRPK_OK_RPK) || (expect == CRPK_OK_X509)) {
        const uint8_t type = (expect == CRPK_OK_RPK) ? (uint8_t)TLS_CERT_TYPE_RAW_PUBLIC_KEY :
                                                       (uint8_t)TLS_CERT_TYPE_X509;
        if(failed != 0) {
            lb_log("client rpk: client %d server %d", (int)pair.client.last_rc, (int)pair.server.last_rc);
        }
        LB_CHECK_EQ(failed, 0);
        LB_CHECK_EQ(pair.server.t12->client_certificate_type, type);
        LB_CHECK_EQ(pair.client.t12->client_certificate_type, type);
        if(expect == CRPK_OK_RPK) {
            /* The server holds the pinned key as the client's credential. */
            LB_CHECK_EQ(pair.server.t12->client_cert_len, spki_len);
            LB_CHECK(memcmp(pair.server.t12->client_cert, spki, spki_len) == 0);
        }
        lb_fill_pattern(data, (uint32_t)sizeof(data), (uint32_t)key);
        LB_RUN(lb_transfer(&pair, 0, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data),
                           (uint32_t)sizeof(data)));
    } else {
        LB_CHECK(failed != 0);
        LB_CHECK_EQ(pair.server.last_rc, (expect == CRPK_BAD_KEY) ? NOXTLS_RETURN_CERT_VERIFY_FAILED :
                                                                    NOXTLS_RETURN_NOT_SUPPORTED);
    }
    lb_pair_free(&pair);
    return 0;
}

static int t_client_rpk(void)
{
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
#if NOXTLS_FEATURE_ECDSA
    /* Pinned key, client authentication required or requested. */
    LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 1, 1, CRPK_PIN_MATCH, 2, CRPK_OK_RPK));
    LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 1, 1, CRPK_PIN_MATCH, 1, CRPK_OK_RPK));
    /* Another key than the pinned one. */
    LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 1, 1, CRPK_PIN_WRONG, 2, CRPK_BAD_KEY));
    /* A pinned key is not replaced by an X.509 certificate. */
    LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 0, 0, CRPK_PIN_MATCH, 2, CRPK_NOT_OFFER));
    LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 0, 0, CRPK_PIN_MATCH, 1, CRPK_NOT_OFFER));
    /* No pinned key: the server keeps X.509 and the offer changes nothing. */
    LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 1, 0, CRPK_PIN_NONE, 2, CRPK_OK_X509));
    /* No client authentication: the type is not negotiated at all. */
    LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 1, 1, CRPK_PIN_MATCH, 0, CRPK_OK_X509));
#endif
#if NOXTLS_FEATURE_RSA
    LB_RUN(client_rpk_case(LB_AUTH_RSA, 1, 1, CRPK_PIN_MATCH, 2, CRPK_OK_RPK));
    LB_RUN(client_rpk_case(LB_AUTH_RSA, 1, 1, CRPK_PIN_WRONG, 2, CRPK_BAD_KEY));
#endif
#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_ECDSA
    /* DTLS 1.2 shares the code, with the blocking and (when built) the caller-polled accept. */
    s_crpk_proto = LB_PROTO_DTLS12;
    for(s_crpk_poll = 0; s_crpk_poll < (NOXTLS_FEATURE_DTLS12_NONBLOCKING ? 2 : 1); s_crpk_poll++) {
        LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 1, 1, CRPK_PIN_MATCH, 2, CRPK_OK_RPK));
        LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 1, 1, CRPK_PIN_WRONG, 2, CRPK_BAD_KEY));
        LB_RUN(client_rpk_case(LB_AUTH_ECDSA, 0, 0, CRPK_PIN_MATCH, 2, CRPK_NOT_OFFER));
    }
    s_crpk_proto = LB_PROTO_TLS12;
    s_crpk_poll = 0;
#endif
    return lb_expect_no_leak(base, "client raw public key");
}
#endif

/* ---- #195: extended master secret after a TLS 1.3 to 1.2 fallback ----------- */

#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_TLS12
static int t_downgrade_ems(void)
{
    uint8_t out[32];
    lb_pair_t pair;
    lb_cfg_t cfg;
    tls12_context_t *client;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
    cfg.server_proto_override = 1;
    cfg.server_proto = LB_PROTO_TLS12;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(lb_end_version(&pair.client), TLS_VERSION_1_2);
    client = &pair.client.uni->ver.tls12;
    LB_CHECK_EQ(lb_field_tls12_ems(client), 1);
    LB_CHECK_EQ(lb_field_tls12_ems(pair.server.t12), 1);
    LB_CHECK_OK(noxtls_tls12_export_keying_material(client, (const uint8_t *)"EXPORTER-test", 13U, NULL, 0U, 0, out,
                                                  (uint32_t)sizeof(out)));
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "downgrade ems");
}
#endif

/* ---- #159: RSA moduli above 4096 bits --------------------------------------- */

#if NOXTLS_FEATURE_RSA && (NOXTLS_RSA_MAX_KEY_SIZE >= 8192U)
static int load_rsa(rsa_key_t *key, const uint8_t *der, uint32_t len)
{
    x509_private_key_t pk;
    int rc = 1;

    (void)noxtls_x509_private_key_init(&pk);
    if((noxtls_x509_private_key_parse_der(&pk, der, len) == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_x509_private_key_to_rsa_key(&pk, key) == NOXTLS_RETURN_SUCCESS)) {
        rc = 0;
    }
    (void)noxtls_x509_private_key_free(&pk);
    return rc;
}

/** RSA-8192 server and RSA-6144 client certificate, both signatures and key transport. */
static int rsa_large_case(uint16_t suite, int poll)
{
    static rsa_key_t server_key;
    static rsa_key_t client_key;
    const uint8_t *roots[1] = { rsa_large_root_cert };
    const uint32_t root_lens[1] = { (uint32_t)sizeof(rsa_large_root_cert) };
    uint16_t suites[1];
    uint8_t data[64];
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;

    LB_RUN(lb_trust_set(roots, root_lens, 1U));
    LB_RUN(load_rsa(&server_key, rsa_large_server_key, (uint32_t)sizeof(rsa_large_server_key)));
    LB_RUN(load_rsa(&client_key, rsa_large_client_key, (uint32_t)sizeof(rsa_large_client_key)));
    suites[0] = suite;
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = LB_AUTH_NONE;
    cfg.client_auth = 2;
    cfg.server_suites = suites;
    cfg.server_suite_count = 1U;
    cfg.block_every = (poll != 0) ? 3U : 0U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_client_cipher_suites(pair.client.t12, suites, 1U);
    lb_field_tls12_set_server_cert(pair.server.t12, rsa_large_server_cert,
                                   (uint32_t)sizeof(rsa_large_server_cert));
    noxtls_tls12_set_server_private_rsa(pair.server.t12, &server_key);
    LB_CHECK_OK(noxtls_tls12_set_client_cert_rsa(pair.client.t12, rsa_large_client_cert,
                                                 (uint32_t)sizeof(rsa_large_client_cert), &client_key));
    failed = lb_pair_handshake(&pair);
    if(failed != 0) {
        lb_log("suite 0x%04X: client %d server %d", (unsigned)suite, (int)pair.client.last_rc,
               (int)pair.server.last_rc);
    } else {
        lb_fill_pattern(data, (uint32_t)sizeof(data), suite);
        failed = lb_transfer(&pair, 1, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data),
                             (uint32_t)sizeof(data));
    }
    lb_pair_free(&pair);
    (void)noxtls_rsa_key_free(&server_key);
    (void)noxtls_rsa_key_free(&client_key);
    lb_trust_clear();
    return failed;
}

static int t_rsa_large(void)
{
    size_t base = lb_alloc_live_bytes();

    LB_CHECK_EQ(rsa_large_case(TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0), 0);
    LB_CHECK_EQ(rsa_large_case(TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384, 1), 0);
#if NOXTLS_FEATURE_DH
    LB_CHECK_EQ(rsa_large_case(TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256, 0), 0);
#endif
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    LB_CHECK_EQ(rsa_large_case(TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256, 0), 0);
#endif
    return lb_expect_no_leak(base, "large rsa");
}
#endif

/* ---- #196: provider keys with rsa_pss_rsae, ECDSA in the ECDHE helper -------- */

#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_ECDH
static uint32_t s_pss_calls;

static noxtls_return_t provider_sign_pss(noxtls_crypto_provider_ctx_t prov, noxtls_crypto_key_handle_t key,
                                         const uint8_t *msg, uint32_t msg_len, uint8_t *sig,
                                         uint32_t *sig_len, noxtls_crypto_hash_algo_t hash)
{
    (void)prov;
    s_pss_calls++;
    return noxtls_rsa_sign_pss((const rsa_key_t *)key, msg, msg_len, sig, sig_len, (noxtls_hash_algos_t)hash);
}

static int provider_pss_case(uint16_t suite)
{
    static noxtls_crypto_provider_ops_t ops;
    static noxtls_crypto_provider_t provider;
    static const uint16_t algs[] = { 0x0804U };
    uint16_t suites[1];
    lb_pair_t pair;
    lb_cfg_t cfg;

    memset(&ops, 0, sizeof(ops));
    memset(&provider, 0, sizeof(provider));
    ops.rsa_sign_pss = provider_sign_pss;
    provider.ops = &ops;
    suites[0] = suite;
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = LB_AUTH_NONE;
    cfg.sni = "rsa.test";
    cfg.server_suites = suites;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    lb_field_tls12_set_server_cert(pair.server.t12, lb_rsa_server_cert, lb_rsa_server_cert_len);
    noxtls_tls12_set_crypto_provider_server(pair.server.t12, &provider, &g_lb_keys.rsa_server);
    noxtls_tls12_set_client_signature_algorithms(pair.client.t12, algs, 1U);
    s_pss_calls = 0U;
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(s_pss_calls, 1U);
    lb_pair_free(&pair);
    return 0;
}

static int t_provider_pss(void)
{
    size_t base;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    LB_RUN(provider_pss_case(TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
#if NOXTLS_FEATURE_DH
    LB_RUN(provider_pss_case(TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256));
#endif
    return lb_expect_no_leak(base, "provider pss");
}
#endif

#if NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_ECDH
static int t_ecdhe_helper_ecdsa(void)
{
    static tls_ecdhe_context_t server;
    static tls_ecdhe_context_t client;
    uint16_t suites[1] = { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 };
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_suites = suites;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_send_client_hello(pair.client.t12));
    LB_CHECK_OK(noxtls_tls12_recv_client_hello(pair.server.t12));
    LB_CHECK_OK(noxtls_tls12_send_server_hello(pair.server.t12));
    LB_CHECK_OK(noxtls_tls12_send_certificate(pair.server.t12));
    LB_CHECK_OK(noxtls_tls12_recv_server_hello(pair.client.t12));
    LB_CHECK_OK(noxtls_tls12_recv_certificate(pair.client.t12));
    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&server, TLS_NAMED_GROUP_SECP256R1));
    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&client, TLS_NAMED_GROUP_SECP256R1));
    LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&server));
    LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&client));
    LB_CHECK_OK(noxtls_tls12_ecdhe_send_server_key_exchange(pair.server.t12, &server));
    LB_CHECK_OK(noxtls_tls12_ecdhe_recv_server_key_exchange(pair.client.t12, &client));
    LB_CHECK_OK(noxtls_tls_ecdhe_context_free(&server));
    LB_CHECK_OK(noxtls_tls_ecdhe_context_free(&client));
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "ecdhe helper ecdsa");
}
#endif

/* ---- #224: the caller-polled accept sends the alerts the blocking one sends ------------------ */

enum { PA_SHORT_CKE, PA_BAD_CKE_POINT, PA_BAD_CCS, PA_BAD_FINISHED, PA_BAD_CERTIFICATE, PA_WRONG_TYPE_CCS };

/* Damage the queued client record @p mode aims at; 1 when it was found. */
static int pa_tamper(lb_pipe_t *pipe, int mode)
{
    uint32_t off = pipe->rd;
    int after_ccs = 0;

    while((off + 6U) <= pipe->wr) {
        uint8_t *r = &pipe->data[off];
        uint32_t len = ((uint32_t)r[3] << 8U) | (uint32_t)r[4];

        if((mode == PA_SHORT_CKE) && (r[0] == (uint8_t)TLS_RECORD_HANDSHAKE) &&
           (r[5] == (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE)) {
            static const uint8_t short_cke[10] = { 22U, 3U, 3U, 0U, 5U, 16U, 0U, 0U, 1U, 0U };

            memcpy(r, short_cke, sizeof(short_cke));
            pipe->wr = off + (uint32_t)sizeof(short_cke);
            return 1;
        }
        if((mode == PA_BAD_CKE_POINT) && (r[0] == (uint8_t)TLS_RECORD_HANDSHAKE) &&
           (r[5] == (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE)) {
            r[5U + len - 1U] ^= 0x01U; /* last byte of the point: no longer on the curve */
            return 1;
        }
        if((mode == PA_BAD_CCS) && (r[0] == (uint8_t)TLS_RECORD_CHANGE_CIPHER_SPEC)) {
            r[5] = 2U;
            return 1;
        }
        if((mode == PA_WRONG_TYPE_CCS) && (r[0] == (uint8_t)TLS_RECORD_CHANGE_CIPHER_SPEC)) {
            r[0] = (uint8_t)TLS_RECORD_APPLICATION_DATA;
            return 1;
        }
        if((mode == PA_BAD_FINISHED) && (after_ccs != 0) && (r[0] == (uint8_t)TLS_RECORD_HANDSHAKE)) {
            r[5U + len - 1U] ^= 0x01U;
            return 1;
        }
        if((mode == PA_BAD_CERTIFICATE) && (r[0] == (uint8_t)TLS_RECORD_HANDSHAKE) &&
           (r[5] == (uint8_t)TLS_HANDSHAKE_CERTIFICATE)) {
            r[5U + 10U] = 0x00U; /* the certificate's outer SEQUENCE tag */
            return 1;
        }
        if(r[0] == (uint8_t)TLS_RECORD_CHANGE_CIPHER_SPEC) {
            after_ccs = 1;
        }
        off += 5U + len;
    }
    return 0;
}

static int poll_alert_case(int mode, uint8_t expected)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t client_rc = NOXTLS_RETURN_WANT_READ;
    noxtls_return_t server_rc = NOXTLS_RETURN_WANT_READ;
    int tampered = 0;
    uint32_t alerts = 0U;
    uint8_t desc = 0U;
    uint32_t off;
    uint32_t i;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    if(mode == PA_BAD_CERTIFICATE) {
        cfg.client_auth = 2;
        cfg.client_cert = LB_AUTH_ECDSA;
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    for(i = 0U; i < 200U; i++) {
        if((client_rc == NOXTLS_RETURN_WANT_READ) || (client_rc == NOXTLS_RETURN_WANT_WRITE)) {
            client_rc = lb_end_step(&pair.client);
            (void)lb_end_flush(&pair.client);
        }
        if(tampered == 0) {
            tampered = pa_tamper(&pair.link->to_server, mode);
        }
        server_rc = lb_end_step(&pair.server);
        (void)lb_end_flush(&pair.server);
        if((server_rc != NOXTLS_RETURN_WANT_READ) && (server_rc != NOXTLS_RETURN_WANT_WRITE)) {
            break;
        }
    }
    LB_CHECK(tampered != 0);
    LB_CHECK(server_rc != NOXTLS_RETURN_SUCCESS);
    for(off = pair.link->to_client.rd; (off + 5U) <= pair.link->to_client.wr;) {
        const uint8_t *r = &pair.link->to_client.data[off];
        uint32_t len = ((uint32_t)r[3] << 8U) | (uint32_t)r[4];

        if((r[0] == (uint8_t)TLS_RECORD_ALERT) && (len == 2U)) {
            alerts++;
            desc = r[6];
        }
        off += 5U + len;
    }
    lb_pair_free(&pair);
    if((alerts != 1U) || (desc != expected)) {
        lb_log("poll alert case %d: %u alerts, description %u (rc %d)", mode, (unsigned)alerts, (unsigned)desc,
               (int)server_rc);
        return 1;
    }
    return 0;
}

static int t_poll_accept_alerts(void)
{
    size_t base;
    int failures = 0;

    LB_RUN(lb_trust_all_roots());
    base = lb_alloc_live_bytes();
    failures += poll_alert_case(PA_SHORT_CKE, TLS_ALERT_DECODE_ERROR);
    failures += poll_alert_case(PA_BAD_CKE_POINT, TLS_ALERT_ILLEGAL_PARAMETER);
    failures += poll_alert_case(PA_BAD_CCS, TLS_ALERT_UNEXPECTED_MESSAGE);
    failures += poll_alert_case(PA_BAD_FINISHED, TLS_ALERT_BAD_RECORD_MAC);
    failures += poll_alert_case(PA_BAD_CERTIFICATE, TLS_ALERT_BAD_CERTIFICATE);
    LB_CHECK_EQ(failures, 0);
    return lb_expect_no_leak(base, "poll accept alerts");
}

/* ---- #242: certificate failures are reported with the RFC 8446 6.2 alerts ------------------ */

enum { CA_UNTRUSTED, CA_HOSTNAME, CA_REVOKED, CA_EXPIRED, CA_CLIENT_UNTRUSTED, CA_CLIENT_EXPIRED,
       CA_CLIENT_PURPOSE };

/* A time after every test certificate's notAfter. */
#define CA_FAR_FUTURE ((int64_t)4102444800LL)

static int cert_alert_case(lb_proto_t proto, int what, uint8_t expected)
{
    static noxtls_x509_crl_t crl;
    static x509_certificate_chain_t anchors;
    static noxtls_x509_verify_policy_t policy;
    const int by_server = ((what == CA_CLIENT_UNTRUSTED) || (what == CA_CLIENT_EXPIRED) ||
                           (what == CA_CLIENT_PURPOSE)) ? 1 : 0;
    noxtls_tls_alert_info_t alert;
    lb_pair_t pair;
    lb_cfg_t cfg;
    int failed;
    int result;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    if(what == CA_UNTRUSTED) {
        cfg.server_auth = LB_AUTH_ROGUE;
    } else if(what == CA_HOSTNAME) {
        cfg.sni = "wrong.test";
    } else if(what == CA_REVOKED) {
        cfg.sni = "revoked.test";
    } else if(by_server != 0) {
        cfg.client_auth = 2;
        cfg.client_cert = LB_AUTH_ECDSA;
    } else if(what == CA_EXPIRED) {
        cfg.sni = "expired.test";
    } else {
        /* MISRA 15.7: the rogue leaf has the default name */
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    if((what == CA_REVOKED) || (what == CA_EXPIRED)) {
        const uint8_t *leaf = (what == CA_REVOKED) ? lb_ec_revoked_cert : lb_ec_expired_cert;
        const uint32_t leaf_len = (what == CA_REVOKED) ? lb_ec_revoked_cert_len : lb_ec_expired_cert_len;

        if(proto == LB_PROTO_TLS12) {
            lb_field_tls12_set_server_cert(pair.server.t12, leaf, leaf_len);
            noxtls_tls12_set_server_ecdsa_leaf_certificate(pair.server.t12, leaf, leaf_len);
        } else {
            lb_field_tls13_set_server_cert(pair.server.t13, leaf, leaf_len);
        }
    }
    if(what == CA_REVOKED) {
        LB_CHECK_OK(noxtls_x509_crl_init(&crl));
        LB_CHECK_OK(noxtls_x509_crl_parse_der(&crl, lb_ec_int_crl, lb_ec_int_crl_len));
        if(proto == LB_PROTO_TLS12) {
            noxtls_tls12_set_verify_crl(pair.client.t12, &crl);
        } else {
            noxtls_tls13_set_verify_crl(pair.client.t13, &crl);
        }
    }
    if(what == CA_CLIENT_PURPOSE) {
        /* A serverAuth-only certificate, signing with its own key, as the client certificate. */
        if(proto == LB_PROTO_TLS12) {
            LB_CHECK_OK(noxtls_tls12_set_client_cert_ecdsa(pair.client.t12, lb_ec_server_cert,
                                                           lb_ec_server_cert_len, &g_lb_keys.ec_server));
        } else {
            LB_CHECK_OK(noxtls_tls13_set_client_cert_ecdsa(pair.client.t13, lb_ec_server_cert,
                                                           lb_ec_server_cert_len, &g_lb_keys.ec_server));
        }
    }
    if(by_server != 0) {
        const uint8_t *anchor = (what == CA_CLIENT_UNTRUSTED) ? lb_rsa_root_cert : lb_ec_root_cert;
        const uint32_t anchor_len = (what == CA_CLIENT_UNTRUSTED) ? lb_rsa_root_cert_len : lb_ec_root_cert_len;

        LB_CHECK_OK(noxtls_x509_certificate_chain_init(&anchors));
        LB_CHECK_OK(noxtls_x509_certificate_chain_add_der_nocopy(&anchors, anchor, anchor_len));
        memset(&policy, 0, sizeof(policy));
        policy.trust_anchors = &anchors;
        if(what == CA_CLIENT_EXPIRED) {
            policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
            policy.verify_time = CA_FAR_FUTURE;
        }
        if(proto == LB_PROTO_TLS12) {
            noxtls_tls12_set_client_verify_policy(pair.server.t12, &policy);
        } else {
            noxtls_tls13_set_client_verify_policy(pair.server.t13, &policy);
        }
    }
    failed = lb_pair_handshake(&pair);
    memset(&alert, 0, sizeof(alert));
    (void)noxtls_tls_get_last_alert_sent(lb_end_base((by_server != 0) ? &pair.server : &pair.client), &alert);
    result = ((failed != 0) && (alert.valid != 0U) && (alert.description == expected)) ? 0 : 1;
    if(result != 0) {
        lb_log("cert alert proto %d case %d: sent %d (valid %u), client %d server %d", (int)proto, what,
               (int)alert.description, (unsigned)alert.valid, (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    if(what == CA_REVOKED) {
        noxtls_x509_crl_free(&crl);
    }
    if(by_server != 0) {
        (void)noxtls_x509_certificate_chain_free(&anchors);
    }
    return result;
}

static int t_certificate_alerts(void)
{
    static const lb_proto_t protos[] = {
        LB_PROTO_TLS12,
#if NOXTLS_FEATURE_TLS13
        LB_PROTO_TLS13,
#endif
    };
    int failures = 0;
    uint32_t i;

    for(i = 0U; i < (uint32_t)(sizeof(protos) / sizeof(protos[0])); i++) {
        failures += cert_alert_case(protos[i], CA_UNTRUSTED, TLS_ALERT_UNKNOWN_CA);
        failures += cert_alert_case(protos[i], CA_HOSTNAME, TLS_ALERT_BAD_CERTIFICATE);
        failures += cert_alert_case(protos[i], CA_REVOKED, TLS_ALERT_CERTIFICATE_REVOKED);
        failures += cert_alert_case(protos[i], CA_CLIENT_UNTRUSTED, TLS_ALERT_UNKNOWN_CA);
        /* The current clock is the one lb_main() installs where the library has none. */
        failures += cert_alert_case(protos[i], CA_EXPIRED, TLS_ALERT_CERTIFICATE_EXPIRED);
        failures += cert_alert_case(protos[i], CA_CLIENT_EXPIRED, TLS_ALERT_CERTIFICATE_EXPIRED);
        failures += cert_alert_case(protos[i], CA_CLIENT_PURPOSE, TLS_ALERT_BAD_CERTIFICATE);
    }
    LB_CHECK_EQ(failures, 0);
    lb_trust_clear();
    return 0;
}

/* ---- #273: a bad ChangeCipherSpec or Finished is answered with an alert, resumed or not ------ */

/* Receive callback that lets the other endpoint answer, then damages what it sent. */
static struct
{
    lb_pair_t *pair;
    noxtls_return_t peer_rc;
    int mode;
    int tampered;
} s_pump;

static int32_t pump_recv(void *user, uint8_t *data, uint32_t len)
{
    lb_port_t *port = (lb_port_t *)user;
    lb_pipe_t *in = (port->is_client != 0) ? &port->link->to_client : &port->link->to_server;
    lb_end_t *peer = (port->is_client != 0) ? &s_pump.pair->server : &s_pump.pair->client;
    uint32_t i;

    if(in->wr == in->rd) {
        for(i = 0U; (i < 20U) && ((s_pump.peer_rc == NOXTLS_RETURN_WANT_READ) ||
                                  (s_pump.peer_rc == NOXTLS_RETURN_WANT_WRITE)); i++) {
            s_pump.peer_rc = lb_end_step(peer);
            (void)lb_end_flush(peer);
        }
        if(s_pump.tampered == 0) {
            s_pump.tampered = pa_tamper(in, s_pump.mode);
        }
    }
    return lb_io_recv(user, data, len);
}

static uint32_t alert_records(const lb_pipe_t *pipe)
{
    uint32_t off = pipe->rd;
    uint32_t count = 0U;

    while((off + 5U) <= pipe->wr) {
        if(pipe->data[off] == (uint8_t)TLS_RECORD_ALERT) {
            count++;
        }
        off += 5U + (((uint32_t)pipe->data[off + 3U] << 8U) | (uint32_t)pipe->data[off + 4U]);
    }
    return count;
}

/* @p victim_client selects the endpoint that receives the damaged record; @p blocking runs it
 * through connect() / accept() instead of the caller-polled entry points. */
static int finish_alert_case(int resume, int victim_client, int blocking, int mode, uint8_t expected)
{
    noxtls_tls_alert_info_t alert;
    lb_pair_t pair;
    lb_cfg_t cfg;
    lb_end_t *victim;
    lb_end_t *peer;
    noxtls_return_t rc = NOXTLS_RETURN_WANT_READ;
    uint32_t alerts;
    uint32_t i;
    int result;

    noxtls_tls12_session_stores_clear();
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    if(resume != 0) {
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
        lb_pair_free(&pair);
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    victim = (victim_client != 0) ? &pair.client : &pair.server;
    peer = (victim_client != 0) ? &pair.server : &pair.client;
    memset(&s_pump, 0, sizeof(s_pump));
    s_pump.pair = &pair;
    s_pump.peer_rc = NOXTLS_RETURN_WANT_READ;
    s_pump.mode = mode;
    if(blocking != 0) {
        LB_CHECK_OK(noxtls_tls_set_io_callbacks(&victim->t12->base.base, lb_io_send, pump_recv,
                    (victim_client != 0) ? &pair.link->client_port : &pair.link->server_port));
        LB_CHECK_OK(noxtls_tls_set_io_mode(&victim->t12->base.base, TLS_IO_MODE_BLOCKING));
        rc = (victim_client != 0) ? noxtls_tls12_connect(victim->t12) : noxtls_tls12_accept(victim->t12);
    } else {
        for(i = 0U; (i < 200U) && ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)); i++) {
            if((s_pump.peer_rc == NOXTLS_RETURN_WANT_READ) || (s_pump.peer_rc == NOXTLS_RETURN_WANT_WRITE)) {
                s_pump.peer_rc = lb_end_step(peer);
                (void)lb_end_flush(peer);
            }
            if(s_pump.tampered == 0) {
                s_pump.tampered = pa_tamper((victim_client != 0) ? &pair.link->to_client : &pair.link->to_server, mode);
            }
            rc = lb_end_step(victim);
            (void)lb_end_flush(victim);
        }
    }
    alerts = alert_records((victim_client != 0) ? &pair.link->to_server : &pair.link->to_client);
    memset(&alert, 0, sizeof(alert));
    (void)noxtls_tls_get_last_alert_sent(&victim->t12->base.base, &alert);
    result = ((s_pump.tampered != 0) && (rc != NOXTLS_RETURN_SUCCESS) && (alerts == 1U) && (alert.valid != 0U) &&
              (alert.description == expected) &&
              (lb_field_tls12_resumed(pair.server.t12) == resume)) ? 0 : 1;
    if(result != 0) {
        lb_log("resume %d client %d blocking %d mode %d: %u alerts, description %u, rc %d, tampered %d", resume,
               victim_client, blocking, mode, (unsigned)alerts, (unsigned)alert.description, (int)rc,
               s_pump.tampered);
    }
    lb_pair_free(&pair);
    return result;
}

static int t_finish_alerts(void)
{
    static const struct { int mode; uint8_t alert; } k_damage[] = {
        { PA_BAD_CCS, TLS_ALERT_UNEXPECTED_MESSAGE },
        { PA_WRONG_TYPE_CCS, TLS_ALERT_UNEXPECTED_MESSAGE },
        { PA_BAD_FINISHED, TLS_ALERT_BAD_RECORD_MAC },
    };
    int failures = 0;
    int variant;
    uint32_t i;

    LB_RUN(lb_trust_all_roots());
    for(variant = 0; variant < 8; variant++) {
        const int resume = (variant >> 2) & 1;
        const int client = (variant >> 1) & 1;
        const int blocking = variant & 1;

        for(i = 0U; i < (uint32_t)(sizeof(k_damage) / sizeof(k_damage[0])); i++) {
            failures += finish_alert_case(resume, client, blocking, k_damage[i].mode, k_damage[i].alert);
        }
    }
    noxtls_tls12_session_stores_clear();
    LB_CHECK_EQ(failures, 0);
    return 0;
}

static const lb_test_case_t k_cases[] = {
    { "tls12_issue_finish_alerts", t_finish_alerts },
    { "tls12_issue_certificate_alerts", t_certificate_alerts },
    { "tls12_issue_poll_accept_alerts", t_poll_accept_alerts },
    { "tls12_issue_accept_auto_nonblocking", t_accept_auto_nonblocking },
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_ECDH
    { "tls12_issue_provider_rsa_pss", t_provider_pss },
#endif
#if NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_ECDH
    { "tls12_issue_ecdhe_helper_ecdsa", t_ecdhe_helper_ecdsa },
#endif
#if NOXTLS_FEATURE_RSA && (NOXTLS_RSA_MAX_KEY_SIZE >= 8192U)
    { "tls12_issue_rsa_large_keys", t_rsa_large },
#endif
#if NOXTLS_FEATURE_DH && NOXTLS_FEATURE_RSA
    { "tls12_issue_ffdhe_offered_group", t_ffdhe_offered_group },
    { "tls12_issue_ffdhe_max_group", t_ffdhe_max_group },
    { "tls12_issue_ffdhe_alerts", t_ffdhe_alerts },
#endif
#if NOXTLS_FEATURE_DH && NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_ECDH && NOXTLS_FEATURE_ECDSA
    { "tls12_issue_ske_alerts", t_ske_alerts },
    { "tls12_issue_ske_helper_alerts", t_ske_helper_alerts },
    { "tls12_issue_cke_helper_alerts", t_cke_helper_alerts },
    { "tls12_issue_helper_record_limits", t_helper_record_limits },
#endif
#if NOXTLS_FEATURE_DH && NOXTLS_FEATURE_RSA
#endif
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_DH
    { "tls12_issue_legacy_suites_run", t_legacy_suites_run },
#endif
#if NOXTLS_FEATURE_ARIA && NOXTLS_FEATURE_ARIA_CAMELLIA_AEAD && NOXTLS_FEATURE_RSA && \
    NOXTLS_FEATURE_DH && NOXTLS_FEATURE_ECDSA && NOXTLS_FEATURE_ECDH
    { "tls12_issue_aria_gcm", t_aria_gcm },
#endif
#if (NOXTLS_FEATURE_TLS10 || NOXTLS_FEATURE_TLS11) && NOXTLS_FEATURE_RSA
    { "tls12_issue_3des_old_versions", t_3des_old_versions },
#endif
#if NOXTLS_FEATURE_RSA
    { "tls12_issue_accept_nonblocking_no_alert", t_accept_nonblocking_no_alert },
#endif
#if NOXTLS_FEATURE_DTLS && NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_RSA
    { "tls12_issue_dtls_static_rsa", t_dtls12_static_rsa },
#endif
#if NOXTLS_FEATURE_RSA || NOXTLS_FEATURE_ECDSA
    { "tls12_issue_rpk_handshake", t_rpk_handshake },
    { "tls12_issue_client_rpk", t_client_rpk },
    { "tls12_issue_session_trust", t_session_trust },
#endif
#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_TLS12
    { "tls12_issue_downgrade_ems", t_downgrade_ems },
#endif
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "tls12_issues", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

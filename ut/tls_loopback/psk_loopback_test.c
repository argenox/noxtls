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
* File:    psk_loopback_test.c
* Summary: TLS 1.2 / DTLS 1.2 PSK key exchanges and TLS 1.3 PSK lookup over an in-memory link
*****************************************************************************/
/** @file psk_loopback_test.c
 * @brief PSK, DHE_PSK, ECDHE_PSK and RSA_PSK handshakes, identity lookup callbacks,
 * alerts for unknown identities, wrong keys and malformed messages, DTLS loss recovery,
 * TLS 1.3 multi-identity servers and the unified API.
 */
#include "lb_fixture.h"

#include <string.h>

#if NOXTLS_FEATURE_TLS12_PSK
#include "noxtls_tls12_psk_internal.h"
#endif

#define ALERT_NONE 0xFFU

static const uint8_t k_id[] = "sensor-0001";
static const uint8_t k_key[32] = {
    0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U, 0x18U, 0x19U, 0x1AU, 0x1BU, 0x1CU, 0x1DU, 0x1EU, 0x1FU,
    0x20U, 0x21U, 0x22U, 0x23U, 0x24U, 0x25U, 0x26U, 0x27U, 0x28U, 0x29U, 0x2AU, 0x2BU, 0x2CU, 0x2DU, 0x2EU, 0x2FU
};
#define ID_LEN  ((uint16_t)(sizeof(k_id) - 1U))
#define KEY_LEN ((uint16_t)sizeof(k_key))

static uint8_t s_payload[20000U];

/* ---- Server key database --------------------------------------------------- */

typedef struct
{
    const char *identity;
    uint8_t key_byte;   /* Key: 16 octets of this value. */
} psk_entry_t;

static const psk_entry_t k_db[] = {
    { "alice", 0xA1U },
    { "bob", 0xB2U },
    { "carol", 0xC3U }
};

static uint32_t s_server_calls;
static uint32_t s_client_calls;
static uint8_t s_seen_hint[160];
static uint16_t s_seen_hint_len;

static noxtls_return_t db_lookup(void *user, const uint8_t *identity, uint16_t identity_len,
                                 uint8_t *key, uint16_t key_cap, uint16_t *key_len)
{
    size_t i;

    (void)user;
    s_server_calls++;
    for(i = 0U; i < (sizeof(k_db) / sizeof(k_db[0])); i++) {
        if((strlen(k_db[i].identity) == identity_len) && (memcmp(k_db[i].identity, identity, identity_len) == 0) &&
           (key_cap >= 16U)) {
            memset(key, k_db[i].key_byte, 16U);
            *key_len = 16U;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return NOXTLS_RETURN_FAILED;
}

/* A callback that reports success with an unusable key length. */
static noxtls_return_t db_bad_length(void *user, const uint8_t *identity, uint16_t identity_len,
                                     uint8_t *key, uint16_t key_cap, uint16_t *key_len)
{
    (void)user;
    (void)identity;
    (void)identity_len;
    (void)key;
    *key_len = (uint16_t)(key_cap + 1U);
    return NOXTLS_RETURN_SUCCESS;
}

typedef struct
{
    const char *identity;
    uint8_t key_byte;
    int reject;
} client_choice_t;

static noxtls_return_t client_select(void *user, const uint8_t *hint, uint16_t hint_len,
                                     uint8_t *identity, uint16_t identity_cap, uint16_t *identity_len,
                                     uint8_t *key, uint16_t key_cap, uint16_t *key_len)
{
    const client_choice_t *choice = (const client_choice_t *)user;
    size_t n = strlen(choice->identity);

    s_client_calls++;
    s_seen_hint_len = hint_len;
    if((hint != NULL) && (hint_len <= sizeof(s_seen_hint))) {
        memcpy(s_seen_hint, hint, hint_len);
    }
    if((choice->reject != 0) || (n > identity_cap) || (key_cap < 16U)) {
        return NOXTLS_RETURN_FAILED;
    }
    memcpy(identity, choice->identity, n);
    *identity_len = (uint16_t)n;
    memset(key, choice->key_byte, 16U);
    *key_len = 16U;
    return NOXTLS_RETURN_SUCCESS;
}

/* ---- Wire observer / tamperer ----------------------------------------------- */

typedef int32_t (*tamper_fn_t)(void *user, const uint8_t *data, uint32_t len);

static struct
{
    uint8_t client_alert;    /* Description of the last plaintext alert each side sent. */
    uint8_t server_alert;
    uint32_t client_alerts;  /* Plaintext fatal alerts the client sent. */
    uint32_t datagrams;
    uint32_t drop_datagram;  /* 1-based index of the datagram to lose (0: none). */
    int tamper_type;         /* Handshake type to replace (0: none). */
    int tamper_from_client;
    const uint8_t *tamper_body;
    uint32_t tamper_len;
} s_wire;

static int32_t wire_send(void *user, const uint8_t *data, uint32_t len)
{
    const lb_port_t *port = (const lb_port_t *)user;
    const int dgram = port->link->datagram;
    const uint32_t header = (dgram != 0) ? 13U : 5U;

    if((len == (header + 2U)) && (data[0] == TLS_RECORD_ALERT) && (data[header] == TLS_ALERT_LEVEL_FATAL)) {
        if(port->is_client != 0) {
            s_wire.client_alert = data[header + 1U];
            s_wire.client_alerts++;
        } else {
            s_wire.server_alert = data[header + 1U];
        }
    }
    if(dgram != 0) {
        s_wire.datagrams++;
        if(s_wire.datagrams == s_wire.drop_datagram) {
            return (int32_t)len; /* Lost in the network. */
        }
    } else if((s_wire.tamper_type != 0) && (port->is_client == s_wire.tamper_from_client) &&
              (len > (header + 4U)) && (data[0] == TLS_RECORD_HANDSHAKE) &&
              ((int)data[header] == s_wire.tamper_type)) {
        static uint8_t record[4096];
        uint32_t body = s_wire.tamper_len;

        record[0] = data[0];
        record[1] = data[1];
        record[2] = data[2];
        record[3] = (uint8_t)((body + 4U) >> 8U);
        record[4] = (uint8_t)(body + 4U);
        record[5] = data[5];
        record[6] = 0U;
        record[7] = (uint8_t)(body >> 8U);
        record[8] = (uint8_t)body;
        memcpy(&record[9], s_wire.tamper_body, body);
        s_wire.tamper_type = 0;
        if(lb_io_send(user, record, body + 9U) != (int32_t)(body + 9U)) {
            return -1;
        }
        return (int32_t)len;
    } else {
        /* pass through */
    }
    return lb_io_send(user, data, len);
}

static void wire_reset(void)
{
    memset(&s_wire, 0, sizeof(s_wire));
    s_wire.client_alert = ALERT_NONE;
    s_wire.server_alert = ALERT_NONE;
    s_server_calls = 0U;
    s_client_calls = 0U;
    s_seen_hint_len = 0U;
}

static int wire_attach(lb_pair_t *pair)
{
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(lb_end_base(&pair->client), wire_send, lb_io_recv,
                                            &pair->link->client_port));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(lb_end_base(&pair->server), wire_send, lb_io_recv,
                                            &pair->link->server_port));
    return 0;
}

static int exchange(lb_pair_t *pair)
{
    static const uint32_t sizes[] = { 1U, 16U, 700U };
    uint32_t i;

    for(i = 0U; i < (uint32_t)(sizeof(sizes) / sizeof(sizes[0])); i++) {
        lb_fill_pattern(s_payload, sizes[i], i);
        LB_RUN(lb_transfer(pair, 1, s_payload, sizes[i], sizes[i], sizes[i] + 64U));
        lb_fill_pattern(s_payload, sizes[i], i + 7U);
        LB_RUN(lb_transfer(pair, 0, s_payload, sizes[i], sizes[i], sizes[i] + 64U));
    }
    return 0;
}

#if NOXTLS_FEATURE_TLS12_PSK
/* ---- TLS 1.2 / DTLS 1.2 ------------------------------------------------------ */

typedef struct
{
    lb_proto_t proto;
    uint16_t suite;              /* Server allow-list entry (0: library defaults). */
    const char *hint;
    const client_choice_t *client_cb;   /* NULL: static k_id / k_key. */
    int server_db;               /* 1: server uses db_lookup, 0: static k_id / k_key. */
    lb_auth_t server_auth;
    int client_no_ems;
    uint32_t max_chunk;
    uint32_t block_every;
    uint32_t drop_datagram;
} psk12_t;

static void psk12_default(psk12_t *p, lb_proto_t proto, uint16_t suite)
{
    memset(p, 0, sizeof(*p));
    p->proto = proto;
    p->suite = suite;
    p->server_auth = LB_AUTH_NONE;
}

static int psk12_setup(const psk12_t *p, lb_pair_t *pair, lb_cfg_t *cfg, uint16_t *list)
{
    lb_cfg_default(cfg, p->proto);
    cfg->server_auth = p->server_auth;
    cfg->sni = (p->server_auth == LB_AUTH_RSA) ? "rsa.test" : "server.test";
    cfg->tls12_client_no_ems = p->client_no_ems;
    cfg->max_chunk = p->max_chunk;
    cfg->block_every = p->block_every;
    if(p->suite != 0U) {
        list[0] = p->suite;
        cfg->server_suites = list;
        cfg->server_suite_count = 1U;
    }
    LB_RUN(lb_pair_init(pair, cfg));
    if(p->client_cb != NULL) {
        LB_CHECK_OK(noxtls_tls12_set_psk_client_callback(pair->client.t12, client_select, (void *)p->client_cb));
    } else {
        LB_CHECK_OK(noxtls_tls12_set_psk(pair->client.t12, k_id, ID_LEN, k_key, KEY_LEN));
    }
    if(p->server_db != 0) {
        LB_CHECK_OK(noxtls_tls12_set_psk_server_callback(pair->server.t12, db_lookup, NULL));
    } else {
        LB_CHECK_OK(noxtls_tls12_set_psk(pair->server.t12, k_id, ID_LEN, k_key, KEY_LEN));
    }
    if(p->hint != NULL) {
        LB_CHECK_OK(noxtls_tls12_set_psk_identity_hint(pair->server.t12, (const uint8_t *)p->hint,
                                                       (uint16_t)strlen(p->hint)));
    }
    return wire_attach(pair);
}

/* Successful handshake, identity reporting, data both ways and no leak. */
static int psk12_ok(const psk12_t *p, uint16_t expect_suite)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint16_t list[1];
    const uint8_t *id = NULL;
    uint16_t id_len = 0U;
    const uint8_t *expect_id = k_id;
    uint16_t expect_len = ID_LEN;
    size_t base = lb_alloc_live_bytes();

    wire_reset();
    s_wire.drop_datagram = p->drop_datagram;
    LB_RUN(psk12_setup(p, &pair, &cfg, list));
    s_wire.drop_datagram = p->drop_datagram;
    if(lb_pair_handshake(&pair) != 0) {
        lb_log("suite 0x%04X drop %u: client rc=%d server rc=%d", (unsigned)expect_suite,
               (unsigned)p->drop_datagram, (int)pair.client.last_rc, (int)pair.server.last_rc);
        lb_pair_free(&pair);
        return 1;
    }
    LB_CHECK_EQ(lb_end_cipher_suite(&pair.client), expect_suite);
    LB_CHECK_EQ(lb_end_cipher_suite(&pair.server), expect_suite);
    if(p->client_cb != NULL) {
        expect_id = (const uint8_t *)p->client_cb->identity;
        expect_len = (uint16_t)strlen(p->client_cb->identity);
        LB_CHECK_EQ(s_client_calls, 1U);
        LB_CHECK_EQ(s_seen_hint_len, (p->hint != NULL) ? strlen(p->hint) : 0U);
        LB_CHECK((p->hint == NULL) || (memcmp(s_seen_hint, p->hint, s_seen_hint_len) == 0));
    }
    LB_CHECK_OK(noxtls_tls12_get_psk_identity(pair.server.t12, &id, &id_len));
    LB_CHECK_EQ(id_len, expect_len);
    LB_CHECK(memcmp(id, expect_id, id_len) == 0);
    LB_CHECK_OK(noxtls_tls12_get_psk_identity(pair.client.t12, &id, &id_len));
    LB_CHECK_EQ(id_len, expect_len);
    LB_RUN(exchange(&pair));
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "psk handshake");
}

/* 1: psk12_fail() drives the client through the blocking noxtls_tls12_connect(). */
static int s_psk_blocking = 0;
static lb_pair_t *s_psk_pair = NULL;

static int32_t psk12_blocking_recv(void *user, uint8_t *data, uint32_t len)
{
    uint32_t i;
    int32_t n = lb_io_recv(user, data, len);

    for(i = 0U; (i < 16U) && (n <= 0); i++) {
        (void)lb_end_step(&s_psk_pair->server);
        (void)lb_end_flush(&s_psk_pair->server);
        n = lb_io_recv(user, data, len);
    }
    return (n > 0) ? n : 0;
}

/* Failing handshake with the expected fatal alert from one side. */
static int psk12_fail(const psk12_t *p, int tamper_type, int tamper_from_client, const uint8_t *body,
                      uint32_t body_len, int alert_from_server, uint8_t alert)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint16_t list[1];
    size_t base = lb_alloc_live_bytes();

    wire_reset();
    LB_RUN(psk12_setup(p, &pair, &cfg, list));
    s_wire.tamper_type = tamper_type;
    s_wire.tamper_from_client = tamper_from_client;
    s_wire.tamper_body = body;
    s_wire.tamper_len = body_len;
    if(s_psk_blocking != 0) {
        s_psk_pair = &pair;
        LB_CHECK_OK(noxtls_tls_set_io_callbacks(lb_end_base(&pair.client), wire_send, psk12_blocking_recv,
                                                &pair.link->client_port));
        LB_CHECK_OK(noxtls_tls_set_io_mode(lb_end_base(&pair.client), TLS_IO_MODE_BLOCKING));
        LB_CHECK(noxtls_tls12_connect(pair.client.t12) != NOXTLS_RETURN_SUCCESS);
    } else {
        LB_CHECK(lb_pair_handshake(&pair) != 0);
        LB_CHECK(!((pair.client.done != 0) && (pair.server.done != 0)));
    }
    if(alert_from_server == 0) {
        LB_CHECK_EQ(s_wire.client_alerts, 1U);
    }
    LB_CHECK_EQ((alert_from_server != 0) ? s_wire.server_alert : s_wire.client_alert, alert);
    LB_CHECK_EQ(noxtls_tls12_get_psk_identity(pair.server.t12, &(const uint8_t *){ NULL }, &(uint16_t){ 0U }),
                NOXTLS_RETURN_BAD_STATE);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "psk failure");
}

/* Every suite of one key exchange that this build has. */
static int psk12_kx(lb_proto_t proto, uint8_t kx)
{
    uint32_t i;
    uint32_t run = 0U;

    for(i = 0U; tls12_psk_suite_id(i) != 0U; i++) {
        uint16_t suite = tls12_psk_suite_id(i);
        psk12_t p;
        if(tls12_psk_kx(suite) != kx) {
            continue;
        }
        psk12_default(&p, proto, suite);
        if(kx == TLS12_PSK_KX_RSA) {
            p.server_auth = LB_AUTH_RSA;
        }
        LB_RUN(psk12_ok(&p, suite));
        run++;
    }
    return (run != 0U) ? 0 : LB_SKIP;
}

static int t12_psk(void) { return psk12_kx(LB_PROTO_TLS12, TLS12_PSK_KX_PSK); }
static int t12_dhe_psk(void) { return psk12_kx(LB_PROTO_TLS12, TLS12_PSK_KX_DHE); }
static int t12_ecdhe_psk(void) { return psk12_kx(LB_PROTO_TLS12, TLS12_PSK_KX_ECDHE); }

#define SUITE_DHE_GCM     0x00AAU

#if NOXTLS_FEATURE_DH
/* Rewrite the first supported_groups entry of the ClientHello on the wire, as an on-path
 * attacker can: DHE_PSK parameters carry no signature. */
static int psk12_rewrite_group(lb_pair_t *pair, uint16_t group)
{
    static uint8_t hello[4096];
    uint32_t len;
    uint32_t off;
    uint32_t found = 0U;

    (void)lb_end_step(&pair->client);
    (void)lb_end_flush(&pair->client);
    len = (uint32_t)lb_io_recv(&pair->link->server_port, hello, sizeof(hello));
    off = 5U + 4U + 2U + 32U;
    off += 1U + hello[off];
    off += 2U + (((uint32_t)hello[off] << 8U) | hello[off + 1U]);
    off += 1U + hello[off];
    off += 2U;
    while((off + 8U) <= len) {
        uint32_t type = ((uint32_t)hello[off] << 8U) | hello[off + 1U];
        uint32_t ext_len = ((uint32_t)hello[off + 2U] << 8U) | hello[off + 3U];
        if(type == TLS_EXTENSION_SUPPORTED_GROUPS) {
            hello[off + 6U] = (uint8_t)(group >> 8U);
            hello[off + 7U] = (uint8_t)group;
            found = 1U;
        }
        off += 4U + ext_len;
    }
    LB_CHECK_EQ(found, 1U);
    LB_CHECK_EQ(lb_io_send(&pair->link->client_port, hello, len), (int32_t)len);
    return 0;
}

/* One DHE_PSK handshake. @p offer and @p wire_group are 0 when unused. A @p max_bits of 0 keeps
 * the default. A non-zero @p alert means the client must reject the server's group with exactly
 * that one alert; a handshake with a rewritten ClientHello that is accepted still fails later
 * on the transcript. */
static int psk12_group_case(uint16_t offer, uint16_t wire_group, uint16_t max_bits, uint8_t alert)
{
    static uint16_t groups[1];
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint16_t list[1];
    psk12_t p;
    int failed;

    psk12_default(&p, LB_PROTO_TLS12, SUITE_DHE_GCM);
    wire_reset();
    LB_RUN(psk12_setup(&p, &pair, &cfg, list));
    if(offer != 0U) {
        groups[0] = offer;
        noxtls_tls12_set_client_groups(pair.client.t12, groups, 1U);
    }
    LB_CHECK_OK(noxtls_tls12_set_client_max_dhe_bits(pair.client.t12, max_bits));
    if(wire_group != 0U) {
        LB_RUN(psk12_rewrite_group(&pair, wire_group));
    }
    failed = lb_pair_handshake(&pair);
    if(alert != 0U) {
        failed = ((failed != 0) && (pair.client.last_rc == NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS) &&
                  (s_wire.client_alerts == 1U) && (s_wire.client_alert == alert)) ? 0 : 1;
    }
    if(failed != 0) {
        lb_log("offer %u wire %u limit %u: client %d server %d alert %u x%u", (unsigned)offer,
               (unsigned)wire_group, (unsigned)max_bits, (int)pair.client.last_rc, (int)pair.server.last_rc,
               (unsigned)s_wire.client_alert, (unsigned)s_wire.client_alerts);
    }
    lb_pair_free(&pair);
    return failed;
}

/* #293 */
static int t12_dhe_psk_group_limit(void)
{
    size_t base = lb_alloc_live_bytes();

    LB_CHECK_EQ(psk12_group_case(TLS_NAMED_GROUP_FFDHE2048, 0U, 0U, 0), 0);
    LB_CHECK_EQ(psk12_group_case(TLS_NAMED_GROUP_FFDHE3072, 0U, 0U, 0), 0);
    /* The server is made to choose ffdhe8192. */
    LB_CHECK_EQ(psk12_group_case(0U, TLS_NAMED_GROUP_FFDHE8192, 0U,
                                 TLS_ALERT_INSUFFICIENT_SECURITY), 0);
    LB_CHECK_EQ(psk12_group_case(TLS_NAMED_GROUP_FFDHE8192, 0U, 0U, TLS_ALERT_INSUFFICIENT_SECURITY), 0);
    LB_CHECK_EQ(psk12_group_case(TLS_NAMED_GROUP_FFDHE4096, 0U, 0U, TLS_ALERT_INSUFFICIENT_SECURITY), 0);
    LB_CHECK_EQ(psk12_group_case(TLS_NAMED_GROUP_FFDHE4096, 0U, 4096U, 0), 0);
    /* Larger than anything the client offered, although within the limit. */
    LB_CHECK_EQ(psk12_group_case(TLS_NAMED_GROUP_FFDHE2048, TLS_NAMED_GROUP_FFDHE3072, 0U,
                                 TLS_ALERT_ILLEGAL_PARAMETER), 0);
    return lb_expect_no_leak(base, "dhe_psk group limit");
}
#endif
static int t12_rsa_psk(void)
{
    int rc;
    LB_RUN(lb_trust_all_roots());
    rc = psk12_kx(LB_PROTO_TLS12, TLS12_PSK_KX_RSA);
    lb_trust_clear();
    return rc;
}

/* The numeric suite identifiers the API promises (IANA assignments). */
static int t12_suite_table(void)
{
    static const uint16_t expected[] = {
#if NOXTLS_FEATURE_AES_CCM && NOXTLS_FEATURE_ECDH
        0xC0A8U, 0xC0A9U, 0xC0A4U, 0xD003U, 0xD005U,
#endif
#if NOXTLS_FEATURE_AES_GCM
        0x00A8U,
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
        0xCCABU,
#endif
        0U
    };
    size_t i;

    for(i = 0U; expected[i] != 0U; i++) {
        LB_CHECK(tls12_psk_suite_find(expected[i]) != NULL);
    }
#if !NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    LB_CHECK(tls12_psk_suite_find(0x00AEU) == NULL);
    LB_CHECK(tls12_psk_suite_find(0xC037U) == NULL);
#endif
#if !NOXTLS_FEATURE_TLS12_RSA_PSK
    LB_CHECK(tls12_psk_suite_find(0x00ACU) == NULL);
#endif
    return 0;
}

#define SUITE_PSK_GCM     0x00A8U
#define SUITE_PSK_CCM8    0xC0A8U
#define SUITE_ECDHE_GCM   0xD001U

static int t12_default_negotiation(void)
{
    psk12_t p;

    /* A server with a certificate and a PSK prefers the first PSK suite the client offers. */
    psk12_default(&p, LB_PROTO_TLS12, 0U);
    p.server_auth = LB_AUTH_ECDSA;
    LB_RUN(psk12_ok(&p, SUITE_ECDHE_GCM));
    psk12_default(&p, LB_PROTO_TLS12, 0U);
    LB_RUN(psk12_ok(&p, SUITE_ECDHE_GCM));
    p.client_no_ems = 1;
    LB_RUN(psk12_ok(&p, SUITE_ECDHE_GCM));
    return 0;
}

static int t12_callbacks_and_hint(void)
{
    static const uint16_t suites[] = { SUITE_PSK_CCM8, SUITE_PSK_GCM, SUITE_DHE_GCM, SUITE_ECDHE_GCM };
    static const client_choice_t bob = { "bob", 0xB2U, 0 };
    static const client_choice_t carol = { "carol", 0xC3U, 0 };
    size_t i;

    for(i = 0U; i < (sizeof(suites) / sizeof(suites[0])); i++) {
        psk12_t p;
        psk12_default(&p, LB_PROTO_TLS12, suites[i]);
        p.client_cb = &bob;
        p.server_db = 1;
        LB_RUN(psk12_ok(&p, suites[i]));      /* No hint: PSK omits ServerKeyExchange. */
        LB_CHECK_EQ(s_server_calls, 1U);
        p.client_cb = &carol;
        p.hint = "fleet-7";
        LB_RUN(psk12_ok(&p, suites[i]));
    }
    return 0;
}

static int t12_wrong_key(void)
{
    static const uint16_t suites[] = { SUITE_PSK_CCM8, SUITE_DHE_GCM, SUITE_ECDHE_GCM };
    static const client_choice_t wrong = { "bob", 0x55U, 0 };
    size_t i;

    for(i = 0U; i < (sizeof(suites) / sizeof(suites[0])); i++) {
        psk12_t p;
        psk12_default(&p, LB_PROTO_TLS12, suites[i]);
        p.client_cb = &wrong;
        p.server_db = 1;
        LB_RUN(psk12_fail(&p, 0, 0, NULL, 0U, 1, TLS_ALERT_BAD_RECORD_MAC));
    }
    return 0;
}

static int t12_unknown_identity(void)
{
    static const uint16_t suites[] = { SUITE_PSK_CCM8, SUITE_DHE_GCM, SUITE_ECDHE_GCM };
    static const client_choice_t mallory = { "mallory", 0xA1U, 0 };
    size_t i;

    for(i = 0U; i < (sizeof(suites) / sizeof(suites[0])); i++) {
        psk12_t p;
        psk12_default(&p, LB_PROTO_TLS12, suites[i]);
        p.client_cb = &mallory;
        p.server_db = 1;   /* Callback rejection. */
        LB_RUN(psk12_fail(&p, 0, 0, NULL, 0U, 1, TLS_ALERT_UNKNOWN_PSK_IDENTITY));
        LB_CHECK_EQ(s_server_calls, 1U);
        p.server_db = 0;   /* Static identity does not match. */
        LB_RUN(psk12_fail(&p, 0, 0, NULL, 0U, 1, TLS_ALERT_UNKNOWN_PSK_IDENTITY));
    }
    return 0;
}

static int t12_callback_errors(void)
{
    static const client_choice_t refuse = { "bob", 0xB2U, 1 };
    static const client_choice_t bob = { "bob", 0xB2U, 0 };
    psk12_t p;
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint16_t list[1];
    size_t base = lb_alloc_live_bytes();

    psk12_default(&p, LB_PROTO_TLS12, SUITE_PSK_CCM8);
    p.client_cb = &refuse;
    p.server_db = 1;
    LB_RUN(psk12_fail(&p, 0, 0, NULL, 0U, 0, TLS_ALERT_HANDSHAKE_FAILURE));

    p.client_cb = &bob;
    wire_reset();
    LB_RUN(psk12_setup(&p, &pair, &cfg, list));
    LB_CHECK_OK(noxtls_tls12_set_psk_server_callback(pair.server.t12, db_bad_length, NULL));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK_EQ(s_wire.server_alert, TLS_ALERT_UNKNOWN_PSK_IDENTITY);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "callback errors");
}

static int t12_malformed_client_key_exchange(void)
{
    static uint8_t big[2U + NOXTLS_TLS_PSK_MAX_IDENTITY_LEN + 1U];
    static const uint8_t truncated[] = { 0x00U, 0x10U, 'a', 'b' };
    static const uint8_t trailing[] = { 0x00U, 0x01U, 'a', 0x00U };
    static const uint8_t no_share[] = { 0x00U, 0x03U, 'b', 'o', 'b' };
    static const uint8_t bad_point[] = { 0x00U, 0x03U, 'b', 'o', 'b', 0x04U, 0x04U, 0x01U, 0x02U, 0x03U };
    static const uint8_t bad_yc[] = { 0x00U, 0x03U, 'b', 'o', 'b', 0x00U, 0x01U, 0x01U };
    psk12_t p;
    const uint32_t n = NOXTLS_TLS_PSK_MAX_IDENTITY_LEN + 1U;

    big[0] = (uint8_t)(n >> 8U);
    big[1] = (uint8_t)n;
    memset(&big[2], 'x', n);
    psk12_default(&p, LB_PROTO_TLS12, SUITE_PSK_CCM8);
    p.server_db = 1;
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, 1, big, sizeof(big), 1,
                      TLS_ALERT_ILLEGAL_PARAMETER));
    LB_CHECK_EQ(s_server_calls, 0U);
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, 1, truncated, sizeof(truncated), 1,
                      TLS_ALERT_DECODE_ERROR));
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, 1, trailing, sizeof(trailing), 1,
                      TLS_ALERT_DECODE_ERROR));
    p.suite = SUITE_ECDHE_GCM;
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, 1, no_share, sizeof(no_share), 1,
                      TLS_ALERT_DECODE_ERROR));
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, 1, bad_point, sizeof(bad_point), 1,
                      TLS_ALERT_ILLEGAL_PARAMETER));
    p.suite = SUITE_DHE_GCM;
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, 1, no_share, sizeof(no_share), 1,
                      TLS_ALERT_DECODE_ERROR));
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, 1, bad_yc, sizeof(bad_yc), 1,
                      TLS_ALERT_ILLEGAL_PARAMETER));
    return 0;
}

static int psk12_bad_server_key_exchanges(void)
{
    static uint8_t big[2U + NOXTLS_TLS_PSK_MAX_IDENTITY_LEN + 1U];
    static const uint8_t truncated[] = { 0x00U, 0x10U, 'a' };
    static const uint8_t trailing[] = { 0x00U, 0x00U, 0x00U };
    static const uint8_t bad_curve[] = { 0x00U, 0x00U, 0x03U, 0x00U, 0x01U, 0x01U, 0x04U };
    /* dh_p = 23, dh_g = 5, dh_Ys = 8: a group that is not one of the RFC 7919 primes. */
    static const uint8_t weak_dh[] = { 0x00U, 0x00U, 0x00U, 0x01U, 23U, 0x00U, 0x01U, 5U, 0x00U, 0x01U, 8U };
    psk12_t p;
    const uint32_t n = NOXTLS_TLS_PSK_MAX_IDENTITY_LEN + 1U;

    big[0] = (uint8_t)(n >> 8U);
    big[1] = (uint8_t)n;
    memset(&big[2], 'x', n);
    psk12_default(&p, LB_PROTO_TLS12, SUITE_PSK_CCM8);
    p.hint = "hint";
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_SERVER_KEY_EXCHANGE, 0, big, sizeof(big), 0,
                      TLS_ALERT_ILLEGAL_PARAMETER));
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_SERVER_KEY_EXCHANGE, 0, truncated, sizeof(truncated), 0,
                      TLS_ALERT_DECODE_ERROR));
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_SERVER_KEY_EXCHANGE, 0, trailing, sizeof(trailing), 0,
                      TLS_ALERT_DECODE_ERROR));
    p.suite = SUITE_ECDHE_GCM;
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_SERVER_KEY_EXCHANGE, 0, bad_curve, sizeof(bad_curve), 0,
                      TLS_ALERT_ILLEGAL_PARAMETER));
    p.suite = SUITE_DHE_GCM;
    LB_RUN(psk12_fail(&p, TLS_HANDSHAKE_SERVER_KEY_EXCHANGE, 0, weak_dh, sizeof(weak_dh), 0,
                      TLS_ALERT_ILLEGAL_PARAMETER));
    return 0;
}

/* #300: in the caller-polled and in the blocking handshake. */
static int t12_malformed_server_key_exchange(void)
{
    int failed = 0;

    for(s_psk_blocking = 0; (s_psk_blocking <= 1) && (failed == 0); s_psk_blocking++) {
        failed = psk12_bad_server_key_exchanges();
    }
    s_psk_blocking = 0;
    return failed;
}

/* PSK suites carry no client certificate: a server that wants one, or has no PSK, refuses. */
static int t12_server_policy(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base = lb_alloc_live_bytes();
    int require;

    for(require = 0; require < 2; require++) {
        wire_reset();
        lb_cfg_default(&cfg, LB_PROTO_TLS12);
        cfg.client_auth = (require == 0) ? 2 : 0;
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_OK(noxtls_tls12_set_psk(pair.client.t12, k_id, ID_LEN, k_key, KEY_LEN));
        if(require == 0) {
            LB_CHECK_OK(noxtls_tls12_set_psk(pair.server.t12, k_id, ID_LEN, k_key, KEY_LEN));
        }
        LB_RUN(wire_attach(&pair));
        LB_CHECK(lb_pair_handshake(&pair) != 0);
        LB_CHECK_EQ(s_wire.server_alert, TLS_ALERT_HANDSHAKE_FAILURE);
        lb_pair_free(&pair);
    }
    return lb_expect_no_leak(base, "server policy");
}

/* With the opt-in, a server with client authentication accepts a PSK and asks for no certificate. */
static int t12_client_auth_opt_in(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base = lb_alloc_live_bytes();
    int require;

    for(require = 1; require <= 2; require++) {
        wire_reset();
        lb_cfg_default(&cfg, LB_PROTO_TLS12);
        cfg.client_auth = require;
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_OK(noxtls_tls12_set_psk(pair.client.t12, k_id, ID_LEN, k_key, KEY_LEN));
        LB_CHECK_OK(noxtls_tls12_set_psk(pair.server.t12, k_id, ID_LEN, k_key, KEY_LEN));
        noxtls_tls12_set_psk_satisfies_client_auth(pair.server.t12, 1);
        LB_RUN(wire_attach(&pair));
        LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
        LB_CHECK(pair.server.t12->client_cert == NULL);
        lb_pair_free(&pair);
    }
    return lb_expect_no_leak(base, "psk client auth opt-in");
}

/* Sessions are never resumed: the key is looked up on every connection. */
static int t12_no_resumption(void)
{
    static const client_choice_t alice = { "alice", 0xA1U, 0 };
    psk12_t p;
    int i;

    psk12_default(&p, LB_PROTO_TLS12, SUITE_ECDHE_GCM);
    p.client_cb = &alice;
    p.server_db = 1;
    for(i = 0; i < 3; i++) {
        LB_RUN(psk12_ok(&p, SUITE_ECDHE_GCM));
        LB_CHECK_EQ(s_server_calls, 1U);
    }
    LB_CHECK_EQ(noxtls_tls12_client_session_has_ticket(), 0);
    return 0;
}

static int t12_fragmented(void)
{
    psk12_t p;

    psk12_default(&p, LB_PROTO_TLS12, SUITE_ECDHE_GCM);
    p.hint = "h";
    p.max_chunk = 7U;
    p.block_every = 3U;
    LB_RUN(psk12_ok(&p, SUITE_ECDHE_GCM));
    return 0;
}

static int t12_api_arguments(void)
{
    static const uint8_t big[NOXTLS_TLS_PSK_MAX_IDENTITY_LEN + 1U];
    tls12_context_t ctx;
    const uint8_t *id = NULL;
    uint16_t len = 0U;
    size_t base = lb_alloc_live_bytes();

    LB_CHECK_OK(noxtls_tls12_context_init(&ctx, TLS_ROLE_CLIENT));
    LB_CHECK_EQ(noxtls_tls12_set_psk(NULL, k_id, ID_LEN, k_key, KEY_LEN), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls12_set_psk(&ctx, NULL, ID_LEN, k_key, KEY_LEN), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls12_set_psk(&ctx, k_id, ID_LEN, NULL, KEY_LEN), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls12_set_psk(&ctx, k_id, 0U, k_key, KEY_LEN), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls12_set_psk(&ctx, k_id, ID_LEN, k_key, 0U), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls12_set_psk(&ctx, big, (uint16_t)sizeof(big), k_key, KEY_LEN),
                NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls12_set_psk(&ctx, k_id, ID_LEN, big, NOXTLS_TLS_PSK_MAX_KEY_LEN + 1U),
                NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls12_set_psk_identity_hint(&ctx, big, (uint16_t)sizeof(big)), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls12_set_psk_identity_hint(&ctx, NULL, 1U), NOXTLS_RETURN_NULL);
    LB_CHECK_OK(noxtls_tls12_set_psk_identity_hint(&ctx, NULL, 0U));
    LB_CHECK_EQ(noxtls_tls12_set_psk_client_callback(NULL, client_select, NULL), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls12_set_psk_server_callback(NULL, db_lookup, NULL), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls12_get_psk_identity(&ctx, &id, &len), NOXTLS_RETURN_BAD_STATE);
    LB_CHECK_EQ(noxtls_tls12_get_psk_identity(&ctx, NULL, &len), NOXTLS_RETURN_NULL);
    LB_CHECK_OK(noxtls_tls12_context_free(&ctx));
    return lb_expect_no_leak(base, "api");
}

static int t12_alloc_failure_sweep(void)
{
    static const uint16_t suite = SUITE_DHE_GCM;
    size_t n;
    size_t base = lb_alloc_live_bytes();

    g_lb_quiet = 1;
    for(n = 0U; n < 3000U; n++) {
        lb_pair_t pair;
        lb_cfg_t cfg;
        int hs = 1;

        lb_cfg_default(&cfg, LB_PROTO_TLS12);
        cfg.server_auth = LB_AUTH_NONE;
        cfg.server_suites = &suite;
        cfg.server_suite_count = 1U;
        lb_alloc_reset_counters();
        lb_alloc_fail_after(n);
        if((lb_pair_init(&pair, &cfg) == 0) &&
           (noxtls_tls12_set_psk(pair.client.t12, k_id, ID_LEN, k_key, KEY_LEN) == NOXTLS_RETURN_SUCCESS) &&
           (noxtls_tls12_set_psk(pair.server.t12, k_id, ID_LEN, k_key, KEY_LEN) == NOXTLS_RETURN_SUCCESS)) {
            hs = lb_pair_handshake(&pair);
        }
        lb_alloc_fail_after(SIZE_MAX);
        if((hs == 0) && (lb_alloc_failed_calls() == 0U)) {
            g_lb_quiet = 0;
            LB_RUN(exchange(&pair));
            lb_pair_free(&pair);
            lb_log("swept %lu allocation points", (unsigned long)n);
            return lb_expect_no_leak(base, "alloc sweep");
        }
        lb_pair_free(&pair);
        if(lb_alloc_live_bytes() != base) {
            g_lb_quiet = 0;
            lb_log("leak after failing allocation #%lu", (unsigned long)n);
            return lb_expect_no_leak(base, "alloc failure");
        }
    }
    g_lb_quiet = 0;
    return 1;
}

#if NOXTLS_FEATURE_DTLS
static int dtls12_kx(uint16_t suite, const char *hint)
{
    psk12_t p;

    psk12_default(&p, LB_PROTO_DTLS12, suite);
    p.hint = hint;
    return psk12_ok(&p, suite);
}

static int tdtls_psk_ccm8(void) { LB_RUN(dtls12_kx(SUITE_PSK_CCM8, NULL)); return dtls12_kx(SUITE_PSK_CCM8, "coap"); }
static int tdtls_dhe_psk(void) { return dtls12_kx(SUITE_DHE_GCM, "coap"); }
static int tdtls_ecdhe_psk(void) { return dtls12_kx(SUITE_ECDHE_GCM, NULL); }
static int tdtls_all(void)
{
    LB_RUN(psk12_kx(LB_PROTO_DTLS12, TLS12_PSK_KX_PSK));
    LB_RUN(psk12_kx(LB_PROTO_DTLS12, TLS12_PSK_KX_ECDHE));
#if NOXTLS_FEATURE_TLS12_RSA_PSK
    /* The RSA premaster carries the DTLS ClientHello version. */
    LB_RUN(lb_trust_all_roots());
    LB_RUN(psk12_kx(LB_PROTO_DTLS12, TLS12_PSK_KX_RSA));
    lb_trust_clear();
#endif
    return 0;
}

/*
 * Lose one datagram of the flights that follow the cookie exchange (ServerHello through the
 * client Finished): the flight is retransmitted. Earlier losses make the stateless server's
 * accept() return to its caller, and losses of the last server flight are repaired by the
 * server's recv(), both of which need an application loop the harness does not have.
 */
static int tdtls_loss(void)
{
    uint32_t drop;

    for(drop = 4U; drop <= 9U; drop++) {
        psk12_t p;
        psk12_default(&p, LB_PROTO_DTLS12, SUITE_PSK_CCM8);
        p.hint = "coap";
        p.drop_datagram = drop;
        LB_RUN(psk12_ok(&p, SUITE_PSK_CCM8));
    }
    return 0;
}

static int tdtls_failures(void)
{
    static const client_choice_t mallory = { "mallory", 0xA1U, 0 };
    psk12_t p;
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint16_t list[1];
    size_t base = lb_alloc_live_bytes();

    psk12_default(&p, LB_PROTO_DTLS12, SUITE_PSK_CCM8);
    p.client_cb = &mallory;
    p.server_db = 1;
    wire_reset();
    LB_RUN(psk12_setup(&p, &pair, &cfg, list));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK_EQ(s_wire.server_alert, TLS_ALERT_UNKNOWN_PSK_IDENTITY);
    lb_pair_free(&pair);

    /* Wrong key: DTLS discards the unauthentic Finished, so the handshake times out. */
    p.client_cb = NULL;
    p.server_db = 0;
    wire_reset();
    LB_RUN(psk12_setup(&p, &pair, &cfg, list));
    LB_CHECK_OK(noxtls_tls12_set_psk(pair.server.t12, k_id, ID_LEN, k_key, 16U));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK(pair.client.done == 0);
    LB_CHECK(pair.server.done == 0);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "dtls failures");
}
#endif /* NOXTLS_FEATURE_DTLS */
#endif /* NOXTLS_FEATURE_TLS12_PSK */

#if NOXTLS_FEATURE_TLS13_PSK_CALLBACK
/* ---- TLS 1.3 / DTLS 1.3 server PSK lookup ------------------------------------ */

static int psk13_run(lb_proto_t proto, const char *identity, uint8_t key_byte, int expect_ok, uint8_t mode)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint8_t key[16];
    const uint8_t *id = NULL;
    uint16_t id_len = 0U;
    size_t base = lb_alloc_live_bytes();

    wire_reset();
    memset(key, key_byte, sizeof(key));
    lb_cfg_default(&cfg, proto);
    cfg.server_auth = LB_AUTH_NONE;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(tls13_set_external_psk(pair.client.t13, (const uint8_t *)identity, (uint16_t)strlen(identity),
                                       key, (uint16_t)sizeof(key), mode));
    LB_CHECK_OK(noxtls_tls13_set_psk_server_callback(pair.server.t13, db_lookup, NULL, mode));
    LB_RUN(wire_attach(&pair));
    if(expect_ok != 0) {
        LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
        LB_CHECK_EQ(lb_field_tls13_psk_in_use(pair.server.t13), 1);
        LB_CHECK_OK(noxtls_tls13_selected_psk_identity(pair.server.t13, &id, &id_len));
        LB_CHECK_EQ(id_len, strlen(identity));
        LB_CHECK(memcmp(id, identity, id_len) == 0);
        LB_RUN(exchange(&pair));
    } else {
        LB_CHECK(lb_pair_handshake(&pair) != 0);
        LB_CHECK(pair.server.done == 0);
    }
    LB_CHECK(s_server_calls >= 1U);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "tls13 psk callback");
}

static int t13_multi_identity(void)
{
    size_t i;

    for(i = 0U; i < (sizeof(k_db) / sizeof(k_db[0])); i++) {
        LB_RUN(psk13_run(LB_PROTO_TLS13, k_db[i].identity, k_db[i].key_byte, 1, TLS13_PSK_KE_MODE_PSK_DHE_KE));
    }
    LB_RUN(psk13_run(LB_PROTO_TLS13, "bob", 0xB2U, 1, TLS13_PSK_KE_MODE_PSK_KE));
    return 0;
}

static int t13_rejection(void)
{
    LB_RUN(psk13_run(LB_PROTO_TLS13, "mallory", 0xA1U, 0, TLS13_PSK_KE_MODE_PSK_DHE_KE));
    LB_RUN(psk13_run(LB_PROTO_TLS13, "bob", 0x55U, 0, TLS13_PSK_KE_MODE_PSK_DHE_KE));
    return 0;
}

/* The static identity keeps working next to the callback; arguments are checked. */
static int t13_static_and_callback(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base = lb_alloc_live_bytes();

    wire_reset();
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.server_auth = LB_AUTH_NONE;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls13_set_psk_server_callback(NULL, db_lookup, NULL, TLS13_PSK_KE_MODE_PSK_KE),
                NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls13_set_psk_server_callback(pair.client.t13, db_lookup, NULL, TLS13_PSK_KE_MODE_PSK_KE),
                NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls13_set_psk_server_callback(pair.server.t13, db_lookup, NULL, 9U),
                NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(tls13_set_external_psk(pair.client.t13, k_id, ID_LEN, k_key, KEY_LEN,
                                       TLS13_PSK_KE_MODE_PSK_DHE_KE));
    LB_CHECK_OK(tls13_set_external_psk(pair.server.t13, k_id, ID_LEN, k_key, KEY_LEN,
                                       TLS13_PSK_KE_MODE_PSK_DHE_KE));
    LB_CHECK_OK(noxtls_tls13_set_psk_server_callback(pair.server.t13, db_lookup, NULL,
                                                     TLS13_PSK_KE_MODE_PSK_DHE_KE));
    LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
    LB_CHECK_EQ(s_server_calls, 0U);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "static and callback");
}

#if NOXTLS_FEATURE_DTLS
static int t13_dtls_multi_identity(void)
{
    LB_RUN(psk13_run(LB_PROTO_DTLS13, "alice", 0xA1U, 1, TLS13_PSK_KE_MODE_PSK_DHE_KE));
    LB_RUN(psk13_run(LB_PROTO_DTLS13, "carol", 0xC3U, 1, TLS13_PSK_KE_MODE_PSK_DHE_KE));
    return 0;
}
#endif
#endif /* NOXTLS_FEATURE_TLS13_PSK_CALLBACK */

#if NOXTLS_TLS_UNIFIED_PSK
/* ---- Unified API -------------------------------------------------------------- */

/* client_version / server_version: 0 for automatic negotiation. */
static int unified_run(uint16_t client_version, uint16_t server_version, int client_cb, uint16_t expect_version)
{
    static const client_choice_t bob = { "bob", 0xB2U, 0 };
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint8_t key[16];
    size_t base = lb_alloc_live_bytes();

    wire_reset();
    memset(key, 0xB2, sizeof(key));
    lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
    cfg.sni = "rsa.test";
    cfg.unified_client_version = client_version;
    cfg.unified_server_version = server_version;
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(client_cb != 0) {
#if NOXTLS_FEATURE_TLS12_PSK
        LB_CHECK_OK(noxtls_tls_connection_set_psk_client_callback(pair.client.uni, client_select, (void *)&bob));
#endif
    } else {
        LB_CHECK_OK(noxtls_tls_connection_set_psk(pair.client.uni, (const uint8_t *)"bob", 3U, key, 16U));
    }
    LB_CHECK_OK(noxtls_tls_connection_set_psk_server_callback(pair.server.uni, db_lookup, NULL));
    if(expect_version != 0U) {
        LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
        LB_CHECK_EQ(lb_end_version(&pair.client), expect_version);
        LB_CHECK(s_server_calls >= 1U);
        /* Settings are frozen once the handshake has started. */
        LB_CHECK_EQ(noxtls_tls_connection_set_psk(pair.client.uni, (const uint8_t *)"bob", 3U, key, 16U),
                    NOXTLS_RETURN_BAD_STATE);
        LB_RUN(exchange(&pair));
    } else {
        LB_CHECK(lb_pair_handshake(&pair) != 0);
    }
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "unified psk");
}

#if NOXTLS_FEATURE_TLS13_PSK_CALLBACK
static int tuni_tls13(void)
{
    LB_RUN(lb_trust_all_roots());
    LB_RUN(unified_run(0U, 0U, 0, TLS_VERSION_1_3));
#if NOXTLS_FEATURE_TLS12_PSK
    LB_RUN(unified_run(0U, 0U, 1, TLS_VERSION_1_3));
#endif
    lb_trust_clear();
    return 0;
}
#endif

#if NOXTLS_FEATURE_TLS12_PSK
static int tuni_tls12(void)
{
    LB_RUN(unified_run(TLS_VERSION_1_2, TLS_VERSION_1_2, 0, TLS_VERSION_1_2));
    LB_RUN(unified_run(TLS_VERSION_1_2, TLS_VERSION_1_2, 1, TLS_VERSION_1_2));
    LB_RUN(unified_run(TLS_VERSION_1_2, 0U, 0, TLS_VERSION_1_2));
    return 0;
}

/* An automatic-version PSK client does not fall back to certificates over TLS 1.2. */
static int tuni_no_downgrade(void)
{
    LB_RUN(lb_trust_all_roots());
    LB_RUN(unified_run(0U, TLS_VERSION_1_2, 0, 0U));
    lb_trust_clear();
    return 0;
}
#endif
#endif /* NOXTLS_TLS_UNIFIED_PSK */

static const lb_test_case_t k_cases[] = {
#if NOXTLS_FEATURE_TLS12_PSK
    { "psk_tls12_suite_table", t12_suite_table },
    { "psk_tls12_psk", t12_psk },
    { "psk_tls12_dhe_psk", t12_dhe_psk },
#if NOXTLS_FEATURE_DH
    { "psk_tls12_dhe_psk_group_limit", t12_dhe_psk_group_limit },
#endif
    { "psk_tls12_ecdhe_psk", t12_ecdhe_psk },
    { "psk_tls12_rsa_psk", t12_rsa_psk },
    { "psk_tls12_default_negotiation", t12_default_negotiation },
    { "psk_tls12_callbacks_and_hint", t12_callbacks_and_hint },
    { "psk_tls12_wrong_key", t12_wrong_key },
    { "psk_tls12_unknown_identity", t12_unknown_identity },
    { "psk_tls12_callback_errors", t12_callback_errors },
    { "psk_tls12_malformed_client_key_exchange", t12_malformed_client_key_exchange },
    { "psk_tls12_malformed_server_key_exchange", t12_malformed_server_key_exchange },
    { "psk_tls12_server_policy", t12_server_policy },
    { "psk_tls12_client_auth_opt_in", t12_client_auth_opt_in },
    { "psk_tls12_no_resumption", t12_no_resumption },
    { "psk_tls12_fragmented_transport", t12_fragmented },
    { "psk_tls12_api_arguments", t12_api_arguments },
    { "psk_tls12_alloc_failure_sweep", t12_alloc_failure_sweep },
#if NOXTLS_FEATURE_DTLS
    { "psk_dtls12_psk_ccm8", tdtls_psk_ccm8 },
    { "psk_dtls12_dhe_psk", tdtls_dhe_psk },
    { "psk_dtls12_ecdhe_psk", tdtls_ecdhe_psk },
    { "psk_dtls12_all_suites", tdtls_all },
    { "psk_dtls12_datagram_loss", tdtls_loss },
    { "psk_dtls12_failures", tdtls_failures },
#endif
#endif
#if NOXTLS_FEATURE_TLS13_PSK_CALLBACK
    { "psk_tls13_multi_identity", t13_multi_identity },
    { "psk_tls13_rejection", t13_rejection },
    { "psk_tls13_static_and_callback", t13_static_and_callback },
#if NOXTLS_FEATURE_DTLS
    { "psk_dtls13_multi_identity", t13_dtls_multi_identity },
#endif
#endif
#if NOXTLS_TLS_UNIFIED_PSK && NOXTLS_FEATURE_TLS13_PSK_CALLBACK
    { "psk_unified_tls13", tuni_tls13 },
#endif
#if NOXTLS_TLS_UNIFIED_PSK && NOXTLS_FEATURE_TLS12_PSK
    { "psk_unified_tls12", tuni_tls12 },
    { "psk_unified_no_downgrade", tuni_no_downgrade },
#endif
    { NULL, NULL }
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "psk_loopback", k_cases, (sizeof(k_cases) / sizeof(k_cases[0])) - 1U);
}

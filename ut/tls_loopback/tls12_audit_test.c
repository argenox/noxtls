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
* File:    tls12_audit_test.c
* Summary: TLS 1.2 / DTLS 1.2 regression tests for record, heartbeat, resumption and
*          renegotiation hardening
*****************************************************************************/
/** @file tls12_audit_test.c
 * @brief Relabelled and forged records are fatal, heartbeat-shaped application data is
 * delivered, a failed abbreviated handshake does not keep its session, a renegotiation
 * ClientHello must carry the previous verify_data, key-exchange contexts are wiped,
 * extension lists are bounded, the unified client does not retry TLS 1.2 after a failed
 * TLS 1.3 handshake, and an idle DTLS 1.2 accept returns.
 */
#include "lb_fixture.h"

#include <string.h>
#include <time.h>

#include "mdigest/sha256/noxtls_sha256.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "noxtls_tls_key_exchange.h"

#define REC_CCS        20U
#define REC_ALERT      21U
#define REC_HANDSHAKE  22U
#define REC_APP        23U
#define REC_HEARTBEAT  24U

static void wr16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8U); p[1] = (uint8_t)v; }
static void wr24(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 16U); p[1] = (uint8_t)(v >> 8U); p[2] = (uint8_t)v; }

/** Write one TLS record as the peer of the endpoint that reads it. */
static int inject_record(lb_pair_t *pair, int to_client, uint8_t type, const uint8_t *body, uint32_t len)
{
    lb_port_t *writer = (to_client != 0) ? &pair->link->server_port : &pair->link->client_port;
    uint8_t hdr[5];
    hdr[0] = type;
    hdr[1] = 0x03U;
    hdr[2] = 0x03U;
    wr16(&hdr[3], len);
    LB_CHECK_EQ(lb_io_send(writer, hdr, 5U), 5);
    if(len > 0U) {
        LB_CHECK_EQ(lb_io_send(writer, body, len), (long)len);
    }
    return 0;
}

/** Number of TLS records of @p type queued in one direction (stream mode). */
static uint32_t count_records(const lb_pair_t *pair, int to_client, uint8_t type)
{
    const lb_pipe_t *p = (to_client != 0) ? &pair->link->to_client : &pair->link->to_server;
    uint32_t o = p->rd;
    uint32_t n = 0U;
    while((o + 5U) <= p->wr) {
        uint32_t rl = ((uint32_t)p->data[o + 3U] << 8U) | (uint32_t)p->data[o + 4U];
        if(p->data[o] == type) {
            n++;
        }
        o += 5U + rl;
    }
    return n;
}

/** Type of the first queued record in one direction, or -1. */
static int first_record_type(const lb_pair_t *pair, int to_client)
{
    const lb_pipe_t *p = (to_client != 0) ? &pair->link->to_client : &pair->link->to_server;
    return ((p->rd + 5U) <= p->wr) ? (int)p->data[p->rd] : -1;
}

/** Step an endpoint until it stops making progress; returns the last result. */
static noxtls_return_t step_until_blocked(lb_end_t *end)
{
    noxtls_return_t rc = NOXTLS_RETURN_WANT_READ;
    int i;
    for(i = 0; i < 16; i++) {
        rc = lb_end_step(end);
        (void)lb_end_flush(end);
        if(rc != NOXTLS_RETURN_WANT_WRITE) {
            break;
        }
    }
    return rc;
}

/* The trust store must be installed (lb_trust_ec_root) before the caller's leak baseline. */
static int connected_pair(lb_pair_t *pair, int heartbeat)
{
    static const uint16_t k_gcm[] = { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 };
    lb_cfg_t cfg;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_suites = k_gcm;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(pair, &cfg));
    if(heartbeat != 0) {
        noxtls_tls12_set_heartbeat(pair->client.t12, 1);
        noxtls_tls12_set_heartbeat(pair->server.t12, 1);
    }
    LB_RUN(lb_pair_handshake(pair));
    if(heartbeat != 0) {
        LB_CHECK_EQ(pair->server.t12->heartbeat_negotiated, 1U);
        LB_CHECK_EQ(pair->client.t12->heartbeat_negotiated, 1U);
    }
    return 0;
}

/* ---- Heartbeat ------------------------------------------------------------ */

/* An application-data record relabelled as heartbeat must not authenticate (issue 70). */
static int t_heartbeat_relabel_fatal(void)
{
    static const uint8_t k_data[] = { 'B', 'B', 'B', 'B' };
    lb_pair_t pair;
    uint8_t buf[64];
    uint32_t len = (uint32_t)sizeof(buf);
    noxtls_return_t rc;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    LB_RUN(connected_pair(&pair, 1));
    LB_CHECK_OK(lb_end_send(&pair.client, k_data, (uint32_t)sizeof(k_data)));
    (void)lb_end_flush(&pair.client);
    LB_CHECK_EQ(first_record_type(&pair, 0), REC_APP);
    pair.link->to_server.data[pair.link->to_server.rd] = (uint8_t)REC_HEARTBEAT;
    rc = lb_end_recv(&pair.server, buf, &len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(lb_field_state(&pair.server), TLS_STATE_CLOSED);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "heartbeat relabel");
}

/* Application data that looks like a heartbeat message is delivered byte for byte (issue 134). */
static int t_heartbeat_shaped_app_data(void)
{
    uint8_t payload[27];
    lb_pair_t pair;
    size_t base;

    payload[0] = 0x01U;
    payload[1] = 0x00U;
    payload[2] = 0x04U;
    memcpy(&payload[3], "ECHO", 4U);
    memset(&payload[7], 'p', 16U);
    memcpy(&payload[23], "TAIL", 4U);
    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    LB_RUN(connected_pair(&pair, 1));
    LB_RUN(lb_transfer(&pair, 1, payload, (uint32_t)sizeof(payload), TLS_MAX_RECORD_SIZE, (uint32_t)sizeof(payload)));
    /* Nothing (no heartbeat response) was sent back. */
    LB_CHECK_EQ(lb_link_pending(pair.link, 1), 0U);
    payload[0] = 0x02U;
    LB_RUN(lb_transfer(&pair, 0, payload, (uint32_t)sizeof(payload), TLS_MAX_RECORD_SIZE, (uint32_t)sizeof(payload)));
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "heartbeat-shaped data");
}

/* ---- Forged protected records -------------------------------------------- */

static int forged_record_closes(uint8_t type, uint32_t body_len)
{
    uint8_t body[64];
    uint8_t buf[64];
    uint32_t len = (uint32_t)sizeof(buf);
    lb_pair_t pair;
    noxtls_return_t rc;
    size_t base;

    memset(body, 0x41, sizeof(body));
    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    LB_RUN(connected_pair(&pair, 0));
    LB_RUN(inject_record(&pair, 0, type, body, body_len));
    rc = lb_end_recv(&pair.server, buf, &len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    /* RFC 5246 6.2.3 / 7.2.2: bad_record_mac closes the connection. */
    LB_CHECK_EQ(lb_field_state(&pair.server), TLS_STATE_CLOSED);
    LB_CHECK_EQ(first_record_type(&pair, 1), REC_ALERT);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "forged record");
}

/* Issue 133: forged handshake and alert records end the connection like application data. */
static int t_forged_handshake_record_closes(void) { return forged_record_closes(REC_HANDSHAKE, 32U); }
/* 26 bytes: explicit nonce (8) + 2-byte alert + GCM tag (16), so it reaches the AEAD. */
static int t_forged_alert_record_closes(void) { return forged_record_closes(REC_ALERT, 26U); }

/* ---- Resumption ------------------------------------------------------------ */

/*
 * Issue 85: session state is committed only after the server Finished verifies. When an
 * abbreviated handshake fails at Finished, neither the NewSessionTicket it carried nor the
 * session it offered is kept, so the next connection takes a full handshake and succeeds.
 */
static int t_failed_resumption_discards_session(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    int i;

    LB_RUN(lb_trust_ec_root());
    LB_CHECK_EQ(noxtls_tls12_client_session_has_ticket(), 0);
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(noxtls_tls12_client_session_has_ticket(), 1);
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);

    /* Abbreviated handshake whose server Finished is corrupted in transit. */
    LB_RUN(lb_pair_init(&pair, &cfg));
    rc = step_until_blocked(&pair.client);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_WANT_READ);
    rc = step_until_blocked(&pair.server);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_WANT_READ);
    LB_CHECK(pair.link->to_client.wr > pair.link->to_client.rd);
    pair.link->to_client.data[pair.link->to_client.wr - 1U] ^= 0x01U;
    for(i = 0; i < 8; i++) {
        rc = step_until_blocked(&pair.client);
        if(rc != NOXTLS_RETURN_WANT_READ) {
            break;
        }
    }
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(lb_field_tls12_resumed(pair.client.t12), 1);
    LB_CHECK_EQ(noxtls_tls12_client_session_has_ticket(), 0);
    lb_pair_free(&pair);

    /* The next connection is a full handshake and issues a fresh session. */
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(lb_field_tls12_resumed(pair.client.t12), 0);
    LB_CHECK_EQ(noxtls_tls12_client_session_has_ticket(), 1);
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);
    return 0;
}

/* ---- Renegotiation ---------------------------------------------------------- */

/** Build a renegotiation ClientHello whose renegotiation_info carries @p ri (ri_len bytes). */
static uint32_t build_reneg_client_hello(uint8_t *out, const uint8_t *ri, uint32_t ri_len)
{
    static const uint8_t k_ext[] = {
        0x00U, 0x0AU, 0x00U, 0x04U, 0x00U, 0x02U, 0x00U, 0x17U,   /* supported_groups: P-256 */
        0x00U, 0x0BU, 0x00U, 0x02U, 0x01U, 0x00U,                 /* ec_point_formats */
        0x00U, 0x0DU, 0x00U, 0x04U, 0x00U, 0x02U, 0x04U, 0x03U,   /* signature_algorithms */
        0x00U, 0x17U, 0x00U, 0x00U                                /* extended_master_secret */
    };
    uint32_t o = 4U;
    uint32_t ext_start;

    out[0] = 0x01U;
    out[o++] = 0x03U;
    out[o++] = 0x03U;
    lb_fill_pattern(&out[o], 32U, 0x5EU);
    o += 32U;
    out[o++] = 0x00U;
    wr16(&out[o], 2U);
    o += 2U;
    wr16(&out[o], TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    o += 2U;
    out[o++] = 0x01U;
    out[o++] = 0x00U;
    ext_start = o;
    o += 2U;
    memcpy(&out[o], k_ext, sizeof(k_ext));
    o += (uint32_t)sizeof(k_ext);
    wr16(&out[o], 0xFF01U);
    wr16(&out[o + 2U], ri_len);
    o += 4U;
    memcpy(&out[o], ri, ri_len);
    o += ri_len;
    wr16(&out[ext_start], o - ext_start - 2U);
    wr24(&out[1], o - 4U);
    return o;
}

/* Seal @p ch under the client's current keys and deliver it to the server after a HelloRequest. */
static int send_reneg_client_hello(lb_pair_t *pair, const uint8_t *ri, uint32_t ri_len)
{
    uint8_t ch[256];
    uint8_t sealed[512];
    uint32_t sealed_len = (uint32_t)sizeof(sealed);
    uint32_t ch_len = build_reneg_client_hello(ch, ri, ri_len);

    LB_CHECK_OK(noxtls_tls12_send_hello_request(pair->server.t12));
    (void)lb_end_flush(&pair->server);
    /* The HelloRequest is dropped; the "client" answers with a hand-made ClientHello. */
    pair->link->to_client.rd = pair->link->to_client.wr;
    LB_CHECK_OK(noxtls_tls12_encrypt_record(pair->client.t12, REC_HANDSHAKE, ch, ch_len, sealed, &sealed_len));
    LB_RUN(inject_record(pair, 0, REC_HANDSHAKE, sealed, sealed_len));
    return 0;
}

/* Issue 87 (RFC 5746 3.7): a renegotiation ClientHello without the previous verify_data fails. */
static int reneg_bad_signal(const uint8_t *ri, uint32_t ri_len)
{
    lb_pair_t pair;
    uint8_t buf[64];
    uint32_t len = (uint32_t)sizeof(buf);
    noxtls_return_t rc;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    LB_RUN(connected_pair(&pair, 0));
    LB_RUN(send_reneg_client_hello(&pair, ri, ri_len));
    rc = lb_end_recv(&pair.server, buf, &len);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_TLS_ERROR);
    LB_CHECK_EQ(lb_field_state(&pair.server), TLS_STATE_CLOSED);
    /* handshake_failure alert, and no ServerHello. */
    LB_CHECK_EQ(first_record_type(&pair, 1), REC_ALERT);
    LB_CHECK_EQ(count_records(&pair, 1, REC_HANDSHAKE), 0U);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "renegotiation signal");
}

static int t_reneg_requires_verify_data(void)
{
    static const uint8_t k_empty[] = { 0x00U };
    uint8_t wrong[13];
    wrong[0] = 12U;
    memset(&wrong[1], 0xAA, 12U);
    LB_RUN(reneg_bad_signal(k_empty, (uint32_t)sizeof(k_empty)));
    LB_RUN(reneg_bad_signal(wrong, (uint32_t)sizeof(wrong)));
    return 0;
}

/* Control for the test above: the correct verify_data gets a ServerHello. */
static int t_reneg_correct_verify_data_proceeds(void)
{
    lb_pair_t pair;
    uint8_t ri[13];
    uint8_t buf[64];
    uint32_t len = (uint32_t)sizeof(buf);
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    LB_RUN(connected_pair(&pair, 0));
    ri[0] = 12U;
    memcpy(&ri[1], pair.client.t12->previous_client_verify_data, 12U);
    LB_RUN(send_reneg_client_hello(&pair, ri, (uint32_t)sizeof(ri)));
    (void)lb_end_recv(&pair.server, buf, &len);
    LB_CHECK_EQ(first_record_type(&pair, 1), REC_HANDSHAKE);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "renegotiation control");
}

/*
 * Issue 318: the client's fatal alert after the first fragment of its renegotiation
 * ClientHello is recorded and ends the connection; the server does not answer it.
 */
static int t_reneg_peer_alert(void)
{
    static const uint8_t k_alert[2] = { TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE };
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    noxtls_tls_alert_info_t got = { 0U, 0U, 0U };
    lb_pair_t pair;
    uint8_t ch[256];
    uint8_t ri[13];
    uint8_t sealed[512];
    uint8_t buf[64];
    uint32_t len = (uint32_t)sizeof(buf);
    uint32_t sealed_len = (uint32_t)sizeof(sealed);
    noxtls_return_t rc;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    LB_RUN(connected_pair(&pair, 0));
    ri[0] = 12U;
    memcpy(&ri[1], pair.client.t12->previous_client_verify_data, 12U);
    (void)build_reneg_client_hello(ch, ri, (uint32_t)sizeof(ri));
    LB_CHECK_OK(noxtls_tls12_send_hello_request(pair.server.t12));
    (void)lb_end_flush(&pair.server);
    pair.link->to_client.rd = pair.link->to_client.wr;
    LB_CHECK_OK(noxtls_tls12_encrypt_record(pair.client.t12, REC_HANDSHAKE, ch, 20U, sealed, &sealed_len));
    LB_RUN(inject_record(&pair, 0, REC_HANDSHAKE, sealed, sealed_len));
    sealed_len = (uint32_t)sizeof(sealed);
    LB_CHECK_OK(noxtls_tls12_encrypt_record(pair.client.t12, REC_ALERT, k_alert, 2U, sealed, &sealed_len));
    LB_RUN(inject_record(&pair, 0, REC_ALERT, sealed, sealed_len));

    rc = lb_end_recv(&pair.server, buf, &len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(lb_field_state(&pair.server), TLS_STATE_CLOSED);
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(&pair.server), &sent);
    (void)noxtls_tls_get_last_alert_received(lb_end_base(&pair.server), &got);
    LB_CHECK((sent.valid == 0U) || (sent.level != TLS_ALERT_LEVEL_FATAL));
    LB_CHECK_EQ(got.valid, 1);
    LB_CHECK_EQ(got.description, TLS_ALERT_HANDSHAKE_FAILURE);
    LB_CHECK_EQ(lb_link_pending(pair.link, 1), 0U);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "renegotiation peer alert");
}

/* ---- Key exchange contexts -------------------------------------------------- */

/* Issue 86: freeing a DHE context leaves no key material or shared secret in the struct. */
static int t_dhe_context_free_wipes(void)
{
#if NOXTLS_FEATURE_DH
    tls_dhe_context_t dhe;
    const uint8_t *raw = (const uint8_t *)&dhe;
    size_t i;

    LB_CHECK_OK(noxtls_tls_dhe_context_init(&dhe, TLS_NAMED_GROUP_FFDHE2048));
    memset(dhe.server_private, 0xA5, dhe.p_len);
    memset(dhe.client_private, 0xA5, dhe.p_len);
    memset(dhe.premaster_secret, 0xA5, dhe.p_len);
    dhe.premaster_secret_len = dhe.p_len;
    LB_CHECK_OK(noxtls_tls_dhe_context_free(&dhe));
    for(i = 0U; i < sizeof(dhe); i++) {
        LB_CHECK_EQ(raw[i], 0);
    }
    return 0;
#else
    return LB_SKIP;
#endif
}

/* Issue 174: a zero-length handshake record is rejected, not dereferenced. */
static int t_ecdhe_recv_skx_empty_record(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    tls_ecdhe_context_t ecdhe;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&ecdhe, TLS_NAMED_GROUP_SECP256R1));
    LB_RUN(inject_record(&pair, 1, REC_HANDSHAKE, NULL, 0U));
    LB_CHECK_EQ(noxtls_tls12_ecdhe_recv_server_key_exchange(pair.client.t12, &ecdhe), NOXTLS_RETURN_FAILED);
    {
        noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
        LB_CHECK_OK(noxtls_tls_get_last_alert_sent(lb_end_base(&pair.client), &sent));
        LB_CHECK_EQ(sent.valid, 1);
        LB_CHECK_EQ(sent.level, TLS_ALERT_LEVEL_FATAL);
        LB_CHECK_EQ(sent.description, TLS_ALERT_UNEXPECTED_MESSAGE);
    }
    (void)noxtls_tls_ecdhe_context_free(&ecdhe);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "empty SKX");
}

/* ---- Extension list bounds --------------------------------------------------- */

static uint8_t s_ext[4U * 200U + 2U];

static uint32_t build_extensions(uint32_t count)
{
    uint32_t i;
    uint32_t o = 2U;
    for(i = 0U; i < count; i++) {
        wr16(&s_ext[o], 0x1000U + i);
        wr16(&s_ext[o + 2U], 0U);
        o += 4U;
    }
    wr16(s_ext, o - 2U);
    return o;
}

static uint32_t build_key_shares(uint32_t count)
{
    uint32_t i;
    uint32_t o = 2U;
    for(i = 0U; i < count; i++) {
        wr16(&s_ext[o], 0x2000U + i);
        wr16(&s_ext[o + 2U], 0U);
        o += 4U;
    }
    wr16(s_ext, o - 2U);
    return o;
}

/* Issue 167: extension and key_share counts are capped before the pairwise duplicate checks. */
static int t_extension_lists_bounded(void)
{
    tls_extensions_t exts;
    tls_key_share_list_extension_t ks;
    uint32_t len;
    size_t base = lb_alloc_live_bytes();

    len = build_extensions(128U);
    LB_CHECK_OK(noxtls_tls_parse_extensions(s_ext, len, &exts));
    LB_CHECK_EQ(exts.count, 128U);
    (void)noxtls_tls_extensions_free(&exts);
    len = build_extensions(129U);
    LB_CHECK_EQ(noxtls_tls_parse_extensions(s_ext, len, &exts), NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);

    memset(&ks, 0, sizeof(ks));
    len = build_key_shares(64U);
    LB_CHECK_OK(noxtls_tls_parse_extension_key_share(s_ext, len, &ks));
    LB_CHECK_EQ(ks.count, 64U);
    noxtls_free(ks.entries);
    memset(&ks, 0, sizeof(ks));
    len = build_key_shares(65U);
    LB_CHECK_EQ(noxtls_tls_parse_extension_key_share(s_ext, len, &ks), NOXTLS_RETURN_BAD_DATA);
    return lb_expect_no_leak(base, "extension bounds");
}

/* ---- Unified client ----------------------------------------------------------- */

/* Issue 92: a TLS 1.3 handshake ended by a forged alert is not retried as TLS 1.2. */
static int t_unified_no_tls12_retry(void)
{
#if NOXTLS_FEATURE_TLS13
    static const uint8_t k_alert[] = { 0x02U, 0x28U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
    LB_RUN(lb_pair_init(&pair, &cfg));
    /* The forged alert is already waiting when the client sends its first ClientHello. */
    LB_RUN(inject_record(&pair, 1, REC_ALERT, k_alert, (uint32_t)sizeof(k_alert)));
    rc = step_until_blocked(&pair.client);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(count_records(&pair, 0, REC_HANDSHAKE), 1U);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "unified no retry");
#else
    return LB_SKIP;
#endif
}

/* ---- DTLS 1.2 ------------------------------------------------------------------ */

/*
 * Issue 107: a blocking DTLS 1.2 accept returns NOXTLS_RETURN_TIMEOUT on an idle transport,
 * and answers each cookie-less ClientHello with exactly one HelloVerifyRequest.
 */
static int t_dtls12_accept_idle_returns(void)
{
#if NOXTLS_FEATURE_DTLS
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t hellos;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, LB_PROTO_DTLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls12_accept(pair.server.t12), NOXTLS_RETURN_TIMEOUT);
    LB_CHECK_EQ(pair.link->to_client.dgram_count, 0U);

    /* Without a time callback the client retransmits its ClientHello and then gives up. */
    pair.client.t12->base.base.time_callback = NULL;
    LB_CHECK_EQ(noxtls_tls12_connect(pair.client.t12), NOXTLS_RETURN_TIMEOUT);
    hellos = pair.link->to_server.dgram_count;
    LB_CHECK(hellos >= 1U);
    LB_CHECK_EQ(noxtls_tls12_accept(pair.server.t12), NOXTLS_RETURN_TIMEOUT);
    LB_CHECK_EQ(pair.link->to_server.dgram_count, 0U);
    LB_CHECK_EQ(pair.link->to_client.dgram_count, hellos);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "dtls idle accept");
#else
    return LB_SKIP;
#endif
}

/* Regression for NX-A16: direct TLS 1.2 resume from TLS 1.3 downgrade must reject DOWNGRD\x01. */
static int t_downgrade_canary_rejected(void)
{
    size_t base = lb_alloc_live_bytes();
    lb_pair_t pair;
    uint8_t *ch = NULL;
    uint8_t *sh = NULL;
    /* Minimal ClientHello offering 0xC02F (ECDHE-RSA-AES128-GCM-SHA256). */
    static const uint8_t ch_bytes[] = {
        0x01, 0x00, 0x00, 0x29,
        0x03, 0x03,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0x00,
        0x00, 0x02, 0xC0, 0x2F,
        0x01, 0x00
    };
    /* Minimal ServerHello selecting 0xC02F with RFC 8446 TLS 1.2 downgrade sentinel "DOWNGRD\x01". */
    static const uint8_t sh_bytes[] = {
        0x02, 0x00, 0x00, 0x26,
        0x03, 0x03,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01,
        0x00,
        0xC0, 0x2F,
        0x00
    };
    lb_cfg_t cfg;
    noxtls_return_t rc;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_auth = LB_AUTH_RSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    ch = (uint8_t *)NOXTLS_MALLOC(sizeof(ch_bytes));
    sh = (uint8_t *)NOXTLS_MALLOC(sizeof(sh_bytes));
    LB_CHECK((ch != NULL) && (sh != NULL));
    memcpy(ch, ch_bytes, sizeof(ch_bytes));
    memcpy(sh, sh_bytes, sizeof(sh_bytes));
    rc = noxtls_tls12_client_resume_from_tls13_downgrade(pair.client.t12, ch, (uint32_t)sizeof(ch_bytes),
                                                         sh, (uint32_t)sizeof(sh_bytes));
    LB_CHECK_EQ(rc, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "downgrade canary");
}

/* ---- Round 2 audit regressions (NX-B17..NX-B21, NX-B13, NX-B47, NX-B48, NX-B57) ---- */

static uint32_t audit_der_wrap(uint8_t *dst, uint32_t cap, uint8_t tag,
                               const uint8_t *body, uint32_t blen)
{
    uint32_t lsz = (blen < 128U) ? 1U : ((blen < 256U) ? 2U : 3U);
    uint32_t off = 0U;
    if((1U + lsz + blen) > cap) {
        return 0U;
    }
    dst[off++] = tag;
    if(blen < 128U) {
        dst[off++] = (uint8_t)blen;
    } else if(blen < 256U) {
        dst[off++] = 0x81U;
        dst[off++] = (uint8_t)blen;
    } else {
        dst[off++] = 0x82U;
        dst[off++] = (uint8_t)(blen >> 8U);
        dst[off++] = (uint8_t)(blen & 0xFFU);
    }
    if(blen > 0U) {
        memcpy(&dst[off], body, blen);
    }
    return off + blen;
}

static uint32_t audit_der_int_u(uint8_t *dst, uint32_t cap, const uint8_t *be, uint32_t len)
{
    uint8_t tmp[68];
    uint32_t off = 0U;
    while((len > 1U) && (be[0] == 0x00U)) {
        be += 1;
        len -= 1U;
    }
    if((len + 1U) > sizeof(tmp)) {
        return 0U;
    }
    if((be[0] & 0x80U) != 0U) {
        tmp[off++] = 0x00U;
    }
    memcpy(&tmp[off], be, len);
    off += len;
    return audit_der_wrap(dst, cap, 0x02U, tmp, off);
}

static int audit_format_gtime(time_t t, uint8_t out[16])
{
    struct tm gm;
#if defined(_WIN32)
    if(gmtime_s(&gm, &t) != 0) { return 0; }
#else
    if(gmtime_r(&t, &gm) == NULL) { return 0; }
#endif
    return (snprintf((char *)out, 16U, "%04d%02d%02d%02d%02d%02dZ",
                     gm.tm_year + 1900, gm.tm_mon + 1, gm.tm_mday,
                     gm.tm_hour, gm.tm_min, gm.tm_sec) == 15) ? 1 : 0;
}

/* Build a signed RFC 6960 DER OCSPResponse for testing NX-B20 positive and negative cases.
 * status_kind: 0 = good, 1 = revoked, 2 = unknown.
 * wrong_serial: if != 0, alters serialNumber in CertID.
 * expired: if != 0, sets thisUpdate/nextUpdate in the past.
 * embed_cert_der/len: optional certificate embedded in BasicOCSPResponse.certs [0]. */
static int audit_build_ocsp(const x509_certificate_t *leaf,
                            const x509_certificate_t *issuer,
                            const x509_certificate_t *responder,
                            const ecc_key_t *signer_key,
                            int status_kind, int wrong_serial, int expired,
                            const uint8_t *embed_cert_der, uint32_t embed_cert_len,
                            uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    static const uint8_t oid_sha256[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U };
    static const uint8_t oid_ecdsa_sha256[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U };
    static const uint8_t oid_ocsp_basic[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x30U, 0x01U, 0x01U };
    static const uint8_t der_null[] = { 0x05U, 0x00U };
    uint8_t issuer_name_tlv[256], resp_name_tlv[256];
    uint32_t issuer_name_len = 0U, resp_name_len = 0U;
    uint8_t in_hash[32], ik_hash[32];
    uint8_t ser_buf[32];
    noxtls_sha_ctx_t sha;
    ecdsa_signature_t ecdsa_sig;
    uint8_t sig_seq[96], sig_der[100], sig_bits[104];
    uint32_t s1 = 0U, s2 = 0U, sig_der_len = 0U;
    uint8_t tmp1[512], tmp2[512], tbs_body[512], tbs_tlv[520];
    uint8_t basic_body[2048], basic_tlv[2064], rb_body[2096], rb_tlv[2112], ocsp_body[2128];
    uint8_t gtime_this[16], gtime_next[16];
    time_t now = time(NULL);
    uint32_t off = 0U, n = 0U, tbs_tlv_len = 0U;

    issuer_name_len = audit_der_wrap(issuer_name_tlv, (uint32_t)sizeof(issuer_name_tlv), 0x30U,
                                     issuer->subject, issuer->subject_len);
    resp_name_len = audit_der_wrap(resp_name_tlv, (uint32_t)sizeof(resp_name_tlv), 0x30U,
                                   responder->subject, responder->subject_len);
    if((issuer_name_len == 0U) || (resp_name_len == 0U)) { lb_log("ocsp: name_tlv fail"); return 0; }
    if((noxtls_sha256_init(&sha, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_sha256_update(&sha, issuer_name_tlv, issuer_name_len) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_sha256_finish(&sha, in_hash) != NOXTLS_RETURN_SUCCESS)) { return 0; }
    if((noxtls_sha256_init(&sha, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_sha256_update(&sha, issuer->public_key, issuer->public_key_len) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_sha256_finish(&sha, ik_hash) != NOXTLS_RETURN_SUCCESS)) { return 0; }

    if(expired != 0) {
        if((audit_format_gtime(now - 7200, gtime_this) == 0) ||
           (audit_format_gtime(now - 3600, gtime_next) == 0)) { return 0; }
    } else {
        if((audit_format_gtime(now - 60, gtime_this) == 0) ||
           (audit_format_gtime(now + 3600, gtime_next) == 0)) { return 0; }
    }
    if(leaf->serial_number_len > sizeof(ser_buf)) { return 0; }
    memcpy(ser_buf, leaf->serial_number, leaf->serial_number_len);
    if(wrong_serial != 0) {
        ser_buf[leaf->serial_number_len - 1U] ^= 0x55U;
    }

    off = 0U;
    off += audit_der_wrap(&tmp1[off], (uint32_t)sizeof(tmp1) - off, 0x06U, oid_sha256, (uint32_t)sizeof(oid_sha256));
    memcpy(&tmp1[off], der_null, sizeof(der_null));
    off += (uint32_t)sizeof(der_null);
    {
        uint8_t cid_body[256];
        uint32_t coff = 0U;
        coff += audit_der_wrap(&cid_body[coff], (uint32_t)sizeof(cid_body) - coff, 0x30U, tmp1, off);
        coff += audit_der_wrap(&cid_body[coff], (uint32_t)sizeof(cid_body) - coff, 0x04U, in_hash, 32U);
        coff += audit_der_wrap(&cid_body[coff], (uint32_t)sizeof(cid_body) - coff, 0x04U, ik_hash, 32U);
        coff += audit_der_wrap(&cid_body[coff], (uint32_t)sizeof(cid_body) - coff, 0x02U,
                               ser_buf, leaf->serial_number_len);
        off = 0U;
        off += audit_der_wrap(&tmp2[off], (uint32_t)sizeof(tmp2) - off, 0x30U, cid_body, coff);
        if(status_kind == 0) {
            tmp2[off++] = 0x80U;
            tmp2[off++] = 0x00U;
        } else if(status_kind == 1) {
            uint8_t rev_gt[32];
            uint32_t rev_len = audit_der_wrap(rev_gt, (uint32_t)sizeof(rev_gt), 0x18U, gtime_this, 15U);
            off += audit_der_wrap(&tmp2[off], (uint32_t)sizeof(tmp2) - off, 0xA1U, rev_gt, rev_len);
        } else {
            tmp2[off++] = 0x82U;
            tmp2[off++] = 0x00U;
        }
        off += audit_der_wrap(&tmp2[off], (uint32_t)sizeof(tmp2) - off, 0x18U, gtime_this, 15U);
        {
            uint8_t nu_gt[32];
            uint32_t nu_len = audit_der_wrap(nu_gt, (uint32_t)sizeof(nu_gt), 0x18U, gtime_next, 15U);
            off += audit_der_wrap(&tmp2[off], (uint32_t)sizeof(tmp2) - off, 0xA0U, nu_gt, nu_len);
        }
    }
    n = audit_der_wrap(tmp1, (uint32_t)sizeof(tmp1), 0x30U, tmp2, off);
    n = audit_der_wrap(tmp2, (uint32_t)sizeof(tmp2), 0x30U, tmp1, n);
    off = 0U;
    off += audit_der_wrap(&tbs_body[off], (uint32_t)sizeof(tbs_body) - off, 0xA1U, resp_name_tlv, resp_name_len);
    off += audit_der_wrap(&tbs_body[off], (uint32_t)sizeof(tbs_body) - off, 0x18U, gtime_this, 15U);
    memcpy(&tbs_body[off], tmp2, n);
    off += n;
    tbs_tlv_len = audit_der_wrap(tbs_tlv, (uint32_t)sizeof(tbs_tlv), 0x30U, tbs_body, off);
    if(tbs_tlv_len == 0U) { return 0; }

    (void)noxtls_ecdsa_signature_init(&ecdsa_sig, 32U);
    {
        noxtls_return_t src = noxtls_ecdsa_sign(signer_key, tbs_tlv, tbs_tlv_len, &ecdsa_sig, NOXTLS_HASH_SHA_256);
        if(src != NOXTLS_RETURN_SUCCESS) {
            lb_log("ocsp: ecdsa_sign fail rc=%d", (int)src);
            (void)noxtls_ecdsa_signature_free(&ecdsa_sig);
            return 0;
        }
    }
    s1 = audit_der_int_u(sig_seq, (uint32_t)sizeof(sig_seq), ecdsa_sig.r, ecdsa_sig.size);
    s2 = audit_der_int_u(&sig_seq[s1], (uint32_t)sizeof(sig_seq) - s1, ecdsa_sig.s, ecdsa_sig.size);
    (void)noxtls_ecdsa_signature_free(&ecdsa_sig);
    sig_der_len = audit_der_wrap(sig_der, (uint32_t)sizeof(sig_der), 0x30U, sig_seq, s1 + s2);
    if((s1 == 0U) || (s2 == 0U) || (sig_der_len == 0U)) { lb_log("ocsp: sig_der fail"); return 0; }

    off = 0U;
    memcpy(&basic_body[off], tbs_tlv, tbs_tlv_len);
    off += tbs_tlv_len;
    {
        uint8_t alg_body[16];
        uint32_t aoff = audit_der_wrap(alg_body, (uint32_t)sizeof(alg_body), 0x06U,
                                       oid_ecdsa_sha256, (uint32_t)sizeof(oid_ecdsa_sha256));
        off += audit_der_wrap(&basic_body[off], (uint32_t)sizeof(basic_body) - off, 0x30U, alg_body, aoff);
    }
    sig_bits[0] = 0x00U;
    memcpy(&sig_bits[1], sig_der, sig_der_len);
    off += audit_der_wrap(&basic_body[off], (uint32_t)sizeof(basic_body) - off, 0x03U, sig_bits, sig_der_len + 1U);
    if((embed_cert_der != NULL) && (embed_cert_len > 0U)) {
        uint8_t certs_seq[1200];
        uint32_t cs_len = audit_der_wrap(certs_seq, (uint32_t)sizeof(certs_seq), 0x30U, embed_cert_der, embed_cert_len);
        uint32_t wlen = 0U;
        if(cs_len == 0U) { lb_log("ocsp: certs_seq fail len=%u", embed_cert_len); return 0; }
        wlen = audit_der_wrap(&basic_body[off], (uint32_t)sizeof(basic_body) - off, 0xA0U, certs_seq, cs_len);
        if(wlen == 0U) { lb_log("ocsp: certs_wrap fail off=%u cs=%u", off, cs_len); return 0; }
        off += wlen;
    }
    {
        uint32_t basic_len = audit_der_wrap(basic_tlv, (uint32_t)sizeof(basic_tlv), 0x30U, basic_body, off);
        uint32_t rboff = 0U;
        uint32_t rb_seq_len = 0U;
        uint32_t ocsp_off = 0U;
        if(basic_len == 0U) { lb_log("ocsp: basic_tlv fail off=%u", off); return 0; }
        rboff += audit_der_wrap(&rb_body[rboff], (uint32_t)sizeof(rb_body) - rboff, 0x06U,
                                oid_ocsp_basic, (uint32_t)sizeof(oid_ocsp_basic));
        rboff += audit_der_wrap(&rb_body[rboff], (uint32_t)sizeof(rb_body) - rboff, 0x04U, basic_tlv, basic_len);
        rb_seq_len = audit_der_wrap(rb_tlv, (uint32_t)sizeof(rb_tlv), 0x30U, rb_body, rboff);
        ocsp_body[ocsp_off++] = 0x0AU;
        ocsp_body[ocsp_off++] = 0x01U;
        ocsp_body[ocsp_off++] = 0x00U;
        ocsp_off += audit_der_wrap(&ocsp_body[ocsp_off], (uint32_t)sizeof(ocsp_body) - ocsp_off,
                                   0xA0U, rb_tlv, rb_seq_len);
        *out_len = audit_der_wrap(out, cap, 0x30U, ocsp_body, ocsp_off);
        return (*out_len > 0U) ? 1 : 0;
    }
}

/* NX-B17: Pre-CCS ApplicationData during initial handshake is rejected (not buffered),
 * and a plaintext Alert during CCS wait is handled explicitly. */
static int t_ccs_rejects_pre_ccs_appdata_and_handles_alert(void)
{
    static const uint8_t k_bogus_app[] = { 'U', 'N', 'A', 'U', 'T', 'H', '!', '!' };
    static const uint8_t k_fatal_alert[] = { TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE };
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    noxtls_tls12_session_stores_clear();
    base = lb_alloc_live_bytes();

    /* Case 1 (Client): inject plaintext ApplicationData when client expects server CCS. */
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(inject_record(&pair, 1, REC_APP, k_bogus_app, (uint32_t)sizeof(k_bogus_app)));
    rc = noxtls_tls12_recv_change_cipher_spec(pair.client.t12);
    (void)lb_end_flush(&pair.client);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(pair.client.t12->pending_app_data_len, 0U);
    LB_CHECK_EQ(first_record_type(&pair, 0), REC_ALERT);
    lb_pair_free(&pair);

    /* Case 2 (Server): inject plaintext ApplicationData when server expects client CCS. */
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(inject_record(&pair, 0, REC_APP, k_bogus_app, (uint32_t)sizeof(k_bogus_app)));
    rc = noxtls_tls12_recv_change_cipher_spec_client(pair.server.t12);
    (void)lb_end_flush(&pair.server);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(pair.server.t12->pending_app_data_len, 0U);
    LB_CHECK_EQ(first_record_type(&pair, 1), REC_ALERT);
    lb_pair_free(&pair);

    /* Case 3 (Client): inject plaintext fatal Alert while waiting for CCS -> explicit alert error, no loop/buffering. */
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(inject_record(&pair, 1, REC_ALERT, k_fatal_alert, (uint32_t)sizeof(k_fatal_alert)));
    rc = noxtls_tls12_recv_change_cipher_spec(pair.client.t12);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(pair.client.t12->pending_app_data_len, 0U);
    LB_CHECK_EQ(pair.client.t12->base.base.state, TLS_STATE_CLOSED);
    lb_pair_free(&pair);

    return lb_expect_no_leak(base, "ccs pre-ccs appdata/alert");
}

/* NX-B18: Abbreviated resumption ServerHello with mismatched cipher_suite or version
 * must fail fatally with illegal_parameter instead of falling back into full handshake. */
static int t_abbreviated_resume_param_mismatch_fatal(void)
{
    static const uint16_t k_gcm[] = { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 };
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint8_t sh[96];
    uint8_t ccs = 0x01U;
    uint32_t o = 0U;
    noxtls_return_t rc;
    int i;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    noxtls_tls12_session_stores_clear();
    base = lb_alloc_live_bytes();

    /* Step 1: Establish a real TLS 1.2 session so client caches AES_128_GCM + TLS 1.2 + ticket. */
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_suites = k_gcm;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(noxtls_tls12_client_session_has_ticket(), 1);
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);

    /* Step 2: Second client offers cached ticket; spoof ServerHello with DIFFERENT cipher suite (ChaCha20) + CCS. */
    LB_RUN(lb_pair_init(&pair, &cfg));
    rc = step_until_blocked(&pair.client);
    LB_CHECK_EQ(rc, NOXTLS_RETURN_WANT_READ);
    /* Build ServerHello selecting ChaCha20 (0xCCA9) with EMS + renegotiation_info. */
    o = 4U;
    sh[0] = 0x02U;
    sh[o++] = 0x03U; sh[o++] = 0x03U;
    lb_fill_pattern(&sh[o], 32U, 0x22U);
    o += 32U;
    sh[o++] = 0x00U; /* empty session_id */
    wr16(&sh[o], TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
    o += 2U;
    sh[o++] = 0x00U; /* compression */
    wr16(&sh[o], 9U); /* extensions len: EMS(4) + reneg_info(5) */
    o += 2U;
    sh[o++] = 0x00U; sh[o++] = 0x17U; sh[o++] = 0x00U; sh[o++] = 0x00U;
    sh[o++] = 0xFFU; sh[o++] = 0x01U; sh[o++] = 0x00U; sh[o++] = 0x01U; sh[o++] = 0x00U;
    wr24(&sh[1], o - 4U);

    pair.link->to_server.rd = pair.link->to_server.wr;
    LB_RUN(inject_record(&pair, 1, REC_HANDSHAKE, sh, o));
    LB_RUN(inject_record(&pair, 1, REC_CCS, &ccs, 1U));
    for(i = 0; i < 8; i++) {
        rc = step_until_blocked(&pair.client);
        if(rc != NOXTLS_RETURN_WANT_READ) {
            break;
        }
    }
    LB_CHECK_EQ(rc, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    LB_CHECK_EQ(first_record_type(&pair, 0), REC_ALERT);
    lb_pair_free(&pair);
    noxtls_tls12_session_stores_clear();
    return lb_expect_no_leak(base, "abbreviated resume mismatch");
}

/* NX-B19: Server resumption enforces exact-entry SNI, runtime server_cipher_suites allowlist,
 * and EMS policy before fresh-suite fallback. */
static int t_server_resume_sni_suite_ems_policy(void)
{
    static const uint16_t k_gcm[] = { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 };
    static const uint16_t k_chacha[] = { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 };
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    noxtls_tls12_session_stores_clear();
    base = lb_alloc_live_bytes();

    /* Handshake 1: Full handshake with AES_128_GCM + SNI "server.test" -> caches ticket & session ID. */
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_suites = k_gcm;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(lb_field_tls12_resumed(pair.server.t12), 0);
    LB_CHECK_EQ(pair.server.t12->cipher_suite, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);

    /* Handshake 2 (runtime suite allowlist): Server now allows ONLY ChaCha20 -> must NOT resume AES_128_GCM! */
    cfg.server_suites = k_chacha;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(lb_field_tls12_resumed(pair.server.t12), 0);
    LB_CHECK_EQ(pair.server.t12->cipher_suite, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);

    /* Handshake 3a (RFC 7627 §5.3): Cached ChaCha20 session has EMS=1; client disables EMS -> server MUST abort! */
    cfg.tls12_client_no_ems = 1;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    lb_pair_free(&pair);

    /* Handshake 3b (RFC 7627 §5.3): Establish non-EMS session (EMS=0), then reconnect WITH EMS=1 ->
     * server cancels resumption BEFORE fresh-suite fallback and negotiates full handshake with EMS=1. */
    noxtls_tls12_session_stores_clear();
    cfg.tls12_client_no_ems = 1;
    cfg.server_suites = k_gcm;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(pair.server.t12->extended_master_secret_negotiated, 0U);
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);

    cfg.tls12_client_no_ems = 0;
    cfg.server_suites = k_chacha;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(lb_field_tls12_resumed(pair.server.t12), 0);
    LB_CHECK_EQ(pair.server.t12->extended_master_secret_negotiated, 1U);
    LB_CHECK_EQ(pair.server.t12->cipher_suite, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);

    /* Handshake 4 (cross-SNI): Full handshake with SNI "server.test" (EMS=1), then craft a ClientHello
     * offering that exact ticket under a DIFFERENT SNI "other.test" -> server must NOT resume! */
    noxtls_tls12_session_stores_clear();
    cfg.tls12_client_no_ems = 0;
    cfg.server_suites = k_gcm;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(noxtls_tls12_client_session_has_ticket(), 1);
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);

    {
        uint8_t ticket[TLS12_TICKET_MAX_LEN];
        uint16_t ticket_len = 0U;
        uint8_t ch[512];
        uint32_t o = 4U, ext_start = 0U;
        const char *bad_sni = "other.test";
        uint16_t bad_sni_len = (uint16_t)strlen(bad_sni);

        LB_CHECK_OK(noxtls_tls12_client_session_copy_ticket(ticket, (uint16_t)sizeof(ticket), &ticket_len));
        LB_CHECK(ticket_len > 0U);
        LB_RUN(lb_pair_init(&pair, &cfg));
        ch[0] = 0x01U;
        ch[o++] = 0x03U; ch[o++] = 0x03U;
        lb_fill_pattern(&ch[o], 32U, 0x77U); o += 32U;
        ch[o++] = 0x00U; /* empty session_id */
        wr16(&ch[o], 2U); o += 2U;
        wr16(&ch[o], TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256); o += 2U;
        ch[o++] = 0x01U; ch[o++] = 0x00U;
        ext_start = o; o += 2U;
        /* SNI: other.test */
        wr16(&ch[o], TLS_EXTENSION_SERVER_NAME); wr16(&ch[o + 2U], (uint32_t)bad_sni_len + 5U); o += 4U;
        wr16(&ch[o], (uint32_t)bad_sni_len + 3U); o += 2U;
        ch[o++] = 0x00U;
        wr16(&ch[o], bad_sni_len); o += 2U;
        memcpy(&ch[o], bad_sni, bad_sni_len); o += bad_sni_len;
        /* session_ticket: exact ticket issued for "server.test" */
        wr16(&ch[o], TLS_EXTENSION_SESSION_TICKET); wr16(&ch[o + 2U], ticket_len); o += 4U;
        memcpy(&ch[o], ticket, ticket_len); o += ticket_len;
        /* supported_groups + signature_algorithms + EMS + reneg_info */
        ch[o++] = 0x00U; ch[o++] = 0x0AU; ch[o++] = 0x00U; ch[o++] = 0x04U;
        ch[o++] = 0x00U; ch[o++] = 0x02U; ch[o++] = 0x00U; ch[o++] = 0x17U;
        ch[o++] = 0x00U; ch[o++] = 0x0DU; ch[o++] = 0x00U; ch[o++] = 0x04U;
        ch[o++] = 0x00U; ch[o++] = 0x02U; ch[o++] = 0x04U; ch[o++] = 0x03U;
        ch[o++] = 0x00U; ch[o++] = 0x17U; ch[o++] = 0x00U; ch[o++] = 0x00U;
        ch[o++] = 0xFFU; ch[o++] = 0x01U; ch[o++] = 0x00U; ch[o++] = 0x01U; ch[o++] = 0x00U;
        wr16(&ch[ext_start], o - ext_start - 2U);
        wr24(&ch[1], o - 4U);

        LB_RUN(inject_record(&pair, 0, REC_HANDSHAKE, ch, o));
        LB_CHECK_OK(noxtls_tls12_recv_client_hello(pair.server.t12));
        LB_CHECK_EQ(lb_field_tls12_resumed(pair.server.t12), 0);
        lb_pair_free(&pair);
    }

    noxtls_tls12_session_stores_clear();
    return lb_expect_no_leak(base, "server resume policy");
}

/* NX-B20: Full RFC 6960 OCSP stapling verification (good, delegated id-kp-OCSPSigning,
 * dummy stub, forged sig, revoked, unknown, wrong serial, missing EKU, expired). */
static int run_ocsp_case(const uint8_t *ca_der, uint32_t ca_len,
                         const uint8_t *leaf_der, uint32_t leaf_len,
                         const uint8_t *ocsp_der, uint32_t ocsp_len,
                         int expect_ok, uint8_t expect_alert)
{
    const uint8_t *chain_ders[1] = { ca_der };
    uint32_t chain_lens[1] = { ca_len };
    lb_pair_t pair;
    lb_cfg_t cfg;
    const uint8_t *got = NULL;
    uint32_t got_len = 0U;
    int hs_rc = 0;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.send_chain = 0;
    LB_RUN(lb_pair_init(&pair, &cfg));
    pair.server.t12->server_cert = (uint8_t *)(uintptr_t)leaf_der;
    pair.server.t12->server_cert_len = leaf_len;
    noxtls_tls12_set_server_ecdsa_leaf_certificate(pair.server.t12, leaf_der, leaf_len);
    noxtls_tls12_set_server_certificate_chain(pair.server.t12, chain_ders, chain_lens, 1U);
    noxtls_tls12_set_client_request_ocsp_status(pair.client.t12, 1);
    noxtls_tls12_set_server_ocsp_response(pair.server.t12, ocsp_der, ocsp_len);
    hs_rc = lb_pair_handshake(&pair);
    if(expect_ok != 0) {
        LB_CHECK_EQ(hs_rc, 0);
        LB_CHECK_OK(noxtls_tls12_get_peer_ocsp_response(pair.client.t12, &got, &got_len));
        LB_CHECK_EQ(got_len, ocsp_len);
        LB_CHECK(memcmp(got, ocsp_der, ocsp_len) == 0);
    } else {
        LB_CHECK(hs_rc != 0);
        LB_CHECK(noxtls_tls12_get_peer_ocsp_response(pair.client.t12, &got, &got_len) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK(got == NULL);
        if(expect_alert != 0U) {
            const lb_pipe_t *p = &pair.link->to_server;
            uint32_t off = 0U;
            int found_alert = 0;
            while((off + 5U) <= p->wr) {
                uint32_t rl = ((uint32_t)p->data[off + 3U] << 8U) | (uint32_t)p->data[off + 4U];
                if((p->data[off] == REC_ALERT) && (rl == 2U) && ((off + 7U) <= p->wr) &&
                   (p->data[off + 5U] == TLS_ALERT_LEVEL_FATAL) &&
                   (p->data[off + 6U] == expect_alert)) {
                    found_alert = 1;
                    break;
                }
                off += 5U + rl;
            }
            LB_CHECK_EQ(found_alert, 1);
        }
    }
    lb_pair_free(&pair);
    return 0;
}

static int t_ocsp_verification_policy(void)
{
#if NOXTLS_HAVE_CERT_WRITE
    static const uint8_t oid_ec_pk[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    static const uint8_t oid_ecdsa_sha256[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U };
    static const uint8_t dummy_stub[] = { 0x30U, 0x03U, 0x0AU, 0x01U, 0x00U };
    static const uint8_t ca_ser[] = { 0x10U, 0x01U };
    static const uint8_t leaf_ser[] = { 0x10U, 0x02U };
    static const uint8_t resp_ok_ser[] = { 0x10U, 0x03U };
    static const uint8_t resp_bad_ser[] = { 0x10U, 0x04U };
    static const uint8_t *const leaf_san[1] = { (const uint8_t *)"server.test" };
    uint8_t ca_dn[64], leaf_dn[64], resp_dn[64];
    uint32_t ca_dn_len = 0U, leaf_dn_len = 0U, resp_dn_len = 0U;
    uint8_t ca_der[1024], leaf_der[1024], resp_ok_der[1024], resp_bad_der[1024];
    uint32_t ca_len = 0U, leaf_len = 0U, resp_ok_len = 0U, resp_bad_len = 0U;
    uint8_t ocsp[2200];
    uint32_t ocsp_len = 0U;
    ecc_key_t ca_key, resp_key;
    uint8_t resp_pub[65];
    x509_certificate_t ca_cert, leaf_cert, resp_ok_cert, resp_bad_cert;
    x509_private_key_t pk;
    const uint8_t *trust_ders[1];
    uint32_t trust_lens[1];
    size_t base;

    noxtls_tls12_session_stores_clear();
    LB_CHECK_OK(noxtls_x509_dn_from_cn((const uint8_t *)"OCSP Audit CA", ca_dn, (uint32_t)sizeof(ca_dn), &ca_dn_len));
    LB_CHECK_OK(noxtls_x509_dn_from_cn((const uint8_t *)"server.test", leaf_dn, (uint32_t)sizeof(leaf_dn), &leaf_dn_len));
    LB_CHECK_OK(noxtls_x509_dn_from_cn((const uint8_t *)"OCSP Responder", resp_dn, (uint32_t)sizeof(resp_dn), &resp_dn_len));

    /* CA (key = lb_ec_csr_key / lb_ec_csr_point) */
    LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        ca_ser, (uint32_t)sizeof(ca_ser), ca_dn, ca_dn_len, ca_dn, ca_dn_len,
        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z",
        oid_ec_pk, (uint32_t)sizeof(oid_ec_pk), lb_ec_csr_point, lb_ec_csr_point_len,
        oid_ecdsa_sha256, (uint32_t)sizeof(oid_ecdsa_sha256), lb_ec_csr_key, lb_ec_csr_key_len,
        NOXTLS_HASH_SHA_256, NULL, 0U,
        (uint16_t)(X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_DIGITAL_SIGNATURE), 1, 0, 0U,
        NULL, 0U, ca_der, (uint32_t)sizeof(ca_der), &ca_len));
    /* Server leaf (key = lb_ec_server_key / lb_ec_server_point, signed by CA) */
    LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        leaf_ser, (uint32_t)sizeof(leaf_ser), ca_dn, ca_dn_len, leaf_dn, leaf_dn_len,
        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z",
        oid_ec_pk, (uint32_t)sizeof(oid_ec_pk), lb_ec_server_point, lb_ec_server_point_len,
        oid_ecdsa_sha256, (uint32_t)sizeof(oid_ecdsa_sha256), lb_ec_csr_key, lb_ec_csr_key_len,
        NOXTLS_HASH_SHA_256, leaf_san, 1U,
        (uint16_t)X509_KEY_USAGE_DIGITAL_SIGNATURE, 0, X509_BC_PATH_LEN_ABSENT, X509_EKU_SERVER_AUTH,
        NULL, 0U, leaf_der, (uint32_t)sizeof(leaf_der), &leaf_len));
    trust_ders[0] = ca_der;
    trust_lens[0] = ca_len;
    LB_RUN(lb_trust_set(trust_ders, trust_lens, 1U));
    base = lb_alloc_live_bytes();

    memset(&resp_key, 0, sizeof(resp_key));
    LB_CHECK_OK(noxtls_ecc_key_generate(&resp_key, NOXTLS_ECC_SECP256R1));
    resp_pub[0] = 0x04U;
    memcpy(&resp_pub[1], resp_key.Q.x, 32U);
    memcpy(&resp_pub[33], resp_key.Q.y, 32U);
    /* Valid delegated responder (distinct P-256 key, EKU = id-kp-OCSPSigning, signed by CA) */
    LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        resp_ok_ser, (uint32_t)sizeof(resp_ok_ser), ca_dn, ca_dn_len, resp_dn, resp_dn_len,
        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z",
        oid_ec_pk, (uint32_t)sizeof(oid_ec_pk), resp_pub, 65U,
        oid_ecdsa_sha256, (uint32_t)sizeof(oid_ecdsa_sha256), lb_ec_csr_key, lb_ec_csr_key_len,
        NOXTLS_HASH_SHA_256, NULL, 0U,
        (uint16_t)X509_KEY_USAGE_DIGITAL_SIGNATURE, 0, X509_BC_PATH_LEN_ABSENT, X509_EKU_OCSP_SIGNING,
        NULL, 0U, resp_ok_der, (uint32_t)sizeof(resp_ok_der), &resp_ok_len));
    /* Invalid delegated responder (lacks id-kp-OCSPSigning EKU -> EKU = serverAuth only) */
    LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        resp_bad_ser, (uint32_t)sizeof(resp_bad_ser), ca_dn, ca_dn_len, resp_dn, resp_dn_len,
        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z",
        oid_ec_pk, (uint32_t)sizeof(oid_ec_pk), resp_pub, 65U,
        oid_ecdsa_sha256, (uint32_t)sizeof(oid_ecdsa_sha256), lb_ec_csr_key, lb_ec_csr_key_len,
        NOXTLS_HASH_SHA_256, NULL, 0U,
        (uint16_t)X509_KEY_USAGE_DIGITAL_SIGNATURE, 0, X509_BC_PATH_LEN_ABSENT, X509_EKU_SERVER_AUTH,
        NULL, 0U, resp_bad_der, (uint32_t)sizeof(resp_bad_der), &resp_bad_len));

    memset(&ca_key, 0, sizeof(ca_key));
    (void)noxtls_x509_private_key_init(&pk);
    LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, lb_ec_csr_key, lb_ec_csr_key_len));
    LB_CHECK_OK(noxtls_x509_private_key_to_ecc_key(&pk, &ca_key));
    (void)noxtls_x509_private_key_free(&pk);

    (void)noxtls_x509_certificate_init(&ca_cert);
    (void)noxtls_x509_certificate_init(&leaf_cert);
    (void)noxtls_x509_certificate_init(&resp_ok_cert);
    (void)noxtls_x509_certificate_init(&resp_bad_cert);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&ca_cert, ca_der, ca_len));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf_cert, leaf_der, leaf_len));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&resp_ok_cert, resp_ok_der, resp_ok_len));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&resp_bad_cert, resp_bad_der, resp_bad_len));

    /* 1. Issuer-signed good -> PASS */
    LB_CHECK(audit_build_ocsp(&leaf_cert, &ca_cert, &ca_cert, &ca_key, 0, 0, 0, NULL, 0U,
                              ocsp, (uint32_t)sizeof(ocsp), &ocsp_len) != 0);
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, ocsp, ocsp_len, 1, 0U));
    noxtls_tls12_session_stores_clear();

    /* 2. Delegated id-kp-OCSPSigning responder -> PASS */
    LB_CHECK(audit_build_ocsp(&leaf_cert, &ca_cert, &resp_ok_cert, &resp_key, 0, 0, 0,
                              resp_ok_der, resp_ok_len, ocsp, (uint32_t)sizeof(ocsp), &ocsp_len) != 0);
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, ocsp, ocsp_len, 1, 0U));
    noxtls_tls12_session_stores_clear();

    /* 3. Dummy 5-byte stub -> REJECT */
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, dummy_stub, (uint32_t)sizeof(dummy_stub),
                         0, TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE));

    /* 4. Tampered signature -> REJECT */
    LB_CHECK(audit_build_ocsp(&leaf_cert, &ca_cert, &ca_cert, &ca_key, 0, 0, 0, NULL, 0U,
                              ocsp, (uint32_t)sizeof(ocsp), &ocsp_len) != 0);
    ocsp[ocsp_len - 1U] ^= 0x01U;
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, ocsp, ocsp_len,
                         0, TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE));

    /* 5. Revoked -> REJECT with certificate_revoked */
    LB_CHECK(audit_build_ocsp(&leaf_cert, &ca_cert, &ca_cert, &ca_key, 1, 0, 0, NULL, 0U,
                              ocsp, (uint32_t)sizeof(ocsp), &ocsp_len) != 0);
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, ocsp, ocsp_len,
                         0, TLS_ALERT_CERTIFICATE_REVOKED));

    /* 6. Unknown -> REJECT */
    LB_CHECK(audit_build_ocsp(&leaf_cert, &ca_cert, &ca_cert, &ca_key, 2, 0, 0, NULL, 0U,
                              ocsp, (uint32_t)sizeof(ocsp), &ocsp_len) != 0);
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, ocsp, ocsp_len,
                         0, TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE));

    /* 7. Wrong CertID serial -> REJECT */
    LB_CHECK(audit_build_ocsp(&leaf_cert, &ca_cert, &ca_cert, &ca_key, 0, 1, 0, NULL, 0U,
                              ocsp, (uint32_t)sizeof(ocsp), &ocsp_len) != 0);
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, ocsp, ocsp_len,
                         0, TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE));

    /* 8. Delegated responder missing id-kp-OCSPSigning EKU -> REJECT */
    LB_CHECK(audit_build_ocsp(&leaf_cert, &ca_cert, &resp_bad_cert, &resp_key, 0, 0, 0,
                              resp_bad_der, resp_bad_len, ocsp, (uint32_t)sizeof(ocsp), &ocsp_len) != 0);
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, ocsp, ocsp_len,
                         0, TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE));

#if NOXTLS_HAVE_TIME
    /* 9. Expired nextUpdate -> REJECT */
    LB_CHECK(audit_build_ocsp(&leaf_cert, &ca_cert, &ca_cert, &ca_key, 0, 0, 1, NULL, 0U,
                              ocsp, (uint32_t)sizeof(ocsp), &ocsp_len) != 0);
    LB_RUN(run_ocsp_case(ca_der, ca_len, leaf_der, leaf_len, ocsp, ocsp_len,
                         0, TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE));
#endif

    (void)noxtls_x509_certificate_free(&resp_bad_cert);
    (void)noxtls_x509_certificate_free(&resp_ok_cert);
    (void)noxtls_x509_certificate_free(&leaf_cert);
    (void)noxtls_x509_certificate_free(&ca_cert);
    (void)noxtls_ecc_key_free(&ca_key);
    (void)noxtls_ecc_key_free(&resp_key);
    noxtls_tls12_session_stores_clear();
    return lb_expect_no_leak(base, "ocsp verification policy");
#else
    return LB_SKIP;
#endif
}

/* NX-B21: Renegotiation across a cipher-suite switch preserves old active cipher/EtM until CCS,
 * and failed server renegotiation sends an encrypted alert and transitions to TLS_STATE_CLOSED. */
static int t_reneg_cipher_switch_and_encrypted_alerts(void)
{
    static const uint16_t k_gcm[] = { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 };
    static const uint16_t k_chacha[] = { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 };
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint8_t buf[64];
    uint32_t len = (uint32_t)sizeof(buf);
    uint8_t bad_ri[13];
    size_t base;

    LB_RUN(lb_trust_ec_root());
    noxtls_tls12_session_stores_clear();
    base = lb_alloc_live_bytes();

    /* Part 1: Failed server renegotiation emits an ENCRYPTED alert (record len > 2) and closes state. */
    LB_RUN(connected_pair(&pair, 0));
    bad_ri[0] = 12U;
    memset(&bad_ri[1], 0xEE, 12U);
    LB_RUN(send_reneg_client_hello(&pair, bad_ri, (uint32_t)sizeof(bad_ri)));
    LB_CHECK_EQ(lb_end_recv(&pair.server, buf, &len), NOXTLS_RETURN_TLS_ERROR);
    LB_CHECK_EQ(lb_field_state(&pair.server), TLS_STATE_CLOSED);
    LB_CHECK_EQ(first_record_type(&pair, 1), REC_ALERT);
    {
        const lb_pipe_t *p = &pair.link->to_client;
        uint32_t rec_len = ((uint32_t)p->data[p->rd + 3U] << 8U) | (uint32_t)p->data[p->rd + 4U];
        /* AES-128-GCM encrypted 2-byte alert = 8B explicit nonce + 2B alert + 16B tag = 26B (> 2B plaintext). */
        LB_CHECK(rec_len >= 26U);
    }
    lb_pair_free(&pair);

    /* Part 2: Server renegotiation switching cipher suite (AES-128-GCM -> ChaCha20-Poly1305) MUST keep
     * active_write_cipher_suite == AES-128-GCM for pre-CCS ServerHello/Cert/SKE/SHD so the peer can
     * decrypt every renegotiation handshake record under the OLD active keys! */
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.server_suites = k_gcm;
    cfg.server_suite_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_EQ(pair.server.t12->cipher_suite, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    LB_CHECK_EQ(pair.server.t12->active_write_cipher_suite, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);

    /* Switch server allowed suite to ChaCha20-Poly1305 and send HelloRequest. */
    noxtls_tls12_set_server_cipher_suites(pair.server.t12, k_chacha, 1U);
    LB_CHECK_OK(noxtls_tls12_send_hello_request(pair.server.t12));
    (void)lb_end_flush(&pair.server);
    pair.link->to_client.rd = pair.link->to_client.wr;
    pair.client.t12->server_seq_num += 1U; /* account for the skipped HelloRequest record */

    /* Craft renegotiation ClientHello offering ChaCha20-Poly1305 with valid previous_client_verify_data,
     * encrypted under the active AES-128-GCM client write key. */
    {
        uint8_t ri[13];
        uint8_t ch[256];
        uint8_t sealed[512];
        uint32_t sealed_len = (uint32_t)sizeof(sealed);
        uint32_t ch_len = 0U;
        uint32_t rec_off = 0U;
        uint32_t hs_records_decrypted = 0U;
        int saw_chacha_sh = 0;
        const lb_pipe_t *p = &pair.link->to_client;

        ri[0] = 12U;
        memcpy(&ri[1], pair.client.t12->previous_client_verify_data, 12U);
        ch_len = build_reneg_client_hello(ch, ri, (uint32_t)sizeof(ri));
        /* Patch the offered cipher suite in build_reneg_client_hello (offset 41..42) to ChaCha20-Poly1305. */
        wr16(&ch[41], TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
        LB_CHECK_OK(noxtls_tls12_encrypt_record(pair.client.t12, REC_HANDSHAKE, ch, ch_len, sealed, &sealed_len));
        LB_RUN(inject_record(&pair, 0, REC_HANDSHAKE, sealed, sealed_len));

        /* Drive server recv: parses ClientHello (pending suite = ChaCha20), sends ServerHello/Cert/SKE/SHD
         * encrypted under OLD active AES-128-GCM key, then blocks waiting for client CKE. */
        len = (uint32_t)sizeof(buf);
        (void)lb_end_recv(&pair.server, buf, &len);
        (void)lb_end_flush(&pair.server);
        LB_CHECK_EQ(pair.server.t12->cipher_suite, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
        LB_CHECK_EQ(pair.server.t12->active_write_cipher_suite, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        LB_CHECK_EQ(pair.server.t12->active_read_cipher_suite, TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);

        /* Decrypt EVERY server renegotiation record using the client's OLD active AES-128-GCM read key! */
        rec_off = p->rd;
        while((rec_off + 5U) <= p->wr) {
            uint8_t rtype = p->data[rec_off];
            uint32_t rlen = ((uint32_t)p->data[rec_off + 3U] << 8U) | (uint32_t)p->data[rec_off + 4U];
            uint8_t plain[4096];
            uint32_t plain_len = (uint32_t)sizeof(plain);
            LB_CHECK((rtype == REC_HANDSHAKE) || (rtype == REC_ALERT));
            LB_CHECK_OK(noxtls_tls12_decrypt_record(pair.client.t12, rtype,
                                                    &p->data[rec_off + 5U], rlen,
                                                    plain, &plain_len));
            if((rtype == REC_HANDSHAKE) && (plain_len >= 42U) && (plain[0] == 0x02U)) {
                uint8_t sid_len = plain[38];
                uint16_t chosen = (uint16_t)(((uint16_t)plain[39U + sid_len] << 8U) |
                                             (uint16_t)plain[40U + sid_len]);
                if(chosen == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256) {
                    saw_chacha_sh = 1;
                }
            }
            if(rtype == REC_HANDSHAKE) {
                hs_records_decrypted += 1U;
            }
            rec_off += 5U + rlen;
        }
        LB_CHECK(hs_records_decrypted >= 4U); /* ServerHello + Certificate + SKE + ServerHelloDone */
        LB_CHECK_EQ(saw_chacha_sh, 1);
    }
    lb_pair_free(&pair);
    noxtls_tls12_session_stores_clear();
    return lb_expect_no_leak(base, "reneg cipher switch");
}

/* NX-B13 (TLS 1.2): Custom client_verify_policy with required_eku == 0 MUST still enforce
 * X509_EKU_CLIENT_AUTH and reject a serverAuth-only client certificate. */
static int t_mtls_custom_policy_enforces_client_auth_eku(void)
{
#if NOXTLS_HAVE_CERT_WRITE
    static const uint8_t oid_ec_pk[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    static const uint8_t oid_ecdsa_sha256[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U };
    static const uint8_t ca_ser[] = { 0x20U, 0x01U };
    static const uint8_t cli_ser[] = { 0x20U, 0x02U };
    uint8_t ca_dn[64], cli_dn[64];
    uint32_t ca_dn_len = 0U, cli_dn_len = 0U;
    uint8_t ca_der[1024], cli_der[1024];
    uint32_t ca_len = 0U, cli_len = 0U;
    const uint8_t *trust_ders[2];
    uint32_t trust_lens[2];
    noxtls_x509_verify_policy_t custom_policy;
    lb_pair_t pair;
    lb_cfg_t cfg;
    size_t base;

    noxtls_tls12_session_stores_clear();
    LB_CHECK_OK(noxtls_x509_dn_from_cn((const uint8_t *)"mTLS EKU CA", ca_dn, (uint32_t)sizeof(ca_dn), &ca_dn_len));
    LB_CHECK_OK(noxtls_x509_dn_from_cn((const uint8_t *)"server-only-cli", cli_dn, (uint32_t)sizeof(cli_dn), &cli_dn_len));
    LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        ca_ser, (uint32_t)sizeof(ca_ser), ca_dn, ca_dn_len, ca_dn, ca_dn_len,
        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z",
        oid_ec_pk, (uint32_t)sizeof(oid_ec_pk), lb_ec_csr_point, lb_ec_csr_point_len,
        oid_ecdsa_sha256, (uint32_t)sizeof(oid_ecdsa_sha256), lb_ec_csr_key, lb_ec_csr_key_len,
        NOXTLS_HASH_SHA_256, NULL, 0U,
        (uint16_t)(X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_DIGITAL_SIGNATURE), 1, 0, 0U,
        NULL, 0U, ca_der, (uint32_t)sizeof(ca_der), &ca_len));
    /* Client cert with key = lb_ec_server_point/ec_server, EKU = SERVER_AUTH ONLY (no CLIENT_AUTH). */
    LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        cli_ser, (uint32_t)sizeof(cli_ser), ca_dn, ca_dn_len, cli_dn, cli_dn_len,
        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z",
        oid_ec_pk, (uint32_t)sizeof(oid_ec_pk), lb_ec_server_point, lb_ec_server_point_len,
        oid_ecdsa_sha256, (uint32_t)sizeof(oid_ecdsa_sha256), lb_ec_csr_key, lb_ec_csr_key_len,
        NOXTLS_HASH_SHA_256, NULL, 0U,
        (uint16_t)X509_KEY_USAGE_DIGITAL_SIGNATURE, 0, X509_BC_PATH_LEN_ABSENT, X509_EKU_SERVER_AUTH,
        NULL, 0U, cli_der, (uint32_t)sizeof(cli_der), &cli_len));

    trust_ders[0] = lb_ec_root_cert;
    trust_lens[0] = lb_ec_root_cert_len;
    trust_ders[1] = ca_der;
    trust_lens[1] = ca_len;
    LB_RUN(lb_trust_set(trust_ders, trust_lens, 2U));
    base = lb_alloc_live_bytes();

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.client_auth = 2;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_set_client_cert_ecdsa(pair.client.t12, cli_der, cli_len, &g_lb_keys.ec_server));
    memset(&custom_policy, 0, sizeof(custom_policy));
    custom_policy.required_eku = 0U; /* Caller omitted CLIENT_AUTH; TLS 1.2 must still enforce it! */
    noxtls_tls12_set_client_verify_policy(pair.server.t12, &custom_policy);

    LB_CHECK(lb_pair_handshake(&pair) != 0);
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "mtls client_auth eku");
#else
    return LB_SKIP;
#endif
}

/* NX-B47: ClientHello >256B extensions still emit EMS & renegotiation_info; ServerHello rejects
 * unsolicited/duplicate/truncated/mismatched extensions; unsigned SKE fails closed. */
static int t_ch_ext_budget_sh_strict_and_no_unsigned_ske(void)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    char long_sni[220];
    uint8_t sh[96];
    uint32_t o = 0U;
    noxtls_return_t rc;
    size_t base;

    LB_RUN(lb_trust_ec_root());
    noxtls_tls12_session_stores_clear();
    base = lb_alloc_live_bytes();

    /* Part 1: ClientHello with >200B SNI exceeds old 256B extension cap and MUST still include EMS (0x0017). */
    memset(long_sni, 'a', sizeof(long_sni) - 1U);
    long_sni[60] = '.';
    long_sni[121] = '.';
    long_sni[182] = '.';
    long_sni[sizeof(long_sni) - 1U] = '\0';
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.sni = long_sni;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_send_client_hello(pair.client.t12));
    (void)lb_end_flush(&pair.client);
    /* Verify server parses the ClientHello and sees EMS + renegotiation_info. */
    LB_CHECK_OK(noxtls_tls12_recv_client_hello(pair.server.t12));
    LB_CHECK_EQ(pair.server.t12->extended_master_secret_offered, 1U);
    LB_CHECK_EQ(pair.server.t12->client_secure_renegotiation_offered, 1U);
    lb_pair_free(&pair);

    /* Part 2: ServerHello with unsolicited encrypt_then_mac (0x0016) -> fatal unsupported_extension. */
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_send_client_hello(pair.client.t12));
    (void)lb_end_flush(&pair.client);
    pair.link->to_server.rd = pair.link->to_server.wr;
    o = 4U;
    sh[0] = 0x02U; sh[o++] = 0x03U; sh[o++] = 0x03U;
    lb_fill_pattern(&sh[o], 32U, 0x33U); o += 32U;
    sh[o++] = 0x00U;
    wr16(&sh[o], TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256); o += 2U;
    sh[o++] = 0x00U;
    wr16(&sh[o], 4U); o += 2U;
    sh[o++] = 0x00U; sh[o++] = 0x16U; sh[o++] = 0x00U; sh[o++] = 0x00U; /* unsolicited EtM on GCM */
    wr24(&sh[1], o - 4U);
    LB_RUN(inject_record(&pair, 1, REC_HANDSHAKE, sh, o));
    rc = noxtls_tls12_recv_server_hello(pair.client.t12);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(first_record_type(&pair, 0), REC_ALERT);
    lb_pair_free(&pair);

    /* Part 3: ServerHello with duplicate extended_master_secret -> fatal decode_error/illegal_parameter. */
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_send_client_hello(pair.client.t12));
    (void)lb_end_flush(&pair.client);
    pair.link->to_server.rd = pair.link->to_server.wr;
    o = 4U;
    sh[0] = 0x02U; sh[o++] = 0x03U; sh[o++] = 0x03U;
    lb_fill_pattern(&sh[o], 32U, 0x44U); o += 32U;
    sh[o++] = 0x00U;
    wr16(&sh[o], TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256); o += 2U;
    sh[o++] = 0x00U;
    wr16(&sh[o], 8U); o += 2U;
    sh[o++] = 0x00U; sh[o++] = 0x17U; sh[o++] = 0x00U; sh[o++] = 0x00U;
    sh[o++] = 0x00U; sh[o++] = 0x17U; sh[o++] = 0x00U; sh[o++] = 0x00U;
    wr24(&sh[1], o - 4U);
    LB_RUN(inject_record(&pair, 1, REC_HANDSHAKE, sh, o));
    rc = noxtls_tls12_recv_server_hello(pair.client.t12);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(first_record_type(&pair, 0), REC_ALERT);
    lb_pair_free(&pair);

    /* Part 4: ServerHello with mismatched max_fragment_length code (offered 2, got 3) -> fatal. */
    cfg.max_fragment_code = 2U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_send_client_hello(pair.client.t12));
    (void)lb_end_flush(&pair.client);
    pair.link->to_server.rd = pair.link->to_server.wr;
    o = 4U;
    sh[0] = 0x02U; sh[o++] = 0x03U; sh[o++] = 0x03U;
    lb_fill_pattern(&sh[o], 32U, 0x55U); o += 32U;
    sh[o++] = 0x00U;
    wr16(&sh[o], TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256); o += 2U;
    sh[o++] = 0x00U;
    wr16(&sh[o], 5U); o += 2U;
    sh[o++] = 0x00U; sh[o++] = 0x01U; sh[o++] = 0x00U; sh[o++] = 0x01U; sh[o++] = 0x03U;
    wr24(&sh[1], o - 4U);
    LB_RUN(inject_record(&pair, 1, REC_HANDSHAKE, sh, o));
    rc = noxtls_tls12_recv_server_hello(pair.client.t12);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(first_record_type(&pair, 0), REC_ALERT);
    lb_pair_free(&pair);

    /* Part 5: ECDHE SKE without signing key must fail closed with fatal handshake_failure (no 00 00 00 00). */
    cfg.max_fragment_code = 0U;
    cfg.server_auth = LB_AUTH_NONE;
    LB_RUN(lb_pair_init(&pair, &cfg));
    pair.server.t12->cipher_suite = TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    {
        tls_ecdhe_context_t ecdhe;
        memset(&ecdhe, 0, sizeof(ecdhe));
        LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&ecdhe, TLS_NAMED_GROUP_SECP256R1));
        LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&ecdhe));
        rc = noxtls_tls12_ecdhe_send_server_key_exchange(pair.server.t12, &ecdhe);
        (void)noxtls_tls_ecdhe_context_free(&ecdhe);
    }
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(count_records(&pair, 1, REC_HANDSHAKE), 0U);
    LB_CHECK_EQ(first_record_type(&pair, 1), REC_ALERT);
    lb_pair_free(&pair);

    return lb_expect_no_leak(base, "ch/sh/ske hardening");
}

/* NX-B48 & NX-B57: tls12_derive_keys fails closed on unknown suite, client rejects unexpected
 * post-handshake Handshake records, and TLS_CLIENT_KEY_EXCHANGE_MAX_LEN >= 1088U. */
static int t_unknown_suite_and_post_hs_handshake_rejected(void)
{
    static const uint8_t k_bogus_hs[] = { 0x02U, 0x00U, 0x00U, 0x04U, 0x03U, 0x03U, 0x00U, 0x00U };
    lb_pair_t pair;
    uint8_t sealed[64];
    uint32_t sealed_len = (uint32_t)sizeof(sealed);
    uint8_t buf[64];
    uint32_t len = (uint32_t)sizeof(buf);
    noxtls_return_t rc;
    size_t base;

    /* NX-B57 compile/value check */
    LB_CHECK(TLS_CLIENT_KEY_EXCHANGE_MAX_LEN >= 1088U);

    LB_RUN(lb_trust_ec_root());
    noxtls_tls12_session_stores_clear();
    base = lb_alloc_live_bytes();

    /* NX-B48a: tls12_derive_keys() must fail closed on unknown cipher suite (no silent AES-128-CBC fallback). */
    LB_RUN(connected_pair(&pair, 0));
    pair.client.t12->cipher_suite = 0xDEADU;
    LB_CHECK_EQ(tls12_derive_keys(pair.client.t12), NOXTLS_RETURN_NOT_SUPPORTED);
    lb_pair_free(&pair);

    /* NX-B48b: Client rejects unexpected post-handshake TLS_RECORD_HANDSHAKE (ServerHello) fatally. */
    LB_RUN(connected_pair(&pair, 0));
    LB_CHECK_OK(noxtls_tls12_encrypt_record(pair.server.t12, REC_HANDSHAKE,
                                            k_bogus_hs, (uint32_t)sizeof(k_bogus_hs),
                                            sealed, &sealed_len));
    LB_RUN(inject_record(&pair, 1, REC_HANDSHAKE, sealed, sealed_len));
    rc = lb_end_recv(&pair.client, buf, &len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(lb_field_state(&pair.client), TLS_STATE_CLOSED);
    LB_CHECK_EQ(first_record_type(&pair, 0), REC_ALERT);
    lb_pair_free(&pair);

    return lb_expect_no_leak(base, "unknown suite & post-hs hs");
}

static const lb_test_case_t k_cases[] = {
    { "tls12_heartbeat_relabel_fatal", t_heartbeat_relabel_fatal },
    { "tls12_heartbeat_shaped_app_data", t_heartbeat_shaped_app_data },
    { "tls12_forged_handshake_record_closes", t_forged_handshake_record_closes },
    { "tls12_forged_alert_record_closes", t_forged_alert_record_closes },
    { "tls12_failed_resumption_discards_session", t_failed_resumption_discards_session },
    { "tls12_reneg_requires_verify_data", t_reneg_requires_verify_data },
    { "tls12_reneg_correct_verify_data_proceeds", t_reneg_correct_verify_data_proceeds },
    { "tls12_reneg_peer_alert", t_reneg_peer_alert },
    { "tls12_dhe_context_free_wipes", t_dhe_context_free_wipes },
    { "tls12_ecdhe_recv_skx_empty_record", t_ecdhe_recv_skx_empty_record },
    { "tls_extension_lists_bounded", t_extension_lists_bounded },
    { "unified_no_tls12_retry_after_tls13_failure", t_unified_no_tls12_retry },
    { "dtls12_accept_idle_returns", t_dtls12_accept_idle_returns },
    { "tls12_downgrade_canary_rejected", t_downgrade_canary_rejected },
    { "tls12_ccs_rejects_pre_ccs_appdata_and_handles_alert", t_ccs_rejects_pre_ccs_appdata_and_handles_alert },
    { "tls12_abbreviated_resume_param_mismatch_fatal", t_abbreviated_resume_param_mismatch_fatal },
    { "tls12_server_resume_sni_suite_ems_policy", t_server_resume_sni_suite_ems_policy },
    { "tls12_ocsp_verification_policy", t_ocsp_verification_policy },
    { "tls12_reneg_cipher_switch_and_encrypted_alerts", t_reneg_cipher_switch_and_encrypted_alerts },
    { "tls12_mtls_custom_policy_enforces_client_auth_eku", t_mtls_custom_policy_enforces_client_auth_eku },
    { "tls12_ch_ext_budget_sh_strict_and_no_unsigned_ske", t_ch_ext_budget_sh_strict_and_no_unsigned_ske },
    { "tls12_unknown_suite_and_post_hs_handshake_rejected", t_unknown_suite_and_post_hs_handshake_rejected },
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "tls12_audit", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

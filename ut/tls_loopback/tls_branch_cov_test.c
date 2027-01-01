/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    tls_branch_cov_test.c
* Summary: Targeted branch-coverage tests for noxtls_tls13_hqc.c,
*          noxtls_tls13_psk.c, noxtls_tls_unified.c, noxtls_tls_key_exchange.c,
*          noxtls_dtls_common.c, and noxtls_tls_record.c.
*****************************************************************************/

#include "lb_fixture.h"
#include "noxtls_tls_key_exchange.h"
#include "noxtls_tls13_psk.h"
#if NOXTLS_FEATURE_HQC
#include "noxtls_tls13_hqc.h"
#endif
#if NOXTLS_FEATURE_DTLS
#include "noxtls_dtls_common.h"
#endif
#include "noxtls_tls_unified.h"

#include <string.h>

/* ========================================================================= */
/* 1. HQC hybrid share / encaps / decaps happy + error branches              */
/* ========================================================================= */
static int t_branch_hqc(void)
{
#if NOXTLS_FEATURE_HQC && NOXTLS_FEATURE_TLS13
    static const uint16_t k_groups[] = {
        TLS_NAMED_GROUP_HQCKEM128,
        TLS_NAMED_GROUP_HQCKEM192,
        TLS_NAMED_GROUP_HQCKEM256,
#if NOXTLS_FEATURE_X25519
        TLS_NAMED_GROUP_HQCKEM192X25519,
#endif
#if NOXTLS_FEATURE_X448
        TLS_NAMED_GROUP_HQCKEM256X448,
#endif
#if NOXTLS_FEATURE_ML_KEM
        TLS_NAMED_GROUP_HQCKEM192MLKEM768,
        TLS_NAMED_GROUP_HQCKEM256MLKEM1024,
#if NOXTLS_FEATURE_X25519
        TLS_NAMED_GROUP_HQCKEM192MLKEM768X25519,
#endif
#if NOXTLS_FEATURE_X448
        TLS_NAMED_GROUP_HQCKEM256MLKEM1024X448,
#endif
#endif
    };
    static tls13_context_t cli, srv;
    static uint8_t srv_out[16384];
    tls13_key_share_entry_t peer_share;
    uint32_t i;
    size_t base = lb_alloc_live_bytes();

    /* Unknown group lookup returns NULL. */
    LB_CHECK(tls13_hqc_group(0x001DU) == NULL);

    /* NULL / invalid context argument checks. */
    LB_CHECK_EQ(tls13_hqc_make_client_share(NULL), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(tls13_hqc_server_encaps(NULL, &peer_share, srv_out), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(tls13_hqc_client_decaps(NULL, &peer_share), NOXTLS_RETURN_NULL);

    LB_CHECK_OK(noxtls_tls13_context_init(&cli, TLS_ROLE_CLIENT));
    LB_CHECK_OK(noxtls_tls13_context_init(&srv, TLS_ROLE_SERVER));
    cli.hqc_group = 0xFFFFU;
    srv.hqc_group = 0xFFFFU;
    LB_CHECK_EQ(tls13_hqc_make_client_share(&cli), NOXTLS_RETURN_INVALID_PARAM);
    (void)memset(&peer_share, 0, sizeof(peer_share));
    LB_CHECK_EQ(tls13_hqc_server_encaps(&srv, &peer_share, srv_out), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(tls13_hqc_client_decaps(&cli, &peer_share), NOXTLS_RETURN_INVALID_PARAM);

    for (i = 0U; i < (uint32_t)(sizeof(k_groups) / sizeof(k_groups[0])); i += 1U) {
        const tls13_hqc_group_t *g = tls13_hqc_group(k_groups[i]);
        uint32_t c_len, s_len;
        LB_CHECK(g != NULL);
        c_len = tls13_hqc_client_share_len(g);
        s_len = tls13_hqc_server_share_len(g);
        LB_CHECK(c_len > 0U && s_len > 0U && s_len <= sizeof(srv_out));

        cli.hqc_group = g->group;
        srv.hqc_group = g->group;

        /* Calling make_client_share twice exercises HRR old-share cleanup branch. */
        LB_CHECK_OK(tls13_hqc_make_client_share(&cli));
        LB_CHECK_OK(tls13_hqc_make_client_share(&cli));
        LB_CHECK_EQ(cli.hs->client_key_shares_count, 1U);
        LB_CHECK_EQ(cli.hs->client_key_shares[0].key_exchange_len, c_len);

        /* Server encaps happy path. */
        LB_CHECK_OK(tls13_hqc_server_encaps(&srv, &cli.hs->client_key_shares[0], srv_out));

        /* Client decaps happy path + shared secrets match. */
        peer_share.group = g->group;
        peer_share.key_exchange = srv_out;
        peer_share.key_exchange_len = (uint16_t)s_len;
        LB_CHECK_OK(tls13_hqc_client_decaps(&cli, &peer_share));
        LB_CHECK_EQ(cli.hs->hybrid_shared_secret_len, srv.hs->hybrid_shared_secret_len);
        LB_CHECK(memcmp(cli.hs->hybrid_shared_secret, srv.hs->hybrid_shared_secret,
                        cli.hs->hybrid_shared_secret_len) == 0);

        /* Error branches: wrong group, wrong len, NULL key_exchange. */
        peer_share.group = (uint16_t)(g->group ^ 1U);
        LB_CHECK_EQ(tls13_hqc_server_encaps(&srv, &peer_share, srv_out), NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
        LB_CHECK_EQ(tls13_hqc_client_decaps(&cli, &peer_share), NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
        peer_share.group = g->group;
        peer_share.key_exchange_len = (uint16_t)(s_len - 1U);
        LB_CHECK_EQ(tls13_hqc_client_decaps(&cli, &peer_share), NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
        peer_share.key_exchange = NULL;
        peer_share.key_exchange_len = (uint16_t)s_len;
        LB_CHECK_EQ(tls13_hqc_client_decaps(&cli, &peer_share), NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);

        /* For hybrid ECDH groups, all-zero ECDH share triggers low-order rejection. */
        if (g->ecdh_len > 0U) {
            uint8_t saved[56];
            uint32_t ecdh_off_c = c_len - g->ecdh_len;
            uint32_t ecdh_off_s = s_len - g->ecdh_len;

            (void)memcpy(saved, &cli.hs->client_key_shares[0].key_exchange[ecdh_off_c], g->ecdh_len);
            (void)memset(&cli.hs->client_key_shares[0].key_exchange[ecdh_off_c], 0, g->ecdh_len);
            LB_CHECK_EQ(tls13_hqc_server_encaps(&srv, &cli.hs->client_key_shares[0], srv_out),
                        NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
            (void)memcpy(&cli.hs->client_key_shares[0].key_exchange[ecdh_off_c], saved, g->ecdh_len);

            /* Re-generate client keys and test decaps with zeroed server ECDH share. */
            LB_CHECK_OK(tls13_hqc_make_client_share(&cli));
            LB_CHECK_OK(tls13_hqc_server_encaps(&srv, &cli.hs->client_key_shares[0], srv_out));
            (void)memset(&srv_out[ecdh_off_s], 0, g->ecdh_len);
            peer_share.group = g->group;
            peer_share.key_exchange = srv_out;
            peer_share.key_exchange_len = (uint16_t)s_len;
            LB_CHECK(tls13_hqc_client_decaps(&cli, &peer_share) != NOXTLS_RETURN_SUCCESS);
        }
    }

    /* Client decaps with missing client_key_shares on ML-KEM hybrid group. */
#if NOXTLS_FEATURE_ML_KEM
    cli.hqc_group = TLS_NAMED_GROUP_HQCKEM192MLKEM768;
    srv.hqc_group = TLS_NAMED_GROUP_HQCKEM192MLKEM768;
    LB_CHECK_OK(tls13_hqc_make_client_share(&cli));
    LB_CHECK_OK(tls13_hqc_server_encaps(&srv, &cli.hs->client_key_shares[0], srv_out));
    cli.hs->client_key_shares_count = 0U;
    peer_share.group = TLS_NAMED_GROUP_HQCKEM192MLKEM768;
    peer_share.key_exchange = srv_out;
    peer_share.key_exchange_len = (uint16_t)tls13_hqc_server_share_len(tls13_hqc_group(cli.hqc_group));
    LB_CHECK_EQ(tls13_hqc_client_decaps(&cli, &peer_share), NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    cli.hs->client_key_shares_count = 1U;
#endif

    (void)noxtls_tls13_context_free(&cli);
    (void)noxtls_tls13_context_free(&srv);
    return lb_expect_no_leak(base, "hqc branches");
#else
    return LB_SKIP;
#endif
}

/* ========================================================================= */
/* 2. TLS 1.3 PSK binder, ClientHello parse, ticket store & derivation       */
/* ========================================================================= */
static uint32_t build_ch_with_psk(uint8_t *buf, int dtls, uint16_t binder_len, int bad_psk)
{
    uint32_t off = 0U;
    uint32_t ext_len_pos, body_len_pos;
    uint16_t psk_ext_len;
    uint8_t id[8] = { 't','e','s','t','-','p','s','k' };

    buf[off++] = TLS_HANDSHAKE_CLIENT_HELLO;
    body_len_pos = off;
    buf[off++] = 0U; buf[off++] = 0U; buf[off++] = 0U;
    /* version: TLS 1.2 (0x0303) or DTLS 1.2 (0xFEFD) */
    buf[off++] = dtls ? 0xFEU : 0x03U;
    buf[off++] = dtls ? 0xFDU : 0x03U;
    (void)memset(&buf[off], 0x42, 32U);
    off += 32U;
    buf[off++] = 0U; /* session_id len */
    if (dtls != 0) {
        buf[off++] = 0U; /* cookie len */
    }
    buf[off++] = 0U; buf[off++] = 2U; buf[off++] = 0x13U; buf[off++] = 0x01U; /* cipher suites */
    buf[off++] = 1U; buf[off++] = 0U; /* compression */
    ext_len_pos = off;
    off += 2U;

    /* pre_shared_key extension (type 41 = 0x0029) MUST be last. */
    buf[off++] = 0x00U; buf[off++] = 0x29U;
    psk_ext_len = (uint16_t)(2U + (2U + 8U + 4U) + 2U + (1U + binder_len));
    if (bad_psk == 1) {
        psk_ext_len = 2U; /* truncated */
    }
    buf[off++] = (uint8_t)(psk_ext_len >> 8U);
    buf[off++] = (uint8_t)(psk_ext_len & 0xFFU);
    if (bad_psk == 1) {
        buf[off++] = 0x00U; buf[off++] = 0x10U;
    } else {
        /* identities list len = 14 */
        buf[off++] = 0x00U; buf[off++] = 14U;
        buf[off++] = 0x00U; buf[off++] = 8U;
        (void)memcpy(&buf[off], id, 8U);
        off += 8U;
        buf[off++] = 0U; buf[off++] = 0U; buf[off++] = 0U; buf[off++] = 1U; /* obfuscated_ticket_age */
        /* binders list len = 1 + binder_len */
        buf[off++] = 0x00U; buf[off++] = (uint8_t)(1U + binder_len);
        buf[off++] = (uint8_t)binder_len;
        (void)memset(&buf[off], 0xAA, binder_len);
        off += binder_len;
    }

    {
        uint32_t ext_len = off - (ext_len_pos + 2U);
        uint32_t body_len = off - 4U;
        buf[ext_len_pos] = (uint8_t)(ext_len >> 8U);
        buf[ext_len_pos + 1U] = (uint8_t)(ext_len & 0xFFU);
        buf[body_len_pos] = (uint8_t)(body_len >> 16U);
        buf[body_len_pos + 1U] = (uint8_t)(body_len >> 8U);
        buf[body_len_pos + 2U] = (uint8_t)(body_len & 0xFFU);
    }
    return off;
}

static int t_branch_psk(void)
{
    uint8_t ch[256];
    uint32_t ch_len, b_off = 0U;
    uint16_t b_len = 0U, sel_id = 0U, id_len = 32U;
    uint8_t id_buf[32];
    tls13_psk_clienthello_t parsed;
    uint8_t psk[48], nonce[16], rms[48], ms[48], binder1[48], binder2[48], binding[TLS13_PSK_TICKET_BINDING_LEN];
    uint8_t transcript[64];
    const uint8_t *fail_step = NULL;
    int dtls;
    size_t base = lb_alloc_live_bytes();

    (void)memset(psk, 0x33, sizeof(psk));
    (void)memset(nonce, 0x55, sizeof(nonce));
    (void)memset(rms, 0x66, sizeof(rms));
    (void)memset(ms, 0x77, sizeof(ms));
    (void)memset(binding, 0x88, sizeof(binding));
    (void)memset(transcript, 0x99, sizeof(transcript));

    /* Mode check helper. */
    {
        uint8_t modes[3] = { 2U, 0U, 1U };
        LB_CHECK_EQ(noxtls_tls13_psk_mode_offered(modes, 3U, 0U), 1);
        LB_CHECK_EQ(noxtls_tls13_psk_mode_offered(modes, 3U, 1U), 1);
        LB_CHECK_EQ(noxtls_tls13_psk_mode_offered(modes, 3U, 2U), 0);
        LB_CHECK_EQ(noxtls_tls13_psk_mode_offered(NULL, 3U, 1U), 0);
        LB_CHECK_EQ(noxtls_tls13_psk_mode_offered(modes, 1U, 1U), 0);
    }

    /* Parse valid TLS & DTLS ClientHello + compute external & resumption binders (SHA-256 & SHA-384, with & without HRR prefix). */
    for (dtls = 0; dtls <= 1; dtls += 1) {
        ch_len = build_ch_with_psk(ch, dtls, 32U, 0);
        LB_CHECK_OK(tls13_psk_parse_clienthello(ch, ch_len, &parsed));
        LB_CHECK_EQ(parsed.count, 1U);

        id_len = sizeof(id_buf);
        LB_CHECK_OK(tls13_psk_find_clienthello_binder(ch, ch_len, 0U, &b_off, &b_len, &sel_id, id_buf, &id_len));
        LB_CHECK_EQ(b_len, 32U);
        LB_CHECK_EQ(id_len, 8U);

        /* Index out of range fails. */
        LB_CHECK(tls13_psk_find_clienthello_binder(ch, ch_len, 1U, &b_off, &b_len, &sel_id, NULL, NULL) != NOXTLS_RETURN_SUCCESS);

        LB_CHECK_OK(tls13_psk_compute_external_binder(NOXTLS_HASH_SHA_256, (uint8_t)dtls, psk, 32U,
                                                      ch, ch_len, b_off, b_len, binder1, NULL, 0U, &fail_step));
        LB_CHECK_OK(tls13_psk_compute_external_binder(NOXTLS_HASH_SHA_256, (uint8_t)dtls, psk, 32U,
                                                      ch, ch_len, b_off, b_len, binder2, transcript, sizeof(transcript), &fail_step));
        LB_CHECK(memcmp(binder1, binder2, 32U) != 0);

        LB_CHECK_OK(tls13_psk_compute_resumption_binder(NOXTLS_HASH_SHA_256, (uint8_t)dtls, psk, 32U, nonce, 16U,
                                                        ch, ch_len, b_off, b_len, binder1, NULL, 0U));
        LB_CHECK_OK(tls13_psk_compute_resumption_binder(NOXTLS_HASH_SHA_256, (uint8_t)dtls, psk, 32U, nonce, 16U,
                                                        ch, ch_len, b_off, b_len, binder2, transcript, sizeof(transcript)));
        LB_CHECK(memcmp(binder1, binder2, 32U) != 0);

#if NOXTLS_FEATURE_SHA384
        ch_len = build_ch_with_psk(ch, dtls, 48U, 0);
        LB_CHECK_OK(tls13_psk_find_clienthello_binder(ch, ch_len, 0U, &b_off, &b_len, &sel_id, NULL, NULL));
        LB_CHECK_OK(tls13_psk_compute_external_binder(NOXTLS_HASH_SHA_384, (uint8_t)dtls, psk, 48U,
                                                      ch, ch_len, b_off, b_len, binder1, transcript, sizeof(transcript), &fail_step));
        LB_CHECK_OK(tls13_psk_compute_resumption_binder(NOXTLS_HASH_SHA_384, (uint8_t)dtls, psk, 48U, nonce, 16U,
                                                        ch, ch_len, b_off, b_len, binder2, transcript, sizeof(transcript)));
#endif

        /* Derive resumption PSK from master secret and from RMS. */
        LB_CHECK_OK(tls13_psk_derive_resumption_psk(NOXTLS_HASH_SHA_256, (uint8_t)dtls, 32U, ms, transcript, 32U, nonce, 16U, binder1));
        LB_CHECK_OK(tls13_psk_derive_resumption_psk_from_rms(NOXTLS_HASH_SHA_256, (uint8_t)dtls, 32U, rms, nonce, 16U, binder2));
    }

    /* Malformed ClientHello & NULL checks. */
    ch_len = build_ch_with_psk(ch, 0, 32U, 1);
    LB_CHECK_EQ(tls13_psk_parse_clienthello(ch, ch_len, &parsed), NOXTLS_RETURN_BAD_DATA);
    LB_CHECK_EQ(tls13_psk_parse_clienthello(NULL, ch_len, &parsed), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(tls13_psk_parse_clienthello(ch, 10U, &parsed), NOXTLS_RETURN_BAD_DATA);
    ch[0] = 0x02U;
    LB_CHECK_EQ(tls13_psk_parse_clienthello(ch, ch_len, &parsed), NOXTLS_RETURN_BAD_DATA);

    /* Unsupported hash algorithm & NULL checks on binder/derive. */
    ch_len = build_ch_with_psk(ch, 0, 32U, 0);
    LB_CHECK_OK(tls13_psk_find_clienthello_binder(ch, ch_len, 0U, &b_off, &b_len, &sel_id, NULL, NULL));
    LB_CHECK(tls13_psk_compute_external_binder(NOXTLS_HASH_MD5, 0U, psk, 32U, ch, ch_len, b_off, b_len, binder1, NULL, 0U, &fail_step) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(tls13_psk_compute_resumption_binder(NOXTLS_HASH_MD5, 0U, psk, 32U, nonce, 16U, ch, ch_len, b_off, b_len, binder1, NULL, 0U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(tls13_psk_derive_resumption_psk(NOXTLS_HASH_SHA_256, 0U, 32U, NULL, transcript, 32U, nonce, 16U, binder1), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(tls13_psk_derive_resumption_psk_from_rms(NOXTLS_HASH_SHA_256, 0U, 32U, NULL, nonce, 16U, binder1), NOXTLS_RETURN_NULL);

    /* Ticket store: add, hit, wrong binding miss, unknown ID miss, remove, NULLs. */
    {
        uint8_t tid[TLS13_PSK_TICKET_ID_LEN];
        uint8_t wrong_bind[TLS13_PSK_TICKET_BINDING_LEN];
        tls13_psk_ticket_t out_tkt;
        uint32_t k;

        (void)memset(tid, 0xA1, sizeof(tid));
        (void)memcpy(wrong_bind, binding, sizeof(wrong_bind));
        wrong_bind[0] ^= 0xFFU;

        LB_CHECK_OK(tls13_psk_ticket_store_add(tid, TLS13_PSK_TICKET_ID_LEN, psk, 32U, nonce, 16U,
                                               0x12345678U, 0x1301U, binding, 3600U));
        LB_CHECK_OK(tls13_psk_ticket_store_get(tid, TLS13_PSK_TICKET_ID_LEN, binding, &out_tkt));
        LB_CHECK_EQ(out_tkt.cipher_suite, 0x1301U);
        LB_CHECK(tls13_psk_ticket_store_get(tid, TLS13_PSK_TICKET_ID_LEN, wrong_bind, &out_tkt) != NOXTLS_RETURN_SUCCESS);
        tls13_psk_ticket_store_remove(tid, TLS13_PSK_TICKET_ID_LEN);
        LB_CHECK(tls13_psk_ticket_store_get(tid, TLS13_PSK_TICKET_ID_LEN, binding, &out_tkt) != NOXTLS_RETURN_SUCCESS);

        /* Fill beyond store capacity to exercise eviction/overwrite branch. */
        for (k = 0U; k < (TLS13_PSK_TICKET_STORE_MAX + 2U); k += 1U) {
            tid[0] = (uint8_t)k;
            LB_CHECK_OK(tls13_psk_ticket_store_add(tid, TLS13_PSK_TICKET_ID_LEN, psk, 32U, nonce, 16U,
                                                   k, 0x1301U, binding, 3600U));
        }
        for (k = 0U; k < (TLS13_PSK_TICKET_STORE_MAX + 2U); k += 1U) {
            tid[0] = (uint8_t)k;
            tls13_psk_ticket_store_remove(tid, TLS13_PSK_TICKET_ID_LEN);
        }

        LB_CHECK(tls13_psk_ticket_store_add(NULL, 16U, psk, 32U, nonce, 16U, 0U, 0x1301U, binding, 60U) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK(tls13_psk_ticket_store_get(NULL, 16U, binding, &out_tkt) != NOXTLS_RETURN_SUCCESS);
        tls13_psk_ticket_store_remove(NULL, 16U);
    }

    return lb_expect_no_leak(base, "psk branches");
}

/* ========================================================================= */
/* 3. Unified API setters, getters, DTLS unified & error branches            */
/* ========================================================================= */
static int t_branch_unified(void)
{
    static noxtls_tls_connection_t conn;
    uint16_t suites[1] = { 0x1301U };
    uint16_t groups[1] = { TLS_NAMED_GROUP_X25519 };
    uint16_t sigs[1] = { 0x0403U };
    const uint8_t *alpn[1] = { (const uint8_t *)"h2" };
    uint8_t buf[32];
    uint32_t len = sizeof(buf);
    const uint8_t *der = NULL;
    uint32_t der_len = 0U;
    size_t base = lb_alloc_live_bytes();

    /* NULL argument rejections across unified API. */
    LB_CHECK_EQ(noxtls_tls_connection_init(NULL, TLS_ROLE_CLIENT), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_init_version(NULL, TLS_ROLE_CLIENT, TLS_VERSION_1_3), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_free(NULL), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_set_version_range(NULL, TLS_VERSION_1_2, TLS_VERSION_1_3), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_set_io_callbacks(NULL, NULL, NULL, NULL), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_set_io_mode(NULL, TLS_IO_MODE_NON_BLOCKING), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_set_io_tx_queue_limit(NULL, 4096U), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_flush(NULL), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_set_time_callback(NULL, NULL), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(noxtls_tls_connection_get_version(NULL), 0U);
    LB_CHECK_EQ(noxtls_tls_connection_is_cnsa2(NULL), 0);
    LB_CHECK_EQ(noxtls_tls_connection_set_cnsa2_mode(NULL, NOXTLS_TLS13_CNSA2_DISABLED), NOXTLS_RETURN_NULL);
#if NOXTLS_FEATURE_HQC
    LB_CHECK_EQ(noxtls_tls_connection_set_hqc_group(NULL, TLS_NAMED_GROUP_HQCKEM128), NOXTLS_RETURN_NULL);
#endif

    /* Invalid version in init_version. */
    LB_CHECK(noxtls_tls_connection_init_version(&conn, TLS_ROLE_CLIENT, 0x0300U) != NOXTLS_RETURN_SUCCESS);

    /* Client connection: version range, allowlists, pre-handshake ops, role mismatches. */
    LB_CHECK_OK(noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT));
    LB_CHECK(noxtls_tls_connection_set_version_range(&conn, TLS_VERSION_1_3, TLS_VERSION_1_2) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_tls_connection_set_version_range(&conn, 0x0300U, TLS_VERSION_1_3) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_OK(noxtls_tls_connection_set_version_range(&conn, TLS_VERSION_1_2, TLS_VERSION_1_3));
#if NOXTLS_CNSA2_TLS13
    LB_CHECK_OK(noxtls_tls_connection_set_cnsa2_mode(&conn, NOXTLS_TLS13_CNSA2_STRICT));
#elif (NOXTLS_FEATURE_ML_KEM && NOXTLS_FEATURE_ML_DSA && NOXTLS_FEATURE_AES_GCM && \
       NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_SHA384 && NOXTLS_FEATURE_SHA3 && \
       NOXTLS_TLS13_PEER_CERTIFICATES)
    LB_CHECK_OK(noxtls_tls_connection_set_cnsa2_mode(&conn, NOXTLS_TLS13_CNSA2_PREFER));
    LB_CHECK_OK(noxtls_tls_connection_set_cnsa2_mode(&conn, NOXTLS_TLS13_CNSA2_DISABLED));
#else
    LB_CHECK_EQ(noxtls_tls_connection_set_cnsa2_mode(&conn, NOXTLS_TLS13_CNSA2_PREFER),
                NOXTLS_RETURN_NOT_SUPPORTED);
    LB_CHECK_OK(noxtls_tls_connection_set_cnsa2_mode(&conn, NOXTLS_TLS13_CNSA2_DISABLED));
#endif
#if NOXTLS_FEATURE_HQC
    LB_CHECK_OK(noxtls_tls_connection_set_hqc_group(&conn, TLS_NAMED_GROUP_HQCKEM128));
    LB_CHECK_OK(noxtls_tls_connection_set_hqc_group(&conn, 0U));
#endif
    LB_CHECK_OK(noxtls_tls_connection_set_io_mode(&conn, TLS_IO_MODE_NON_BLOCKING));
    LB_CHECK_OK(noxtls_tls_connection_set_io_tx_queue_limit(&conn, 32768U));
    LB_CHECK_OK(noxtls_tls_connection_set_time_callback(&conn, lb_io_now_ms));
    LB_CHECK_OK(noxtls_tls_connection_set_client_cipher_suites(&conn, suites, 1U));
    LB_CHECK_OK(noxtls_tls_connection_set_client_groups(&conn, groups, 1U));
    LB_CHECK_OK(noxtls_tls_connection_set_client_signature_algorithms(&conn, sigs, 1U));
    LB_CHECK_OK(noxtls_tls_connection_set_sni(&conn, (const uint8_t *)"example.test", 12U));
    /* Server ALPN setter NULL conn vs valid conn, and connect fails without IO callbacks. */
    LB_CHECK_EQ(noxtls_tls_connection_set_server_alpn_protocols(NULL, alpn, 1U), NOXTLS_RETURN_NULL);
    LB_CHECK_OK(noxtls_tls_connection_set_server_alpn_protocols(&conn, alpn, 1U));
    LB_CHECK(noxtls_tls_connection_handshake(&conn) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_tls_connection_send(&conn, buf, 4U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_tls_connection_recv(&conn, buf, &len) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_tls_connection_get_peer_certificate(&conn, &der, &der_len) != NOXTLS_RETURN_SUCCESS);
#if NOXTLS_FEATURE_TLS_PEEK
    LB_CHECK_EQ(noxtls_tls_connection_pending(&conn), 0U);
    LB_CHECK(noxtls_tls_connection_peek(&conn, buf, &len) != NOXTLS_RETURN_SUCCESS);
#endif
    LB_CHECK_OK(noxtls_tls_connection_flush(&conn));
    LB_CHECK_OK(noxtls_tls_connection_free(&conn));

    /* DTLS unified connection setters & validation. */
#if NOXTLS_FEATURE_TLS_UNIFIED_DTLS
    LB_CHECK_EQ(noxtls_dtls_connection_init(NULL, TLS_ROLE_SERVER, DTLS_VERSION_1_3), NOXTLS_RETURN_NULL);
    LB_CHECK(noxtls_dtls_connection_init(&conn, TLS_ROLE_SERVER, TLS_VERSION_1_3) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_OK(noxtls_dtls_connection_init(&conn, TLS_ROLE_SERVER, DTLS_VERSION_1_3));
    LB_CHECK_OK(noxtls_dtls_connection_set_mtu(&conn, 1200U));
    LB_CHECK_OK(noxtls_dtls_connection_set_peer_identity(&conn, (const uint8_t *)"127.0.0.1:4433", 14U));
    LB_CHECK(noxtls_dtls_connection_set_peer_identity(&conn, (const uint8_t *)"x", DTLS_PEER_IDENTITY_MAX_LEN + 1U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_OK(noxtls_tls_connection_free(&conn));
#endif

    return lb_expect_no_leak(base, "unified branches");
}

/* ========================================================================= */
/* 4. Key exchange (ECDHE/DHE/KeyShare) + DTLS common (ACK/replay/cookie)    */
/* ========================================================================= */
static noxtls_return_t dummy_retransmit_cb(dtls_context_t *ctx, uint16_t epoch, const uint8_t *inner, uint32_t len, uint64_t *seq_out)
{
    (void)ctx; (void)epoch; (void)inner; (void)len;
    if (seq_out != NULL) { *seq_out = ctx->write_seq_num; }
    return NOXTLS_RETURN_SUCCESS;
}

static int t_branch_kex_and_dtls(void)
{
    size_t base = lb_alloc_live_bytes();

    /* --- Key exchange helpers --- */
    {
        ecc_curve_t curve = NOXTLS_ECC_SECP256R1;
        uint16_t group = 0U;
        rsa_key_size_t rks;
        tls_ecdhe_context_t e1, e2;
        uint8_t enc[160], bad_enc[160];
        uint32_t enc_len = sizeof(enc);
        ecc_point_t pt;
        static const uint16_t k_groups[] = {
            TLS_NAMED_GROUP_SECP256R1,
            TLS_NAMED_GROUP_SECP384R1,
            TLS_NAMED_GROUP_SECP521R1,
            TLS_NAMED_GROUP_X25519,
            TLS_NAMED_GROUP_X448
        };
        uint32_t i;

        /* RSA key size helper. */
        LB_CHECK_OK(noxtls_tls12_rsa_key_size(256U, &rks));
        LB_CHECK_OK(noxtls_tls12_rsa_key_size(384U, &rks));
        LB_CHECK_OK(noxtls_tls12_rsa_key_size(512U, &rks));
        LB_CHECK(noxtls_tls12_rsa_key_size(64U, &rks) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(noxtls_tls12_rsa_key_size(256U, NULL), NOXTLS_RETURN_NULL);

        /* Named group <-> ECC curve mappings + invalid cases. */
        LB_CHECK_EQ(noxtls_tls_named_group_to_ecc_curve(TLS_NAMED_GROUP_SECP256R1, NULL), NOXTLS_RETURN_NULL);
        LB_CHECK(noxtls_tls_named_group_to_ecc_curve(0xFFFFU, &curve) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(noxtls_tls_ecc_curve_to_named_group(NOXTLS_ECC_SECP256R1, NULL), NOXTLS_RETURN_NULL);
        LB_CHECK_OK(noxtls_tls_ecc_curve_to_named_group(NOXTLS_ECC_SECP256R1, &group));
        LB_CHECK_EQ(group, TLS_NAMED_GROUP_SECP256R1);
        LB_CHECK_OK(noxtls_tls_ecc_curve_to_named_group(NOXTLS_ECC_SECP384R1, &group));
        LB_CHECK_EQ(group, TLS_NAMED_GROUP_SECP384R1);
        LB_CHECK_OK(noxtls_tls_ecc_curve_to_named_group(NOXTLS_ECC_SECP521R1, &group));
        LB_CHECK_EQ(group, TLS_NAMED_GROUP_SECP521R1);
        LB_CHECK(noxtls_tls_ecc_curve_to_named_group((ecc_curve_t)99, &group) != NOXTLS_RETURN_SUCCESS);

        /* ECDHE init / gen / encode / key_share encode & decode + error branches. */
        LB_CHECK_EQ(noxtls_tls_ecdhe_context_init(NULL, TLS_NAMED_GROUP_SECP256R1), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_tls_ecdhe_context_free(NULL), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_tls_ecdhe_generate_ephemeral_key(NULL), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_tls_ecdhe_compute_shared_secret(NULL, &pt), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_tls_ecdhe_compute_shared_secret_x25519(NULL, enc), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_tls_ecdhe_compute_shared_secret_x448(NULL, enc), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_tls_encode_ecc_point_uncompressed(NULL, enc, &enc_len), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_tls_decode_ecc_point_uncompressed(NULL, 65U, &pt, NOXTLS_ECC_SECP256R1), NOXTLS_RETURN_NULL);

        for (i = 0U; i < (uint32_t)(sizeof(k_groups) / sizeof(k_groups[0])); i += 1U) {
            uint32_t small = 2U;
            LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&e1, k_groups[i]));
            LB_CHECK_OK(noxtls_tls_ecdhe_context_init(&e2, k_groups[i]));
            LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&e1));
            LB_CHECK_OK(noxtls_tls_ecdhe_generate_ephemeral_key(&e2));

            /* Too-small output buffer triggers size reporting branch. */
            LB_CHECK(noxtls_tls_ecdhe_get_public_key_encoded(&e1, enc, &small) != NOXTLS_RETURN_SUCCESS);
            enc_len = sizeof(enc);
            LB_CHECK_OK(noxtls_tls_ecdhe_get_public_key_encoded(&e1, enc, &enc_len));

            /* TLS 1.3 KeyShareEntry encode + decode. */
            small = 2U;
            LB_CHECK(noxtls_tls13_key_share_encode(&e1, enc, &small) != NOXTLS_RETURN_SUCCESS);
            enc_len = sizeof(enc);
            LB_CHECK_OK(noxtls_tls13_key_share_encode(&e1, enc, &enc_len));

            if ((k_groups[i] == TLS_NAMED_GROUP_X25519) || (k_groups[i] == TLS_NAMED_GROUP_X448)) {
                uint8_t zero[56];
                (void)memset(zero, 0, sizeof(zero));
                LB_CHECK(noxtls_tls13_key_share_decode(enc, enc_len, k_groups[i], &pt) != NOXTLS_RETURN_SUCCESS);
                if (k_groups[i] == TLS_NAMED_GROUP_X25519) {
                    LB_CHECK_OK(noxtls_tls_ecdhe_compute_shared_secret_x25519(&e1, e2.x25519_public_key));
                    LB_CHECK(noxtls_tls_ecdhe_compute_shared_secret_x25519(&e1, zero) != NOXTLS_RETURN_SUCCESS);
                    LB_CHECK(noxtls_tls_ecdhe_compute_shared_secret_x448(&e1, zero) != NOXTLS_RETURN_SUCCESS);
                } else {
                    LB_CHECK_OK(noxtls_tls_ecdhe_compute_shared_secret_x448(&e1, e2.x448_public_key));
                    LB_CHECK(noxtls_tls_ecdhe_compute_shared_secret_x448(&e1, zero) != NOXTLS_RETURN_SUCCESS);
                    LB_CHECK(noxtls_tls_ecdhe_compute_shared_secret_x25519(&e1, zero) != NOXTLS_RETURN_SUCCESS);
                }
            } else {
                LB_CHECK_OK(noxtls_tls13_key_share_decode(enc, enc_len, k_groups[i], &pt));
                LB_CHECK_OK(noxtls_tls_ecdhe_compute_shared_secret(&e2, &pt));
                /* Wrong expected group & truncated key share. */
                LB_CHECK(noxtls_tls13_key_share_decode(enc, enc_len, (uint16_t)(k_groups[i] ^ 1U), &pt) != NOXTLS_RETURN_SUCCESS);
                LB_CHECK(noxtls_tls13_key_share_decode(enc, 3U, k_groups[i], &pt) != NOXTLS_RETURN_SUCCESS);
                /* Bad prefix byte (0x02 instead of 0x04) in decode_ecc_point_uncompressed. */
                (void)memcpy(bad_enc, &enc[4], enc_len - 4U);
                bad_enc[0] = 0x02U;
                LB_CHECK(noxtls_tls_decode_ecc_point_uncompressed(bad_enc, enc_len - 4U, &pt, e1.curve_type) != NOXTLS_RETURN_SUCCESS);
            }
            (void)noxtls_tls_ecdhe_context_free(&e1);
            (void)noxtls_tls_ecdhe_context_free(&e2);
        }

        /* DHE (FFDHE2048) write_params / client_params / server_agree + malformed params. */
#if NOXTLS_FEATURE_DH && NOXTLS_FEATURE_TLS12_PSK
        {
            static tls_dhe_context_t d_srv, d_cli;
            static tls12_context_t t12_c;
            static uint8_t dh_params[1024];
            uint32_t dh_len = 0U;

            LB_CHECK_OK(noxtls_tls12_context_init(&t12_c, TLS_ROLE_CLIENT));
            LB_CHECK_EQ(noxtls_tls_dhe_context_init(NULL, TLS_NAMED_GROUP_FFDHE2048), NOXTLS_RETURN_NULL);
            LB_CHECK(noxtls_tls_dhe_context_init(&d_srv, 0xFFFFU) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK_OK(noxtls_tls_dhe_context_init(&d_srv, TLS_NAMED_GROUP_FFDHE2048));
            LB_CHECK(noxtls_tls12_dhe_write_params(&d_srv, dh_params, 16U, &dh_len) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK_OK(noxtls_tls12_dhe_write_params(&d_srv, dh_params, sizeof(dh_params), &dh_len));

            LB_CHECK_OK(noxtls_tls12_dhe_client_params(&t12_c, &d_cli, dh_params, dh_len));
            LB_CHECK_OK(noxtls_tls12_dhe_server_agree(&d_srv, d_cli.client_public, d_cli.p_len));
            LB_CHECK_EQ(d_srv.premaster_secret_len, d_cli.premaster_secret_len);
            LB_CHECK(memcmp(d_srv.premaster_secret, d_cli.premaster_secret, d_srv.premaster_secret_len) == 0);
            (void)noxtls_tls_dhe_context_free(&d_cli);

            /* Malformed / weak DH params + dhe_alert helper. */
            LB_CHECK(noxtls_tls12_dhe_client_params(&t12_c, &d_cli, dh_params, 4U) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK_EQ(noxtls_tls12_client_dhe_alert(&t12_c, dh_params, 4U), TLS_ALERT_ILLEGAL_PARAMETER);
            dh_params[2] ^= 0xFFU; /* corrupt prime -> not RFC 7919 */
            LB_CHECK(noxtls_tls12_dhe_client_params(&t12_c, &d_cli, dh_params, dh_len) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK(noxtls_tls12_dhe_server_agree(&d_srv, NULL, 0U) != NOXTLS_RETURN_SUCCESS);

            (void)noxtls_tls_dhe_context_free(&d_cli);
            (void)noxtls_tls_dhe_context_free(&d_srv);
            (void)noxtls_tls12_context_free(&t12_c);
        }
#endif
    }

    /* --- DTLS common helpers (replay window, cookies, flight/ACK, reassembly) --- */
#if NOXTLS_FEATURE_DTLS
    {
        static dtls_context_t dctx;
        uint8_t cookie[64], ch_fake[32], fbuf[512];
        uint32_t clen = sizeof(cookie);
        noxtls_dtls_hello_guard_t guard;

        LB_CHECK_EQ(noxtls_dtls_context_init(NULL, TLS_ROLE_SERVER, DTLS_VERSION_1_3), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_dtls_context_free(NULL), NOXTLS_RETURN_NULL);
        LB_CHECK_OK(noxtls_dtls_context_init(&dctx, TLS_ROLE_SERVER, DTLS_VERSION_1_3));

        /* MTU, retransmit, anti-amp, ACK range limit, flight buffer setters & error paths. */
        LB_CHECK_EQ(noxtls_dtls_set_mtu(NULL, 1200U), NOXTLS_RETURN_NULL);
        LB_CHECK_OK(noxtls_dtls_set_mtu(&dctx, 10U));
        LB_CHECK_OK(noxtls_dtls_set_mtu(&dctx, 60000U));
        LB_CHECK_OK(noxtls_dtls_set_mtu(&dctx, 1200U));
        LB_CHECK_EQ(dtls_set_retransmit(NULL, 1000U, 2000U, 5U), NOXTLS_RETURN_NULL);
        LB_CHECK_OK(dtls_set_retransmit(&dctx, 500U, 1000U, 4U));
        LB_CHECK_EQ(noxtls_dtls_set_anti_amplification_limit(NULL, 3U), NOXTLS_RETURN_NULL);
        LB_CHECK_OK(noxtls_dtls_set_anti_amplification_limit(&dctx, 3U));
        LB_CHECK_EQ(noxtls_dtls_set_ack_range_limit(NULL, 8U), NOXTLS_RETURN_NULL);
        LB_CHECK_OK(noxtls_dtls_set_ack_range_limit(&dctx, 8U));
        LB_CHECK_OK(noxtls_dtls_set_flight_buffer(&dctx, fbuf, sizeof(fbuf)));
        LB_CHECK(noxtls_dtls_datagram_max(&dctx) > 0U);

        /* Replay window: fresh seq 0, duplicate seq 0 rejected, seq 10 ok, seq 5 ok, duplicate 5 rejected,
         * jump to seq 100 shifts window, old seq 10 rejected, jump > 64 (seq 300) clears bitmap. */
        LB_CHECK_OK(noxtls_dtls_check_replay(&dctx, 0U));
        LB_CHECK_OK(noxtls_dtls_update_replay_window(&dctx, 0U));
        LB_CHECK(noxtls_dtls_check_replay(&dctx, 0U) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_OK(noxtls_dtls_check_replay(&dctx, 10U));
        LB_CHECK_OK(noxtls_dtls_update_replay_window(&dctx, 10U));
        LB_CHECK_OK(noxtls_dtls_check_replay(&dctx, 5U));
        LB_CHECK_OK(noxtls_dtls_update_replay_window(&dctx, 5U));
        LB_CHECK(noxtls_dtls_check_replay(&dctx, 5U) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_OK(noxtls_dtls_update_replay_window(&dctx, 100U));
        LB_CHECK(noxtls_dtls_check_replay(&dctx, 10U) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_OK(noxtls_dtls_update_replay_window(&dctx, 300U));
        LB_CHECK(noxtls_dtls_check_replay(&dctx, 100U) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(noxtls_dtls_check_replay(NULL, 1U), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_dtls_update_replay_window(NULL, 1U), NOXTLS_RETURN_NULL);

        /* Cookie generation + verification + peer identity binding mismatch. */
        (void)memset(ch_fake, 0x5A, sizeof(ch_fake));
        LB_CHECK_OK(noxtls_dtls_set_peer_identity(&dctx, (const uint8_t *)"peer-A", 6U));
        LB_CHECK_OK(noxtls_dtls_generate_cookie(&dctx, ch_fake, sizeof(ch_fake), cookie, &clen));
        LB_CHECK_OK(noxtls_dtls_verify_cookie(&dctx, cookie, clen));
        cookie[0] ^= 0xFFU;
        LB_CHECK(noxtls_dtls_verify_cookie(&dctx, cookie, clen) != NOXTLS_RETURN_SUCCESS);
        cookie[0] ^= 0xFFU;
        /* Changing peer identity invalidates previously issued cookie. */
        LB_CHECK_OK(noxtls_dtls_set_peer_identity(&dctx, (const uint8_t *)"peer-B", 6U));
        LB_CHECK(noxtls_dtls_verify_cookie(&dctx, cookie, clen) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_OK(noxtls_dtls_set_peer_identity(&dctx, NULL, 0U));

        /* Flight buffer / ACK helpers / hello guard / reassembly discard. */
        {
            uint8_t inner[24];
            uint8_t mtype = 0U;
            (void)memset(inner, 0x11, sizeof(inner));
            inner[0] = TLS_HANDSHAKE_SERVER_HELLO;
            dctx.retransmit_handshake = dummy_retransmit_cb;
            dctx.epoch = DTLS13_EPOCH_HANDSHAKE;
            dctx.write_seq_num = 5U;
            LB_CHECK_OK(noxtls_dtls_buffer_handshake(&dctx, inner, sizeof(inner)));
            /* Exercise second & third records + out-of-order ACK coalescing/shrinking/partial ACK! */
            dctx.write_seq_num = 6U;
            LB_CHECK_OK(noxtls_dtls_buffer_handshake(&dctx, inner, sizeof(inner)));
            dctx.write_seq_num = 7U;
            LB_CHECK_OK(noxtls_dtls_buffer_handshake(&dctx, inner, sizeof(inner)));
            LB_CHECK_EQ(noxtls_dtls_flight_acked(&dctx), 0U);
            LB_CHECK_EQ(noxtls_dtls_flight_ack_record(&dctx, DTLS13_EPOCH_HANDSHAKE, 5U, &mtype), 1U);
            LB_CHECK_EQ(noxtls_dtls_flight_ack_record(&dctx, DTLS13_EPOCH_HANDSHAKE, 7U, &mtype), 1U);
            LB_CHECK_EQ(noxtls_dtls_flight_acked(&dctx), 0U);
            LB_CHECK_EQ(noxtls_dtls_flight_ack_record(&dctx, DTLS13_EPOCH_HANDSHAKE, 6U, &mtype), 1U);
            LB_CHECK_EQ(noxtls_dtls_flight_acked(&dctx), 1U);
            noxtls_dtls_flight_ack_epoch(&dctx, DTLS13_EPOCH_HANDSHAKE);
            noxtls_dtls_flight_peer_progress(&dctx);
            noxtls_dtls_flight_reset(&dctx);
        }

        /* Inject datagram & hello guard (both no-progress return 0 and bad-ClientHello rollback return 1). */
        LB_CHECK_OK(noxtls_dtls_inject_datagram(&dctx, ch_fake, sizeof(ch_fake)));
        noxtls_dtls_hello_guard_begin(&dctx, &guard);
        LB_CHECK_EQ(noxtls_dtls_hello_guard_end(&dctx, &guard, NOXTLS_RETURN_BAD_DATA), 0);
        noxtls_dtls_hello_guard_begin(&dctx, &guard);
        dctx.bytes_received += 16U;
        LB_CHECK_EQ(noxtls_dtls_hello_guard_end(&dctx, &guard, NOXTLS_RETURN_BAD_DATA), 1);
        noxtls_dtls_mark_validated(&dctx);
        noxtls_dtls_hello_guard_begin(&dctx, &guard);
        dctx.bytes_received += 16U;
        LB_CHECK_EQ(noxtls_dtls_hello_guard_end(&dctx, &guard, NOXTLS_RETURN_BAD_DATA), 0);

        /* Reassemble out-of-order 2-fragment handshake message + discard path. */
        {
            uint8_t frag1_data[16], frag2_data[16];
            dtls_handshake_fragment_t f1, f2;
            uint8_t *complete = NULL;
            uint32_t complete_len = 0U;

            (void)memset(frag1_data, 0xAA, sizeof(frag1_data));
            (void)memset(frag2_data, 0xBB, sizeof(frag2_data));
            (void)memset(&f1, 0, sizeof(f1));
            (void)memset(&f2, 0, sizeof(f2));
            f2.msg_type = TLS_HANDSHAKE_CERTIFICATE;
            f2.length = 32U;
            f2.message_seq = 0U;
            f2.fragment_offset = 16U;
            f2.fragment_length = 16U;
            f2.data = frag2_data;

            f1.msg_type = TLS_HANDSHAKE_CERTIFICATE;
            f1.length = 32U;
            f1.message_seq = 0U;
            f1.fragment_offset = 0U;
            f1.fragment_length = 16U;
            f1.data = frag1_data;

            /* Second fragment arrives first -> buffered (complete == NULL), then first completes it. */
            LB_CHECK_OK(noxtls_dtls_reassemble_handshake(&dctx, &f2, &complete, &complete_len));
            LB_CHECK(complete == NULL);
            LB_CHECK_OK(noxtls_dtls_reassemble_handshake(&dctx, &f1, &complete, &complete_len));
            LB_CHECK(complete != NULL && complete_len == 32U);
            (void)noxtls_free(complete);

            /* Future message_seq=2 queued, then discarded. */
            f1.message_seq = 2U;
            f1.length = 16U;
            (void)noxtls_dtls_reassemble_handshake(&dctx, &f1, &complete, &complete_len);
            noxtls_dtls_reassembly_discard(&dctx);
        }

        noxtls_dtls_next_write_epoch(&dctx);
        noxtls_dtls_next_read_epoch(&dctx);
        LB_CHECK_EQ(noxtls_dtls_record_seq64(2U, 0x1234ULL), ((uint64_t)2U << 48U) | 0x1234ULL);

        (void)noxtls_dtls_context_free(&dctx);
    }
#endif

    return lb_expect_no_leak(base, "kex and dtls branches");
}

/* ========================================================================= */
/* 5. TLS record errors + malformed CH/SH wire tests + 1.3->1.2 downgrade    */
/* ========================================================================= */
static lb_link_t g_wire_link;

static void run_malformed_server_wire(const uint8_t *wire, uint32_t wire_len, int use_tls13)
{
    x509_private_key_t pk;
    ecc_key_t ek;

    lb_link_init(&g_wire_link, 0U, 0U, 0);
    (void)lb_io_send(&g_wire_link.client_port, wire, wire_len);

    if (noxtls_x509_private_key_init(&pk) != NOXTLS_RETURN_SUCCESS) { return; }
    if (noxtls_x509_private_key_parse_der(&pk, lb_ec_server_key, lb_ec_server_key_len) != NOXTLS_RETURN_SUCCESS ||
        noxtls_x509_private_key_to_ecc_key(&pk, &ek) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(&pk);
        return;
    }
    (void)noxtls_x509_private_key_free(&pk);

    if (use_tls13) {
        tls13_context_t srv;
        if (noxtls_tls13_context_init(&srv, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS) {
            noxtls_tls_set_io_callbacks(&srv.base.base, lb_io_send, lb_io_recv, &g_wire_link.server_port);
            (void)noxtls_tls_set_io_mode(&srv.base.base, TLS_IO_MODE_NON_BLOCKING);
            lb_field_tls13_set_server_cert(&srv, lb_ec_server_cert, lb_ec_server_cert_len);
            noxtls_tls13_set_server_private_ecdsa(&srv, &ek);
            (void)noxtls_tls13_accept(&srv);
            (void)noxtls_tls13_context_free(&srv);
        }
    } else {
        tls12_context_t srv;
        if (noxtls_tls12_context_init(&srv, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS) {
            noxtls_tls_set_io_callbacks(&srv.base.base, lb_io_send, lb_io_recv, &g_wire_link.server_port);
            (void)noxtls_tls_set_io_mode(&srv.base.base, TLS_IO_MODE_NON_BLOCKING);
            lb_field_tls12_set_server_cert(&srv, lb_ec_server_cert, lb_ec_server_cert_len);
            noxtls_tls12_set_server_private_ecdsa(&srv, &ek);
            (void)noxtls_tls12_accept(&srv);
            (void)noxtls_tls12_context_free(&srv);
        }
    }
    (void)noxtls_ecc_key_free(&ek);
}

static void run_malformed_client_wire(const uint8_t *wire, uint32_t wire_len, int use_tls13)
{
    lb_link_init(&g_wire_link, 0U, 0U, 0);
    (void)lb_io_send(&g_wire_link.server_port, wire, wire_len);

    if (use_tls13) {
        tls13_context_t cli;
        if (noxtls_tls13_context_init(&cli, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS) {
            noxtls_tls_set_io_callbacks(&cli.base.base, lb_io_send, lb_io_recv, &g_wire_link.client_port);
            (void)noxtls_tls_set_io_mode(&cli.base.base, TLS_IO_MODE_NON_BLOCKING);
            (void)noxtls_tls13_connect(&cli);
            (void)noxtls_tls13_context_free(&cli);
        }
    } else {
        tls12_context_t cli;
        if (noxtls_tls12_context_init(&cli, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS) {
            noxtls_tls_set_io_callbacks(&cli.base.base, lb_io_send, lb_io_recv, &g_wire_link.client_port);
            (void)noxtls_tls_set_io_mode(&cli.base.base, TLS_IO_MODE_NON_BLOCKING);
            (void)noxtls_tls12_connect(&cli);
            (void)noxtls_tls12_context_free(&cli);
        }
    }
}

static int t_branch_record_and_wire_errors(void)
{
    size_t base = lb_alloc_live_bytes();

    /* 1. Direct record-layer helper & NULL/boundary checks. */
    {
        tls_record_t rec;
        (void)memset(&rec, 0, sizeof(rec));
        LB_CHECK_EQ(noxtls_tls_recv_record(NULL, &rec), NOXTLS_RETURN_NULL);
        LB_CHECK_EQ(noxtls_tls_record_max(NULL), (uint32_t)TLS_MAX_RECORD_SIZE);
        LB_CHECK(noxtls_tls_record_tx_buffer(NULL, NULL) == NULL);
    }

    /* 2. Malformed ClientHello / records fed into TLS 1.2 & TLS 1.3 servers. */
    {
        /* Unknown content type 0xFF */
        static const uint8_t bad_ct[] = { 0xFF, 0x03, 0x03, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04 };
        /* Oversized record length 0x5000 (> 16384 + 2048) */
        static const uint8_t bad_len[] = { 0x16, 0x03, 0x01, 0x50, 0x00, 0x01, 0x00 };
        /* Fatal alert record */
        static const uint8_t fatal_alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
        /* Handshake record with wrong type (ServerHello sent by client) */
        static const uint8_t wrong_hs[] = { 0x16, 0x03, 0x01, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0x03, 0x03 };
        /* Truncated ClientHello body (claims 60 bytes, only 10 present) */
        static const uint8_t trunc_ch[] = {
            0x16, 0x03, 0x01, 0x00, 0x0E,
            0x01, 0x00, 0x00, 0x3C,
            0x03, 0x03, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
        };
        /* ClientHello with valid header & random, truncated extensions length */
        static const uint8_t bad_ch_ext[] = {
            0x16, 0x03, 0x01, 0x00, 0x31,
            0x01, 0x00, 0x00, 0x2D,
            0x03, 0x03,
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            0x00, /* sid len */
            0x00, 0x02, 0x13, 0x01, /* 1 cipher suite */
            0x01, 0x00, /* comp */
            0x00, 0x20, /* claims 32 bytes of extensions, only 2 follow */
            0x00, 0x2B
        };
        /* ClientHello with odd cipher suite length (0x0003) */
        static const uint8_t bad_ch_cs[] = {
            0x16, 0x03, 0x01, 0x00, 0x2D,
            0x01, 0x00, 0x00, 0x29,
            0x03, 0x03,
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            0x00, 0x00, 0x03, 0x13, 0x01, 0x00, 0x01, 0x00
        };
        /* ClientHello with bad session_id len (> 32) */
        static const uint8_t bad_ch_sid[] = {
            0x16, 0x03, 0x01, 0x00, 0x2B,
            0x01, 0x00, 0x00, 0x27,
            0x03, 0x03,
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            0x25, 0x00, 0x02, 0x13, 0x01, 0x01
        };

        const uint8_t *wires[] = { bad_ct, bad_len, fatal_alert, wrong_hs, trunc_ch, bad_ch_ext, bad_ch_cs, bad_ch_sid };
        const uint32_t wlens[] = {
            sizeof(bad_ct), sizeof(bad_len), sizeof(fatal_alert), sizeof(wrong_hs),
            sizeof(trunc_ch), sizeof(bad_ch_ext), sizeof(bad_ch_cs), sizeof(bad_ch_sid)
        };
        uint32_t i;
        for (i = 0U; i < (uint32_t)(sizeof(wires) / sizeof(wires[0])); i += 1U) {
            run_malformed_server_wire(wires[i], wlens[i], 0);
            run_malformed_server_wire(wires[i], wlens[i], 1);
        }
    }

    /* 3. Malformed ServerHello / downgrade canary / bad extensions fed into TLS 1.2 & TLS 1.3 clients. */
    {
        /* ServerHello with TLS 1.2 downgrade sentinel in random[24..31] = "DOWNGRD\x01" */
        static const uint8_t sh_downgrade[] = {
            0x16, 0x03, 0x03, 0x00, 0x2A,
            0x02, 0x00, 0x00, 0x26,
            0x03, 0x03,
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,
            0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01,
            0x00, 0xC0, 0x2F, 0x00
        };
        /* ServerHello with unsupported legacy version 0x0300 */
        static const uint8_t sh_bad_ver[] = {
            0x16, 0x03, 0x03, 0x00, 0x2A,
            0x02, 0x00, 0x00, 0x26,
            0x03, 0x00,
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            0x00, 0xC0, 0x2F, 0x00
        };
        /* ServerHello with non-zero compression method (0x01) */
        static const uint8_t sh_bad_comp[] = {
            0x16, 0x03, 0x03, 0x00, 0x2A,
            0x02, 0x00, 0x00, 0x26,
            0x03, 0x03,
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            0x00, 0xC0, 0x2F, 0x01
        };
        /* ServerHello with malformed extension length */
        static const uint8_t sh_bad_ext[] = {
            0x16, 0x03, 0x03, 0x00, 0x2E,
            0x02, 0x00, 0x00, 0x2A,
            0x03, 0x03,
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            0x00, 0x13, 0x01, 0x00,
            0x00, 0x20, 0x00, 0x2B /* claims 32B ext, only 2B */
        };
        /* Fatal handshake failure alert from server */
        static const uint8_t sh_alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
        /* Wrong handshake msg type (Certificate instead of ServerHello) */
        static const uint8_t sh_wrong[] = { 0x16, 0x03, 0x03, 0x00, 0x06, 0x0B, 0x00, 0x00, 0x02, 0x00, 0x00 };

        const uint8_t *wires[] = { sh_downgrade, sh_bad_ver, sh_bad_comp, sh_bad_ext, sh_alert, sh_wrong };
        const uint32_t wlens[] = {
            sizeof(sh_downgrade), sizeof(sh_bad_ver), sizeof(sh_bad_comp),
            sizeof(sh_bad_ext), sizeof(sh_alert), sizeof(sh_wrong)
        };
        uint32_t i;
        for (i = 0U; i < (uint32_t)(sizeof(wires) / sizeof(wires[0])); i += 1U) {
            run_malformed_client_wire(wires[i], wlens[i], 0);
            run_malformed_client_wire(wires[i], wlens[i], 1);
        }
    }

    /* 4. Tampered encrypted application data record on live TLS 1.3 & TLS 1.2 sessions (GCM BAD_RECORD_MAC). */
    {
        lb_pair_t p;
        lb_cfg_t cfg;
        uint8_t msg[32], rx[64];
        uint32_t rx_len = sizeof(rx);
        int v;

        LB_CHECK_EQ(lb_trust_all_roots(), 0);
        (void)memset(msg, 0x5A, sizeof(msg));
        for (v = 0; v < 2; v += 1) {
            lb_cfg_default(&cfg, v == 0 ? LB_PROTO_TLS13 : LB_PROTO_TLS12);
            LB_CHECK_EQ(lb_pair_init(&p, &cfg), 0);
            LB_CHECK_EQ(lb_pair_handshake(&p), 0);
            LB_CHECK_OK(lb_end_send(&p.client, msg, sizeof(msg)));
            (void)lb_end_flush(&p.client);
            if (p.link->to_server.wr > p.link->to_server.rd + 8U) {
                uint32_t pos = (p.link->to_server.wr - 4U) % LB_PIPE_CAPACITY;
                p.link->to_server.data[pos] ^= 0xFFU;
            }
            rx_len = sizeof(rx);
            LB_CHECK(lb_end_recv(&p.server, rx, &rx_len) != NOXTLS_RETURN_SUCCESS);
            lb_pair_free(&p);
        }
        lb_trust_clear();
    }

    return lb_expect_no_leak(base, "record and wire errors");
}

static const lb_test_case_t k_cases[] = {
    { "tls_branch_hqc", t_branch_hqc },
    { "tls_branch_psk", t_branch_psk },
    { "tls_branch_unified", t_branch_unified },
    { "tls_branch_kex_and_dtls", t_branch_kex_and_dtls },
    { "tls_branch_record_and_wire_errors", t_branch_record_and_wire_errors },
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "tls_branch_cov", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

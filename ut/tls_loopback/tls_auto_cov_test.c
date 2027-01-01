/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    tls_auto_cov_test.c
* Summary: Exhaustive loopback and negative-path coverage for tls_accept_auto
*          (noxtls_tls_auto.c) across TLS 1.3, 1.2, 1.1, 1.0, WANT_READ
*          partial headers, downgrade/policy rejection, and malformed records.
*****************************************************************************/

#include "lb_fixture.h"
#include "noxtls_tls.h"
#if NOXTLS_FEATURE_TLS10
#include "noxtls_tls10.h"
#endif
#if NOXTLS_FEATURE_TLS11
#include "noxtls_tls11.h"
#endif
#include "noxtls_tls12.h"
#include "noxtls_tls13.h"

#include <string.h>

static rsa_key_t g_auto_rsa;
static ecc_key_t g_auto_ec;

static int auto_load_keys(void)
{
    x509_private_key_t pk;
    (void)noxtls_x509_private_key_init(&pk);
    if (noxtls_x509_private_key_parse_der(&pk, lb_rsa_server_key, lb_rsa_server_key_len) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(&pk);
        return 1;
    }
    if (noxtls_x509_private_key_to_rsa_key(&pk, &g_auto_rsa) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(&pk);
        return 1;
    }
    (void)noxtls_x509_private_key_free(&pk);

    (void)noxtls_x509_private_key_init(&pk);
    if (noxtls_x509_private_key_parse_der(&pk, lb_ec_server_key, lb_ec_server_key_len) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_rsa_key_free(&g_auto_rsa);
        (void)noxtls_x509_private_key_free(&pk);
        return 1;
    }
    if (noxtls_x509_private_key_to_ecc_key(&pk, &g_auto_ec) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_rsa_key_free(&g_auto_rsa);
        (void)noxtls_x509_private_key_free(&pk);
        return 1;
    }
    (void)noxtls_x509_private_key_free(&pk);
    return 0;
}

static void auto_free_keys(void)
{
    (void)noxtls_rsa_key_free(&g_auto_rsa);
    (void)noxtls_ecc_key_free(&g_auto_ec);
}

static void init_rsa_server_12(tls12_context_t *ctx, uint16_t ver, lb_port_t *port, tls_io_mode_t mode)
{
    static const uint16_t k_legacy_suite[1] = { TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA };
#if NOXTLS_FEATURE_TLS10
    if (ver == TLS_VERSION_1_0) {
        (void)noxtls_tls10_context_init((tls10_context_t *)ctx, TLS_ROLE_SERVER);
    } else
#endif
#if NOXTLS_FEATURE_TLS11
    if (ver == TLS_VERSION_1_1) {
        (void)noxtls_tls11_context_init((tls11_context_t *)ctx, TLS_ROLE_SERVER);
    } else
#endif
    {
        (void)noxtls_tls12_context_init(ctx, TLS_ROLE_SERVER);
    }
    noxtls_tls_set_io_callbacks(&ctx->base.base, lb_io_send, lb_io_recv, port);
    (void)noxtls_tls_set_io_mode(&ctx->base.base, mode);
    lb_field_tls12_set_server_cert(ctx, lb_rsa_server_cert, lb_rsa_server_cert_len);
    noxtls_tls12_set_server_private_rsa(ctx, &g_auto_rsa);
    if ((ver == TLS_VERSION_1_0) || (ver == TLS_VERSION_1_1)) {
        noxtls_tls12_set_server_cipher_suites(ctx, k_legacy_suite, 1U);
    }
}

static void init_ec_server_13(tls13_context_t *ctx, lb_port_t *port, tls_io_mode_t mode)
{
    static const uint8_t *s_chain[1];
    static uint32_t s_chain_len[1];
    (void)noxtls_tls13_context_init(ctx, TLS_ROLE_SERVER);
    noxtls_tls_set_io_callbacks(&ctx->base.base, lb_io_send, lb_io_recv, port);
    (void)noxtls_tls_set_io_mode(&ctx->base.base, mode);
    lb_field_tls13_set_server_cert(ctx, lb_ec_server_cert, lb_ec_server_cert_len);
    s_chain[0] = lb_ec_int_cert;
    s_chain_len[0] = lb_ec_int_cert_len;
    noxtls_tls13_set_server_certificate_chain(ctx, s_chain, s_chain_len, 1U);
    noxtls_tls13_set_server_private_ecdsa(ctx, &g_auto_ec);
}

/* Helper: drive a nonblocking tls_accept_auto against a client of given version. */
static int run_auto_version(uint16_t client_ver, int offer_10, int offer_11, int offer_13,
                            uint32_t max_chunk, uint32_t block_every, int expect_ok, uint16_t expect_ver)
{
    static lb_link_t link;
    static tls_context_t base;
    static tls12_context_t s12, c12;
#if NOXTLS_FEATURE_TLS10
    static tls10_context_t s10;
#endif
#if NOXTLS_FEATURE_TLS11
    static tls11_context_t s11;
#endif
    static tls13_context_t s13, c13;
    uint16_t neg = 0U;
    noxtls_return_t rc_c = NOXTLS_RETURN_WANT_READ, rc_s = NOXTLS_RETURN_WANT_READ;
    int done_c = 0, done_s = 0, iter;
    size_t mem_base;

    LB_RUN(lb_trust_all_roots());
    mem_base = lb_alloc_live_bytes();
    LB_RUN(auto_load_keys());

    lb_link_init(&link, max_chunk, block_every, 0);
    LB_CHECK_OK(noxtls_tls_context_init(&base, TLS_ROLE_SERVER, TLS_VERSION_1_2));
    noxtls_tls_set_io_callbacks(&base, lb_io_send, lb_io_recv, &link.server_port);
    (void)noxtls_tls_set_io_mode(&base, TLS_IO_MODE_NON_BLOCKING);

    init_rsa_server_12(&s12, TLS_VERSION_1_2, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
#if NOXTLS_FEATURE_TLS10
    if (offer_10 != 0) {
        init_rsa_server_12((tls12_context_t *)&s10, TLS_VERSION_1_0, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
    }
#endif
#if NOXTLS_FEATURE_TLS11
    if (offer_11 != 0) {
        init_rsa_server_12((tls12_context_t *)&s11, TLS_VERSION_1_1, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
    }
#endif
    if (offer_13 != 0) {
        init_ec_server_13(&s13, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
    }

    if (client_ver == TLS_VERSION_1_3) {
        LB_CHECK_OK(noxtls_tls13_context_init(&c13, TLS_ROLE_CLIENT));
        noxtls_tls_set_io_callbacks(&c13.base.base, lb_io_send, lb_io_recv, &link.client_port);
        (void)noxtls_tls_set_io_mode(&c13.base.base, TLS_IO_MODE_NON_BLOCKING);
        lb_field_tls13_set_sni(&c13, "server.test");
    } else {
#if NOXTLS_FEATURE_TLS10
        if (client_ver == TLS_VERSION_1_0) {
            LB_CHECK_OK(noxtls_tls10_context_init((tls10_context_t *)&c12, TLS_ROLE_CLIENT));
        } else
#endif
#if NOXTLS_FEATURE_TLS11
        if (client_ver == TLS_VERSION_1_1) {
            LB_CHECK_OK(noxtls_tls11_context_init((tls11_context_t *)&c12, TLS_ROLE_CLIENT));
        } else
#endif
        {
            LB_CHECK_OK(noxtls_tls12_context_init(&c12, TLS_ROLE_CLIENT));
        }
        noxtls_tls_set_io_callbacks(&c12.base.base, lb_io_send, lb_io_recv, &link.client_port);
        (void)noxtls_tls_set_io_mode(&c12.base.base, TLS_IO_MODE_NON_BLOCKING);
        lb_field_tls12_set_sni(&c12, "rsa.test");
    }

    for (iter = 0; (iter < 20000) && (!done_c || !done_s); iter += 1) {
        if (!done_c && (rc_c != NOXTLS_RETURN_WANT_WRITE)) {
            rc_c = (client_ver == TLS_VERSION_1_3) ? noxtls_tls13_connect(&c13) : noxtls_tls12_connect_poll(&c12);
            if ((rc_c != NOXTLS_RETURN_WANT_READ) && (rc_c != NOXTLS_RETURN_WANT_WRITE)) {
                done_c = 1;
            }
        }
        {
            noxtls_return_t flc = noxtls_tls_flush((client_ver == TLS_VERSION_1_3) ? &c13.base.base : &c12.base.base);
            if (!done_c && (rc_c == NOXTLS_RETURN_WANT_WRITE)) {
                rc_c = flc;
            }
        }
        if (!done_s) {
            const void *p10 = NULL;
            const void *p11 = NULL;
#if NOXTLS_FEATURE_TLS10
            if (offer_10 != 0) { p10 = &s10; }
#endif
#if NOXTLS_FEATURE_TLS11
            if (offer_11 != 0) { p11 = &s11; }
#endif
            if (rc_s != NOXTLS_RETURN_WANT_WRITE) {
                rc_s = tls_accept_auto(&base, p10, p11, &s12, (offer_13 != 0) ? &s13 : NULL, &neg);
                if ((rc_s != NOXTLS_RETURN_WANT_READ) && (rc_s != NOXTLS_RETURN_WANT_WRITE)) {
                    done_s = 1;
                }
            }
        }
        {
            noxtls_return_t fls = NOXTLS_RETURN_SUCCESS;
            if (noxtls_tls_flush(&base) == NOXTLS_RETURN_WANT_WRITE) { fls = NOXTLS_RETURN_WANT_WRITE; }
            if (noxtls_tls_flush(&s12.base.base) == NOXTLS_RETURN_WANT_WRITE) { fls = NOXTLS_RETURN_WANT_WRITE; }
            if (offer_13 != 0) {
                if (noxtls_tls_flush(&s13.base.base) == NOXTLS_RETURN_WANT_WRITE) { fls = NOXTLS_RETURN_WANT_WRITE; }
            }
#if NOXTLS_FEATURE_TLS10
            if (offer_10 != 0) {
                if (noxtls_tls_flush(&s10.base.base) == NOXTLS_RETURN_WANT_WRITE) { fls = NOXTLS_RETURN_WANT_WRITE; }
            }
#endif
#if NOXTLS_FEATURE_TLS11
            if (offer_11 != 0) {
                if (noxtls_tls_flush(&s11.base.base) == NOXTLS_RETURN_WANT_WRITE) { fls = NOXTLS_RETURN_WANT_WRITE; }
            }
#endif
            if (!done_s && (rc_s == NOXTLS_RETURN_WANT_WRITE)) {
                rc_s = fls;
            }
        }
    }

    if (expect_ok != 0) {
        LB_CHECK(done_c && done_s);
        LB_CHECK_OK(rc_c);
        LB_CHECK_OK(rc_s);
        LB_CHECK_EQ(neg, expect_ver);
    } else {
        LB_CHECK(done_s && (rc_s != NOXTLS_RETURN_SUCCESS));
    }

    if (client_ver == TLS_VERSION_1_3) {
        (void)noxtls_tls13_context_free(&c13);
    } else {
        (void)noxtls_tls12_context_free(&c12);
    }
    if (offer_13 != 0) {
        (void)noxtls_tls13_context_free(&s13);
    }
#if NOXTLS_FEATURE_TLS10
    if (offer_10 != 0) { (void)noxtls_tls12_context_free((tls12_context_t *)&s10); }
#endif
#if NOXTLS_FEATURE_TLS11
    if (offer_11 != 0) { (void)noxtls_tls12_context_free((tls12_context_t *)&s11); }
#endif
    (void)noxtls_tls12_context_free(&s12);
    (void)noxtls_tls_context_free(&base);
    auto_free_keys();
    return lb_expect_no_leak(mem_base, "tls_auto");
}

static int t_auto_tls13_nonblocking(void)
{
    LB_RUN(run_auto_version(TLS_VERSION_1_3, 1, 1, 1, 3U, 0U, 1, TLS_VERSION_1_3));
    return run_auto_version(TLS_VERSION_1_3, 1, 1, 1, 19U, 5U, 1, TLS_VERSION_1_3);
}

static int t_auto_tls12_nonblocking(void)
{
    return run_auto_version(TLS_VERSION_1_2, 1, 1, 1, 3U, 3U, 1, TLS_VERSION_1_2);
}

static int t_auto_tls11_nonblocking(void)
{
#if NOXTLS_FEATURE_TLS11
    LB_RUN(run_auto_version(TLS_VERSION_1_1, 1, 1, 1, 5U, 2U, 1, TLS_VERSION_1_1));
    /* Without tls11_ctx: rejected with NOT_SUPPORTED + PROTOCOL_VERSION alert. */
    LB_RUN(run_auto_version(TLS_VERSION_1_1, 1, 0, 1, 0U, 0U, 0, 0U));
    return 0;
#else
    return LB_SKIP;
#endif
}

static int t_auto_tls10_nonblocking(void)
{
#if NOXTLS_FEATURE_TLS10
    LB_RUN(run_auto_version(TLS_VERSION_1_0, 1, 1, 1, 5U, 2U, 1, TLS_VERSION_1_0));
    /* Without tls10_ctx: rejected with NOT_SUPPORTED + PROTOCOL_VERSION alert. */
    LB_RUN(run_auto_version(TLS_VERSION_1_0, 0, 1, 1, 0U, 0U, 0, 0U));
    return 0;
#else
    return LB_SKIP;
#endif
}

static int t_auto_tls13_no_ctx_and_policy(void)
{
    static lb_link_t link;
    static tls_context_t base;
    static tls12_context_t s12, c12;
    static tls13_context_t s13;
    uint16_t neg = 0U;
    noxtls_return_t rc_s = NOXTLS_RETURN_WANT_READ, rc_c = NOXTLS_RETURN_WANT_READ;
    int iter;
    size_t mem_base;

    /* 1) TLS 1.3-only ClientHello when server passes tls13_ctx == NULL -> NOT_SUPPORTED. */
    {
        uint8_t ch13_only[5 + 4 + 2 + 32 + 1 + 4 + 2 + 2 + 7];
        uint32_t off = 0U;
        uint32_t body_len = sizeof(ch13_only) - 5U - 4U;
        (void)memset(ch13_only, 0, sizeof(ch13_only));
        ch13_only[off++] = 0x16U; ch13_only[off++] = 0x03U; ch13_only[off++] = 0x01U;
        ch13_only[off++] = 0x00U; ch13_only[off++] = (uint8_t)(sizeof(ch13_only) - 5U);
        ch13_only[off++] = 0x01U; /* ClientHello */
        ch13_only[off++] = 0x00U; ch13_only[off++] = 0x00U; ch13_only[off++] = (uint8_t)body_len;
        ch13_only[off++] = 0x03U; ch13_only[off++] = 0x03U; /* legacy_version 1.2 */
        off += 32U; /* random */
        ch13_only[off++] = 0x00U; /* session_id len */
        ch13_only[off++] = 0x00U; ch13_only[off++] = 0x02U; ch13_only[off++] = 0x13U; ch13_only[off++] = 0x01U;
        ch13_only[off++] = 0x01U; ch13_only[off++] = 0x00U; /* compression */
        ch13_only[off++] = 0x00U; ch13_only[off++] = 0x07U; /* extensions len = 7 */
        ch13_only[off++] = 0x00U; ch13_only[off++] = 0x2BU; /* supported_versions */
        ch13_only[off++] = 0x00U; ch13_only[off++] = 0x03U; /* ext len = 3 */
        ch13_only[off++] = 0x02U; /* list len = 2 */
        ch13_only[off++] = 0x03U; ch13_only[off++] = 0x04U; /* TLS 1.3 ONLY */

        mem_base = lb_alloc_live_bytes();
        lb_link_init(&link, 0U, 0U, 0);
        LB_CHECK_OK(noxtls_tls_context_init(&base, TLS_ROLE_SERVER, TLS_VERSION_1_2));
        noxtls_tls_set_io_callbacks(&base, lb_io_send, lb_io_recv, &link.server_port);
        (void)noxtls_tls_set_io_mode(&base, TLS_IO_MODE_NON_BLOCKING);
        LB_RUN(auto_load_keys());
        init_rsa_server_12(&s12, TLS_VERSION_1_2, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
        (void)lb_io_send(&link.client_port, ch13_only, sizeof(ch13_only));
        rc_s = tls_accept_auto(&base, NULL, NULL, &s12, NULL, &neg);
        LB_CHECK_EQ(rc_s, NOXTLS_RETURN_NOT_SUPPORTED);
        (void)noxtls_tls12_context_free(&s12);
        (void)noxtls_tls_context_free(&base);
        auto_free_keys();
        LB_RUN(lb_expect_no_leak(mem_base, "tls13-only rejected without tls13_ctx"));
    }

    /* 2) CNSA2 strict server rejects TLS 1.2 ClientHello in tls_accept_auto. */
    LB_RUN(lb_trust_all_roots());
    mem_base = lb_alloc_live_bytes();
    lb_link_init(&link, 0U, 0U, 0);
    LB_CHECK_OK(noxtls_tls_context_init(&base, TLS_ROLE_SERVER, TLS_VERSION_1_2));
    noxtls_tls_set_io_callbacks(&base, lb_io_send, lb_io_recv, &link.server_port);
    base.io_mode = TLS_IO_MODE_NON_BLOCKING;
    init_rsa_server_12(&s12, TLS_VERSION_1_2, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
    init_ec_server_13(&s13, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
    s13.cnsa2_mode = NOXTLS_TLS13_CNSA2_STRICT;
    LB_CHECK_OK(noxtls_tls12_context_init(&c12, TLS_ROLE_CLIENT));
    noxtls_tls_set_io_callbacks(&c12.base.base, lb_io_send, lb_io_recv, &link.client_port);
    c12.base.base.io_mode = TLS_IO_MODE_NON_BLOCKING;
    lb_field_tls12_set_sni(&c12, "rsa.test");

    for (iter = 0; iter < 20; iter += 1) {
        rc_c = noxtls_tls12_connect_poll(&c12);
        rc_s = tls_accept_auto(&base, NULL, NULL, &s12, &s13, &neg);
        if ((rc_s != NOXTLS_RETURN_WANT_READ) && (rc_s != NOXTLS_RETURN_WANT_WRITE)) {
            break;
        }
    }
    (void)rc_c;
    LB_CHECK_EQ(rc_s, NOXTLS_RETURN_NOT_SUPPORTED);
    (void)noxtls_tls12_context_free(&c12);
    (void)noxtls_tls13_context_free(&s13);
    (void)noxtls_tls12_context_free(&s12);
    (void)noxtls_tls_context_free(&base);
    LB_RUN(lb_expect_no_leak(mem_base, "cnsa2 strict"));

    /* 3) HQC-configured TLS 1.3 server rejects TLS 1.2 ClientHello. */
#if NOXTLS_FEATURE_HQC
    mem_base = lb_alloc_live_bytes();
    lb_link_init(&link, 0U, 0U, 0);
    LB_CHECK_OK(noxtls_tls_context_init(&base, TLS_ROLE_SERVER, TLS_VERSION_1_2));
    noxtls_tls_set_io_callbacks(&base, lb_io_send, lb_io_recv, &link.server_port);
    base.io_mode = TLS_IO_MODE_NON_BLOCKING;
    init_rsa_server_12(&s12, TLS_VERSION_1_2, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
    init_ec_server_13(&s13, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
    s13.hqc_group = TLS_NAMED_GROUP_HQCKEM128;
    LB_CHECK_OK(noxtls_tls12_context_init(&c12, TLS_ROLE_CLIENT));
    noxtls_tls_set_io_callbacks(&c12.base.base, lb_io_send, lb_io_recv, &link.client_port);
    c12.base.base.io_mode = TLS_IO_MODE_NON_BLOCKING;
    lb_field_tls12_set_sni(&c12, "rsa.test");

    for (iter = 0; iter < 20; iter += 1) {
        (void)noxtls_tls12_connect_poll(&c12);
        rc_s = tls_accept_auto(&base, NULL, NULL, &s12, &s13, &neg);
        if ((rc_s != NOXTLS_RETURN_WANT_READ) && (rc_s != NOXTLS_RETURN_WANT_WRITE)) {
            break;
        }
    }
    LB_CHECK_EQ(rc_s, NOXTLS_RETURN_NOT_SUPPORTED);
    (void)noxtls_tls12_context_free(&c12);
    (void)noxtls_tls13_context_free(&s13);
    (void)noxtls_tls12_context_free(&s12);
    (void)noxtls_tls_context_free(&base);
    LB_RUN(lb_expect_no_leak(mem_base, "hqc strict"));
#endif
    return 0;
}

static int feed_raw_record_to_auto(const uint8_t *raw, uint32_t raw_len, noxtls_return_t *out_rc,
                                   uint8_t *out_alert_desc)
{
    static lb_link_t link;
    static tls_context_t base;
    static tls12_context_t s12;
    static tls13_context_t s13;
    uint16_t neg = 0U;
    uint8_t alert_buf[32];
    int32_t n;
    size_t mem_base = lb_alloc_live_bytes();

    lb_link_init(&link, 0U, 0U, 0);
    LB_CHECK_OK(noxtls_tls_context_init(&base, TLS_ROLE_SERVER, TLS_VERSION_1_2));
    noxtls_tls_set_io_callbacks(&base, lb_io_send, lb_io_recv, &link.server_port);
    base.io_mode = TLS_IO_MODE_NON_BLOCKING;
    init_rsa_server_12(&s12, TLS_VERSION_1_2, &link.server_port, TLS_IO_MODE_NON_BLOCKING);
    init_ec_server_13(&s13, &link.server_port, TLS_IO_MODE_NON_BLOCKING);

    if (raw_len > 0U) {
        (void)lb_io_send(&link.client_port, raw, raw_len);
    }
    *out_rc = tls_accept_auto(&base, NULL, NULL, &s12, &s13, &neg);
    *out_alert_desc = 0xFFU;
    n = lb_io_recv(&link.client_port, alert_buf, sizeof(alert_buf));
    if ((n >= 7) && (alert_buf[0] == 21U)) {
        *out_alert_desc = alert_buf[6];
    }

    (void)noxtls_tls13_context_free(&s13);
    (void)noxtls_tls12_context_free(&s12);
    (void)noxtls_tls_context_free(&base);
    return lb_expect_no_leak(mem_base, "raw record");
}

static int t_auto_errors_and_malformed(void)
{
    static tls_context_t base;
    static tls12_context_t s12;
    uint16_t neg = 0U;
    noxtls_return_t rc;
    uint8_t alert = 0xFFU;
    size_t mem_base = lb_alloc_live_bytes();

    /* Argument validation: NULLs, wrong role, missing recv_callback. */
    LB_CHECK_OK(noxtls_tls_context_init(&base, TLS_ROLE_SERVER, TLS_VERSION_1_2));
    LB_CHECK_OK(noxtls_tls12_context_init(&s12, TLS_ROLE_SERVER));
    LB_CHECK_EQ(tls_accept_auto(NULL, NULL, NULL, &s12, NULL, &neg), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(tls_accept_auto(&base, NULL, NULL, &s12, NULL, NULL), NOXTLS_RETURN_NULL);
    LB_CHECK_EQ(tls_accept_auto(&base, NULL, NULL, NULL, NULL, &neg), NOXTLS_RETURN_NULL);
    base.role = TLS_ROLE_CLIENT;
    LB_CHECK_EQ(tls_accept_auto(&base, NULL, NULL, &s12, NULL, &neg), NOXTLS_RETURN_FAILED);
    base.role = TLS_ROLE_SERVER;
    base.recv_callback = NULL;
    LB_CHECK_EQ(tls_accept_auto(&base, NULL, NULL, &s12, NULL, &neg), NOXTLS_RETURN_FAILED);
    (void)noxtls_tls12_context_free(&s12);
    (void)noxtls_tls_context_free(&base);
    LB_RUN(lb_expect_no_leak(mem_base, "auto arg checks"));

    /* 1) Partial header -> WANT_READ. */
    {
        static const uint8_t partial[3] = { 0x16, 0x03, 0x01 };
        LB_RUN(feed_raw_record_to_auto(partial, sizeof(partial), &rc, &alert));
        LB_CHECK_EQ(rc, NOXTLS_RETURN_WANT_READ);
    }
    /* 2) Unexpected content type (Application Data 0x17 instead of Handshake 0x16). */
    {
        static const uint8_t app_rec[9] = { 0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4 };
        LB_RUN(feed_raw_record_to_auto(app_rec, sizeof(app_rec), &rc, &alert));
        LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    }
    /* 3) Record overflow (length > 18432 = 0x5005). */
    {
        static const uint8_t ovf_rec[5] = { 0x16, 0x03, 0x01, 0x50, 0x05 };
        LB_RUN(feed_raw_record_to_auto(ovf_rec, sizeof(ovf_rec), &rc, &alert));
        LB_CHECK_EQ(rc, NOXTLS_RETURN_RECORD_OVERFLOW);
        LB_CHECK_EQ(alert, TLS_ALERT_RECORD_OVERFLOW);
    }
    /* 4) Peer fatal alert record: no alert echoed back. */
    {
        static const uint8_t peer_alert[7] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
        LB_RUN(feed_raw_record_to_auto(peer_alert, sizeof(peer_alert), &rc, &alert));
        LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(alert, 0xFFU);
    }
    /* 5) Truncated / malformed handshake body inside record (ClientHello too short). */
    {
        static const uint8_t bad_ch[11] = { 0x16, 0x03, 0x01, 0x00, 0x06, 0x01, 0x00, 0x00, 0x02, 0x03, 0x03 };
        LB_RUN(feed_raw_record_to_auto(bad_ch, sizeof(bad_ch), &rc, &alert));
        LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    }
    /* 6) Unsupported legacy ClientHello version (SSL 3.0 = 0x0300). */
    {
        uint8_t ssl3_ch[52];
        (void)memset(ssl3_ch, 0, sizeof(ssl3_ch));
        ssl3_ch[0] = 0x16U; ssl3_ch[1] = 0x03U; ssl3_ch[2] = 0x00U;
        ssl3_ch[3] = 0x00U; ssl3_ch[4] = 47U;
        ssl3_ch[5] = 0x01U; /* ClientHello */
        ssl3_ch[8] = 43U;
        ssl3_ch[9] = 0x03U; ssl3_ch[10] = 0x00U; /* SSL 3.0 */
        /* session_id len = 0 at [43], cipher_suites len = 2 at [44..45], suite 0x002F at [46..47], comp = 1,0 at [48..49] */
        ssl3_ch[45] = 2U; ssl3_ch[47] = 0x2FU; ssl3_ch[48] = 1U;
        LB_RUN(feed_raw_record_to_auto(ssl3_ch, 50U, &rc, &alert));
        LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    }
    /* 7) Handshake message type != ClientHello (e.g., ServerHello = 0x02). */
    {
        static const uint8_t wrong_hs[13] = { 0x16, 0x03, 0x03, 0x00, 0x08, 0x02, 0x00, 0x00, 0x04, 0, 0, 0, 0 };
        LB_RUN(feed_raw_record_to_auto(wrong_hs, sizeof(wrong_hs), &rc, &alert));
        LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    }
    /* 8) ClientHello with supported_versions offering both 1.3 and 1.2, accepted by TLS 1.2-only server (tls13_ctx=NULL). */
    {
        static lb_link_t link;
        static tls_context_t b;
        static tls12_context_t s12_d;
        noxtls_tls_connection_t cli;
        uint16_t neg_d = 0U;
        noxtls_return_t rcs = NOXTLS_RETURN_WANT_READ, rcc = NOXTLS_RETURN_WANT_READ;
        int dc = 0, ds = 0, it;
        size_t mb;

        LB_RUN(lb_trust_all_roots());
        mb = lb_alloc_live_bytes();
        LB_RUN(auto_load_keys());
        lb_link_init(&link, 0U, 0U, 0);
        LB_CHECK_OK(noxtls_tls_context_init(&b, TLS_ROLE_SERVER, TLS_VERSION_1_2));
        noxtls_tls_set_io_callbacks(&b, lb_io_send, lb_io_recv, &link.server_port);
        b.io_mode = TLS_IO_MODE_NON_BLOCKING;
        init_rsa_server_12(&s12_d, TLS_VERSION_1_2, &link.server_port, TLS_IO_MODE_NON_BLOCKING);

        LB_CHECK_OK(noxtls_tls_connection_init(&cli, TLS_ROLE_CLIENT));
        LB_CHECK_OK(noxtls_tls_connection_set_io_callbacks(&cli, lb_io_send, lb_io_recv, &link.client_port));
        LB_CHECK_OK(noxtls_tls_connection_set_io_mode(&cli, TLS_IO_MODE_NON_BLOCKING));
        LB_CHECK_OK(noxtls_tls_connection_set_sni(&cli, (const uint8_t *)"rsa.test", 8U));
        for (it = 0; (it < 400) && (!dc || !ds); it += 1) {
            if (!dc) {
                rcc = noxtls_tls_connection_handshake(&cli);
                if ((rcc != NOXTLS_RETURN_WANT_READ) && (rcc != NOXTLS_RETURN_WANT_WRITE)) { dc = 1; }
            }
            if (!ds) {
                rcs = tls_accept_auto(&b, NULL, NULL, &s12_d, NULL, &neg_d);
                if ((rcs != NOXTLS_RETURN_WANT_READ) && (rcs != NOXTLS_RETURN_WANT_WRITE)) { ds = 1; }
            }
        }
        LB_CHECK(dc && ds);
        LB_CHECK_OK(rcc);
        LB_CHECK_OK(rcs);
        LB_CHECK_EQ(neg_d, TLS_VERSION_1_2);
        (void)noxtls_tls_connection_free(&cli);
        (void)noxtls_tls12_context_free(&s12_d);
        (void)noxtls_tls_context_free(&b);
        auto_free_keys();
        LB_RUN(lb_expect_no_leak(mb, "auto downgrade 13->12"));
    }
    return 0;
}

static const lb_test_case_t k_cases[] = {
    { "tls_auto_tls13_nonblocking", t_auto_tls13_nonblocking },
    { "tls_auto_tls12_nonblocking", t_auto_tls12_nonblocking },
    { "tls_auto_tls11_nonblocking", t_auto_tls11_nonblocking },
    { "tls_auto_tls10_nonblocking", t_auto_tls10_nonblocking },
    { "tls_auto_tls13_no_ctx_and_policy", t_auto_tls13_no_ctx_and_policy },
    { "tls_auto_errors_and_malformed", t_auto_errors_and_malformed },
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "tls_auto_cov", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

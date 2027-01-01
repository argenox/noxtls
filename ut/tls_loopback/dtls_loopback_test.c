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
* File:    dtls_loopback_test.c
* Summary: Certificate-based DTLS 1.2 / DTLS 1.3 handshakes over an in-memory datagram link
*****************************************************************************/
/** @file dtls_loopback_test.c
 * @brief Complements ut/dtls13_recovery (PSK, loss) with ECDSA-certificate
 * handshakes and application data in both directions.
 */
#include "lb_fixture.h"

#include <string.h>

static uint8_t s_payload[16384U];

static int run_dtls_auth(lb_proto_t proto, const uint16_t *suite, int client_auth)
{
    static const uint32_t sizes[] = { 1U, 15U, 16U, 17U, 100U, 1000U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint32_t i;
    size_t base;

    LB_RUN((client_auth != 0) ? lb_trust_all_roots() : lb_trust_ec_root());
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, proto);
    if(suite != NULL) {
        cfg.server_suites = suite;
        cfg.server_suite_count = 1U;
    }
    if(client_auth != 0) {
        cfg.client_auth = 2;
        cfg.client_cert = LB_AUTH_ECDSA;
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(lb_pair_handshake(&pair) != 0) {
        lb_log("handshake failed: client rc=%d server rc=%d", (int)pair.client.last_rc, (int)pair.server.last_rc);
        lb_pair_free(&pair);
        return 1;
    }
    if(suite != NULL) {
        LB_CHECK_EQ(lb_end_cipher_suite(&pair.client), *suite);
    }
    for(i = 0U; i < (uint32_t)(sizeof(sizes) / sizeof(sizes[0])); i++) {
        lb_fill_pattern(s_payload, sizes[i], i);
        if(lb_transfer(&pair, 1, s_payload, sizes[i], sizes[i], sizes[i] + 64U) != 0) {
            lb_log("client->server %u bytes failed", sizes[i]);
            return 1;
        }
        lb_fill_pattern(s_payload, sizes[i], i + 100U);
        if(lb_transfer(&pair, 0, s_payload, sizes[i], sizes[i], sizes[i] + 64U) != 0) {
            lb_log("server->client %u bytes failed", sizes[i]);
            return 1;
        }
    }
    lb_pair_free(&pair);
    return lb_expect_no_leak(base, "dtls");
}

static int run_dtls(lb_proto_t proto, const uint16_t *suite)
{
    return run_dtls_auth(proto, suite, 0);
}

static int t_dtls13_ecdsa(void)
{
    return run_dtls(LB_PROTO_DTLS13, NULL);
}

static int t_dtls13_chacha20(void)
{
    static const uint16_t suite = TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256;
    return run_dtls(LB_PROTO_DTLS13, &suite);
}

static int t_dtls12_ecdsa_gcm(void)
{
    static const uint16_t suite = TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    return run_dtls(LB_PROTO_DTLS12, &suite);
}

/* DTLS 1.2 mutual TLS, SHA-384 PRF with an ecdsa_secp256r1_sha256 CertificateVerify: both
 * transcript hashes absorb the reconstructed 12-byte DTLS handshake headers. */
static int t_dtls12_mtls_sha384(void)
{
    static const uint16_t suite = TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384;
    return run_dtls_auth(LB_PROTO_DTLS12, &suite, 1);
}

/* Record header 13 bytes (record sequence number in bytes 5..10), handshake header 12. */
#define DT_RECORD_SEQ_OFFSET 5U
#define DT_SESSION_ID_LEN_OFFSET (13U + 12U + 34U)

static uint8_t s_genuine[4096U];
static uint8_t s_forged[4096U];

static uint64_t dt_record_seq(const uint8_t *record)
{
    uint64_t seq = 0U;
    uint32_t i;

    for(i = 0U; i < 6U; i++) {
        seq = (seq << 8U) | (uint64_t)record[DT_RECORD_SEQ_OFFSET + i];
    }
    return seq;
}

static void dt_cfg(lb_cfg_t *cfg, lb_proto_t proto)
{
    static const uint16_t x25519 = TLS_NAMED_GROUP_X25519;

    lb_cfg_default(cfg, proto);
    cfg->client_groups = &x25519; /* keeps each ClientHello in one datagram */
    cfg->client_group_count = 1U;
    cfg->dtls12_poll = (proto == LB_PROTO_DTLS12) ? 1 : 0;
}

/* Damaged copies of the first ClientHello, under the record numbers @p seqs, arrive before
 * the genuine datagram. The server drops it before the cookie exchange, so it must leave no trace
 * in the anti-replay window and the genuine client must complete. */
static int run_forged_first(lb_proto_t proto, const uint8_t *seqs, uint32_t count)
{
    uint32_t i;
    lb_pair_t pair;
    lb_cfg_t cfg;
    int32_t len;

    LB_RUN(lb_trust_ec_root());
    dt_cfg(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    pair.client.poll = cfg.dtls12_poll;
    (void)lb_end_step(&pair.client);
    len = lb_io_recv(&pair.link->server_port, s_genuine, sizeof(s_genuine));
    LB_CHECK(len > (int32_t)DT_SESSION_ID_LEN_OFFSET);
    memcpy(s_forged, s_genuine, (size_t)len);
    s_forged[DT_SESSION_ID_LEN_OFFSET] ^= 0xFFU;
    for(i = 0U; i < count; i++) {
        s_forged[DT_RECORD_SEQ_OFFSET + 5U] = seqs[i];
        LB_CHECK_EQ(lb_io_send(&pair.link->client_port, s_forged, (uint32_t)len), len);
    }
    LB_CHECK_EQ(lb_io_send(&pair.link->client_port, s_genuine, (uint32_t)len), len);
    if(lb_pair_handshake(&pair) != 0) {
        lb_log("handshake failed: client rc=%d server rc=%d", (int)pair.client.last_rc, (int)pair.server.last_rc);
        lb_pair_free(&pair);
        return 1;
    }
    lb_pair_free(&pair);
    return 0;
}

/* RFC 9147 4 / RFC 6347 4.2.4: every retransmission is sent under a new record number. */
static int run_retransmit_numbers(lb_proto_t proto)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    uint64_t last = 0U;
    uint32_t seen = 0U;
    uint32_t round;

    LB_RUN(lb_trust_ec_root());
    dt_cfg(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    pair.client.poll = cfg.dtls12_poll;
    for(round = 0U; (round < 2000U) && (seen < 3U); round++) {
        (void)lb_end_step(&pair.client);
        (void)lb_end_flush(&pair.client);
        /* Every ClientHello is lost. */
        while(lb_io_recv(&pair.link->server_port, s_genuine, sizeof(s_genuine)) > 0) {
            if(seen > 0U) {
                LB_CHECK(dt_record_seq(s_genuine) > last);
            }
            last = dt_record_seq(s_genuine);
            seen++;
        }
        lb_io_advance_ms(100U);
    }
    lb_pair_free(&pair);
    LB_CHECK(seen >= 3U);
    return 0;
}

/* The same number as the genuine record; and a number one window ahead, then two, which would
 * walk the window past every number the client can retransmit under. */
static const uint8_t s_same_seq[1] = { 0U };
static const uint8_t s_walking_seqs[2] = { 64U, 128U };

static int t_dtls13_forged_first_hello(void)
{
    LB_RUN(run_forged_first(LB_PROTO_DTLS13, s_same_seq, 1U));
    return run_forged_first(LB_PROTO_DTLS13, s_walking_seqs, 2U);
}

static int t_dtls13_retransmit_numbers(void)
{
    return run_retransmit_numbers(LB_PROTO_DTLS13);
}

static int t_dtls12_forged_first_hello(void)
{
#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
    LB_RUN(run_forged_first(LB_PROTO_DTLS12, s_walking_seqs, 2U));
    return run_retransmit_numbers(LB_PROTO_DTLS12);
#else
    return 77;
#endif
}

/*
 * A client KeyUpdate sent before the client has read the server's ACK of its Finished:
 * that older ACK covers only part of the client's flight. It must be acknowledged in full
 * in the end and the client's keys replaced (RFC 9147 7.2, issue #227).
 */
static int t_dtls13_key_update_before_final_ack(void)
{
    static uint8_t data[256];
    lb_cfg_t cfg;
    lb_pair_t pair;
    uint32_t round;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    lb_fill_pattern(data, sizeof(data), 3U);
    LB_RUN(lb_transfer(&pair, 1, data, sizeof(data), 256U, 256U));
    LB_CHECK_OK(noxtls_tls13_send_key_update(pair.client.t13, 1U));
    for(round = 0U; round < 4U; round++) {
        LB_RUN(lb_transfer(&pair, 1, data, sizeof(data), 256U, 256U));
        LB_RUN(lb_transfer(&pair, 0, data, sizeof(data), 256U, 256U));
    }
    LB_CHECK_EQ(pair.client.t13->key_update_pending, 0U);
    LB_CHECK_EQ(pair.client.t13->base.flight_buffer_len, 0U);
    lb_pair_free(&pair);
    return 0;
}

static const lb_test_case_t k_cases[] = {
    { "dtls13_key_update_before_final_ack", t_dtls13_key_update_before_final_ack },
    { "dtls13_forged_first_client_hello", t_dtls13_forged_first_hello },
    { "dtls13_retransmit_record_numbers", t_dtls13_retransmit_numbers },
    { "dtls12_forged_first_client_hello", t_dtls12_forged_first_hello },
    { "dtls13_ecdsa_handshake_data", t_dtls13_ecdsa },
    { "dtls13_chacha20_handshake_data", t_dtls13_chacha20 },
    { "dtls12_ecdsa_gcm_handshake_data", t_dtls12_ecdsa_gcm },
    { "dtls12_mtls_sha384_handshake_data", t_dtls12_mtls_sha384 },
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "dtls_loopback", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/** @file tls_features_test.c
 * @brief Loopback tests of the optional TLS/DTLS protocol features. Each case exists only
 *        when its feature macro is enabled.
 */
#include <string.h>

#include "lb_fixture.h"
#if NOXTLS_FEATURE_DTLS_SRTP
#include "noxtls_tls_srtp.h"
#endif
#if NOXTLS_FEATURE_TLS13_OCSP_STAPLING
#include "features_pki.h"
#endif

static int prepare_dtls13(lb_pair_t *pair)
{
#if NOXTLS_FEATURE_DTLS
    if(pair->client.proto == LB_PROTO_DTLS13) {
        static const uint8_t client_address[] = {127, 0, 0, 1};
        LB_CHECK_OK(noxtls_dtls_set_mtu(&pair->client.t13->base, 1200U));
        LB_CHECK_OK(noxtls_dtls_set_mtu(&pair->server.t13->base, 1200U));
        LB_CHECK_OK(noxtls_dtls_set_peer_identity(&pair->server.t13->base, client_address,
                                                  sizeof(client_address)));
    }
#else
    (void)pair;
#endif
    return 0;
}

#if NOXTLS_FEATURE_TLS13_ECDHE_MLKEM || NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
static const tls13_context_t *t13_of(const lb_end_t *end)
{
    return (end->proto == LB_PROTO_UNIFIED) ? &end->uni->ver.tls13 : end->t13;
}

static int run_groups(lb_proto_t proto, const uint16_t *groups, uint32_t count, uint16_t expected)
{
    static const uint8_t data[] = "ecdhe-mlkem loopback";
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    lb_cfg_default(&cfg, proto);
    cfg.client_groups = groups;
    cfg.client_group_count = count;
    LB_RUN(lb_pair_init(&pair, &cfg));
    if((proto == LB_PROTO_UNIFIED) &&
       (noxtls_tls_connection_set_client_groups(pair.client.uni, groups, count) != NOXTLS_RETURN_SUCCESS)) {
        lb_pair_free(&pair);
        return 1;
    }
    if((prepare_dtls13(&pair) != 0) || (lb_pair_handshake(&pair) != 0)) {
        lb_log("group 0x%04x: client %d server %d", (unsigned)expected, (int)pair.client.last_rc,
               (int)pair.server.last_rc);
    } else if((lb_field_tls13_group(t13_of(&pair.client)) == expected) &&
              (lb_field_tls13_group(t13_of(&pair.server)) == expected) &&
              (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) == 0) &&
              (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) {
        result = 0;
    } else {
        lb_log("group 0x%04x: negotiated 0x%04x", (unsigned)expected,
               (unsigned)lb_field_tls13_group(t13_of(&pair.client)));
    }
    lb_pair_free(&pair);
    return result;
}

#if NOXTLS_FEATURE_TLS13_ECDHE_MLKEM
static int run_ecdhe_mlkem_proto(lb_proto_t proto)
{
    static const uint16_t p256_first[] = {TLS_NAMED_GROUP_SECP256R1_MLKEM768, TLS_NAMED_GROUP_X25519};
    static const uint16_t p384_first[] = {TLS_NAMED_GROUP_SECP384R1_MLKEM1024, TLS_NAMED_GROUP_X25519};
    static const uint16_t classical_first[] = {TLS_NAMED_GROUP_X25519, TLS_NAMED_GROUP_SECP256R1_MLKEM768};

    LB_RUN(run_groups(proto, p256_first, 2U, TLS_NAMED_GROUP_SECP256R1_MLKEM768));
    LB_RUN(run_groups(proto, p384_first, 2U, TLS_NAMED_GROUP_SECP384R1_MLKEM1024));
    /* Only the first configured group gets a share: the server takes the classical one. */
    LB_RUN(run_groups(proto, classical_first, 2U, TLS_NAMED_GROUP_X25519));
    return 0;
}

static int run_ecdhe_mlkem(void)
{
    LB_RUN(lb_trust_all_roots());
    LB_RUN(run_ecdhe_mlkem_proto(LB_PROTO_TLS13));
    LB_RUN(run_ecdhe_mlkem_proto(LB_PROTO_UNIFIED));
#if NOXTLS_FEATURE_DTLS
    LB_RUN(run_ecdhe_mlkem_proto(LB_PROTO_DTLS13));
#endif
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS13_ECDHE_MLKEM */
#endif /* run_groups */

#if NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
#if NOXTLS_FEATURE_TLS12
static int run_brainpool_tls12(lb_proto_t proto, uint16_t group)
{
    static const uint8_t data[] = "brainpool";
    static uint16_t groups[1];
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    groups[0] = group;
    lb_cfg_default(&cfg, proto);
    cfg.server_auth = LB_AUTH_RSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_client_groups(pair.client.t12, groups, 1U);
    if((lb_pair_handshake(&pair) == 0) &&
       (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) {
        result = 0;
    }
    if(result != 0) {
        lb_log("TLS 1.2 group %u: client %d server %d", (unsigned)group, (int)pair.client.last_rc,
               (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}
#endif

/* RFC 8734: a TLS 1.2 code point is not a TLS 1.3 group, so no share can be made for it. */
static int run_brainpool_wrong_code_point(void)
{
    static const uint16_t tls12_group = TLS_NAMED_GROUP_BRAINPOOLP256R1;
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.client_groups = &tls12_group;
    cfg.client_group_count = 1U;
    LB_RUN(lb_pair_init(&pair, &cfg));
    result = (lb_end_step(&pair.client) == NOXTLS_RETURN_NOT_SUPPORTED) ? 0 : 1;
    lb_pair_free(&pair);
    return result;
}

static int run_brainpool(void)
{
    static const uint16_t tls13_groups[] = {TLS_NAMED_GROUP_BRAINPOOLP256R1_TLS13,
                                            TLS_NAMED_GROUP_BRAINPOOLP384R1_TLS13,
                                            TLS_NAMED_GROUP_BRAINPOOLP512R1_TLS13};
    uint32_t i;

    LB_RUN(lb_trust_all_roots());
    LB_RUN(run_brainpool_wrong_code_point());
    for(i = 0U; i < 3U; i++) {
        LB_RUN(run_groups(LB_PROTO_TLS13, &tls13_groups[i], 1U, tls13_groups[i]));
#if NOXTLS_FEATURE_DTLS
        LB_RUN(run_groups(LB_PROTO_DTLS13, &tls13_groups[i], 1U, tls13_groups[i]));
#endif
    }
#if NOXTLS_FEATURE_TLS12
    for(i = TLS_NAMED_GROUP_BRAINPOOLP256R1; i <= TLS_NAMED_GROUP_BRAINPOOLP512R1; i++) {
        LB_RUN(run_brainpool_tls12(LB_PROTO_TLS12, (uint16_t)i));
    }
#endif
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL */

#if NOXTLS_FEATURE_TLS_PEEK
static uint32_t end_pending(const lb_end_t *end)
{
    switch(end->proto) {
        case LB_PROTO_TLS12:
        case LB_PROTO_DTLS12:
            return noxtls_tls12_pending(end->t12);
        case LB_PROTO_UNIFIED:
            return noxtls_tls_connection_pending(end->uni);
        default:
            return noxtls_tls13_pending(end->t13);
    }
}

static noxtls_return_t end_peek(lb_end_t *end, uint8_t *buf, uint32_t *len)
{
    switch(end->proto) {
        case LB_PROTO_TLS12:
        case LB_PROTO_DTLS12:
            return noxtls_tls12_peek(end->t12, buf, len);
        case LB_PROTO_UNIFIED:
            return noxtls_tls_connection_peek(end->uni, buf, len);
        default:
            return noxtls_tls13_peek(end->t13, buf, len);
    }
}

static int peek_exchange(lb_pair_t *pair)
{
    static const uint8_t data[] = "0123456789abcdefghij";
    uint8_t buf[64];
    uint32_t len;
    uint32_t tries;
    noxtls_return_t rc;
    lb_end_t *rx = &pair->server;

    LB_CHECK_EQ(end_pending(rx), 0U);
    /* Nothing sent yet: peek reports the same would-block status as receive. */
    len = sizeof(buf);
    rc = end_peek(rx, buf, &len);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_OK(lb_end_send(&pair->client, data, 20U));
    (void)lb_end_flush(&pair->client);
    tries = 0U;
    do {
        len = 4U;
        rc = end_peek(rx, buf, &len);
        tries++;
    } while((rc != NOXTLS_RETURN_SUCCESS) && (tries < 20U));
    LB_CHECK_OK(rc);
    LB_CHECK_EQ(len, 4U);
    LB_CHECK(memcmp(buf, data, 4U) == 0);
    LB_CHECK_EQ(end_pending(rx), 20U);
    /* A second peek sees the same bytes; a larger one sees the whole record. */
    len = sizeof(buf);
    LB_CHECK_OK(end_peek(rx, buf, &len));
    LB_CHECK_EQ(len, 20U);
    LB_CHECK(memcmp(buf, data, 20U) == 0);
    len = 7U;
    LB_CHECK_OK(lb_end_recv(rx, buf, &len));
    LB_CHECK_EQ(len, 7U);
    LB_CHECK(memcmp(buf, data, 7U) == 0);
    LB_CHECK_EQ(end_pending(rx), 13U);
    len = 3U;
    LB_CHECK_OK(end_peek(rx, buf, &len));
    LB_CHECK(memcmp(buf, &data[7], 3U) == 0);
    len = sizeof(buf);
    LB_CHECK_OK(lb_end_recv(rx, buf, &len));
    LB_CHECK_EQ(len, 13U);
    LB_CHECK(memcmp(buf, &data[7], 13U) == 0);
    LB_CHECK_EQ(end_pending(rx), 0U);
    /* Zero-length requests are rejected. */
    len = 0U;
    LB_CHECK_EQ(end_peek(rx, buf, &len), NOXTLS_RETURN_INVALID_PARAM);
    return 0;
}

static int run_peek(void)
{
    static const lb_proto_t protos[] = {
        LB_PROTO_TLS13,
        LB_PROTO_UNIFIED,
#if NOXTLS_FEATURE_TLS12
        LB_PROTO_TLS12,
#endif
#if NOXTLS_FEATURE_DTLS
        LB_PROTO_DTLS13,
#endif
    };
    uint32_t i;

    LB_RUN(lb_trust_all_roots());
    for(i = 0U; i < (uint32_t)(sizeof(protos) / sizeof(protos[0])); i++) {
        lb_cfg_t cfg;
        lb_pair_t pair;
        int rc;

        lb_cfg_default(&cfg, protos[i]);
        LB_RUN(lb_pair_init(&pair, &cfg));
        rc = ((prepare_dtls13(&pair) != 0) || (lb_pair_handshake(&pair) != 0) || (peek_exchange(&pair) != 0)) ? 1 : 0;
        lb_pair_free(&pair);
        if(rc != 0) {
            lb_log("protocol %d failed", (int)protos[i]);
            return 1;
        }
    }
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS_PEEK */

#if NOXTLS_FEATURE_TLS13_OCSP_STAPLING
/* Server presents the features PKI; the client trusts its root. */
static int use_features_pki(lb_pair_t *pair, ecc_key_t *key)
{
    static const uint8_t *chain[1];
    static uint32_t chain_len[1];
    x509_private_key_t pk;

    chain[0] = fp_int_cert;
    chain_len[0] = (uint32_t)sizeof(fp_int_cert);
    (void)noxtls_x509_private_key_init(&pk);
    LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, fp_leaf_key, (uint32_t)sizeof(fp_leaf_key)));
    LB_CHECK_OK(noxtls_x509_private_key_to_ecc_key(&pk, key));
    (void)noxtls_x509_private_key_free(&pk);
    lb_field_tls13_set_server_cert(pair->server.t13, fp_leaf_cert, (uint32_t)sizeof(fp_leaf_cert));
    noxtls_tls13_set_server_certificate_chain(pair->server.t13, chain, chain_len, 1U);
    noxtls_tls13_set_server_private_ecdsa(pair->server.t13, key);
    return 0;
}

#if NOXTLS_FEATURE_TLS13_OCSP_STAPLING || NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY || \
    NOXTLS_FEATURE_TLS13_CERT_COMPRESSION
/* Protected and alert records queued by one side of a TLS stream and not yet read. */
static uint32_t queued_alerts(const lb_pipe_t *pipe)
{
    uint32_t off = pipe->rd;
    uint32_t count = 0U;

    while((off + 5U) <= pipe->wr) {
        if((pipe->data[off] == (uint8_t)TLS_RECORD_APPLICATION_DATA) ||
           (pipe->data[off] == (uint8_t)TLS_RECORD_ALERT)) {
            count++;
        }
        off += 5U + (((uint32_t)pipe->data[off + 3U] << 8U) | (uint32_t)pipe->data[off + 4U]);
    }
    return count;
}

static int step_failed(noxtls_return_t rc)
{
    return ((rc != NOXTLS_RETURN_SUCCESS) && (rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
            (rc != NOXTLS_RETURN_TIMEOUT)) ? 1 : 0;
}

/* #240: like lb_pair_handshake(), and a failing TLS endpoint must have sent exactly one alert.
 * Returns 0 on success, 1 on a failure with one alert, 2 otherwise. */
static int handshake_one_alert(lb_pair_t *pair)
{
    lb_end_t *ends[2];
    uint32_t round;
    uint32_t i;

    ends[0] = &pair->client;
    ends[1] = &pair->server;
    for(round = 0U; round < 2000U; round++) {
        for(i = 0U; i < 2U; i++) {
            if(ends[i]->done != 0) {
                continue;
            }
            ends[i]->last_rc = lb_end_step(ends[i]);
            (void)lb_end_flush(ends[i]);
            ends[i]->done = (ends[i]->last_rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            if(step_failed(ends[i]->last_rc) != 0) {
                const lb_pipe_t *out = (i == 0U) ? &pair->link->to_server : &pair->link->to_client;
                uint32_t alerts = (pair->link->datagram == 0) ? queued_alerts(out) : 1U;

                if(alerts != 1U) {
                    lb_log("%s sent %u alerts (rc %d)", (i == 0U) ? "client" : "server", (unsigned)alerts,
                           (int)ends[i]->last_rc);
                    return 2;
                }
                return 1;
            }
        }
        if((pair->client.done != 0) && (pair->server.done != 0)) {
            return 0;
        }
    }
    return 2;
}
#endif

static int run_stapling_case(lb_proto_t proto, const uint8_t *ocsp, uint32_t ocsp_len, int request,
                             int expect_ok, int expect_stored)
{
    static const uint8_t *roots[1];
    static uint32_t root_lens[1];
    ecc_key_t key;
    lb_cfg_t cfg;
    lb_pair_t pair;
    const uint8_t *got = NULL;
    uint32_t got_len = 0U;
    int result = 1;

    roots[0] = fp_root_cert;
    root_lens[0] = (uint32_t)sizeof(fp_root_cert);
    memset(&key, 0, sizeof(key));
    LB_RUN(lb_trust_set(roots, root_lens, 1U));
    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    if((use_features_pki(&pair, &key) == 0) && (prepare_dtls13(&pair) == 0) &&
       (noxtls_tls13_set_server_ocsp_response(pair.server.t13, ocsp, ocsp_len) == NOXTLS_RETURN_SUCCESS)) {
        noxtls_tls13_set_client_request_ocsp_status(pair.client.t13, request);
        if(handshake_one_alert(&pair) == ((expect_ok != 0) ? 0 : 1)) {
            noxtls_return_t rc = noxtls_tls13_get_peer_ocsp_response(pair.client.t13, &got, &got_len);
            if((expect_stored != 0) ?
               ((rc == NOXTLS_RETURN_SUCCESS) && (got_len == ocsp_len) && (memcmp(got, ocsp, ocsp_len) == 0)) :
               (rc != NOXTLS_RETURN_SUCCESS)) {
                result = 0;
            }
        }
    }
    if(result != 0) {
        lb_log("stapling case failed: client %d server %d", (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    (void)noxtls_ecc_key_free(&key);
    lb_trust_clear();
    return result;
}

/* #241: the leaf is issued directly by a trust anchor the server does not send. The issuer of
 * the stapled response comes from the anchors: global store (0), verify policy (1) or the CA
 * lookup callback (2). */
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
static noxtls_return_t stapling_ca_lookup(void *user_data, const x509_certificate_t *cert, uint32_t candidate,
                                          const uint8_t **ca_der, uint32_t *ca_der_len)
{
    (void)user_data;
    (void)cert;
    if(candidate != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *ca_der = fp_int_cert;
    *ca_der_len = (uint32_t)sizeof(fp_int_cert);
    return NOXTLS_RETURN_SUCCESS;
}
#endif

static int run_stapling_anchor_case(int source, const uint8_t *ocsp, uint32_t ocsp_len, int expect_ok)
{
    static const uint8_t *roots[1];
    static uint32_t root_lens[1];
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t policy;
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    noxtls_tls_app_hooks_t hooks;
#endif
    ecc_key_t key;
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    roots[0] = fp_int_cert;
    root_lens[0] = (uint32_t)sizeof(fp_int_cert);
    memset(&key, 0, sizeof(key));
    memset(&policy, 0, sizeof(policy));
    LB_CHECK_OK(noxtls_x509_certificate_chain_init(&anchors));
    LB_CHECK_OK(noxtls_x509_certificate_chain_add_der_nocopy(&anchors, fp_int_cert, (uint32_t)sizeof(fp_int_cert)));
    if(source == 0) {
        LB_RUN(lb_trust_set(roots, root_lens, 1U));
    } else {
        lb_trust_clear();
    }
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    if((use_features_pki(&pair, &key) == 0) &&
       (noxtls_tls13_set_server_ocsp_response(pair.server.t13, ocsp, ocsp_len) == NOXTLS_RETURN_SUCCESS)) {
        noxtls_tls13_set_server_certificate_chain(pair.server.t13, NULL, NULL, 0U);
        noxtls_tls13_set_client_request_ocsp_status(pair.client.t13, 1);
        if(source == 1) {
            policy.trust_anchors = &anchors;
            noxtls_tls13_set_server_verify_policy(pair.client.t13, &policy);
        }
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
        if(source == 2) {
            memset(&hooks, 0, sizeof(hooks));
            hooks.ca_lookup.callback = stapling_ca_lookup;
            noxtls_tls13_set_app_hooks(pair.client.t13, &hooks);
        }
#endif
        result = (handshake_one_alert(&pair) == ((expect_ok != 0) ? 0 : 1)) ? 0 : 1;
    }
    if(result != 0) {
        lb_log("stapling anchor case %d failed: client %d server %d", source, (int)pair.client.last_rc,
               (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    (void)noxtls_ecc_key_free(&key);
    (void)noxtls_x509_certificate_chain_free(&anchors);
    lb_trust_clear();
    return result;
}

static int run_stapling_proto(lb_proto_t proto)
{
    static uint8_t tampered[sizeof(fp_ocsp_good)];

    memcpy(tampered, fp_ocsp_good, sizeof(fp_ocsp_good));
    tampered[sizeof(tampered) - 1U] ^= 0x01U; /* last byte of the signature */
    /* Good response: accepted and exposed. */
    LB_RUN(run_stapling_case(proto, fp_ocsp_good, (uint32_t)sizeof(fp_ocsp_good), 1, 1, 1));
    /* Not requested, or nothing configured: no response, handshake succeeds. */
    LB_RUN(run_stapling_case(proto, fp_ocsp_good, (uint32_t)sizeof(fp_ocsp_good), 0, 1, 0));
    LB_RUN(run_stapling_case(proto, NULL, 0U, 1, 1, 0));
    /* Revoked, wrong certificate, bad signature, garbage: the handshake fails. */
    LB_RUN(run_stapling_case(proto, fp_ocsp_revoked, (uint32_t)sizeof(fp_ocsp_revoked), 1, 0, 0));
    LB_RUN(run_stapling_case(proto, fp_ocsp_other, (uint32_t)sizeof(fp_ocsp_other), 1, 0, 0));
    LB_RUN(run_stapling_case(proto, tampered, (uint32_t)sizeof(tampered), 1, 0, 0));
    LB_RUN(run_stapling_case(proto, fp_ocsp_good, 40U, 1, 0, 0));
    return 0;
}

static int run_stapling(void)
{
    const int sources = (NOXTLS_FEATURE_TLS_APP_CALLBACKS != 0) ? 3 : 2;
    int source;

    for(source = 0; source < sources; source++) {
        LB_RUN(run_stapling_anchor_case(source, fp_ocsp_good, (uint32_t)sizeof(fp_ocsp_good), 1));
        LB_RUN(run_stapling_anchor_case(source, fp_ocsp_revoked, (uint32_t)sizeof(fp_ocsp_revoked), 0));
        LB_RUN(run_stapling_anchor_case(source, fp_ocsp_other, (uint32_t)sizeof(fp_ocsp_other), 0));
    }
    LB_RUN(run_stapling_proto(LB_PROTO_TLS13));
#if NOXTLS_FEATURE_DTLS
    LB_RUN(run_stapling_proto(LB_PROTO_DTLS13));
#endif
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS13_OCSP_STAPLING */

#if NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH || NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
/* Records carry at most this many plaintext bytes: bound the ciphertext size on the link. */
static int bounded_exchange(lb_pair_t *pair, uint32_t limit)
{
    static uint8_t data[9000];
    uint32_t pending;

    lb_fill_pattern(data, (uint32_t)sizeof(data), 7U);
    LB_RUN(lb_transfer(pair, 1, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data)));
    LB_RUN(lb_transfer(pair, 0, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data)));
    /* One maximal send stays queued on the link: header and AEAD overhead per record. */
    if(pair->link->datagram == 0) {
        const uint32_t records = (limit + 999U) / limit;
        LB_CHECK_OK(lb_end_send(&pair->client, data, 1000U));
        (void)lb_end_flush(&pair->client);
        pending = lb_link_pending(pair->link, 0);
        LB_CHECK(pending <= (1000U + (((1000U + limit - 1U) / limit) * 45U)));
        LB_CHECK(pending >= (1000U + (((1000U + limit - 1U) / limit) * 6U)));
        (void)records;
    }
    return 0;
}
#endif

#if NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH
static int run_mfl13_case(lb_proto_t proto, uint8_t code, int client_rsl, uint32_t expect)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(client_rsl != 0) {
        noxtls_tls13_set_record_size_limit(pair.client.t13, 2000U);
    }
    if((noxtls_tls13_set_max_fragment_length(pair.client.t13, code) == NOXTLS_RETURN_SUCCESS) &&
       (prepare_dtls13(&pair) == 0) && (lb_pair_handshake(&pair) == 0) &&
       (noxtls_tls13_get_max_fragment_length(pair.client.t13) == expect) &&
       (noxtls_tls13_get_max_fragment_length(pair.server.t13) == expect) &&
       (bounded_exchange(&pair, (expect != 0U) ? expect : 16384U) == 0)) {
        result = 0;
    } else {
        lb_log("mfl code %u: client %d server %d step %s", (unsigned)code, (int)pair.client.last_rc,
               (int)pair.server.last_rc, (const char *)noxtls_tls13_last_connect_fail_step());
    }
    lb_pair_free(&pair);
    return result;
}

static int run_mfl13(void)
{
    lb_cfg_t cfg;
    lb_pair_t pair;

    LB_RUN(lb_trust_all_roots());
    LB_RUN(run_mfl13_case(LB_PROTO_TLS13, 1U, 0, 512U));
    LB_RUN(run_mfl13_case(LB_PROTO_TLS13, 4U, 0, 4096U));
    LB_RUN(run_mfl13_case(LB_PROTO_TLS13, 0U, 0, 0U));
    /* record_size_limit replaces max_fragment_length. */
    LB_RUN(run_mfl13_case(LB_PROTO_TLS13, 1U, 1, 0U));
#if NOXTLS_FEATURE_DTLS
    LB_RUN(run_mfl13_case(LB_PROTO_DTLS13, 1U, 0, 512U));
#endif
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls13_set_max_fragment_length(pair.client.t13, 5U), NOXTLS_RETURN_INVALID_PARAM);
    lb_pair_free(&pair);
    return 0;
}
#endif

#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
static int run_rsl12_case(lb_proto_t proto, uint16_t client_limit, uint16_t server_limit, uint8_t client_mfl)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;
    const uint32_t expect = (client_limit != 0U) ? 1U : 0U;

    lb_cfg_default(&cfg, proto);
    cfg.max_fragment_code = client_mfl;
    LB_RUN(lb_pair_init(&pair, &cfg));
    if((noxtls_tls12_set_record_size_limit(pair.client.t12, client_limit) == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_tls12_set_record_size_limit(pair.server.t12, server_limit) == NOXTLS_RETURN_SUCCESS) &&
       (lb_pair_handshake(&pair) == 0) &&
       (noxtls_tls12_record_size_limit_negotiated(pair.client.t12) == expect) &&
       (noxtls_tls12_record_size_limit_negotiated(pair.server.t12) == expect)) {
        uint32_t c2s = (server_limit != 0U) ? server_limit : 16384U;
        if(expect == 0U) {
            c2s = 16384U;
        }
        if(client_mfl != 0U) {
            /* RSL wins: the server ignored max_fragment_length. */
            result = (pair.server.t12->max_fragment_length_code == 0U) ? 0 : 1;
        } else {
            result = 0;
        }
        if(result == 0) {
            result = bounded_exchange(&pair, c2s);
        }
    } else {
        lb_log("rsl %u/%u: client %d server %d", (unsigned)client_limit, (unsigned)server_limit,
               (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}

static int run_rsl12(void)
{
    lb_cfg_t cfg;
    lb_pair_t pair;

    LB_RUN(lb_trust_all_roots());
    LB_RUN(run_rsl12_case(LB_PROTO_TLS12, 100U, 200U, 0U));
    LB_RUN(run_rsl12_case(LB_PROTO_TLS12, 16384U, 0U, 0U));
    LB_RUN(run_rsl12_case(LB_PROTO_TLS12, 1000U, 300U, 1U));
    LB_RUN(run_rsl12_case(LB_PROTO_TLS12, 0U, 300U, 0U));
#if NOXTLS_FEATURE_DTLS
    LB_RUN(run_rsl12_case(LB_PROTO_DTLS12, 600U, 600U, 0U));
#endif
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls12_set_record_size_limit(pair.client.t12, 63U), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls12_set_record_size_limit(pair.client.t12, 16385U), NOXTLS_RETURN_INVALID_PARAM);
    lb_pair_free(&pair);
    return 0;
}
#endif

#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
/* Polls both ends. A finished end keeps receiving, as an application would, so that it
 * repeats its last flight when the peer retransmits (RFC 6347 Section 4.2.4). */
static int drive_dtls12_poll(lb_pair_t *pair)
{
    lb_end_t *ends[2];
    uint32_t round;
    uint32_t i;

    ends[0] = &pair->client;
    ends[1] = &pair->server;
    pair->client.poll = 1;
    pair->server.poll = 1;
    for(round = 0U; round < 3000U; round++) {
        uint8_t clock_buf[1];
        for(i = 0U; i < 2U; i++) {
            if(ends[i]->done == 0) {
                noxtls_return_t rc = lb_end_step(ends[i]);
                ends[i]->last_rc = rc;
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    ends[i]->done = 1;
                } else if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
                    return 1;
                }
            } else {
                uint32_t len = (uint32_t)sizeof(clock_buf);
                (void)lb_end_recv(ends[i], clock_buf, &len);
            }
        }
        if((ends[0]->done != 0) && (ends[1]->done != 0)) {
            return 0;
        }
        /* The fixture clock drives the retransmission timers. */
        lb_io_advance_ms(100U);
    }
    return 1;
}

/* Drops datagram number s_drop_every (once) to exercise the retransmission timer. */
static uint32_t s_drop_every;
static uint32_t s_drop_count;
static uint32_t s_drop_limit_reached;

static int stop_dropping(void)
{
    s_drop_count = 0U;
    s_drop_limit_reached = 1U;
    return 0;
}

static int32_t drop_send(void *user, const uint8_t *data, uint32_t len)
{
    s_drop_count++;
    if((s_drop_every != 0U) && (s_drop_limit_reached == 0U) && (s_drop_count == s_drop_every)) {
        return (int32_t)len;
    }
    return lb_io_send(user, data, len);
}

static int run_dtls12_poll_case(lb_auth_t auth, int client_auth, uint16_t mtu, uint32_t block_every)
{
    static const uint8_t data[] = "dtls 1.2 polled";
    static const uint8_t client_address[] = {127, 0, 0, 1};
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    lb_cfg_default(&cfg, LB_PROTO_DTLS12);
    cfg.server_auth = auth;
    if(auth == LB_AUTH_RSA) {
        cfg.sni = "rsa.test";
    }
    cfg.client_auth = client_auth;
    cfg.client_cert = (client_auth != 0) ? LB_AUTH_ECDSA : LB_AUTH_NONE;
    cfg.dtls12_poll = 1;
    cfg.block_every = block_every;
    LB_RUN(lb_pair_init(&pair, &cfg));
    s_drop_count = 0U;
    s_drop_limit_reached = 0U;
    if((s_drop_every != 0U) &&
       ((noxtls_tls_set_io_callbacks(&pair.client.t12->base.base, drop_send, lb_io_recv,
                                     &pair.link->client_port) != NOXTLS_RETURN_SUCCESS) ||
        (noxtls_tls_set_io_callbacks(&pair.server.t12->base.base, drop_send, lb_io_recv,
                                     &pair.link->server_port) != NOXTLS_RETURN_SUCCESS))) {
        lb_pair_free(&pair);
        return 1;
    }
    if((noxtls_dtls_set_peer_identity(&pair.server.t12->base, client_address, sizeof(client_address)) ==
        NOXTLS_RETURN_SUCCESS) &&
       ((mtu == 0U) || ((noxtls_dtls_set_mtu(&pair.client.t12->base, mtu) == NOXTLS_RETURN_SUCCESS) &&
                        (noxtls_dtls_set_mtu(&pair.server.t12->base, mtu) == NOXTLS_RETURN_SUCCESS))) &&
       (((s_drop_every != 0U) ? drive_dtls12_poll(&pair) : lb_pair_handshake(&pair)) == 0) &&
       (stop_dropping() == 0) &&
       (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) == 0) &&
       (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) {
        result = 0;
    } else {
        lb_log("dtls12 poll auth %d/%d mtu %u block %u: client %d server %d", (int)auth, client_auth,
               (unsigned)mtu, (unsigned)block_every, (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}

static int run_dtls12_poll(void)
{
    LB_RUN(lb_trust_all_roots());
    LB_RUN(run_dtls12_poll_case(LB_AUTH_ECDSA, 0, 0U, 0U));
    LB_RUN(run_dtls12_poll_case(LB_AUTH_RSA, 0, 0U, 0U));
    LB_RUN(run_dtls12_poll_case(LB_AUTH_ECDSA, 2, 0U, 0U));
    /* Fragmented flights and a transport that would-blocks. */
    LB_RUN(run_dtls12_poll_case(LB_AUTH_ECDSA, 0, 256U, 0U));
    LB_RUN(run_dtls12_poll_case(LB_AUTH_ECDSA, 2, 300U, 3U));
    LB_RUN(run_dtls12_poll_case(LB_AUTH_ECDSA, 0, 0U, 2U));
    /* Lost datagrams are retransmitted by the polled handshake. */
    for(s_drop_every = 2U; s_drop_every <= 12U; s_drop_every++) {
        if(run_dtls12_poll_case(LB_AUTH_ECDSA, 0, 300U, 0U) != 0) {
            lb_log("drop of datagram %u failed", (unsigned)s_drop_every);
            s_drop_every = 0U;
            return 1;
        }
    }
    s_drop_every = 0U;
    return 0;
}
#endif

#if NOXTLS_FEATURE_TLS_UNIFIED_DTLS
static int unified_dtls_config(noxtls_tls_connection_t *conn, int server, lb_pair_t *pair, ecc_key_t *key,
                               int nonblocking)
{
    static const uint8_t client_address[] = {127, 0, 0, 1};
    static const uint8_t *chain[1];
    static uint32_t chain_len[1];
    static uint8_t cert[2048];

    LB_CHECK_OK(noxtls_tls_connection_set_io_callbacks(conn, lb_io_send, lb_io_recv,
        (server != 0) ? &pair->link->server_port : &pair->link->client_port));
    LB_CHECK_OK(noxtls_tls_connection_set_time_callback(conn, lb_io_now_ms));
    if(nonblocking != 0) {
        LB_CHECK_OK(noxtls_tls_connection_set_io_mode(conn, TLS_IO_MODE_NON_BLOCKING));
    }
    LB_CHECK_OK(noxtls_dtls_connection_set_mtu(conn, 600U));
    if(server != 0) {
        chain[0] = lb_ec_int_cert;
        chain_len[0] = lb_ec_int_cert_len;
        memcpy(cert, lb_ec_server_cert, lb_ec_server_cert_len);
        LB_CHECK_OK(noxtls_tls_connection_set_server_cert(conn, cert, lb_ec_server_cert_len));
        LB_CHECK_OK(noxtls_tls_connection_set_server_cert_chain(conn, chain, chain_len, 1U));
        LB_CHECK_OK(noxtls_tls_connection_set_server_private_key_ecdsa(conn, key));
        LB_CHECK_OK(noxtls_dtls_connection_set_peer_identity(conn, client_address, sizeof(client_address)));
    } else {
        LB_CHECK_OK(noxtls_tls_connection_set_sni(conn, (const uint8_t *)"server.test", 11U));
    }
    return 0;
}

static int run_unified_dtls_version(uint16_t version)
{
    static noxtls_tls_connection_t client;
    static noxtls_tls_connection_t server;
    static lb_link_t link;
    static const uint8_t data[] = "unified dtls";
    uint8_t buf[64];
    lb_pair_t pair;
    ecc_key_t key;
    x509_private_key_t pk;
    noxtls_return_t crc = NOXTLS_RETURN_WANT_READ;
    noxtls_return_t src = NOXTLS_RETURN_WANT_READ;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t len = 0U;
    uint32_t round;
    const size_t base = lb_alloc_live_bytes();

    memset(&pair, 0, sizeof(pair));
    memset(&key, 0, sizeof(key));
    pair.link = &link;
    lb_link_init(&link, 0U, 0U, 1);
    (void)noxtls_x509_private_key_init(&pk);
    LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, lb_ec_server_key, lb_ec_server_key_len));
    LB_CHECK_OK(noxtls_x509_private_key_to_ecc_key(&pk, &key));
    (void)noxtls_x509_private_key_free(&pk);
    LB_CHECK_OK(noxtls_dtls_connection_init(&client, TLS_ROLE_CLIENT, version));
    LB_CHECK_OK(noxtls_dtls_connection_init(&server, TLS_ROLE_SERVER, version));
    LB_RUN(unified_dtls_config(&client, 0, &pair, &key, 1));
    LB_RUN(unified_dtls_config(&server, 1, &pair, &key, 1));
    for(round = 0U; (round < 2000U) && ((crc != NOXTLS_RETURN_SUCCESS) || (src != NOXTLS_RETURN_SUCCESS));
        round++) {
        if(crc != NOXTLS_RETURN_SUCCESS) {
            crc = noxtls_tls_connection_handshake(&client);
        }
        if(src != NOXTLS_RETURN_SUCCESS) {
            src = noxtls_tls_connection_handshake(&server);
        }
        if(((crc != NOXTLS_RETURN_SUCCESS) && (crc != NOXTLS_RETURN_WANT_READ)) ||
           ((src != NOXTLS_RETURN_SUCCESS) && (src != NOXTLS_RETURN_WANT_READ))) {
            break;
        }
        lb_io_advance_ms(20U);
    }
    if((crc != NOXTLS_RETURN_SUCCESS) || (src != NOXTLS_RETURN_SUCCESS)) {
        lb_log("unified dtls 0x%04x: client %d server %d", (unsigned)version, (int)crc, (int)src);
        return 1;
    }
    LB_CHECK_EQ(noxtls_tls_connection_get_version(&client), version);
    LB_CHECK_EQ(noxtls_tls_connection_get_version(&server), version);
    LB_CHECK_OK(noxtls_tls_connection_send(&client, data, sizeof(data)));
    for(round = 0U; round < 20U; round++) {
        len = sizeof(buf);
        rc = noxtls_tls_connection_recv(&server, buf, &len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            break;
        }
    }
    LB_CHECK_OK(rc);
    LB_CHECK_EQ(len, sizeof(data));
    LB_CHECK(memcmp(buf, data, sizeof(data)) == 0);
    LB_CHECK_OK(noxtls_tls_connection_send(&server, data, sizeof(data)));
    for(round = 0U; round < 20U; round++) {
        len = sizeof(buf);
        rc = noxtls_tls_connection_recv(&client, buf, &len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            break;
        }
    }
    LB_CHECK_OK(rc);
    LB_CHECK_EQ(len, sizeof(data));
    (void)noxtls_tls_connection_close(&client);
    (void)noxtls_tls_connection_free(&client);
    (void)noxtls_tls_connection_free(&server);
    (void)noxtls_ecc_key_free(&key);
    (void)base;
    return 0;
}

static int run_unified_dtls(void)
{
    noxtls_tls_connection_t conn;

    LB_RUN(lb_trust_ec_root());
#if NOXTLS_FEATURE_TLS13
    LB_RUN(run_unified_dtls_version(DTLS_VERSION_1_3));
#endif
#if NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_DTLS12_NONBLOCKING
    LB_RUN(run_unified_dtls_version(DTLS_VERSION_1_2));
#endif
    LB_CHECK_EQ(noxtls_dtls_connection_init(&conn, TLS_ROLE_CLIENT, TLS_VERSION_1_3), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT));
    LB_CHECK_EQ(noxtls_dtls_connection_set_mtu(&conn, 600U), NOXTLS_RETURN_BAD_STATE);
    (void)noxtls_tls_connection_free(&conn);
    lb_trust_clear();
    return 0;
}
#endif

#if NOXTLS_FEATURE_TLS13_DUAL_IDENTITY
/* The server holds ECDSA (primary) and RSA; the client's signature_algorithms decide. */
static int run_dual_case(lb_proto_t proto, const uint16_t *sigalgs, uint32_t count, const uint8_t *expect,
                         uint32_t expect_len)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    const uint8_t *seen = NULL;
    uint32_t seen_len = 0U;
    int result = 1;

    lb_cfg_default(&cfg, proto);
    cfg.sni = NULL; /* the two loopback identities carry different names */
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls13_set_no_hostname_check(pair.client.t13, 1);
    if((noxtls_tls13_set_server_rsa_identity(pair.server.t13, lb_rsa_server_cert, lb_rsa_server_cert_len,
                                             NULL, NULL, 0U, &g_lb_keys.rsa_server) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_tls13_set_client_signature_algorithms(pair.client.t13, sigalgs, count),
        prepare_dtls13(&pair) != 0)) {
        result = 1;
    } else if(expect == NULL) {
        result = (lb_pair_handshake(&pair) != 0) ? 0 : 1;
    } else if((lb_pair_handshake(&pair) == 0) && (pair.client.t13->server_cert != NULL)) {
        seen = pair.client.t13->server_cert;
        seen_len = pair.client.t13->server_cert_len;
        result = ((seen_len == expect_len) && (memcmp(seen, expect, expect_len) == 0)) ? 0 : 1;
    }
    if(result != 0) {
        lb_log("dual identity: client %d server %d", (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}

static int run_dual_identity(void)
{
    static const uint16_t both[] = {TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256, TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256};
    static const uint16_t ecdsa_only[] = {TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256};
    static const uint16_t rsa_only[] = {TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256};
    static const uint16_t ed_only[] = {TLS_SIGSCHEME_ED25519};
    static const lb_proto_t protos[] = {
        LB_PROTO_TLS13,
#if NOXTLS_FEATURE_DTLS
        LB_PROTO_DTLS13,
#endif
    };
    uint32_t i;

    LB_RUN(lb_trust_all_roots());
    for(i = 0U; i < (uint32_t)(sizeof(protos) / sizeof(protos[0])); i++) {
        LB_RUN(run_dual_case(protos[i], ecdsa_only, 1U, lb_ec_server_cert, lb_ec_server_cert_len));
        LB_RUN(run_dual_case(protos[i], rsa_only, 1U, lb_rsa_server_cert, lb_rsa_server_cert_len));
        /* The primary identity wins when both are acceptable, whatever the client's order. */
        LB_RUN(run_dual_case(protos[i], both, 2U, lb_ec_server_cert, lb_ec_server_cert_len));
        LB_RUN(run_dual_case(protos[i], ed_only, 1U, NULL, 0U));
    }
    return 0;
}
#endif

#if NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY
/* SubjectPublicKeyInfo of a parsed test certificate. */
static int spki_of(const uint8_t *cert_der, uint32_t cert_len, uint8_t *out, uint32_t *out_len)
{
    x509_certificate_t cert;
    const uint8_t *alg = NULL;
    const uint8_t *key = NULL;
    uint32_t alg_len = 0U;
    uint32_t key_len = 0U;

    (void)noxtls_x509_certificate_init(&cert);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der(&cert, cert_der, cert_len));
    LB_CHECK_OK(noxtls_x509_certificate_get_public_key_info(&cert, &alg, &alg_len, &key, &key_len));
    (void)alg;
    (void)alg_len;
    (void)key;
    (void)key_len;
    /* The SPKI of a P-256 certificate: SEQUENCE 0x59 { id-ecPublicKey prime256v1, BIT STRING }. */
    {
        uint32_t i;
        for(i = 0U; (i + 91U) <= cert_len; i++) {
            if((cert_der[i] == 0x30U) && (cert_der[i + 1U] == 0x59U) && (cert_der[i + 2U] == 0x30U) &&
               (cert_der[i + 3U] == 0x13U)) {
                memcpy(out, &cert_der[i], 91U);
                *out_len = 91U;
                (void)noxtls_x509_certificate_free(&cert);
                return 0;
            }
        }
    }
    (void)noxtls_x509_certificate_free(&cert);
    return 1;
}

typedef struct
{
    int server_rpk;       /* server authenticates with a raw key */
    int client_pins;      /* client pins the server key */
    int wrong_pin;
    int client_auth;      /* client authenticates with a raw key */
    int wrong_client_pin;
    int expect_ok;
} rpk_case_t;

static int run_rpk_case(lb_proto_t proto, const rpk_case_t *c)
{
    static uint8_t server_spki[128];
    static uint8_t client_spki[128];
    static uint8_t wrong_spki[128];
    uint32_t server_len = 0U;
    uint32_t client_len = 0U;
    static const uint8_t data[] = "raw public key";
    lb_cfg_t cfg;
    lb_pair_t pair;
    int ok;
    int result = 1;

    LB_RUN(spki_of(lb_ec_server_cert, lb_ec_server_cert_len, server_spki, &server_len));
    LB_RUN(spki_of(lb_ec_client_cert, lb_ec_client_cert_len, client_spki, &client_len));
    memcpy(wrong_spki, server_spki, server_len);
    wrong_spki[server_len - 1U] ^= 1U;
    lb_cfg_default(&cfg, proto);
    cfg.client_auth = (c->client_auth != 0) ? 2 : 0;
    cfg.client_cert = (c->client_auth != 0) ? LB_AUTH_ECDSA : LB_AUTH_NONE;
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(c->server_rpk != 0) {
        lb_field_tls13_set_server_cert(pair.server.t13, server_spki, server_len);
        (void)noxtls_tls13_set_use_raw_public_key(pair.server.t13, 1);
    }
    if(c->client_pins != 0) {
        (void)noxtls_tls13_set_expected_peer_raw_public_key(pair.client.t13,
            (c->wrong_pin != 0) ? wrong_spki : server_spki, server_len);
    }
    if(c->client_auth != 0) {
        (void)noxtls_tls13_set_client_cert_ecdsa(pair.client.t13, client_spki, client_len, &g_lb_keys.ec_client);
        (void)noxtls_tls13_set_use_raw_public_key(pair.client.t13, 1);
        (void)noxtls_tls13_set_expected_peer_raw_public_key(pair.server.t13,
            (c->wrong_client_pin != 0) ? server_spki : client_spki, client_len);
    }
    if(prepare_dtls13(&pair) == 0) {
        const int outcome = handshake_one_alert(&pair);

        ok = (outcome == 0) ? 1 : 0;
        /* The client finishes first: a rejected client credential shows on the server. */
        if((ok == c->expect_ok) && (outcome != 2)) {
            result = 0;
            if((ok != 0) && ((lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) != 0) ||
                             (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) != 0))) {
                result = 1;
            }
        }
    }
    if(result != 0) {
        lb_log("steps %s / %s", (const char *)noxtls_tls13_last_connect_fail_step(), (const char *)noxtls_tls13_last_accept_fail_step());
        lb_log("rpk case %d%d%d%d%d: client %d server %d", c->server_rpk, c->client_pins, c->wrong_pin,
               c->client_auth, c->wrong_client_pin, (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}

/* #204: a raw-public-key client with a pinned peer key needs no server name; without a pin,
 * and for a certificate handshake, the requirement stays. */
static int run_rpk_no_name(lb_proto_t proto, int pinned, int client_rpk)
{
    static uint8_t server_spki[128];
    uint32_t server_len = 0U;
    static const uint8_t data[] = "pinned key, no name";
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;
    int ok;

    LB_RUN(spki_of(lb_ec_server_cert, lb_ec_server_cert_len, server_spki, &server_len));
    lb_cfg_default(&cfg, proto);
    cfg.sni = NULL;
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(pinned != 0) {
        lb_field_tls13_set_server_cert(pair.server.t13, server_spki, server_len);
        (void)noxtls_tls13_set_use_raw_public_key(pair.server.t13, 1);
        (void)noxtls_tls13_set_expected_peer_raw_public_key(pair.client.t13, server_spki, server_len);
    }
    if(client_rpk != 0) {
        (void)noxtls_tls13_set_use_raw_public_key(pair.client.t13, 1);
    }
    if(prepare_dtls13(&pair) == 0) {
        ok = (lb_pair_handshake(&pair) == 0) ? 1 : 0;
        if(pinned != 0) {
            result = ((ok != 0) &&
                      (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) == 0) &&
                      (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) ? 0 : 1;
        } else {
            result = ((ok == 0) && (pair.client.last_rc == NOXTLS_RETURN_SERVER_NAME_REQUIRED)) ? 0 : 1;
        }
    }
    if(result != 0) {
        lb_log("no name, proto %d pinned %d: client %d server %d", (int)proto, pinned, (int)pair.client.last_rc,
               (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}

static int run_rpk(void)
{
    static const rpk_case_t cases[] = {
        {1, 1, 0, 0, 0, 1},   /* server key pinned */
        {1, 1, 1, 0, 0, 0},   /* pin mismatch */
        {1, 0, 0, 0, 0, 0},   /* client does not offer raw keys */
        {0, 1, 0, 0, 0, 0},   /* X.509 server where a raw key is required */
        {1, 1, 0, 1, 0, 1},   /* mutual raw keys */
        {1, 1, 0, 1, 1, 0},   /* client key mismatch */
    };
    static const lb_proto_t protos[] = {
        LB_PROTO_TLS13,
#if NOXTLS_FEATURE_DTLS
        LB_PROTO_DTLS13,
#endif
    };
    uint32_t p;
    uint32_t i;

    LB_RUN(lb_trust_all_roots());
    for(p = 0U; p < (uint32_t)(sizeof(protos) / sizeof(protos[0])); p++) {
        for(i = 0U; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
            LB_RUN(run_rpk_case(protos[p], &cases[i]));
        }
        LB_RUN(run_rpk_no_name(protos[p], 1, 0)); /* pinned raw key */
        LB_RUN(run_rpk_no_name(protos[p], 0, 1)); /* raw keys for itself, no pin */
        LB_RUN(run_rpk_no_name(protos[p], 0, 0)); /* certificate handshake */
    }
    return 0;
}
#endif

#if NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
/* Two DistinguishedNames (DER Name "CN=A" and "CN=B") and one OID filter (keyUsage). */
static const uint8_t s_ca_names[] = {
    0x00U, 0x0EU, 0x30U, 0x0CU, 0x31U, 0x0AU, 0x30U, 0x08U, 0x06U, 0x03U, 0x55U, 0x04U, 0x03U, 0x0CU, 0x01U, 0x41U,
    0x00U, 0x0EU, 0x30U, 0x0CU, 0x31U, 0x0AU, 0x30U, 0x08U, 0x06U, 0x03U, 0x55U, 0x04U, 0x03U, 0x0CU, 0x01U, 0x42U};
static const uint8_t s_oid_filters[] = {0x03U, 0x55U, 0x1DU, 0x0FU, 0x00U, 0x04U, 0x03U, 0x02U, 0x07U, 0x80U};

typedef struct
{
    uint32_t calls;
    int names_ok;
    int filters_ok;
    uint32_t expect_filters;
    noxtls_return_t result;
} ca_seen_t;

static noxtls_return_t ca_request_cb(void *user_data, const uint8_t *names, uint32_t names_len,
                                     const uint8_t *filters, uint32_t filters_len)
{
    ca_seen_t *seen = (ca_seen_t *)user_data;

    seen->calls++;
    seen->names_ok = ((names_len == sizeof(s_ca_names)) && (memcmp(names, s_ca_names, names_len) == 0)) ? 1 : 0;
    seen->filters_ok = ((filters_len == seen->expect_filters) &&
                        ((filters_len == 0U) || (memcmp(filters, s_oid_filters, filters_len) == 0))) ? 1 : 0;
    return seen->result;
}

static int run_ca_13(lb_proto_t proto, noxtls_return_t cb_result)
{
    static const uint8_t data[] = "certificate authorities";
    static ca_seen_t client_seen;
    static ca_seen_t server_seen;
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;
    int done;

    memset(&client_seen, 0, sizeof(client_seen));
    memset(&server_seen, 0, sizeof(server_seen));
    client_seen.expect_filters = (uint32_t)sizeof(s_oid_filters);
    client_seen.result = cb_result;
    lb_cfg_default(&cfg, proto);
    cfg.client_auth = 1;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    /* Malformed lists are refused at the API. */
    LB_CHECK_EQ(noxtls_tls13_set_certificate_authorities(pair.server.t13, s_ca_names, 15U),
                NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls13_set_oid_filters(pair.server.t13, s_oid_filters, 5U), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(noxtls_tls13_set_certificate_authorities(pair.server.t13, s_ca_names, sizeof(s_ca_names)));
    LB_CHECK_OK(noxtls_tls13_set_oid_filters(pair.server.t13, s_oid_filters, sizeof(s_oid_filters)));
    LB_CHECK_OK(noxtls_tls13_set_certificate_authorities(pair.client.t13, s_ca_names, sizeof(s_ca_names)));
    noxtls_tls13_set_certificate_authorities_callback(pair.client.t13, ca_request_cb, &client_seen);
    noxtls_tls13_set_certificate_authorities_callback(pair.server.t13, ca_request_cb, &server_seen);
    done = lb_pair_handshake(&pair);
    if(cb_result != NOXTLS_RETURN_SUCCESS) {
        result = ((done != 0) && (client_seen.calls == 1U)) ? 0 : 1;
    } else if((done == 0) && (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) {
        result = ((client_seen.calls == 1U) && (client_seen.names_ok != 0) && (client_seen.filters_ok != 0) &&
                  (server_seen.calls >= 1U) && (server_seen.names_ok != 0) && (server_seen.filters_ok != 0)) ? 0 : 1;
    }
    if(result != 0) {
        lb_log("CA lists, proto %d: client %d server %d calls %u/%u", (int)proto, (int)pair.client.last_rc,
               (int)pair.server.last_rc, (unsigned)client_seen.calls, (unsigned)server_seen.calls);
    }
    lb_pair_free(&pair);
    return result;
}

#if NOXTLS_FEATURE_TLS12
static int run_ca_12(void)
{
    static const uint8_t data[] = "certificate authorities";
    static ca_seen_t seen;
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    memset(&seen, 0, sizeof(seen));
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    cfg.client_auth = 1;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls12_set_certificate_authorities(pair.server.t12, s_ca_names, 15U),
                NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(noxtls_tls12_set_certificate_authorities(pair.server.t12, s_ca_names, sizeof(s_ca_names)));
    noxtls_tls12_set_certificate_authorities_callback(pair.client.t12, ca_request_cb, &seen);
    if((lb_pair_handshake(&pair) == 0) &&
       (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) {
        result = ((seen.calls == 1U) && (seen.names_ok != 0) && (seen.filters_ok != 0)) ? 0 : 1;
    }
    if(result != 0) {
        lb_log("CA list, TLS 1.2: client %d server %d calls %u", (int)pair.client.last_rc,
               (int)pair.server.last_rc, (unsigned)seen.calls);
    }
    lb_pair_free(&pair);
    return result;
}
#endif

static int run_ca_lists(void)
{
    LB_RUN(lb_trust_all_roots());
    LB_RUN(run_ca_13(LB_PROTO_TLS13, NOXTLS_RETURN_SUCCESS));
    LB_RUN(run_ca_13(LB_PROTO_TLS13, NOXTLS_RETURN_FAILED));
#if NOXTLS_FEATURE_DTLS
    LB_RUN(run_ca_13(LB_PROTO_DTLS13, NOXTLS_RETURN_SUCCESS));
#endif
#if NOXTLS_FEATURE_TLS12
    LB_RUN(run_ca_12());
#endif
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES */

#if NOXTLS_FEATURE_TLS13_CERT_COMPRESSION
/* Test codec (code point 0xFF00 is in the private range): the "compressor" keeps the input
 * and emits a 4-byte token, the decompressor copies it back. This exercises the protocol
 * path, including the transcript over the compressed message, without a real algorithm. */
#define TEST_ALG 0xFF00U

typedef struct
{
    uint8_t stored[4096];
    uint32_t stored_len;
    uint32_t compressed;
    uint32_t decompressed;
    int corrupt;          /* 1: decompressor reports a short output */
} codec_t;

static const uint8_t s_token[4] = {0xC0U, 0x4DU, 0x50U, 0x21U};

static noxtls_return_t token_compress(void *user, const uint8_t *in, uint32_t in_len, uint8_t *out,
                                      uint32_t out_cap, uint32_t *out_len)
{
    codec_t *codec = (codec_t *)user;

    if((in_len > sizeof(codec->stored)) || (out_cap < sizeof(s_token))) {
        return NOXTLS_RETURN_FAILED;
    }
    memcpy(codec->stored, in, in_len);
    codec->stored_len = in_len;
    memcpy(out, s_token, sizeof(s_token));
    *out_len = (uint32_t)sizeof(s_token);
    codec->compressed++;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t token_decompress(void *user, uint16_t algorithm, const uint8_t *in, uint32_t in_len,
                                        uint8_t *out, uint32_t out_len, uint32_t *produced)
{
    codec_t *codec = (codec_t *)user;

    if((algorithm != TEST_ALG) || (in_len != sizeof(s_token)) || (memcmp(in, s_token, sizeof(s_token)) != 0) ||
       (out_len != codec->stored_len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    memcpy(out, codec->stored, out_len);
    *produced = (codec->corrupt != 0) ? (out_len - 1U) : out_len;
    codec->decompressed++;
    return NOXTLS_RETURN_SUCCESS;
}

static int run_certcomp_case_proto(lb_proto_t proto, uint16_t client_alg, uint16_t server_alg, int corrupt,
                                   uint32_t expect_used, int expect_ok)
{
    static const uint8_t data[] = "compressed certificate";
    static codec_t codec;
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    memset(&codec, 0, sizeof(codec));
    codec.corrupt = corrupt;
    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(client_alg != 0U) {
        (void)noxtls_tls13_set_certificate_decompression(pair.client.t13, &client_alg, 1U, token_decompress, &codec);
    }
    if(server_alg != 0U) {
        (void)noxtls_tls13_set_certificate_compression(pair.server.t13, server_alg, token_compress, &codec);
    }
    if((handshake_one_alert(&pair) == ((expect_ok != 0) ? 0 : 1)) && (codec.decompressed == expect_used)) {
        result = ((expect_ok != 0) &&
                  (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) != 0)) ? 1 : 0;
    }
    if(result != 0) {
        lb_log("certcomp %u/%u: client %d server %d used %u/%u", (unsigned)client_alg, (unsigned)server_alg,
               (int)pair.client.last_rc, (int)pair.server.last_rc, (unsigned)codec.compressed,
               (unsigned)codec.decompressed);
    }
    lb_pair_free(&pair);
    return result;
}

static int run_certcomp_case(uint16_t client_alg, uint16_t server_alg, int corrupt, uint32_t expect_used,
                             int expect_ok)
{
    return run_certcomp_case_proto(LB_PROTO_TLS13, client_alg, server_alg, corrupt, expect_used, expect_ok);
}
#endif /* NOXTLS_FEATURE_TLS13_CERT_COMPRESSION */

#if NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
/* Data from the server, then from the client; the reads also carry the exchange. */
static int pha_pump(lb_pair_t *pair)
{
    static const uint8_t data[] = "post-handshake auth";

    return ((lb_transfer(pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) != 0) ||
            (lb_transfer(pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) != 0)) ? 1 : 0;
}

typedef struct
{
    lb_auth_t client_cert; /* LB_AUTH_NONE: the client has no certificate */
    int required;
    int client_offers;
    uint8_t expect;        /* NOXTLS_TLS13_PHA_*, PENDING: the connection ends */
    int compress;          /* the client compresses its certificate (#284) */
} pha_case_t;

#if NOXTLS_FEATURE_TLS13_CERT_COMPRESSION
static codec_t s_pha_codec;
#endif

static int run_pha_case(lb_proto_t proto, const pha_case_t *c)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    uint32_t round;
    uint32_t len;
    uint8_t buf[64];
    int result = 1;

    lb_cfg_default(&cfg, proto);
    cfg.client_cert = c->client_cert;
    LB_RUN(lb_pair_init(&pair, &cfg));
#if NOXTLS_FEATURE_TLS13_CERT_COMPRESSION
    if(c->compress != 0) {
        static const uint16_t alg = TEST_ALG;
        memset(&s_pha_codec, 0, sizeof(s_pha_codec));
        (void)noxtls_tls13_set_certificate_compression(pair.client.t13, alg, token_compress, &s_pha_codec);
        (void)noxtls_tls13_set_certificate_decompression(pair.server.t13, &alg, 1U, token_decompress, &s_pha_codec);
    }
#endif
    LB_CHECK_OK(noxtls_tls13_enable_post_handshake_auth(pair.server.t13, 1));
    LB_CHECK_OK(noxtls_tls13_enable_post_handshake_auth(pair.client.t13, c->client_offers));
    LB_CHECK_EQ(noxtls_tls13_request_post_handshake_auth(pair.server.t13, 0), NOXTLS_RETURN_BAD_STATE);
    if((lb_pair_handshake(&pair) != 0) || (pha_pump(&pair) != 0)) {
        goto done;
    }
    if(c->client_offers == 0) {
        result = ((noxtls_tls13_request_post_handshake_auth(pair.server.t13, 0) == NOXTLS_RETURN_NOT_SUPPORTED) &&
                  (pha_pump(&pair) == 0)) ? 0 : 1;
        goto done;
    }
    if((c->expect == NOXTLS_TLS13_PHA_PENDING) && (c->client_cert != LB_AUTH_NONE)) {
        /* The client's issuer is no longer trusted. */
        const uint8_t *const roots[] = {lb_rsa_root_cert};
        const uint32_t lens[] = {lb_rsa_root_cert_len};
        if(lb_trust_set(roots, lens, 1U) != 0) {
            goto done;
        }
    }
    /* Twice: every exchange starts again from the handshake transcript. */
    for(round = 0U; round < 2U; round++) {
        if((noxtls_tls13_request_post_handshake_auth(pair.server.t13, c->required) != NOXTLS_RETURN_SUCCESS) ||
           (noxtls_tls13_post_handshake_auth_status(pair.server.t13) != NOXTLS_TLS13_PHA_PENDING) ||
           (noxtls_tls13_request_post_handshake_auth(pair.server.t13, 0) != NOXTLS_RETURN_BAD_STATE)) {
            goto done;
        }
        if(c->expect == NOXTLS_TLS13_PHA_PENDING) {
            uint32_t i;
            (void)lb_end_send(&pair.server, (const uint8_t *)"x", 1U);
            (void)lb_end_flush(&pair.server);
            for(i = 0U; i < 8U; i++) {
                len = sizeof(buf);
                (void)lb_end_recv(&pair.client, buf, &len);
                (void)lb_end_flush(&pair.client);
                len = sizeof(buf);
                (void)lb_end_recv(&pair.server, buf, &len);
            }
            result = ((pair.server.t13->base.base.state == TLS_STATE_CLOSED) &&
                      (noxtls_tls13_post_handshake_auth_status(pair.server.t13) !=
                       NOXTLS_TLS13_PHA_AUTHENTICATED)) ? 0 : 1;
            goto done;
        }
        if((pha_pump(&pair) != 0) || (pha_pump(&pair) != 0) ||
           (noxtls_tls13_post_handshake_auth_status(pair.server.t13) != c->expect)) {
            goto done;
        }
    }
    result = 0;
#if NOXTLS_FEATURE_TLS13_CERT_COMPRESSION
    if((c->compress != 0) && (s_pha_codec.decompressed != 2U)) {
        result = 1; /* once per exchange */
    }
#endif
done:
    if(result != 0) {
        lb_log("pha proto %d cert %d required %d: status %u client %d server %d", (int)proto, (int)c->client_cert,
               c->required, (unsigned)noxtls_tls13_post_handshake_auth_status(pair.server.t13),
               (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}

static int run_pha(void)
{
    static const pha_case_t cases[] = {
        {LB_AUTH_ECDSA, 0, 1, NOXTLS_TLS13_PHA_AUTHENTICATED},
        {LB_AUTH_RSA, 1, 1, NOXTLS_TLS13_PHA_AUTHENTICATED},
        {LB_AUTH_NONE, 0, 1, NOXTLS_TLS13_PHA_DECLINED},
        {LB_AUTH_NONE, 1, 1, NOXTLS_TLS13_PHA_PENDING},  /* certificate_required */
        {LB_AUTH_ECDSA, 0, 1, NOXTLS_TLS13_PHA_PENDING}, /* untrusted certificate */
        {LB_AUTH_ECDSA, 0, 0, NOXTLS_TLS13_PHA_NONE},    /* client did not offer */
        {LB_AUTH_ECDSA, 0, 1, NOXTLS_TLS13_PHA_AUTHENTICATED, 1},
    };
    static const lb_proto_t protos[] = {
        LB_PROTO_TLS13,
#if NOXTLS_FEATURE_DTLS
        LB_PROTO_DTLS13,
#endif
    };
    uint32_t p;
    uint32_t i;

    LB_RUN(lb_trust_all_roots());
    for(p = 0U; p < (uint32_t)(sizeof(protos) / sizeof(protos[0])); p++) {
        for(i = 0U; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
            LB_RUN(lb_trust_all_roots());
            LB_RUN(run_pha_case(protos[p], &cases[i]));
        }
    }
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH */

#if NOXTLS_FEATURE_TLS13_CERT_COMPRESSION
/* #284: the client compresses its certificate when the CertificateRequest offers to read it. */
typedef struct
{
    lb_proto_t proto;
    uint16_t client_alg;     /* the client compresses with it (0: no compressor) */
    uint16_t server_alg;     /* the server offers to decompress it (0: none) */
    int both;                /* the server certificate is compressed too */
    int corrupt;             /* the server's decompressor reports a short output */
    uint32_t expect_used;    /* client certificates compressed and decompressed */
} client_certcomp_t;

static int run_client_certcomp_case(const client_certcomp_t *c)
{
    static const uint8_t data[] = "compressed client certificate";
    static codec_t codec;
    static codec_t server_codec;
    static const uint16_t alg = TEST_ALG;
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;
    int outcome;

    memset(&codec, 0, sizeof(codec));
    memset(&server_codec, 0, sizeof(server_codec));
    codec.corrupt = c->corrupt;
    lb_cfg_default(&cfg, c->proto);
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(c->client_alg != 0U) {
        (void)noxtls_tls13_set_certificate_compression(pair.client.t13, c->client_alg, token_compress, &codec);
    }
    if(c->server_alg != 0U) {
        (void)noxtls_tls13_set_certificate_decompression(pair.server.t13, &c->server_alg, 1U, token_decompress,
                                                         &codec);
    }
    if(c->both != 0) {
        (void)noxtls_tls13_set_certificate_compression(pair.server.t13, alg, token_compress, &server_codec);
        (void)noxtls_tls13_set_certificate_decompression(pair.client.t13, &alg, 1U, token_decompress,
                                                         &server_codec);
    }
    outcome = handshake_one_alert(&pair);
    /* The client finishes first: a rejected client certificate shows on the server. */
    if((outcome == ((c->corrupt != 0) ? 1 : 0)) && (codec.compressed == c->expect_used) &&
       (codec.decompressed == c->expect_used) && (server_codec.decompressed == ((c->both != 0) ? 1U : 0U))) {
        result = 0;
        if((outcome == 0) && ((lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) != 0) ||
                              (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) != 0))) {
            result = 1;
        }
    }
    if(result != 0) {
        lb_log("client certcomp proto %d %u/%u both %d corrupt %d: client %d server %d used %u/%u", (int)c->proto,
               (unsigned)c->client_alg, (unsigned)c->server_alg, c->both, c->corrupt, (int)pair.client.last_rc,
               (int)pair.server.last_rc, (unsigned)codec.compressed, (unsigned)codec.decompressed);
    }
    lb_pair_free(&pair);
    return result;
}

static int run_client_certcomp(void)
{
    static const client_certcomp_t cases[] = {
        { LB_PROTO_TLS13, TEST_ALG, TEST_ALG, 0, 0, 1U },
        { LB_PROTO_TLS13, TEST_ALG, TEST_ALG, 1, 0, 1U },
        { LB_PROTO_TLS13, TEST_ALG, 0U, 0, 0, 0U },
        { LB_PROTO_TLS13, 0U, TEST_ALG, 0, 0, 0U },
        { LB_PROTO_TLS13, TEST_ALG + 1U, TEST_ALG, 0, 0, 0U },
        { LB_PROTO_TLS13, TEST_ALG, TEST_ALG, 0, 1, 1U },
#if NOXTLS_FEATURE_DTLS
        { LB_PROTO_DTLS13, TEST_ALG, TEST_ALG, 0, 0, 1U },
        { LB_PROTO_DTLS13, TEST_ALG, TEST_ALG, 1, 0, 1U },
#endif
    };
    int failures = 0;
    uint32_t i;

    for(i = 0U; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
        failures += run_client_certcomp_case(&cases[i]);
    }
    LB_CHECK_EQ(failures, 0);
    return 0;
}

static int run_certcomp(void)
{
    LB_RUN(lb_trust_all_roots());
    LB_RUN(run_certcomp_case(TEST_ALG, TEST_ALG, 0, 1U, 1));
    LB_RUN(run_certcomp_case(TEST_ALG, 0U, 0, 0U, 1));
    LB_RUN(run_certcomp_case(0U, TEST_ALG, 0, 0U, 1));
    LB_RUN(run_certcomp_case(TEST_ALG, TEST_ALG + 1U, 0, 0U, 1));
    LB_RUN(run_certcomp_case(TEST_ALG, TEST_ALG, 1, 1U, 0));
    LB_RUN(run_client_certcomp());
#if NOXTLS_FEATURE_DTLS
    /* #181: handshake type 25 is compressed_certificate, not an ACK, in DTLS 1.3 too. */
    LB_RUN(run_certcomp_case_proto(LB_PROTO_DTLS13, TEST_ALG, TEST_ALG, 0, 1U, 1));
#endif
    return 0;
}
#endif

#if NOXTLS_FEATURE_DTLS_SRTP
static int run_srtp_case(lb_proto_t proto, const uint16_t *client, uint32_t client_count,
                         const uint16_t *server, uint32_t server_count, uint16_t expect)
{
    static const uint8_t data[] = "dtls-srtp";
    uint8_t ck[NOXTLS_SRTP_KEYING_MATERIAL_MAX];
    uint8_t sk[NOXTLS_SRTP_KEYING_MATERIAL_MAX];
    uint32_t cl = (uint32_t)sizeof(ck);
    uint32_t sl = (uint32_t)sizeof(sk);
    uint16_t got_c = 0U;
    uint16_t got_s = 0U;
    noxtls_return_t crc = NOXTLS_RETURN_FAILED;
    noxtls_return_t src = NOXTLS_RETURN_FAILED;
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
#if NOXTLS_FEATURE_TLS12
    if(proto == LB_PROTO_DTLS12) {
        static const uint8_t client_address[] = {127, 0, 0, 1};
        LB_CHECK_OK(noxtls_dtls_set_peer_identity(&pair.server.t12->base, client_address, sizeof(client_address)));
        LB_CHECK_OK(noxtls_tls12_set_srtp_profiles(pair.client.t12, client, client_count));
        LB_CHECK_OK(noxtls_tls12_set_srtp_profiles(pair.server.t12, server, server_count));
    } else
#endif
    {
        LB_CHECK_OK(noxtls_tls13_set_srtp_profiles(pair.client.t13, client, client_count));
        LB_CHECK_OK(noxtls_tls13_set_srtp_profiles(pair.server.t13, server, server_count));
        LB_RUN(prepare_dtls13(&pair));
    }
    if((lb_pair_handshake(&pair) == 0) &&
       (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) {
#if NOXTLS_FEATURE_TLS12
        if(proto == LB_PROTO_DTLS12) {
            got_c = noxtls_tls12_get_srtp_profile(pair.client.t12);
            got_s = noxtls_tls12_get_srtp_profile(pair.server.t12);
            crc = noxtls_tls12_export_srtp_keying_material(pair.client.t12, ck, &cl);
            src = noxtls_tls12_export_srtp_keying_material(pair.server.t12, sk, &sl);
        } else
#endif
        {
            got_c = noxtls_tls13_get_srtp_profile(pair.client.t13);
            got_s = noxtls_tls13_get_srtp_profile(pair.server.t13);
            crc = noxtls_tls13_export_srtp_keying_material(pair.client.t13, ck, &cl);
            src = noxtls_tls13_export_srtp_keying_material(pair.server.t13, sk, &sl);
        }
        if((got_c == expect) && (got_s == expect)) {
            if(expect == 0U) {
                result = ((crc != NOXTLS_RETURN_SUCCESS) && (src != NOXTLS_RETURN_SUCCESS)) ? 0 : 1;
            } else {
                result = ((crc == NOXTLS_RETURN_SUCCESS) && (src == NOXTLS_RETURN_SUCCESS) && (cl == sl) &&
                          (cl == noxtls_srtp_keying_material_len(expect)) && (memcmp(ck, sk, cl) == 0)) ? 0 : 1;
            }
        }
    }
    if(result != 0) {
        lb_log("srtp proto %d expect %u: got %u/%u rc %d/%d", (int)proto, (unsigned)expect, (unsigned)got_c,
               (unsigned)got_s, (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}

static int run_srtp(void)
{
    static const uint16_t client[] = {NOXTLS_SRTP_AES128_CM_HMAC_SHA1_80, NOXTLS_SRTP_AEAD_AES_128_GCM,
                                      NOXTLS_SRTP_AEAD_AES_256_GCM};
    static const uint16_t server[] = {NOXTLS_SRTP_AEAD_AES_256_GCM, NOXTLS_SRTP_AES128_CM_HMAC_SHA1_80};
    static const uint16_t other[] = {NOXTLS_SRTP_AES128_CM_HMAC_SHA1_32};
    static const uint16_t bad[] = {0x1234U};
    static const lb_proto_t protos[] = {
        LB_PROTO_DTLS13,
#if NOXTLS_FEATURE_TLS12
        LB_PROTO_DTLS12,
#endif
    };
    static const uint8_t two[] = {0x00U, 0x04U, 0x00U, 0x01U, 0x00U, 0x07U, 0x00U};
    uint16_t selected = 0U;
    lb_cfg_t cfg;
    lb_pair_t pair;
    uint32_t i;

    LB_RUN(lb_trust_all_roots());
    for(i = 0U; i < (uint32_t)(sizeof(protos) / sizeof(protos[0])); i++) {
        /* The server's preference wins. */
        LB_RUN(run_srtp_case(protos[i], client, 3U, server, 2U, NOXTLS_SRTP_AEAD_AES_256_GCM));
        LB_RUN(run_srtp_case(protos[i], client, 3U, other, 1U, 0U));
        LB_RUN(run_srtp_case(protos[i], client, 3U, NULL, 0U, 0U));
        LB_RUN(run_srtp_case(protos[i], NULL, 0U, server, 2U, 0U));
    }
    /* A server answer must be one offered profile; malformed lists are decode errors. */
    LB_CHECK_EQ(tls_srtp_accept(client, 3U, two, sizeof(two), &selected), NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
    LB_CHECK_EQ(tls_srtp_accept(client, 3U, two, 4U, &selected), NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    LB_CHECK_EQ(tls_srtp_select(server, 2U, two, sizeof(two) - 1U, &selected),
                NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR);
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls13_set_srtp_profiles(pair.client.t13, bad, 1U), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_EQ(noxtls_tls13_set_srtp_profiles(pair.client.t13, client, 5U), NOXTLS_RETURN_INVALID_PARAM);
    lb_pair_free(&pair);
    return 0;
}
#endif

/* Features from separate branches used on one connection: record limits with a DTLS 1.2
 * Connection ID, and what a saved connection must remember. */
#if NOXTLS_FEATURE_TLS12 && NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
#define TLS12_COMBINED_TESTS 1

#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_DTLS12_CID
/* Full-size records with a CID in both directions; rsl 0 uses max_fragment_length. */
static int run_cid_limit_case(uint16_t rsl, uint8_t mfl)
{
    static const uint8_t client_cid[4] = { 0xC1U, 0xC2U, 0xC3U, 0xC4U };
    static const uint8_t server_cid[4] = { 0x51U, 0x52U, 0x53U, 0x54U };
    static uint8_t data[3000];
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    lb_fill_pattern(data, (uint32_t)sizeof(data), 9U);
    lb_cfg_default(&cfg, LB_PROTO_DTLS12);
    cfg.max_fragment_code = mfl;
    LB_RUN(lb_pair_init(&pair, &cfg));
    if((noxtls_dtls12_set_connection_id(pair.client.t12, client_cid, 4U) == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_dtls12_set_connection_id(pair.server.t12, server_cid, 4U) == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_tls12_set_record_size_limit(pair.client.t12, rsl) == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_tls12_set_record_size_limit(pair.server.t12, rsl) == NOXTLS_RETURN_SUCCESS) &&
       (lb_pair_handshake(&pair) == 0) &&
       (lb_transfer(&pair, 1, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data)) == 0) &&
       (lb_transfer(&pair, 0, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data)) == 0)) {
        result = 0;
    } else {
        lb_log("cid rsl %u mfl %u: client %d server %d", (unsigned)rsl, (unsigned)mfl,
               (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}
#endif

#if NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
/* Save the client, load it into a fresh context on the same link. */
static int reload_client(lb_pair_t *pair, int datagram)
{
    static uint8_t blob[NOXTLS_TLS12_CONTEXT_BLOB_MAX];
    static uint8_t key[NOXTLS_TLS12_CONTEXT_KEY_LEN] = { 1U };
    tls12_context_t *ctx = pair->client.t12;
    uint32_t len = 0U;

    LB_CHECK_OK(noxtls_tls12_context_save(ctx, key, sizeof(key), 1U, blob, sizeof(blob), &len));
    LB_CHECK_OK(noxtls_tls12_context_free(ctx));
#if NOXTLS_FEATURE_DTLS
    if(datagram != 0) {
        LB_CHECK_OK(noxtls_dtls12_context_init(ctx, TLS_ROLE_CLIENT));
        LB_CHECK_OK(noxtls_tls_set_time_callback(&ctx->base.base, lb_io_now_ms));
    } else
#endif
    {
        (void)datagram;
        LB_CHECK_OK(noxtls_tls12_context_init(ctx, TLS_ROLE_CLIENT));
    }
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&ctx->base.base, lb_io_send, lb_io_recv, &pair->link->client_port));
    LB_CHECK_OK(noxtls_tls_set_io_mode(&ctx->base.base, TLS_IO_MODE_NON_BLOCKING));
    LB_CHECK_OK(noxtls_tls12_context_load(ctx, key, sizeof(key), 1U, blob, len));
    return 0;
}

/* The loaded client must still accept records up to its own limit, not the peer's. */
static int run_reload_limit_case(lb_proto_t proto)
{
    static uint8_t data[3000];
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    lb_fill_pattern(data, (uint32_t)sizeof(data), 11U);
    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    if((noxtls_tls12_set_record_size_limit(pair.client.t12, 1000U) == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_tls12_set_record_size_limit(pair.server.t12, 200U) == NOXTLS_RETURN_SUCCESS) &&
       (lb_pair_handshake(&pair) == 0) &&
       (reload_client(&pair, (proto == LB_PROTO_DTLS12) ? 1 : 0) == 0) &&
       (noxtls_tls12_record_size_limit_negotiated(pair.client.t12) == 1U) &&
       (lb_transfer(&pair, 0, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data)) == 0) &&
       (lb_transfer(&pair, 1, data, (uint32_t)sizeof(data), (uint32_t)sizeof(data), (uint32_t)sizeof(data)) == 0)) {
        result = 0;
    } else {
        lb_log("reload with record_size_limit, proto %d: client %d server %d", (int)proto,
               (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}

#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_DTLS_SRTP
/* The loaded connection keeps the negotiated SRTP profile and exports the same keys. */
static int run_reload_srtp_case(void)
{
    static const uint16_t profiles[1] = { 0x0001U };
    static const uint8_t client_address[] = {127, 0, 0, 1};
    uint8_t before[128];
    uint8_t after[128];
    uint32_t before_len = sizeof(before);
    uint32_t after_len = sizeof(after);
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    lb_cfg_default(&cfg, LB_PROTO_DTLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    if((noxtls_dtls_set_peer_identity(&pair.server.t12->base, client_address, sizeof(client_address)) ==
        NOXTLS_RETURN_SUCCESS) &&
       (noxtls_tls12_set_srtp_profiles(pair.client.t12, profiles, 1U) == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_tls12_set_srtp_profiles(pair.server.t12, profiles, 1U) == NOXTLS_RETURN_SUCCESS) &&
       (lb_pair_handshake(&pair) == 0) &&
       (noxtls_tls12_export_srtp_keying_material(pair.client.t12, before, &before_len) == NOXTLS_RETURN_SUCCESS) &&
       (reload_client(&pair, 1) == 0) &&
       (noxtls_tls12_get_srtp_profile(pair.client.t12) == profiles[0]) &&
       (noxtls_tls12_export_srtp_keying_material(pair.client.t12, after, &after_len) == NOXTLS_RETURN_SUCCESS) &&
       (before_len == after_len) && (memcmp(before, after, before_len) == 0)) {
        result = 0;
    } else {
        lb_log("reload with use_srtp: client %d server %d", (int)pair.client.last_rc, (int)pair.server.last_rc);
    }
    lb_pair_free(&pair);
    return result;
}
#endif
#endif /* NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION */

static int run_tls12_combined(void)
{
    int failed = 0;

    LB_RUN(lb_trust_all_roots());
#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_DTLS12_CID
    failed += run_cid_limit_case(600U, 0U);
    failed += run_cid_limit_case(0U, 1U);
#endif
#if NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
    failed += run_reload_limit_case(LB_PROTO_TLS12);
#if NOXTLS_FEATURE_DTLS
    failed += run_reload_limit_case(LB_PROTO_DTLS12);
#endif
#if NOXTLS_FEATURE_DTLS && NOXTLS_FEATURE_DTLS_SRTP
    failed += run_reload_srtp_case();
#endif
#endif
    return (failed == 0) ? 0 : 1;
}
#endif

int main(int argc, char **argv)
{
    static const lb_test_case_t cases[] = {
#if NOXTLS_FEATURE_TLS13_ECDHE_MLKEM
        {"tls13_ecdhe_mlkem", run_ecdhe_mlkem},
#endif
#if NOXTLS_FEATURE_TLS_PEEK
        {"tls_pending_peek", run_peek},
#endif
#if NOXTLS_FEATURE_TLS13_OCSP_STAPLING
        {"tls13_ocsp_stapling", run_stapling},
#endif
#if NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH
        {"tls13_max_fragment_length", run_mfl13},
#endif
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
        {"tls12_record_size_limit", run_rsl12},
#endif
#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
        {"dtls12_nonblocking_handshake", run_dtls12_poll},
#endif
#if NOXTLS_FEATURE_TLS_UNIFIED_DTLS
        {"unified_dtls_connection", run_unified_dtls},
#endif
#if NOXTLS_FEATURE_TLS13_DUAL_IDENTITY
        {"tls13_dual_identity", run_dual_identity},
#endif
#if NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY
        {"tls13_raw_public_key", run_rpk},
#endif
#if NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
        {"tls_brainpool_groups", run_brainpool},
#endif
#if NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
        {"tls_certificate_authorities", run_ca_lists},
#endif
#if NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
        {"tls13_post_handshake_auth", run_pha},
#endif
#if NOXTLS_FEATURE_TLS13_CERT_COMPRESSION
        {"tls13_certificate_compression", run_certcomp},
#endif
#if NOXTLS_FEATURE_DTLS_SRTP
        {"dtls_srtp", run_srtp},
#endif
#ifdef TLS12_COMBINED_TESTS
        {"tls12_combined_features", run_tls12_combined},
#endif
        {NULL, NULL}
    };
    return lb_main(argc, argv, "TLS features", cases,
                   (sizeof(cases) / sizeof(cases[0])) - 1U);
}

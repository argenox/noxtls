/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
#include "lb_fixture.h"

static int run_group(lb_proto_t proto, uint16_t client_group, uint16_t server_group)
{
    static const uint8_t data[] = "HQC loopback";
    lb_cfg_t cfg;
    lb_pair_t pair;
    const tls13_context_t *client;
    const tls13_context_t *server;
    int result = 1;
    const size_t base = lb_alloc_live_bytes();

    lb_cfg_default(&cfg, proto);
    if(proto == LB_PROTO_UNIFIED) {
        cfg.server_auth = LB_AUTH_RSA;
        cfg.sni = "rsa.test";
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(proto == LB_PROTO_UNIFIED) {
        if((noxtls_tls_connection_set_hqc_group(pair.client.uni, client_group) != NOXTLS_RETURN_SUCCESS) ||
           (noxtls_tls_connection_set_hqc_group(pair.server.uni, server_group) != NOXTLS_RETURN_SUCCESS)) {
            goto done;
        }
    } else if((noxtls_tls13_set_hqc_group(pair.client.t13, client_group) != NOXTLS_RETURN_SUCCESS) ||
              (noxtls_tls13_set_hqc_group(pair.server.t13, server_group) != NOXTLS_RETURN_SUCCESS)) {
        goto done;
    }
#if NOXTLS_FEATURE_DTLS
    if(proto == LB_PROTO_DTLS13) {
        static const uint8_t client_address[] = {127, 0, 0, 1};
        if((noxtls_dtls_set_mtu(&pair.client.t13->base, 1200U) != NOXTLS_RETURN_SUCCESS) ||
           (noxtls_dtls_set_mtu(&pair.server.t13->base, 1200U) != NOXTLS_RETURN_SUCCESS) ||
           (noxtls_dtls_set_peer_identity(&pair.server.t13->base, client_address, sizeof(client_address)) !=
            NOXTLS_RETURN_SUCCESS)) {
            goto done;
        }
    }
#endif
    if(lb_pair_handshake(&pair) != 0) {
        if(client_group != server_group) {
            result = 0;
        } else {
            lb_log("group 0x%04x failed: client %d server %d (%s / %s)", (unsigned)client_group,
                   (int)pair.client.last_rc, (int)pair.server.last_rc,
                   (const char *)noxtls_tls13_last_connect_fail_step(),
                   (const char *)noxtls_tls13_last_accept_fail_step());
        }
        goto done;
    }
    client = (proto == LB_PROTO_UNIFIED) ? &pair.client.uni->ver.tls13 : pair.client.t13;
    server = (proto == LB_PROTO_UNIFIED) ? &pair.server.uni->ver.tls13 : pair.server.t13;
    if((client_group != server_group) ||
       (lb_field_tls13_group(client) != client_group) ||
       (lb_field_tls13_group(server) != server_group) ||
       (noxtls_tls13_is_cnsa2(client) != 0) ||
       (noxtls_tls13_is_cnsa2(server) != 0) ||
       (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) != 0) ||
       (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) != 0)) {
        goto done;
    }
    lb_log("group 0x%04x passed", (unsigned)client_group);
    result = 0;

done:
    lb_pair_free(&pair);
    if(lb_expect_no_leak(base, "HQC loopback") != 0) {
        return 1;
    }
    return result;
}

static int run_transport(lb_proto_t proto)
{
    static const uint16_t groups[] = {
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
    LB_RUN(lb_trust_all_roots());
    for(size_t i = 0U; i < sizeof(groups) / sizeof(groups[0]); ++i) {
        LB_RUN(run_group(proto, groups[i], groups[i]));
    }
    LB_RUN(run_group(proto, TLS_NAMED_GROUP_HQCKEM128, TLS_NAMED_GROUP_HQCKEM192));
    return 0;
}

static int run_tls(void)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    size_t base;
    int rejected;

    LB_RUN(run_transport(LB_PROTO_TLS13));
    LB_RUN(run_group(LB_PROTO_UNIFIED, TLS_NAMED_GROUP_HQCKEM256, TLS_NAMED_GROUP_HQCKEM256));
    base = lb_alloc_live_bytes();
    lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
    cfg.server_auth = LB_AUTH_RSA;
    cfg.sni = "rsa.test";
    cfg.server_proto_override = 1;
    cfg.server_proto = LB_PROTO_TLS12;
    LB_RUN(lb_pair_init(&pair, &cfg));
    rejected = (noxtls_tls_connection_set_hqc_group(pair.client.uni, TLS_NAMED_GROUP_HQCKEM128) ==
                NOXTLS_RETURN_SUCCESS) &&
               (lb_pair_handshake(&pair) != 0) &&
               (lb_end_version(&pair.client) != TLS_VERSION_1_2);
    lb_pair_free(&pair);
    LB_CHECK(rejected);
    LB_RUN(lb_expect_no_leak(base, "HQC TLS version policy"));
    return 0;
}

#if NOXTLS_FEATURE_DTLS
static int run_dtls(void)
{
    return run_transport(LB_PROTO_DTLS13);
}
#endif

int main(int argc, char **argv)
{
    static const lb_test_case_t cases[] = {
        {"tls13_hqc_key_exchange", run_tls},
#if NOXTLS_FEATURE_DTLS
        {"dtls13_hqc_key_exchange", run_dtls},
#endif
    };
    return lb_main(argc, argv, "HQC key exchange", cases, sizeof(cases) / sizeof(cases[0]));
}

/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/** @file sigalg_regression_test.c
 * @brief TLS 1.3 signature scheme and suite preference regressions (NoxTLS #162-#166,
 *        ported from the OEM TLS 1.3 coverage tests). sigalg_pki.h is their test PKI.
 */
#include <string.h>

#include "lb_fixture.h"
#include "noxtls_tls13_sigverify.h"
#include "sigalg_pki.h"
#if NOXTLS_FEATURE_FALCON
#include "noxtls_x509_signer.h"
#include "pkc/falcon/noxtls_falcon.h"
#endif

typedef enum
{
    ID_NONE = 0,
    ID_P256,
    ID_P521,
    ID_RSA,
    ID_PSS
} id_t_;

static rsa_key_t s_rsa;
static rsa_key_t s_pss;
static ecc_key_t s_p256;
static ecc_key_t s_p521;

static int load_keys(void)
{
    x509_private_key_t pk;

    (void)noxtls_x509_private_key_init(&pk);
    LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, cov_rsa_key, sizeof(cov_rsa_key)));
    LB_CHECK_OK(noxtls_x509_private_key_to_rsa_key(&pk, &s_rsa));
    (void)noxtls_x509_private_key_free(&pk);
    (void)noxtls_x509_private_key_init(&pk);
    LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, cov_pss_key, sizeof(cov_pss_key)));
    LB_CHECK_OK(noxtls_x509_private_key_to_rsa_key(&pk, &s_pss));
    (void)noxtls_x509_private_key_free(&pk);
    (void)noxtls_x509_private_key_init(&pk);
    LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, cov_p256_key, sizeof(cov_p256_key)));
    LB_CHECK_OK(noxtls_x509_private_key_to_ecc_key(&pk, &s_p256));
    (void)noxtls_x509_private_key_free(&pk);
    (void)noxtls_x509_private_key_init(&pk);
    LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, cov_p521_key, sizeof(cov_p521_key)));
    LB_CHECK_OK(noxtls_x509_private_key_to_ecc_key(&pk, &s_p521));
    (void)noxtls_x509_private_key_free(&pk);
    return 0;
}

static void free_keys(void)
{
    (void)noxtls_rsa_key_free(&s_rsa);
    (void)noxtls_rsa_key_free(&s_pss);
    (void)noxtls_ecc_key_free(&s_p256);
    (void)noxtls_ecc_key_free(&s_p521);
}

static void set_server(tls13_context_t *s, id_t_ id)
{
    switch(id) {
        case ID_P521:
            lb_field_tls13_set_server_cert(s, cov_p521_cert, sizeof(cov_p521_cert));
            noxtls_tls13_set_server_private_ecdsa(s, &s_p521);
            break;
        case ID_RSA:
            lb_field_tls13_set_server_cert(s, cov_rsa_cert, sizeof(cov_rsa_cert));
            noxtls_tls13_set_server_private_rsa(s, &s_rsa);
            break;
        case ID_PSS:
            lb_field_tls13_set_server_cert(s, cov_pss_cert, sizeof(cov_pss_cert));
            noxtls_tls13_set_server_private_rsa(s, &s_pss);
            break;
        default:
            lb_field_tls13_set_server_cert(s, cov_p256_cert, sizeof(cov_p256_cert));
            noxtls_tls13_set_server_private_ecdsa(s, &s_p256);
            break;
    }
}

static int set_client(tls13_context_t *c, id_t_ id)
{
    noxtls_return_t rc;

    if(id == ID_P521) {
        rc = noxtls_tls13_set_client_cert_ecdsa(c, cov_p521_cert, sizeof(cov_p521_cert), &s_p521);
    } else if(id == ID_PSS) {
        rc = noxtls_tls13_set_client_cert(c, cov_pss_cert, sizeof(cov_pss_cert), &s_pss);
    } else {
        rc = noxtls_tls13_set_client_cert(c, cov_rsa_cert, sizeof(cov_rsa_cert), &s_rsa);
    }
    LB_CHECK_OK(rc);
    return 0;
}

/* scheme 0: the client's default signature_algorithms. */
static int run_auth(id_t_ server, uint16_t scheme, id_t_ client)
{
    static uint16_t sig[1];
    static const uint8_t data[] = "signature schemes";
    static const uint8_t *roots[1];
    static uint32_t root_lens[1];
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    roots[0] = cov_ca_der;
    root_lens[0] = sizeof(cov_ca_der);
    LB_RUN(lb_trust_set(roots, root_lens, 1U));
    LB_RUN(load_keys());
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.sni = "localhost";
    cfg.client_auth = (client != ID_NONE) ? 2 : 0;
    LB_RUN(lb_pair_init(&pair, &cfg));
    set_server(pair.server.t13, server);
    if(scheme != 0U) {
        sig[0] = scheme;
        noxtls_tls13_set_client_signature_algorithms(pair.client.t13, sig, 1U);
    }
    if(((client == ID_NONE) || (set_client(pair.client.t13, client) == 0)) && (lb_pair_handshake(&pair) == 0) &&
       (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) == 0) &&
       (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) {
        result = 0;
    } else {
        lb_log("server %d scheme 0x%04x client %d: rc %d/%d (%s / %s)", (int)server, (unsigned)scheme,
               (int)client, (int)pair.client.last_rc, (int)pair.server.last_rc,
               (const char *)noxtls_tls13_last_connect_fail_step(),
               (const char *)noxtls_tls13_last_accept_fail_step());
    }
    lb_pair_free(&pair);
    free_keys();
    lb_trust_clear();
    return result;
}

/* #162: every offered scheme can be verified. */
static int run_server_schemes(void)
{
    static const uint16_t rsae[] = {0x0804U, 0x0805U, 0x0806U};
    static const uint16_t pss[] = {0x0809U, 0x080AU, 0x080BU};
    uint32_t i;

    for(i = 0U; i < 3U; i++) {
        LB_RUN(run_auth(ID_RSA, rsae[i], ID_NONE));
        LB_RUN(run_auth(ID_PSS, pss[i], ID_NONE));
    }
    LB_RUN(run_auth(ID_P521, TLS_SIGSCHEME_ECDSA_SECP521R1_SHA512, ID_NONE));
    /* The defaults cover P-521 and RSASSA-PSS servers. */
    LB_RUN(run_auth(ID_P521, 0U, ID_NONE));
    LB_RUN(run_auth(ID_PSS, 0U, ID_NONE));
    LB_RUN(run_auth(ID_RSA, 0U, ID_NONE));
    return 0;
}

/* #163, #164: P-521 and RSASSA-PSS client certificates. */
static int run_client_certs(void)
{
    LB_RUN(run_auth(ID_P256, 0U, ID_P521));
    LB_RUN(run_auth(ID_P256, 0U, ID_PSS));
    LB_RUN(run_auth(ID_P256, 0U, ID_RSA));
    return 0;
}

/* #164: rsa_pss_rsae_* is only for rsaEncryption keys, rsa_pss_pss_* only for PSS keys. */
static int run_pss_key_types(void)
{
    static const uint8_t data[] = "to be signed";
    static uint8_t sig[512];
    x509_certificate_t cert;
    uint32_t sig_len = (uint32_t)sizeof(sig);
    int pss;

    LB_RUN(load_keys());
    for(pss = 0; pss < 2; pss++) {
        (void)noxtls_x509_certificate_init(&cert);
        LB_CHECK_OK(noxtls_x509_certificate_parse_der(&cert, (pss != 0) ? cov_pss_cert : cov_rsa_cert,
                                                      (pss != 0) ? (uint32_t)sizeof(cov_pss_cert) :
                                                                   (uint32_t)sizeof(cov_rsa_cert)));
        LB_CHECK_EQ(tls13_cert_key_is_rsassa_pss(&cert), pss);
        sig_len = (uint32_t)sizeof(sig);
        LB_CHECK_OK(noxtls_rsa_sign_pss((pss != 0) ? &s_pss : &s_rsa, data, sizeof(data), sig, &sig_len,
                                        NOXTLS_HASH_SHA_256));
        LB_CHECK_OK(tls13_verify_rsa_pss_signature(&cert, (pss != 0) ? 0x0809U : 0x0804U, data, sizeof(data),
                                                   sig, sig_len));
        LB_CHECK_EQ(tls13_verify_rsa_pss_signature(&cert, (pss != 0) ? 0x0804U : 0x0809U, data, sizeof(data),
                                                   sig, sig_len), NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
        sig[sig_len - 1U] ^= 1U;
        LB_CHECK_EQ(tls13_verify_rsa_pss_signature(&cert, (pss != 0) ? 0x0809U : 0x0804U, data, sizeof(data),
                                                   sig, sig_len), NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED);
        (void)noxtls_x509_certificate_free(&cert);
    }
    free_keys();
    return 0;
}

/* #166: noxtls_tls13_set_prefer_chacha20() takes effect on either side. */
static int run_prefer_chacha(void)
{
    int server;

    LB_RUN(lb_trust_all_roots());
    for(server = 0; server < 2; server++) {
        lb_cfg_t cfg;
        lb_pair_t pair;
        uint16_t suite;

        lb_cfg_default(&cfg, LB_PROTO_TLS13);
        LB_RUN(lb_pair_init(&pair, &cfg));
        noxtls_tls13_set_prefer_chacha20((server != 0) ? pair.server.t13 : pair.client.t13, 1);
        LB_CHECK_EQ(lb_pair_handshake(&pair), 0);
        suite = lb_end_cipher_suite(&pair.client);
        lb_pair_free(&pair);
        LB_CHECK_EQ(suite, TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256);
    }
    return 0;
}

#if NOXTLS_FEATURE_FALCON
/* #165: Falcon server and client certificates. The chain is built here: an ECDSA CA (the
 * fixture's client key) signing a leaf with a fresh Falcon key. */
static uint32_t dn(uint8_t *out, const char *cn)
{
    const uint32_t n = (uint32_t)strlen(cn);
    static const uint8_t oid_cn[] = {0x06U, 0x03U, 0x55U, 0x04U, 0x03U};

    out[0] = 0x30U;
    out[1] = (uint8_t)(n + 11U);
    out[2] = 0x31U;
    out[3] = (uint8_t)(n + 9U);
    out[4] = 0x30U;
    out[5] = (uint8_t)(n + 7U);
    memcpy(&out[6], oid_cn, sizeof(oid_cn));
    out[11] = 0x0CU;
    out[12] = (uint8_t)n;
    memcpy(&out[13], cn, n);
    return n + 13U;
}

static uint8_t s_falcon_pk[NOXTLS_FALCON_MAX_PUBLIC_KEY_LEN];
static uint8_t s_falcon_sk[NOXTLS_FALCON_MAX_SECRET_KEY_LEN];
static uint8_t s_falcon_ca[1024];
static uint32_t s_falcon_ca_len;
static uint8_t s_falcon_leaf[4096];
static uint32_t s_falcon_leaf_len;

static int build_falcon_chain(noxtls_falcon_param_t param)
{
    static uint8_t oid[] = {0x2BU, 0xCEU, 0x0FU, 0x03U, 0x06U};
    static uint8_t ca_spki[256];
    static uint8_t leaf_spki[2048];
    static uint8_t ca_name[64];
    static uint8_t leaf_name[64];
    static const uint8_t serial[] = {1U};
    noxtls_x509_cert_params_t p;
    noxtls_x509_extensions_t ext;
    noxtls_x509_signer_t signer;
    x509_certificate_t root;
    const uint8_t *alg = NULL;
    const uint8_t *key = NULL;
    uint32_t alg_len = 0U;
    uint32_t key_len = 0U;
    uint32_t i;
    uint32_t ca_spki_len = 0U;
    uint32_t leaf_spki_len = 0U;
    uint32_t pk_len = noxtls_falcon_public_key_len(param);

    oid[4] = (param == NOXTLS_FALCON_512) ? 0x06U : 0x07U;
    LB_CHECK_OK(noxtls_falcon_keygen(param, s_falcon_pk, pk_len, s_falcon_sk,
                                     noxtls_falcon_secret_key_len(param)));
    LB_CHECK_OK(noxtls_x509_write_spki(oid, sizeof(oid), NULL, 0U, s_falcon_pk, pk_len, leaf_spki,
                                       sizeof(leaf_spki), &leaf_spki_len));
    /* The CA's SubjectPublicKeyInfo, cut out of the fixture's client certificate. */
    for(i = 0U; (i + 91U) <= lb_ec_client_cert_len; i++) {
        if((lb_ec_client_cert[i] == 0x30U) && (lb_ec_client_cert[i + 1U] == 0x59U) &&
           (lb_ec_client_cert[i + 2U] == 0x30U) && (lb_ec_client_cert[i + 3U] == 0x13U)) {
            memcpy(ca_spki, &lb_ec_client_cert[i], 91U);
            ca_spki_len = 91U;
        }
    }
    LB_CHECK_EQ(ca_spki_len, 91U);
    (void)root;
    (void)alg;
    (void)key;
    (void)alg_len;
    (void)key_len;
    LB_CHECK_OK(noxtls_x509_signer_init_ecc(&signer, &g_lb_keys.ec_client, NOXTLS_HASH_SHA_256));

    memset(&ext, 0, sizeof(ext));
    ext.basic_constraints = NOXTLS_X509_BC_CA;
    ext.key_usage_bits = X509_KEY_USAGE_KEY_CERT_SIGN;
    memset(&p, 0, sizeof(p));
    p.serial = serial;
    p.serial_len = sizeof(serial);
    p.issuer_len = dn(ca_name, "FalconCA");
    p.issuer_der = ca_name;
    p.subject_len = p.issuer_len;
    p.subject_der = ca_name;
    p.not_before = 1735689600LL;
    p.not_after = 2524607999LL;
    p.spki = ca_spki;
    p.spki_len = ca_spki_len;
    p.extensions = &ext;
    LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, s_falcon_ca, sizeof(s_falcon_ca), &s_falcon_ca_len));

    ext.basic_constraints = 0U;
    ext.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    p.subject_len = dn(leaf_name, "localhost");
    p.subject_der = leaf_name;
    p.spki = leaf_spki;
    p.spki_len = leaf_spki_len;
    LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, s_falcon_leaf, sizeof(s_falcon_leaf),
                                              &s_falcon_leaf_len));
    return 0;
}

static int run_falcon_case(noxtls_falcon_param_t param, int client_side)
{
    static const uint8_t *roots[2];
    static uint32_t root_lens[2];
    static const uint8_t data[] = "falcon";
    lb_cfg_t cfg;
    lb_pair_t pair;
    int result = 1;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    cfg.sni = NULL;
    cfg.client_auth = (client_side != 0) ? 2 : 0;
    LB_RUN(lb_pair_init(&pair, &cfg));
    /* The generated Falcon chain carries no name to check. */
    noxtls_tls13_set_no_hostname_check(pair.client.t13, 1);
    if(build_falcon_chain(param) == 0) {
        roots[0] = s_falcon_ca;
        root_lens[0] = s_falcon_ca_len;
        roots[1] = lb_ec_root_cert;
        root_lens[1] = lb_ec_root_cert_len;
        LB_RUN(lb_trust_set(roots, root_lens, 2U));
        if(client_side != 0) {
            LB_CHECK_OK(tls13_set_client_cert_falcon(pair.client.t13, s_falcon_leaf, s_falcon_leaf_len, param,
                                                     s_falcon_sk));
        } else {
            lb_field_tls13_set_server_cert(pair.server.t13, s_falcon_leaf, s_falcon_leaf_len);
            noxtls_tls13_set_server_certificate_chain(pair.server.t13, NULL, NULL, 0U);
            LB_CHECK_OK(noxtls_tls13_set_server_private_falcon(pair.server.t13, param, s_falcon_sk));
        }
        if((lb_pair_handshake(&pair) == 0) &&
           (lb_transfer(&pair, 1, data, sizeof(data), sizeof(data), sizeof(data)) == 0) &&
           (lb_transfer(&pair, 0, data, sizeof(data), sizeof(data), sizeof(data)) == 0)) {
            result = 0;
        }
    }
    if(result != 0) {
        lb_log("falcon %d side %d: rc %d/%d (%s / %s)", (int)param, client_side, (int)pair.client.last_rc,
               (int)pair.server.last_rc, (const char *)noxtls_tls13_last_connect_fail_step(),
               (const char *)noxtls_tls13_last_accept_fail_step());
    }
    lb_pair_free(&pair);
    lb_trust_clear();
    return result;
}

static int run_falcon(void)
{
    LB_RUN(run_falcon_case(NOXTLS_FALCON_512, 0));
    LB_RUN(run_falcon_case(NOXTLS_FALCON_1024, 0));
    LB_RUN(run_falcon_case(NOXTLS_FALCON_512, 1));
    LB_RUN(run_falcon_case(NOXTLS_FALCON_1024, 1));
    return 0;
}
#endif

int main(int argc, char **argv)
{
    static const lb_test_case_t cases[] = {
        {"tls13_server_signature_schemes", run_server_schemes},
        {"tls13_client_certificate_schemes", run_client_certs},
        {"tls13_rsa_pss_key_types", run_pss_key_types},
        {"tls13_prefer_chacha20_flag", run_prefer_chacha},
#if NOXTLS_FEATURE_FALCON
        {"tls13_falcon_authentication", run_falcon},
#endif
    };
    return lb_main(argc, argv, "TLS 1.3 signature schemes", cases, sizeof(cases) / sizeof(cases[0]));
}

/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from
* Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    x509_ca_test.c
* Summary: X.509 writer, CA, OCSP, CMS and COSE tests
*
*****************************************************************************/

/** @file x509_ca_test.c
 * @brief Certificate / CSR / CRL writers, signers, CSR issuance, OCSP, CMS and COSE_Sign1.
 *
 * Modes: a test name (see --list), or "--artifacts DIR <test>" to also write the DER objects
 * that openssl_interop.cmake inspects. The "ext_*" tests read objects produced by openssl
 * from DIR.
 */
#include "lb_fixture.h"
#include "common/noxtls_time.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "noxtls_x509_signer.h"
#include "noxtls_x509_verify_data.h"
#include "noxtls_x509_ca.h"
#include "noxtls_ocsp.h"
#include "noxtls_cms.h"
#include "noxtls_cose.h"
#include "noxtls_pkcs12.h"
#include "noxtls_cert_kdf.h"
#include "noxtls_keys.h"
#include "noxtls_der_read.h"
#include "asn1.h"
#include "mdigest/sha256/noxtls_sha256.h"
#if NOXTLS_FEATURE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#endif
#if NOXTLS_FEATURE_RSA_OAEP
#include "pkc/rsa/noxtls_rsa.h"
#endif
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif

/* 2030-01-01 and 2060-01-01 */
#define T_2030 1893456000LL
#define T_2060 2840140800LL
#define T_NOW_TEST 1800000000LL

#define BUF_LEN 32768U

static const char *s_dir = NULL;
static uint8_t s_ca_der[4096];
static uint32_t s_ca_der_len;
static uint8_t s_buf[BUF_LEN];
static uint8_t s_buf2[BUF_LEN];
#if NOXTLS_FEATURE_X509_CA
static uint8_t s_buf3[BUF_LEN];
#endif

static void save(const char *name, const uint8_t *data, uint32_t len)
{
    char path[1024];
    FILE *f;
    if(s_dir == NULL) {
        return;
    }
    (void)snprintf(path, sizeof(path), "%s/%s", s_dir, name);
    f = fopen(path, "wb");
    if(f != NULL) {
        (void)fwrite(data, 1U, len, f);
        (void)fclose(f);
    }
}

#if NOXTLS_FEATURE_OCSP || NOXTLS_FEATURE_CMS || NOXTLS_FEATURE_X509_CA
static uint32_t load(const char *name, uint8_t *data, uint32_t cap)
{
    char path[1024];
    FILE *f;
    size_t n = 0U;
    if(s_dir == NULL) {
        return 0U;
    }
    (void)snprintf(path, sizeof(path), "%s/%s", s_dir, name);
    f = fopen(path, "rb");
    if(f != NULL) {
        n = fread(data, 1U, cap, f);
        (void)fclose(f);
    }
    return (uint32_t)n;
}
#endif

/* ---- Keys ---------------------------------------------------------------- */

typedef struct
{
    const uint8_t *key;
    uint32_t key_len;
    const uint8_t *cert; /* certificate holding the matching public key, or NULL */
    uint32_t cert_len;
    uint8_t spki[1024];
    uint32_t spki_len;
} test_key_t;

static const uint8_t oid_ec_pk[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
static const uint8_t p256_params[] = { 0x06U, 0x08U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U };

/** SubjectPublicKeyInfo TLV of a certificate. */
static int spki_of_cert(const uint8_t *der, uint32_t len, uint8_t *out, uint32_t *out_len)
{
    const uint8_t *p = der;
    const uint8_t *v = NULL;
    const uint8_t *tlv = NULL;
    uint32_t n = 0U;
    uint32_t tlv_len = 0U;
    uint32_t i;

    if(noxtls_der_expect(&p, &der[len], 0x30U, &v, &n) == 0) { return 0; }
    p = v;
    if(noxtls_der_expect(&p, &v[n], 0x30U, &v, &n) == 0) { return 0; }
    p = v;
    /* version, serial, signature, issuer, validity, subject, spki */
    for(i = 0U; i < 7U; i++) {
        if(noxtls_der_next(&p, &v[n], NULL, NULL, NULL, &tlv, &tlv_len) == 0) { return 0; }
    }
    memcpy(out, tlv, tlv_len);
    *out_len = tlv_len;
    return 1;
}

static test_key_t s_ec;   /* CA key */
static test_key_t s_ec2;  /* subject key */
static test_key_t s_rsa;
static test_key_t s_ed;

static int keys_init(void)
{
    s_ec.key = lb_ec_csr_key;
    s_ec.key_len = lb_ec_csr_key_len;
    LB_CHECK_OK(noxtls_x509_write_spki(oid_ec_pk, sizeof(oid_ec_pk), p256_params, sizeof(p256_params),
                                       lb_ec_csr_point, lb_ec_csr_point_len, s_ec.spki, sizeof(s_ec.spki),
                                       &s_ec.spki_len));
    s_ec2.key = lb_ec_server_key;
    s_ec2.key_len = lb_ec_server_key_len;
    LB_CHECK_OK(noxtls_x509_write_spki(oid_ec_pk, sizeof(oid_ec_pk), p256_params, sizeof(p256_params),
                                       lb_ec_server_point, lb_ec_server_point_len, s_ec2.spki, sizeof(s_ec2.spki),
                                       &s_ec2.spki_len));
    s_rsa.key = lb_rsa_server_key;
    s_rsa.key_len = lb_rsa_server_key_len;
    LB_CHECK(spki_of_cert(lb_rsa_server_cert, lb_rsa_server_cert_len, s_rsa.spki, &s_rsa.spki_len));
    s_ed.key = lb_ed_server_key;
    s_ed.key_len = lb_ed_server_key_len;
    LB_CHECK(spki_of_cert(lb_ed_server_cert, lb_ed_server_cert_len, s_ed.spki, &s_ed.spki_len));
    return 0;
}

static int name_of(const char *text, uint8_t *out, uint32_t cap, uint32_t *len)
{
    LB_CHECK_OK(noxtls_x509_dn_from_string((const uint8_t *)text, out, cap, len));
    return 0;
}

/** Self-signed CA from s_ec into s_ca_der. */
static int make_ca(x509_certificate_t *ca)
{
    static const uint8_t serial[] = { 0x01U };
    noxtls_x509_signer_t signer;
    noxtls_x509_extensions_t ext;
    noxtls_x509_cert_params_t p;
    uint8_t dn[256];
    uint32_t dn_len = 0U;

    LB_RUN(keys_init());
    LB_RUN(name_of("/C=US/O=Argenox Test/CN=Test CA", dn, sizeof(dn), &dn_len));
    memset(&ext, 0, sizeof(ext));
    ext.basic_constraints = NOXTLS_X509_BC_CA;
    ext.key_usage_bits = X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN | X509_KEY_USAGE_DIGITAL_SIGNATURE;
    ext.add_subject_key_id = 1U;
    memset(&p, 0, sizeof(p));
    p.serial = serial;
    p.serial_len = sizeof(serial);
    p.issuer_der = dn;
    p.issuer_len = dn_len;
    p.subject_der = dn;
    p.subject_len = dn_len;
    p.not_before = LB_PKI_NOT_BEFORE;
    p.not_after = T_2060;
    p.spki = s_ec.spki;
    p.spki_len = s_ec.spki_len;
    p.extensions = &ext;
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, s_ca_der, sizeof(s_ca_der), &s_ca_der_len));
    (void)noxtls_x509_certificate_init(ca);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(ca, s_ca_der, s_ca_der_len));
    LB_CHECK_OK(noxtls_x509_certificate_verify_signature(ca, ca));
    save("ca.der", s_ca_der, s_ca_der_len);
    return 0;
}

/** Leaf under the CA for @p spki. */
static int make_leaf(const x509_certificate_t *ca, const test_key_t *subject, uint8_t serial_byte,
                     const noxtls_x509_extensions_t *ext, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    noxtls_x509_signer_t signer;
    noxtls_x509_cert_params_t p;
    uint8_t issuer[256];
    uint8_t dn[256];
    uint32_t issuer_len = 0U;
    uint32_t dn_len = 0U;

    LB_RUN(name_of("/C=US/O=Argenox Test/CN=Test CA", issuer, sizeof(issuer), &issuer_len));
    LB_RUN(name_of("/CN=leaf.test", dn, sizeof(dn), &dn_len));
    memset(&p, 0, sizeof(p));
    p.serial = &serial_byte;
    p.serial_len = 1U;
    p.issuer_der = issuer;
    p.issuer_len = issuer_len;
    p.subject_der = dn;
    p.subject_len = dn_len;
    p.not_before = LB_PKI_NOT_BEFORE;
    p.not_after = T_2030;
    p.spki = subject->spki;
    p.spki_len = subject->spki_len;
    p.issuer_spki = s_ec.spki;
    p.issuer_spki_len = s_ec.spki_len;
    p.extensions = ext;
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, out, cap, out_len));
    (void)ca;
    return 0;
}

/* ---- DN ------------------------------------------------------------------ */

static int t_dn(void)
{
    static const noxtls_x509_dn_attr_t attrs[] = {
        { NOXTLS_X509_DN_COUNTRY, (const uint8_t *)"US", 2U },
        { NOXTLS_X509_DN_STATE, (const uint8_t *)"Texas", 5U },
        { NOXTLS_X509_DN_LOCALITY, (const uint8_t *)"Z\xC3\xBCrich", 7U },
        { NOXTLS_X509_DN_ORGANIZATION, (const uint8_t *)"A & B", 5U },
        { NOXTLS_X509_DN_ORGANIZATIONAL_UNIT, (const uint8_t *)"R1", 2U },
        { NOXTLS_X509_DN_COMMON_NAME, (const uint8_t *)"device 1", 8U },
        { NOXTLS_X509_DN_SERIAL_NUMBER, (const uint8_t *)"SN-0001", 7U },
        { NOXTLS_X509_DN_EMAIL_ADDRESS, (const uint8_t *)"a@example.com", 13U },
        { NOXTLS_X509_DN_DOMAIN_COMPONENT, (const uint8_t *)"example", 7U },
    };
    static const char *const bad[] = {
        "", "CN=x", "/CN", "/CN=", "/XX=1", "/C=USA", "/serialNumber=a_b", "/emailAddress=\xC3\xBC@x",
        "/CN=\x01", "/CN=\xC3", "/CN=\xC0\xAF", "/CN=\xED\xA0\x80",
        "/CN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    };
    static const noxtls_x509_dn_attr_t bad_type = { 10U, (const uint8_t *)"x", 1U };
    uint8_t a[512];
    uint8_t b[512];
    uint32_t a_len = 0U;
    uint32_t b_len = 0U;
    uint32_t i;

    LB_CHECK_OK(noxtls_x509_dn_write(attrs, 9U, a, sizeof(a), &a_len));
    LB_CHECK_OK(noxtls_x509_dn_from_string((const uint8_t *)
        "/C=US/ST=Texas/L=Z\xC3\xBCrich/O=A & B/OU=R1/CN=device 1/serialNumber=SN-0001"
        "/emailAddress=a@example.com/DC=example", b, sizeof(b), &b_len));
    LB_CHECK_EQ(a_len, b_len);
    LB_CHECK(memcmp(a, b, a_len) == 0);
    save("dn.der", a, a_len);
    /* escape */
    LB_CHECK_OK(noxtls_x509_dn_from_string((const uint8_t *)"/O=a\\/b", a, sizeof(a), &a_len));
    for(i = 0U; i < (uint32_t)(sizeof(bad) / sizeof(bad[0])); i++) {
        LB_CHECK(noxtls_x509_dn_from_string((const uint8_t *)bad[i], a, sizeof(a), &a_len) !=
                 NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(a_len, 0U);
    }
    LB_CHECK(noxtls_x509_dn_write(&bad_type, 1U, a, sizeof(a), &a_len) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_dn_write(attrs, 9U, a, 40U, &a_len) != NOXTLS_RETURN_SUCCESS);
    return 0;
}

/* ---- Certificate writer -------------------------------------------------- */

static const uint8_t san_v4[4] = { 192U, 0U, 2U, 7U };
static const uint8_t san_v6[16] = { 0x20U, 0x01U, 0x0DU, 0xB8U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U };
static const uint8_t policy_any[] = { 0x55U, 0x1DU, 0x20U, 0x00U };

static void full_extensions(noxtls_x509_extensions_t *ext)
{
    static const noxtls_x509_general_name_t san[] = {
        { NOXTLS_X509_SAN_DNS, (const uint8_t *)"leaf.test", 9U },
        { NOXTLS_X509_SAN_IP, san_v4, 4U },
        { NOXTLS_X509_SAN_IP, san_v6, 16U },
        { NOXTLS_X509_SAN_URI, (const uint8_t *)"https://leaf.test/id", 20U },
        { NOXTLS_X509_SAN_EMAIL, (const uint8_t *)"leaf@example.com", 16U },
    };
    static const uint8_t *const crl[] = { (const uint8_t *)"http://crl.test/ca.crl" };
    static const uint8_t *const ocsp[] = { (const uint8_t *)"http://ocsp.test", (const uint8_t *)"http://ocsp2.test" };
    static const uint8_t *const ca_issuers[] = { (const uint8_t *)"http://ca.test/ca.der" };
    static const noxtls_x509_policy_t policies[] = { { policy_any, 4U } };

    memset(ext, 0, sizeof(*ext));
    ext->basic_constraints = NOXTLS_X509_BC_END_ENTITY;
    ext->key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    ext->ext_key_usage_bits = X509_EKU_SERVER_AUTH | X509_EKU_CODE_SIGNING;
    ext->san = san;
    ext->san_count = 5U;
    ext->add_subject_key_id = 1U;
    ext->add_authority_key_id = 1U;
    ext->crl_uris = crl;
    ext->crl_uri_count = 1U;
    ext->ocsp_uris = ocsp;
    ext->ocsp_uri_count = 2U;
    ext->ca_issuer_uris = ca_issuers;
    ext->ca_issuer_uri_count = 1U;
    ext->policies = policies;
    ext->policy_count = 1U;
}

static int t_cert_writer(void)
{
    x509_certificate_t ca;
    x509_certificate_t leaf;
    noxtls_x509_extensions_t ext;
    noxtls_x509_general_name_t bad_san;
    uint32_t len = 0U;
    int64_t nb = 0;
    int64_t na = 0;
    const uint8_t *kid = NULL;
    const uint8_t *ski = NULL;
    uint32_t kid_len = 0U;
    uint32_t ski_len = 0U;
    const uint8_t *nb_raw = NULL;
    const uint8_t *na_raw = NULL;
    uint32_t nb_len = 0U;
    uint32_t na_len = 0U;

    LB_RUN(make_ca(&ca));
    /* 2025 is UTCTime, 2060 GeneralizedTime (RFC 5280 4.1.2.5). */
    LB_CHECK_OK(noxtls_x509_certificate_get_validity(&ca, &nb, &na));
    LB_CHECK_EQ(nb, LB_PKI_NOT_BEFORE);
    LB_CHECK(na == T_2060);
    LB_CHECK_OK(noxtls_x509_certificate_get_validity_raw(&ca, &nb_raw, &nb_len, &na_raw, &na_len));
    LB_CHECK_EQ(nb_len, 13U);
    LB_CHECK_EQ(na_len, 15U);

    full_extensions(&ext);
    LB_RUN(make_leaf(&ca, &s_ec2, 2U, &ext, s_buf, BUF_LEN, &len));
    save("leaf.der", s_buf, len);
    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, s_buf, len));
    LB_CHECK_OK(noxtls_x509_certificate_verify_signature(&leaf, &ca));
    LB_CHECK_EQ(noxtls_x509_certificate_san_count(&leaf, NOXTLS_X509_SAN_ANY), 5U);
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&leaf, (const uint8_t *)"leaf.test", 0U));
    LB_CHECK_EQ(leaf.key_usage_bits, X509_KEY_USAGE_DIGITAL_SIGNATURE);
    LB_CHECK_OK(noxtls_x509_certificate_get_authority_key_id(&leaf, &kid, &kid_len));
    LB_CHECK_OK(noxtls_x509_certificate_get_subject_key_id(&ca, &ski, &ski_len));
    LB_CHECK_EQ(kid_len, ski_len);
    LB_CHECK(memcmp(kid, ski, ski_len) == 0);
#if NOXTLS_FEATURE_OCSP
    {
        const uint8_t *uri = NULL;
        uint32_t uri_len = 0U;
        LB_CHECK_OK(noxtls_x509_certificate_get_aia_uri(&leaf, NOXTLS_X509_AIA_OCSP, 1U, &uri, &uri_len));
        LB_CHECK_EQ(uri_len, 17U);
        LB_CHECK(memcmp(uri, "http://ocsp2.test", 17U) == 0);
        LB_CHECK_OK(noxtls_x509_certificate_get_aia_uri(&leaf, NOXTLS_X509_AIA_CA_ISSUERS, 0U, &uri, &uri_len));
        LB_CHECK_EQ(uri_len, 21U);
        LB_CHECK(noxtls_x509_certificate_get_aia_uri(&leaf, NOXTLS_X509_AIA_OCSP, 2U, &uri, &uri_len) !=
                 NOXTLS_RETURN_SUCCESS);
        LB_CHECK(noxtls_x509_certificate_get_aia_uri(&ca, NOXTLS_X509_AIA_OCSP, 0U, &uri, &uri_len) !=
                 NOXTLS_RETURN_SUCCESS);
    }
#endif
    (void)noxtls_x509_certificate_free(&leaf);

    /* Bad inputs are refused. */
    bad_san.type = NOXTLS_X509_SAN_IP;
    bad_san.value = san_v4;
    bad_san.value_len = 3U;
    ext.san = &bad_san;
    ext.san_count = 1U;
    {
        noxtls_x509_signer_t signer;
        noxtls_x509_cert_params_t p;
        static const uint8_t zero = 0U;
        static const uint8_t one = 1U;
        uint8_t dn[64];
        uint32_t dn_len = 0U;
        LB_RUN(name_of("/CN=x", dn, sizeof(dn), &dn_len));
        memset(&p, 0, sizeof(p));
        p.serial = &one;
        p.serial_len = 1U;
        p.issuer_der = p.subject_der = dn;
        p.issuer_len = p.subject_len = dn_len;
        p.spki = s_ec.spki;
        p.spki_len = s_ec.spki_len;
        p.not_after = 1;
        p.extensions = &ext;
        LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
        LB_CHECK_EQ(noxtls_x509_write_certificate(&p, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
        p.extensions = NULL;
        p.serial = &zero;
        LB_CHECK_EQ(noxtls_x509_write_certificate(&p, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
        p.serial = &one;
        p.not_before = 2;
        LB_CHECK_EQ(noxtls_x509_write_certificate(&p, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
        p.not_before = 0;
        LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, s_buf, BUF_LEN, &len));
        LB_CHECK(noxtls_x509_write_certificate(&p, &signer, s_buf, 100U, &len) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(len, 0U);
    }
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
}

/* The string-based generators accept four-digit years and pick the right Time type. */
static int t_legacy_generalized_time(void)
{
    static const uint8_t serial[] = { 0x05U };
    static const uint8_t oid_ecdsa_sha256[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U };
    x509_certificate_t c;
    uint8_t dn[64];
    uint32_t dn_len = 0U;
    uint32_t len = 0U;
    uint32_t nb_len = 0U;
    uint32_t na_len = 0U;
    const uint8_t *nb = NULL;
    const uint8_t *na = NULL;

    LB_RUN(keys_init());
    LB_CHECK_OK(noxtls_x509_dn_from_cn((const uint8_t *)"g", dn, sizeof(dn), &dn_len));
    LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_ex(
        serial, sizeof(serial), dn, dn_len, dn, dn_len,
        (const uint8_t *)"20260101000000Z", (const uint8_t *)"20500101000000Z",
        oid_ec_pk, sizeof(oid_ec_pk), p256_params, sizeof(p256_params), lb_ec_csr_point, lb_ec_csr_point_len,
        oid_ecdsa_sha256, sizeof(oid_ecdsa_sha256), lb_ec_csr_key, lb_ec_csr_key_len, NOXTLS_HASH_SHA_256,
        s_buf, BUF_LEN, &len));
    (void)noxtls_x509_certificate_init(&c);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&c, s_buf, len));
    LB_CHECK_OK(noxtls_x509_certificate_get_validity_raw(&c, &nb, &nb_len, &na, &na_len));
    LB_CHECK_EQ(nb_len, 13U);
    LB_CHECK_EQ(na_len, 15U);
    (void)noxtls_x509_certificate_free(&c);
    return 0;
}

/* ---- Signers: software, provider mock, callback, CSR ---------------------- */

typedef struct
{
    uint32_t calls;
    int fail;
} mock_t;

static mock_t s_mock;

static noxtls_return_t mock_sign_key(const test_key_t *k, const uint8_t *msg, uint32_t msg_len,
                                     uint8_t *sig, uint32_t *sig_len, noxtls_crypto_hash_algo_t hash)
{
    s_mock.calls++;
    if(s_mock.fail != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_x509_private_key_sign_data(k->key, k->key_len, msg, msg_len, (noxtls_hash_algos_t)hash,
                                             sig, *sig_len, sig_len);
}

static noxtls_return_t mock_rsa_sign(noxtls_crypto_provider_ctx_t ctx, noxtls_crypto_key_handle_t key,
                                     const uint8_t *msg, uint32_t msg_len, uint8_t *sig, uint32_t *sig_len,
                                     noxtls_crypto_hash_algo_t hash)
{
    (void)ctx;
    return mock_sign_key((const test_key_t *)key, msg, msg_len, sig, sig_len, hash);
}

static noxtls_return_t mock_ecdsa_sign(noxtls_crypto_provider_ctx_t ctx, noxtls_crypto_key_handle_t key,
                                       const uint8_t *msg, uint32_t msg_len, uint8_t *sig, uint32_t *sig_len,
                                       noxtls_crypto_hash_algo_t hash)
{
    (void)ctx;
    return mock_sign_key((const test_key_t *)key, msg, msg_len, sig, sig_len, hash);
}

static noxtls_return_t mock_ed25519_sign(noxtls_crypto_provider_ctx_t ctx, noxtls_crypto_key_handle_t key,
                                         const uint8_t *msg, uint32_t msg_len, uint8_t sig[64])
{
    uint32_t n = 64U;
    (void)ctx;
    return mock_sign_key((const test_key_t *)key, msg, msg_len, sig, &n, NOXTLS_HASH_SHA_512);
}

static const noxtls_crypto_provider_ops_t s_mock_ops = {
    NULL, mock_rsa_sign, NULL, NULL, mock_ecdsa_sign, mock_ed25519_sign, NULL, NULL, NULL
};
static const noxtls_crypto_provider_t s_mock_prov = { NULL, &s_mock_ops };

/** Write a CSR with @p signer, then check it with the parser. */
static int csr_roundtrip(const test_key_t *k, const noxtls_x509_signer_t *signer, const char *file)
{
    noxtls_x509_csr_params_t p;
    noxtls_x509_extensions_t ext;
    uint8_t dn[256];
    uint32_t dn_len = 0U;
    uint32_t len = 0U;

    LB_RUN(name_of("/C=US/O=Argenox Test/CN=device-1/serialNumber=0001", dn, sizeof(dn), &dn_len));
    full_extensions(&ext);
    ext.add_authority_key_id = 0U;
    ext.basic_constraints = NOXTLS_X509_BC_CA; /* requested; an issuer must not grant it */
    ext.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE | X509_KEY_USAGE_KEY_CERT_SIGN;
    memset(&p, 0, sizeof(p));
    p.subject_der = dn;
    p.subject_len = dn_len;
    p.spki = k->spki;
    p.spki_len = k->spki_len;
    p.extensions = &ext;
    p.challenge_password = (const uint8_t *)"s3cret";
    p.challenge_password_len = 6U;
    LB_CHECK_OK(noxtls_x509_write_csr(&p, signer, s_buf, BUF_LEN, &len));
    save(file, s_buf, len);
#if NOXTLS_FEATURE_X509_CA
    {
        noxtls_x509_csr_t csr;
        uint8_t type = 0U;
        const uint8_t *v = NULL;
        uint32_t n = 0U;
        int critical = 0;
        static const uint8_t oid_crldp[] = { 0x55U, 0x1DU, 0x1FU };
        LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, s_buf, len));
        LB_CHECK_OK(noxtls_x509_csr_verify_signature(&csr));
        LB_CHECK_EQ(csr.subject_len, dn_len);
        LB_CHECK_EQ(csr.challenge_password_len, 6U);
        LB_CHECK_OK(noxtls_x509_csr_get_san(&csr, 0U, &type, &v, &n));
        LB_CHECK_EQ(type, NOXTLS_X509_SAN_DNS);
        LB_CHECK_OK(noxtls_x509_csr_get_san(&csr, 4U, &type, &v, &n));
        LB_CHECK_EQ(type, NOXTLS_X509_SAN_EMAIL);
        LB_CHECK(noxtls_x509_csr_get_san(&csr, 5U, &type, &v, &n) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_OK(noxtls_x509_csr_get_extension(&csr, oid_crldp, 3U, &critical, &v, &n));
        /* Any change to the signed bytes is detected. */
        s_buf[len / 3U] ^= 0x01U;
        if(noxtls_x509_csr_parse_der(&csr, s_buf, len) == NOXTLS_RETURN_SUCCESS) {
            LB_CHECK(noxtls_x509_csr_verify_signature(&csr) != NOXTLS_RETURN_SUCCESS);
        }
    }
#endif
    LB_CHECK_OK(noxtls_x509_write_csr_pem(&p, signer, s_buf2, BUF_LEN, &len));
    LB_CHECK(memcmp(s_buf2, "-----BEGIN CERTIFICATE REQUEST-----", 35U) == 0);
#if NOXTLS_FEATURE_X509_CA
    {
        noxtls_x509_csr_t csr;
        LB_CHECK_OK(noxtls_x509_csr_parse_pem(&csr, s_buf2, len, s_buf3, BUF_LEN));
        LB_CHECK_OK(noxtls_x509_csr_verify_signature(&csr));
    }
#endif
    return 0;
}

static int t_csr_signers(void)
{
    noxtls_x509_signer_t signer;

    LB_RUN(keys_init());
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    LB_RUN(csr_roundtrip(&s_ec, &signer, "csr_ec.der"));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_rsa.key, s_rsa.key_len, NOXTLS_HASH_SHA_384));
    LB_RUN(csr_roundtrip(&s_rsa, &signer, "csr_rsa.der"));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ed.key, s_ed.key_len, NOXTLS_HASH_SHA_256));
    LB_RUN(csr_roundtrip(&s_ed, &signer, "csr_ed25519.der"));

    /* Secure element: the key never reaches the writer, only the provider handle. */
    memset(&s_mock, 0, sizeof(s_mock));
    LB_CHECK_OK(noxtls_x509_signer_init_provider(&signer, NOXTLS_X509_SIG_ECDSA_SHA256, &s_mock_prov, &s_ec));
    LB_RUN(csr_roundtrip(&s_ec, &signer, "csr_ec_provider.der"));
    LB_CHECK_EQ(s_mock.calls, 2U);
    LB_CHECK_OK(noxtls_x509_signer_init_provider(&signer, NOXTLS_X509_SIG_RSA_PKCS1_SHA256, &s_mock_prov, &s_rsa));
    LB_RUN(csr_roundtrip(&s_rsa, &signer, "csr_rsa_provider.der"));
    LB_CHECK_OK(noxtls_x509_signer_init_provider(&signer, NOXTLS_X509_SIG_ED25519, &s_mock_prov, &s_ed));
    LB_RUN(csr_roundtrip(&s_ed, &signer, "csr_ed25519_provider.der"));
    LB_CHECK_EQ(s_mock.calls, 6U);
    s_mock.fail = 1;
    {
        noxtls_x509_csr_params_t p;
        uint32_t len = 0U;
        uint8_t dn[64];
        uint32_t dn_len = 0U;
        LB_RUN(name_of("/CN=x", dn, sizeof(dn), &dn_len));
        memset(&p, 0, sizeof(p));
        p.subject_der = dn;
        p.subject_len = dn_len;
        p.spki = s_ed.spki;
        p.spki_len = s_ed.spki_len;
        LB_CHECK(noxtls_x509_write_csr(&p, &signer, s_buf, BUF_LEN, &len) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(len, 0U);
    }
    s_mock.fail = 0;
    LB_CHECK_EQ(noxtls_x509_signer_init_provider(&signer, NOXTLS_X509_SIG_ML_DSA_65, &s_mock_prov, NULL),
                NOXTLS_RETURN_NOT_SUPPORTED);
    LB_CHECK_EQ(noxtls_x509_signer_init_provider(&signer, NOXTLS_X509_SIG_ED448, &s_mock_prov, NULL),
                NOXTLS_RETURN_NOT_SUPPORTED);
    LB_CHECK_EQ(noxtls_x509_signer_init(&signer, (noxtls_x509_sig_alg_t)200, (noxtls_x509_sign_cb_t)abort, NULL),
                NOXTLS_RETURN_INVALID_ALGORITHM);
    /* A rejected signer cannot sign. */
    {
        uint32_t len = 0U;
        LB_CHECK(noxtls_x509_signer_sign(&signer, s_buf, 4U, s_buf2, BUF_LEN, &len) != NOXTLS_RETURN_SUCCESS);
    }
    return 0;
}

#if NOXTLS_FEATURE_ML_DSA
static uint8_t s_mldsa_pk[2000];
static uint8_t s_mldsa_sk[4100];

static noxtls_return_t mldsa_cb(void *ctx, const uint8_t *data, uint32_t data_len, noxtls_hash_algos_t hash,
                                uint8_t *sig, uint32_t sig_max, uint32_t *sig_len)
{
    (void)hash;
    *sig_len = sig_max;
    return noxtls_mldsa_sign(NOXTLS_MLDSA_65, (const uint8_t *)ctx, data, data_len, sig, sig_len);
}

static int mldsa_key(test_key_t *k)
{
    static const uint8_t oid[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x12U };
    static uint8_t spki[2100];
    uint32_t len = 0U;

    LB_CHECK_OK(noxtls_mldsa_keygen(NOXTLS_MLDSA_65, s_mldsa_pk, s_mldsa_sk));
    LB_CHECK_OK(noxtls_x509_write_spki(oid, sizeof(oid), NULL, 0U, s_mldsa_pk,
                                       noxtls_mldsa_public_key_len(NOXTLS_MLDSA_65), spki, sizeof(spki), &len));
    memset(k, 0, sizeof(*k));
    k->cert = spki; /* large SPKI kept outside test_key_t */
    k->cert_len = len;
    return 0;
}
#endif

static int t_mldsa(void)
{
#if NOXTLS_FEATURE_ML_DSA
    noxtls_x509_signer_t signer;
    noxtls_x509_csr_params_t p;
    noxtls_x509_cert_params_t cp;
    x509_certificate_t c;
    test_key_t k;
    static const uint8_t one = 1U;
    uint8_t dn[64];
    uint32_t dn_len = 0U;
    uint32_t len = 0U;

    LB_RUN(mldsa_key(&k));
    LB_RUN(name_of("/CN=pq", dn, sizeof(dn), &dn_len));
    LB_CHECK_OK(noxtls_x509_signer_init(&signer, NOXTLS_X509_SIG_ML_DSA_65, mldsa_cb, s_mldsa_sk));
    memset(&p, 0, sizeof(p));
    p.subject_der = dn;
    p.subject_len = dn_len;
    p.spki = k.cert;
    p.spki_len = k.cert_len;
    LB_CHECK_OK(noxtls_x509_write_csr(&p, &signer, s_buf, BUF_LEN, &len));
    save("csr_mldsa.der", s_buf, len);
#if NOXTLS_FEATURE_X509_CA
    {
        noxtls_x509_csr_t csr;
        LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, s_buf, len));
        LB_CHECK_OK(noxtls_x509_csr_verify_signature(&csr));
    }
#endif
    memset(&cp, 0, sizeof(cp));
    cp.serial = &one;
    cp.serial_len = 1U;
    cp.issuer_der = cp.subject_der = dn;
    cp.issuer_len = cp.subject_len = dn_len;
    cp.not_after = T_2030;
    cp.spki = k.cert;
    cp.spki_len = k.cert_len;
    LB_CHECK_OK(noxtls_x509_write_certificate(&cp, &signer, s_buf, BUF_LEN, &len));
    (void)noxtls_x509_certificate_init(&c);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&c, s_buf, len));
    LB_CHECK_OK(noxtls_x509_certificate_verify_signature(&c, &c));
#if NOXTLS_FEATURE_CMS
    {
        noxtls_cms_sign_params_t sp;
        noxtls_cms_verify_params_t vp;
        noxtls_cms_result_t res;
        uint32_t cms_len = 0U;
        memset(&sp, 0, sizeof(sp));
        sp.content = (const uint8_t *)"firmware";
        sp.content_len = 8U;
        sp.signer_cert = &c;
        LB_CHECK_OK(noxtls_cms_sign(&sp, &signer, s_buf2, BUF_LEN, &cms_len));
        memset(&vp, 0, sizeof(vp));
        vp.signer_cert = &c;
        LB_CHECK_OK(noxtls_cms_verify(s_buf2, cms_len, &vp, &res));
    }
#endif
#if NOXTLS_FEATURE_COSE
    {
        noxtls_cose_sign1_params_t sp;
        noxtls_cose_verify_params_t vp;
        uint32_t msg_len = 0U;
        memset(&sp, 0, sizeof(sp));
        sp.alg = NOXTLS_COSE_ALG_ML_DSA_65;
        sp.payload = (const uint8_t *)"manifest";
        sp.payload_len = 8U;
        LB_CHECK_OK(noxtls_cose_sign1_sign(&sp, &signer, s_buf2, BUF_LEN, &msg_len));
        memset(&vp, 0, sizeof(vp));
        vp.key = &c;
        LB_CHECK_OK(noxtls_cose_sign1_verify(s_buf2, msg_len, &vp, NULL));
        s_buf2[msg_len - 1U] ^= 1U;
        LB_CHECK(noxtls_cose_sign1_verify(s_buf2, msg_len, &vp, NULL) != NOXTLS_RETURN_SUCCESS);
    }
#endif
    (void)noxtls_x509_certificate_free(&c);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* The legacy CSR writer signs with any key type, not only ECC. */
static int t_legacy_csr_rsa(void)
{
    static const uint8_t oid_rsa[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U };
    static const uint8_t oid_sig[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0BU };
    const uint8_t *p = NULL;
    const uint8_t *v = NULL;
    const uint8_t *bits = NULL;
    uint32_t n = 0U;
    uint32_t bits_len = 0U;
    uint32_t len = 0U;
    uint8_t dn[64];
    uint32_t dn_len = 0U;

    LB_RUN(keys_init());
    p = s_rsa.spki;
    LB_CHECK(noxtls_der_expect(&p, &s_rsa.spki[s_rsa.spki_len], 0x30U, &v, &n));
    p = v;
    LB_CHECK(noxtls_der_expect(&p, &v[n], 0x30U, NULL, NULL));
    LB_CHECK(noxtls_der_expect(&p, &v[n], 0x03U, &bits, &bits_len));
    LB_RUN(name_of("/CN=rsa", dn, sizeof(dn), &dn_len));
    LB_CHECK_OK(noxtls_x509_csr_create_der(dn, dn_len, oid_rsa, sizeof(oid_rsa), &bits[1], bits_len - 1U,
                                           oid_sig, sizeof(oid_sig), s_rsa.key, s_rsa.key_len,
                                           NOXTLS_HASH_SHA_256, s_buf, BUF_LEN, &len));
    save("csr_rsa_legacy.der", s_buf, len);
#if NOXTLS_FEATURE_X509_CA
    {
        noxtls_x509_csr_t csr;
        LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, s_buf, len));
        LB_CHECK_OK(noxtls_x509_csr_verify_signature(&csr));
    }
#endif
    return 0;
}

/* ---- CA: issuance and CRL ------------------------------------------------- */

#if NOXTLS_FEATURE_X509_CA
/** CSR for s_ec2 requesting SAN, KU (with keyCertSign), EKU (with codeSigning) and CA:TRUE. */
static int make_csr(uint8_t *out, uint32_t cap, uint32_t *len, int with_directory_name)
{
    noxtls_x509_signer_t signer;
    noxtls_x509_csr_params_t p;
    noxtls_x509_extensions_t ext;
    noxtls_x509_general_name_t san[2];
    uint8_t dn[128];
    uint32_t dn_len = 0U;

    LB_RUN(name_of("/CN=device.test", dn, sizeof(dn), &dn_len));
    san[0].type = NOXTLS_X509_SAN_DNS;
    san[0].value = (const uint8_t *)"device.test";
    san[0].value_len = 11U;
    san[1].type = NOXTLS_X509_SAN_DIRECTORY;
    san[1].value = dn;
    san[1].value_len = dn_len;
    memset(&ext, 0, sizeof(ext));
    ext.basic_constraints = NOXTLS_X509_BC_CA;
    ext.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE | X509_KEY_USAGE_KEY_CERT_SIGN |
                         X509_KEY_USAGE_KEY_AGREEMENT;
    ext.ext_key_usage_bits = X509_EKU_CLIENT_AUTH | X509_EKU_OCSP_SIGNING;
    ext.san = san;
    ext.san_count = (with_directory_name != 0) ? 2U : 1U;
    memset(&p, 0, sizeof(p));
    p.subject_der = dn;
    p.subject_len = dn_len;
    p.spki = s_ec2.spki;
    p.spki_len = s_ec2.spki_len;
    p.extensions = &ext;
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec2.key, s_ec2.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_write_csr(&p, &signer, out, cap, len));
    return 0;
}
#endif

static int t_issue(void)
{
#if NOXTLS_FEATURE_X509_CA
    static const uint8_t serial[] = { 0x10U, 0x01U };
    x509_certificate_t ca;
    x509_certificate_t leaf;
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t vpol;
    noxtls_x509_issue_policy_t pol;
    noxtls_x509_issue_params_t ip;
    noxtls_x509_signer_t signer;
    noxtls_x509_csr_t csr;
    uint32_t csr_len = 0U;
    uint32_t len = 0U;

    LB_RUN(make_ca(&ca));
    LB_RUN(make_csr(s_buf, BUF_LEN, &csr_len, 0));
    LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, s_buf, csr_len));
    LB_CHECK_OK(noxtls_x509_signer_init_provider(&signer, NOXTLS_X509_SIG_ECDSA_SHA256, &s_mock_prov, &s_ec));
    memset(&pol, 0, sizeof(pol));
    pol.copy_flags = NOXTLS_X509_COPY_SAN | NOXTLS_X509_COPY_KEY_USAGE | NOXTLS_X509_COPY_EXT_KEY_USAGE;
    pol.allowed_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE | X509_KEY_USAGE_KEY_CERT_SIGN;
    pol.allowed_ext_key_usage = X509_EKU_CLIENT_AUTH;
    memset(&ip, 0, sizeof(ip));
    ip.issuer = &ca;
    ip.csr = &csr;
    ip.serial = serial;
    ip.serial_len = sizeof(serial);
    ip.not_before = LB_PKI_NOT_BEFORE;
    ip.not_after = T_2030;
    ip.policy = &pol;
    LB_CHECK_OK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len));
    save("issued.der", s_buf2, len);
    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, s_buf2, len));
    /* Never CA, never keyCertSign, only approved usages. */
    LB_CHECK_EQ(leaf.basic_constraints_ca, 0);
    LB_CHECK_EQ(leaf.key_usage_bits, X509_KEY_USAGE_DIGITAL_SIGNATURE);
    LB_CHECK_EQ(leaf.ext_key_usage_bits, X509_EKU_CLIENT_AUTH);
    LB_CHECK_EQ(noxtls_x509_certificate_san_count(&leaf, NOXTLS_X509_SAN_DNS), 1U);
    (void)noxtls_x509_certificate_chain_init(&anchors);
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&anchors, &ca));
    memset(&vpol, 0, sizeof(vpol));
    vpol.trust_anchors = &anchors;
    vpol.required_eku = X509_EKU_CLIENT_AUTH;
    vpol.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    vpol.verify_time = T_NOW_TEST;
    LB_CHECK_OK(noxtls_x509_verify_cert_with_policy(&leaf, NULL, &vpol, NULL));
    (void)noxtls_x509_certificate_chain_free(&anchors);
    (void)noxtls_x509_certificate_free(&leaf);

    /* Zeroed policy: nothing from the request, so an end entity would have no name. */
    ip.policy = NULL;
    LB_CHECK_EQ(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
    {
        static const noxtls_x509_general_name_t ca_san = { NOXTLS_X509_SAN_DNS, (const uint8_t *)"ca.test", 7U };
        noxtls_x509_extensions_t names_only;
        noxtls_x509_issue_policy_t none;

        memset(&names_only, 0, sizeof(names_only));
        names_only.san = &ca_san;
        names_only.san_count = 1U;
        memset(&none, 0, sizeof(none));
        none.extensions = &names_only;
        ip.policy = &none;
        LB_CHECK_OK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len));
        (void)noxtls_x509_certificate_init(&leaf);
        LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, s_buf2, len));
        LB_CHECK_EQ(leaf.key_usage_bits, 0U);
        LB_CHECK_EQ(leaf.basic_constraints_ca, 0);
        (void)noxtls_x509_certificate_free(&leaf);
    }
    ip.policy = &pol;

    /* Signer key that is not the issuer's. */
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec2.key, s_ec2.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(len, 0U);
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));

    /* Tampered request. */
    s_buf[csr_len - 3U] ^= 1U;
    LB_CHECK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len) != NOXTLS_RETURN_SUCCESS);
    s_buf[csr_len - 3U] ^= 1U;

    /* A name type the policy does not copy refuses the request. */
    LB_RUN(make_csr(s_buf3, BUF_LEN, &csr_len, 1));
    LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, s_buf3, csr_len));
    LB_CHECK_EQ(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);

    /* Truncations never parse. */
    {
        uint32_t i;
        for(i = 0U; i < csr_len; i++) {
            LB_CHECK(noxtls_x509_csr_parse_der(&csr, s_buf3, i) != NOXTLS_RETURN_SUCCESS);
        }
    }
    /* An end entity certificate cannot issue. */
    {
        x509_certificate_t ee;
        noxtls_x509_extensions_t ext;
        uint32_t ee_len = 0U;
        full_extensions(&ext);
        LB_RUN(make_leaf(&ca, &s_ec2, 9U, &ext, s_buf3, BUF_LEN, &ee_len));
        (void)noxtls_x509_certificate_init(&ee);
        LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&ee, s_buf3, ee_len));
        ip.issuer = &ee;
        LB_RUN(make_csr(s_buf, BUF_LEN, &csr_len, 0));
        LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, s_buf, csr_len));
        LB_CHECK_EQ(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len),
                    NOXTLS_RETURN_CERT_VERIFY_FAILED);
        (void)noxtls_x509_certificate_free(&ee);
    }
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* #256: a serial is a positive INTEGER of at most 20 content octets (RFC 5280 4.1.2.2). */
static int t_serial_limits(void)
{
    static const uint8_t zeros[20] = { 0U };
    static uint8_t high20[20];
    static uint8_t low20[20];
    static uint8_t high19[19];
    x509_certificate_t ca;
    noxtls_x509_signer_t signer;
    noxtls_x509_cert_params_t p;
    uint8_t dn[64];
    uint32_t dn_len = 0U;
    uint32_t len = 0U;

    memset(high20, 0x11, sizeof(high20));
    memset(low20, 0x11, sizeof(low20));
    memset(high19, 0x11, sizeof(high19));
    high20[0] = 0x80U; /* needs a sign octet: 21 */
    low20[0] = 0x7FU;
    high19[0] = 0xFFU;
    LB_RUN(make_ca(&ca));
    LB_RUN(name_of("/CN=x", dn, sizeof(dn), &dn_len));
    memset(&p, 0, sizeof(p));
    p.issuer_der = p.subject_der = dn;
    p.issuer_len = p.subject_len = dn_len;
    p.spki = s_ec.spki;
    p.spki_len = s_ec.spki_len;
    p.not_after = 1;
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    p.serial = high20;
    p.serial_len = sizeof(high20);
    LB_CHECK_EQ(noxtls_x509_write_certificate(&p, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
    p.serial = zeros;
    p.serial_len = sizeof(zeros);
    LB_CHECK_EQ(noxtls_x509_write_certificate(&p, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
    p.serial = low20;
    p.serial_len = sizeof(low20);
    LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, s_buf, BUF_LEN, &len));
    p.serial = high19;
    p.serial_len = sizeof(high19);
    LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, s_buf, BUF_LEN, &len));
#if NOXTLS_FEATURE_X509_CA
    {
        noxtls_x509_crl_params_t crl;
        noxtls_x509_revoked_t rev;

        memset(&crl, 0, sizeof(crl));
        memset(&rev, 0, sizeof(rev));
        crl.issuer = &ca;
        crl.this_update = LB_PKI_NOT_BEFORE;
        crl.revoked = &rev;
        crl.revoked_count = 1U;
        rev.revocation_time = LB_PKI_NOT_BEFORE;
        rev.reason = NOXTLS_X509_CRL_REASON_NONE;
        rev.serial = high20;
        rev.serial_len = sizeof(high20);
        LB_CHECK_EQ(noxtls_x509_write_crl(&crl, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
        rev.serial = zeros;
        rev.serial_len = 1U;
        LB_CHECK_EQ(noxtls_x509_write_crl(&crl, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
        rev.serial = low20;
        rev.serial_len = sizeof(low20);
        LB_CHECK_OK(noxtls_x509_write_crl(&crl, &signer, s_buf, BUF_LEN, &len));
    }
#endif
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
}

static int t_crl(void)
{
#if NOXTLS_FEATURE_X509_CA
    static const uint8_t revoked_serial[] = { 0x02U };
    static const uint8_t other_serial[] = { 0x7FU, 0xFFU };
    x509_certificate_t ca;
    x509_certificate_t leaf;
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t vpol;
    noxtls_x509_extensions_t ext;
    noxtls_x509_signer_t signer;
    noxtls_x509_crl_params_t p;
    noxtls_x509_revoked_t rev[2];
    noxtls_x509_crl_t crl;
    uint32_t len = 0U;
    uint32_t leaf_len = 0U;

    LB_RUN(make_ca(&ca));
    full_extensions(&ext);
    LB_RUN(make_leaf(&ca, &s_ec2, 2U, &ext, s_buf2, BUF_LEN, &leaf_len));
    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, s_buf2, leaf_len));
    rev[0].serial = revoked_serial;
    rev[0].serial_len = 1U;
    rev[0].revocation_time = LB_PKI_NOT_BEFORE + 100;
    rev[0].reason = NOXTLS_X509_CRL_REASON_KEY_COMPROMISE;
    rev[1].serial = other_serial;
    rev[1].serial_len = 2U;
    rev[1].revocation_time = T_2060;
    rev[1].reason = NOXTLS_X509_CRL_REASON_NONE;
    memset(&p, 0, sizeof(p));
    p.issuer = &ca;
    p.this_update = LB_PKI_NOT_BEFORE;
    p.next_update = T_2030;
    p.crl_number = 0x0102030405ULL;
    p.revoked = rev;
    p.revoked_count = 2U;
    LB_CHECK_OK(noxtls_x509_signer_init_provider(&signer, NOXTLS_X509_SIG_ECDSA_SHA256, &s_mock_prov, &s_ec));
    LB_CHECK_OK(noxtls_x509_write_crl(&p, &signer, s_buf, BUF_LEN, &len));
    save("crl.der", s_buf, len);
    (void)noxtls_x509_crl_init(&crl);
    LB_CHECK_OK(noxtls_x509_crl_parse_der_nocopy(&crl, s_buf, len));
    LB_CHECK_EQ(crl.revoked_count, 2U);
    LB_CHECK_EQ(noxtls_x509_crl_serial_is_revoked(&crl, &leaf), 1);
    (void)noxtls_x509_certificate_chain_init(&anchors);
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&anchors, &ca));
    memset(&vpol, 0, sizeof(vpol));
    vpol.trust_anchors = &anchors;
    vpol.crl = &crl;
    vpol.require_crl_coverage = 1U;
    vpol.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    vpol.verify_time = T_NOW_TEST;
    LB_CHECK_EQ(noxtls_x509_verify_cert_with_policy(&leaf, NULL, &vpol, NULL), NOXTLS_RETURN_CERT_REVOKED);
    noxtls_x509_crl_free(&crl);

    /* Empty CRL: the leaf verifies. */
    p.revoked_count = 0U;
    LB_CHECK_OK(noxtls_x509_write_crl(&p, &signer, s_buf, BUF_LEN, &len));
    save("crl_empty.der", s_buf, len);
    (void)noxtls_x509_crl_init(&crl);
    LB_CHECK_OK(noxtls_x509_crl_parse_der_nocopy(&crl, s_buf, len));
    LB_CHECK_OK(noxtls_x509_verify_cert_with_policy(&leaf, NULL, &vpol, NULL));
    noxtls_x509_crl_free(&crl);
    (void)noxtls_x509_certificate_chain_free(&anchors);

    p.revoked_count = 2U;
    rev[0].reason = 7;
    LB_CHECK_EQ(noxtls_x509_write_crl(&p, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_PARAM);
    rev[0].reason = 0;
    p.issuer = &leaf;
    LB_CHECK_EQ(noxtls_x509_write_crl(&p, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_CERT_VERIFY_FAILED);
    p.issuer = &ca;
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec2.key, s_ec2.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK(noxtls_x509_write_crl(&p, &signer, s_buf, BUF_LEN, &len) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(len, 0U);
    (void)noxtls_x509_certificate_free(&leaf);
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- OCSP ----------------------------------------------------------------- */

static uint32_t wrap(uint8_t *dst, uint8_t tag, const uint8_t *body, uint32_t len)
{
    uint32_t n = noxtls_asn1_put_length(&dst[1], 4U, len);
    dst[0] = tag;
    memmove(&dst[1U + n], body, len);
    return 1U + n + len;
}

typedef struct
{
    uint8_t status_tag;       /* 0x80 good, 0xA1 revoked, 0x82 unknown */
    const char *this_update;
    const char *next_update;  /* NULL: absent */
    const uint8_t *nonce;
    uint32_t nonce_len;
    const x509_certificate_t *delegate; /* responder certificate to embed, or NULL */
    const test_key_t *signing_key;
    noxtls_x509_sig_alg_t alg; /* 0: the key's default */
} ocsp_spec_t;

/** A BasicOCSPResponse for @p leaf, byName responder, SHA-256 CertID. */
static int ocsp_response(const x509_certificate_t *leaf, const x509_certificate_t *issuer,
                         const ocsp_spec_t *spec, uint8_t *out, uint32_t *out_len)
{
    static const uint8_t oid_sha256[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U };
    static const uint8_t oid_basic[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x30U, 0x01U, 0x01U };
    static const uint8_t oid_nonce[] = { 0x2BU, 0x06U, 0x01U, 0x05U, 0x05U, 0x07U, 0x30U, 0x01U, 0x02U };
    const x509_certificate_t *responder = (spec->delegate != NULL) ? spec->delegate : issuer;
    noxtls_x509_signer_t signer;
    noxtls_sha_ctx_t sha;
    static uint8_t a[4096];
    static uint8_t b[4096];
    static uint8_t tbs[4096];
    static uint8_t sig[600];
    uint8_t hash[32];
    uint32_t n;
    uint32_t off;
    uint32_t tbs_len;
    uint32_t sig_len = 0U;

    /* CertID */
    n = wrap(a, 0x06U, oid_sha256, sizeof(oid_sha256));
    off = wrap(b, 0x30U, a, n);
    n = wrap(a, 0x30U, issuer->subject, issuer->subject_len);
    LB_CHECK_OK(noxtls_sha256_init(&sha, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_sha256_update(&sha, a, n));
    LB_CHECK_OK(noxtls_sha256_finish(&sha, hash));
    off += wrap(&b[off], 0x04U, hash, 32U);
    LB_CHECK_OK(noxtls_sha256_init(&sha, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_sha256_update(&sha, issuer->public_key, issuer->public_key_len));
    LB_CHECK_OK(noxtls_sha256_finish(&sha, hash));
    off += wrap(&b[off], 0x04U, hash, 32U);
    off += wrap(&b[off], 0x02U, leaf->serial_number, leaf->serial_number_len);
    n = wrap(a, 0x30U, b, off);
    /* SingleResponse */
    if(spec->status_tag == 0xA1U) {
        uint8_t info[64];
        uint32_t m = wrap(info, 0x18U, (const uint8_t *)"20260101000000Z", 15U);
        uint8_t r[8];
        uint8_t code = 1U;
        uint32_t k = wrap(r, 0x0AU, &code, 1U);
        m += wrap(&info[m], 0xA0U, r, k);
        n += wrap(&a[n], 0xA1U, info, m);
    } else {
        a[n++] = spec->status_tag;
        a[n++] = 0U;
    }
    n += wrap(&a[n], 0x18U, (const uint8_t *)spec->this_update, 15U);
    if(spec->next_update != NULL) {
        uint8_t t[24];
        uint32_t m = wrap(t, 0x18U, (const uint8_t *)spec->next_update, 15U);
        n += wrap(&a[n], 0xA0U, t, m);
    }
    off = wrap(b, 0x30U, a, n);
    n = wrap(a, 0x30U, b, off); /* responses */
    /* ResponseData */
    {
        uint8_t name[300];
        uint32_t m = wrap(name, 0x30U, responder->subject, responder->subject_len);
        off = wrap(b, 0xA1U, name, m);
    }
    off += wrap(&b[off], 0x18U, (const uint8_t *)spec->this_update, 15U);
    memcpy(&b[off], a, n);
    off += n;
    if(spec->nonce != NULL) {
        uint8_t e1[200];
        uint8_t e2[220];
        uint32_t m = wrap(e1, 0x04U, spec->nonce, spec->nonce_len);
        uint32_t k = wrap(e2, 0x06U, oid_nonce, sizeof(oid_nonce));
        k += wrap(&e2[k], 0x04U, e1, m);
        m = wrap(e1, 0x30U, e2, k);
        k = wrap(e2, 0x30U, e1, m);
        off += wrap(&b[off], 0xA1U, e2, k);
    }
    tbs_len = wrap(tbs, 0x30U, b, off);
    if(spec->alg == 0U) {
        LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, spec->signing_key->key, spec->signing_key->key_len,
                                                NOXTLS_HASH_SHA_256));
    } else {
        LB_CHECK_OK(noxtls_x509_signer_init_key_alg(&signer, spec->signing_key->key, spec->signing_key->key_len,
                                                    spec->alg));
    }
    LB_CHECK_OK(noxtls_x509_signer_sign(&signer, tbs, tbs_len, &sig[1], sizeof(sig) - 1U, &sig_len));
    sig[0] = 0U;
    /* BasicOCSPResponse */
    memcpy(b, tbs, tbs_len);
    off = tbs_len;
    memcpy(&b[off], signer.alg_id, signer.alg_id_len);
    off += signer.alg_id_len;
    off += wrap(&b[off], 0x03U, sig, sig_len + 1U);
    if(spec->delegate != NULL) {
        static uint8_t c[2048];
        uint32_t m = wrap(c, 0x30U, spec->delegate->raw_data, spec->delegate->raw_data_len);
        off += wrap(&b[off], 0xA0U, c, m);
    }
    n = wrap(a, 0x30U, b, off);
    off = wrap(b, 0x06U, oid_basic, sizeof(oid_basic));
    off += wrap(&b[off], 0x04U, a, n);
    n = wrap(a, 0x30U, b, off);
    b[0] = 0x0AU;
    b[1] = 0x01U;
    b[2] = 0x00U;
    off = 3U + wrap(&b[3], 0xA0U, a, n);
    *out_len = wrap(out, 0x30U, b, off);
    return 0;
}

static int64_t s_ocsp_now;

static int64_t ocsp_test_clock(void)
{
    return s_ocsp_now;
}

static int t_ocsp(void)
{
    static const uint8_t nonce[16] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U };
    x509_certificate_t ca;
    x509_certificate_t leaf;
    x509_certificate_t responder;
    noxtls_x509_extensions_t ext;
    noxtls_ocsp_verify_params_t vp;
    noxtls_ocsp_result_t res;
    ocsp_spec_t spec;
    static uint8_t leaf_der[2048];
    static uint8_t resp_der[2048];
    uint32_t leaf_len = 0U;
    uint32_t resp_len = 0U;
    uint32_t len = 0U;

    LB_RUN(make_ca(&ca));
    full_extensions(&ext);
    LB_RUN(make_leaf(&ca, &s_ec2, 2U, &ext, leaf_der, sizeof(leaf_der), &leaf_len));
    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, leaf_der, leaf_len));
    memset(&vp, 0, sizeof(vp));
    vp.use_verify_time = 1U;
    vp.verify_time = T_NOW_TEST; /* 2027-01-15 */
    memset(&spec, 0, sizeof(spec));
    spec.status_tag = 0x80U;
    spec.this_update = "20270114000000Z";
    spec.next_update = "20270121000000Z";
    spec.signing_key = &s_ec;

    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK_OK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res));
    LB_CHECK_EQ(res.status, NOXTLS_OCSP_STATUS_GOOD);
    LB_CHECK_EQ(res.has_next_update, 1U);
    LB_CHECK_EQ(res.time_not_checked, 0U);
    /* #317: without verify_time the installed clock judges freshness. */
    vp.use_verify_time = 0U;
    s_ocsp_now = T_NOW_TEST + (30 * 86400);
    noxtls_platform_set_time(ocsp_test_clock);
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    s_ocsp_now = T_NOW_TEST;
    LB_CHECK_OK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res));
    LB_CHECK_EQ(res.time_not_checked, 0U);
    noxtls_platform_set_time(NULL);
    if(noxtls_time_source_configured() == 0) {
        LB_CHECK_OK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res));
        LB_CHECK_EQ(res.time_not_checked, 1U);
    }
    vp.use_verify_time = 1U;
    /* Truncated and bit-flipped responses fail. */
    {
        uint32_t i;
        for(i = 0U; i < len; i += 7U) {
            LB_CHECK(noxtls_ocsp_verify_response(s_buf, i, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
        }
        s_buf[len - 10U] ^= 1U;
        LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(res.status, NOXTLS_OCSP_STATUS_NONE);
        s_buf[len - 10U] ^= 1U;
    }
    /* Wrong issuer or wrong certificate. */
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &leaf, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &ca, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    /* Stale and future. */
    vp.verify_time = T_NOW_TEST + (30 * 86400);
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    vp.verify_time = T_NOW_TEST - (30 * 86400);
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    vp.verify_time = T_NOW_TEST;

    spec.status_tag = 0xA1U;
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK_EQ(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res), NOXTLS_RETURN_CERT_REVOKED);
    LB_CHECK_EQ(res.status, NOXTLS_OCSP_STATUS_REVOKED);
    LB_CHECK_EQ(res.revocation_reason, 1);
    LB_CHECK(res.revocation_time > 0);
    spec.status_tag = 0x82U;
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK_EQ(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res), NOXTLS_RETURN_CERT_VERIFY_FAILED);
    LB_CHECK_EQ(res.status, NOXTLS_OCSP_STATUS_UNKNOWN);
    spec.status_tag = 0x80U;

    /* Signed by a key that is not the CA's. */
    spec.signing_key = &s_ec2;
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);

    /* Delegated responder: needs id-kp-OCSPSigning. */
    memset(&ext, 0, sizeof(ext));
    ext.ext_key_usage_bits = X509_EKU_OCSP_SIGNING;
    LB_RUN(make_leaf(&ca, &s_ec2, 3U, &ext, resp_der, sizeof(resp_der), &resp_len));
    (void)noxtls_x509_certificate_init(&responder);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&responder, resp_der, resp_len));
    spec.delegate = &responder;
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK_OK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res));
    /* The responder certificate must be valid at the given time, with or without a clock in
     * the library (issue #308): a fresh response of 2031, after the responder expired. */
    spec.this_update = "20310114000000Z";
    spec.next_update = "20310121000000Z";
    vp.verify_time = T_NOW_TEST + (1461 * 86400);
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    spec.delegate = NULL;
    spec.signing_key = &s_ec;
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK_OK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res));
    spec.delegate = &responder;
    spec.signing_key = &s_ec2;
    spec.this_update = "20270114000000Z";
    spec.next_update = "20270121000000Z";
    vp.verify_time = T_NOW_TEST;
    (void)noxtls_x509_certificate_free(&responder);
    ext.ext_key_usage_bits = X509_EKU_SERVER_AUTH;
    LB_RUN(make_leaf(&ca, &s_ec2, 3U, &ext, resp_der, sizeof(resp_der), &resp_len));
    (void)noxtls_x509_certificate_init(&responder);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&responder, resp_der, resp_len));
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    (void)noxtls_x509_certificate_free(&responder);
    spec.delegate = NULL;
    spec.signing_key = &s_ec;

#if NOXTLS_FEATURE_OCSP
    /* Nonce. */
    spec.nonce = nonce;
    spec.nonce_len = sizeof(nonce);
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    vp.nonce = nonce;
    vp.nonce_len = sizeof(nonce);
    LB_CHECK_OK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res));
    vp.nonce_len = sizeof(nonce) - 1U;
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    vp.nonce_len = sizeof(nonce);
    spec.nonce = NULL;
    LB_RUN(ocsp_response(&leaf, &ca, &spec, s_buf, &len));
    LB_CHECK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);

    /* Request builder. */
    LB_CHECK_OK(noxtls_ocsp_build_request(&leaf, &ca, NOXTLS_HASH_SHA1, nonce, sizeof(nonce), s_buf, BUF_LEN, &len));
    save("ocsp_req.der", s_buf, len);
    save("ocsp_leaf.der", leaf_der, leaf_len);
    LB_CHECK_OK(noxtls_ocsp_build_request(&leaf, &ca, NOXTLS_HASH_SHA_256, NULL, 0U, s_buf, BUF_LEN, &len));
    LB_CHECK(noxtls_ocsp_build_request(&leaf, &ca, NOXTLS_HASH_SHA1, nonce, 129U, s_buf, BUF_LEN, &len) !=
             NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_ocsp_build_request(&ca, &leaf, NOXTLS_HASH_SHA1, NULL, 0U, s_buf, BUF_LEN, &len) !=
             NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_ocsp_build_request(&leaf, &ca, NOXTLS_HASH_SHA1, NULL, 0U, s_buf, 20U, &len) !=
             NOXTLS_RETURN_SUCCESS);
#else
    (void)nonce;
#endif
    (void)noxtls_x509_certificate_free(&leaf);
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
}

/** Verify responses produced by "openssl ocsp" for the request written by t_ocsp. */
static int t_ext_ocsp(void)
{
#if NOXTLS_FEATURE_OCSP
    static const uint8_t nonce[16] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U };
    static uint8_t ca_der[2048];
    static uint8_t leaf_der[2048];
    x509_certificate_t ca;
    x509_certificate_t leaf;
    noxtls_ocsp_verify_params_t vp;
    noxtls_ocsp_result_t res;
    uint32_t ca_len = load("ca.der", ca_der, sizeof(ca_der));
    uint32_t leaf_len = load("ocsp_leaf.der", leaf_der, sizeof(leaf_der));
    uint32_t len;

    if((ca_len == 0U) || (leaf_len == 0U)) {
        return LB_SKIP;
    }
    (void)noxtls_x509_certificate_init(&ca);
    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&ca, ca_der, ca_len));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, leaf_der, leaf_len));
    memset(&vp, 0, sizeof(vp));
    vp.nonce = nonce;
    vp.nonce_len = sizeof(nonce);
    /* openssl stamps the current time. */
    vp.use_verify_time = 1U;
    vp.verify_time = (int64_t)time(NULL);
    len = load("ocsp_good.der", s_buf, BUF_LEN);
    LB_CHECK(len != 0U);
    LB_CHECK_OK(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res));
    len = load("ocsp_revoked.der", s_buf, BUF_LEN);
    LB_CHECK(len != 0U);
    LB_CHECK_EQ(noxtls_ocsp_verify_response(s_buf, len, &leaf, &ca, &vp, &res), NOXTLS_RETURN_CERT_REVOKED);
    (void)noxtls_x509_certificate_free(&leaf);
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- CMS ------------------------------------------------------------------ */

#if NOXTLS_FEATURE_CMS
static int cms_case(const x509_certificate_t *ca, const test_key_t *k, const uint8_t *cert_der,
                    uint32_t cert_len, noxtls_hash_algos_t hash, const char *attached, const char *detached)
{
    static const uint8_t content[] = "firmware image contents 0123456789";
    static uint8_t wrong[64];
    x509_certificate_t cert;
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t pol;
    noxtls_x509_signer_t signer;
    noxtls_cms_sign_params_t sp;
    noxtls_cms_verify_params_t vp;
    noxtls_cms_result_t res;
    uint32_t len = 0U;
    uint32_t i;

    (void)noxtls_x509_certificate_init(&cert);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, cert_der, cert_len));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, k->key, k->key_len, hash));
    memset(&sp, 0, sizeof(sp));
    sp.content = content;
    sp.content_len = sizeof(content);
    sp.signer_cert = &cert;
    sp.signing_time = (const uint8_t *)"270101000000Z";
    LB_CHECK_OK(noxtls_cms_sign(&sp, &signer, s_buf, BUF_LEN, &len));
    save(attached, s_buf, len);

    memset(&vp, 0, sizeof(vp));
    vp.signer_cert = &cert;
    LB_CHECK_OK(noxtls_cms_verify(s_buf, len, &vp, &res));
    LB_CHECK_EQ(res.content_len, sizeof(content));
    LB_CHECK(memcmp(res.content, content, sizeof(content)) == 0);
    LB_CHECK_EQ(res.signing_time_len, 13U);

    /* Trust through a policy: the embedded signer must chain to the CA. */
    (void)noxtls_x509_certificate_chain_init(&anchors);
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&anchors, ca));
    memset(&pol, 0, sizeof(pol));
    pol.trust_anchors = &anchors;
    pol.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    pol.verify_time = T_NOW_TEST;
    memset(&vp, 0, sizeof(vp));
    vp.policy = &pol;
    LB_CHECK_OK(noxtls_cms_verify(s_buf, len, &vp, &res));
    LB_CHECK_EQ(res.signer_der_len, cert_len);
    pol.required_eku = X509_EKU_EMAIL_PROTECTION;
    LB_CHECK(noxtls_cms_verify(s_buf, len, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(res.content == NULL);
    (void)noxtls_x509_certificate_chain_free(&anchors);

    /* No trust input, wrong pinned certificate, tampering, truncation. */
    memset(&vp, 0, sizeof(vp));
    LB_CHECK_EQ(noxtls_cms_verify(s_buf, len, &vp, &res), NOXTLS_RETURN_NULL);
    vp.signer_cert = ca;
    LB_CHECK(noxtls_cms_verify(s_buf, len, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    vp.signer_cert = &cert;
    for(i = 0U; i < (len - 20U); i++) {
        if(memcmp(&s_buf[i], "firmware", 8U) == 0) {
            break;
        }
    }
    s_buf[i] ^= 1U;
    LB_CHECK(noxtls_cms_verify(s_buf, len, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    s_buf[i] ^= 1U;
    s_buf[len - 5U] ^= 1U;
    LB_CHECK(noxtls_cms_verify(s_buf, len, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    s_buf[len - 5U] ^= 1U;
    for(i = 0U; i < len; i += 11U) {
        LB_CHECK(noxtls_cms_verify(s_buf, i, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    }

    /* Detached. */
    sp.detached = 1U;
    LB_CHECK_OK(noxtls_cms_sign(&sp, &signer, s_buf, BUF_LEN, &len));
    save(detached, s_buf, len);
    save("content.bin", content, sizeof(content));
    vp.detached_content = content;
    vp.detached_content_len = sizeof(content);
    LB_CHECK_OK(noxtls_cms_verify(s_buf, len, &vp, &res));
    memcpy(wrong, content, sizeof(content));
    wrong[0] ^= 1U;
    vp.detached_content = wrong;
    LB_CHECK(noxtls_cms_verify(s_buf, len, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    vp.detached_content = NULL;
    LB_CHECK_EQ(noxtls_cms_verify(s_buf, len, &vp, &res), NOXTLS_RETURN_INVALID_PARAM);

    /* The signer must own the certificate. */
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK(noxtls_cms_sign(&sp, &signer, s_buf, BUF_LEN, &len) != NOXTLS_RETURN_SUCCESS);
    (void)noxtls_x509_certificate_free(&cert);
    return 0;
}

/** tag || DER length || @p a || @p b into @p out; returns the number of octets. */
static uint32_t der_wrap(uint8_t *out, uint8_t tag, const uint8_t *a, uint32_t a_len,
                         const uint8_t *b, uint32_t b_len)
{
    uint32_t n = a_len + b_len;
    uint32_t h = 1U;

    out[0] = tag;
    if(n < 128U) {
        out[h++] = (uint8_t)n;
    } else if(n < 256U) {
        out[h++] = 0x81U;
        out[h++] = (uint8_t)n;
    } else {
        out[h++] = 0x82U;
        out[h++] = (uint8_t)(n >> 8U);
        out[h++] = (uint8_t)n;
    }
    if(a_len != 0U) {
        memcpy(&out[h], a, a_len);
    }
    if(b_len != 0U) {
        memcpy(&out[h + a_len], b, b_len);
    }
    return h + n;
}

/** Append the next @p count TLVs at *p to @p out and return the new length (0 on a bad input). */
static uint32_t der_take(const uint8_t **p, const uint8_t *end, uint32_t count, uint8_t *out, uint32_t len)
{
    uint32_t i;

    for(i = 0U; i < count; i++) {
        const uint8_t *tlv = NULL;
        uint32_t tlv_len = 0U;
        if(noxtls_der_next(p, end, NULL, NULL, NULL, &tlv, &tlv_len) == 0) {
            return 0U;
        }
        memcpy(&out[len], tlv, tlv_len);
        len += tlv_len;
    }
    return len;
}

/**
 * Turn a SignedData with signed attributes into one without them whose content is the DER SET OF
 * Attribute that the signature covers.
 */
static int cms_reframe(const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t *out_len)
{
    static uint8_t head[4096];      /* version, digestAlgorithms */
    static uint8_t encap[1024];
    static uint8_t tail[4096];      /* certificates */
    static uint8_t si[2048];
    static uint8_t signed_set[512];
    static uint8_t tmp[8192];
    static uint8_t tmp2[8192];
    const uint8_t *p = in;
    const uint8_t *end = &in[in_len];
    const uint8_t *v = NULL;
    const uint8_t *oid = NULL;
    const uint8_t *certs = NULL;
    const uint8_t *infos = NULL;
    const uint8_t *attrs = NULL;
    uint32_t oid_len = 0U;
    uint32_t n = 0U;
    uint32_t certs_len = 0U;
    uint32_t infos_len = 0U;
    uint32_t attrs_len = 0U;
    uint32_t head_len;
    uint32_t si_len;
    uint32_t encap_len;
    uint32_t tail_len = 0U;
    uint32_t a;
    uint32_t b;

    LB_CHECK(noxtls_der_expect(&p, end, 0x30U, &v, &n) != 0);
    p = v;
    end = &v[n];
    LB_CHECK(noxtls_der_next(&p, end, NULL, NULL, NULL, &oid, &oid_len) != 0); /* signedData OID TLV */
    LB_CHECK(noxtls_der_expect(&p, end, 0xA0U, &v, &n) != 0);
    p = v;
    LB_CHECK(noxtls_der_expect(&p, &v[n], 0x30U, &v, &n) != 0);
    p = v;
    end = &v[n];
    head_len = der_take(&p, end, 2U, head, 0U);
    LB_CHECK(head_len != 0U);
    LB_CHECK(noxtls_der_expect(&p, end, 0x30U, &v, &n) != 0);                  /* encapContentInfo */
    LB_CHECK(noxtls_der_expect(&p, end, 0xA0U, &certs, &certs_len) != 0);
    tail_len = der_wrap(tail, 0xA0U, certs, certs_len, NULL, 0U);
    LB_CHECK(noxtls_der_expect(&p, end, 0x31U, &infos, &infos_len) != 0);
    p = infos;
    LB_CHECK(noxtls_der_expect(&p, &infos[infos_len], 0x30U, &v, &n) != 0);
    p = v;
    end = &v[n];
    si_len = der_take(&p, end, 3U, si, 0U);                                    /* version, sid, digestAlg */
    LB_CHECK(si_len != 0U);
    LB_CHECK(noxtls_der_expect(&p, end, 0xA0U, &attrs, &attrs_len) != 0);
    a = der_wrap(signed_set, 0x31U, attrs, attrs_len, NULL, 0U);
    si_len = der_take(&p, end, 2U, si, si_len);                                /* sigAlg, signature */
    LB_CHECK(si_len != 0U);

    /* encapContentInfo { id-data, [0] { OCTET STRING signed_set } } */
    {
        static const uint8_t data_oid[] = { 0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU,
                                            0x01U, 0x07U, 0x01U };
        b = der_wrap(tmp, 0x04U, signed_set, a, NULL, 0U);
        b = der_wrap(tmp2, 0xA0U, tmp, b, NULL, 0U);
        encap_len = der_wrap(encap, 0x30U, data_oid, sizeof(data_oid), tmp2, b);
    }
    a = der_wrap(tmp, 0x30U, si, si_len, NULL, 0U);
    b = der_wrap(tmp2, 0x31U, tmp, a, NULL, 0U);
    memcpy(&head[head_len], encap, encap_len);
    head_len += encap_len;
    memcpy(&head[head_len], tail, tail_len);
    head_len += tail_len;
    a = der_wrap(tmp, 0x30U, head, head_len, tmp2, b);
    b = der_wrap(tmp2, 0xA0U, tmp, a, NULL, 0U);
    *out_len = der_wrap(out, 0x30U, oid, oid_len, tmp2, b);
    return 0;
}
#endif

/** A signature without signed attributes is refused unless the caller opts out. */
static int t_cms_signed_attrs(void)
{
#if NOXTLS_FEATURE_CMS
    static const uint8_t content[] = "release manifest v1";
    static uint8_t der[4096];
    x509_certificate_t ca;
    x509_certificate_t cert;
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t pol;
    noxtls_x509_extensions_t ext;
    noxtls_x509_signer_t signer;
    noxtls_cms_sign_params_t sp;
    noxtls_cms_verify_params_t vp;
    noxtls_cms_result_t res;
    uint32_t der_len = 0U;
    uint32_t len = 0U;
    uint32_t framed_len = 0U;

    LB_RUN(make_ca(&ca));
    memset(&ext, 0, sizeof(ext));
    ext.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    LB_RUN(make_leaf(&ca, &s_ec2, 0x51U, &ext, der, sizeof(der), &der_len));
    (void)noxtls_x509_certificate_init(&cert);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, der, der_len));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec2.key, s_ec2.key_len, NOXTLS_HASH_SHA_256));
    memset(&sp, 0, sizeof(sp));
    sp.content = content;
    sp.content_len = sizeof(content);
    sp.signer_cert = &cert;
    LB_CHECK_OK(noxtls_cms_sign(&sp, &signer, s_buf, BUF_LEN, &len));
    LB_RUN(cms_reframe(s_buf, len, s_buf2, &framed_len));

    memset(&vp, 0, sizeof(vp));
    vp.signer_cert = &cert;
    LB_CHECK_OK(noxtls_cms_verify(s_buf, len, &vp, &res));
    /* The re-framed message passes content the signer never chose off as signed. */
    LB_CHECK_EQ(noxtls_cms_verify(s_buf2, framed_len, &vp, &res), NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED);
    LB_CHECK(res.content == NULL);

    (void)noxtls_x509_certificate_chain_init(&anchors);
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&anchors, &ca));
    memset(&pol, 0, sizeof(pol));
    pol.trust_anchors = &anchors;
    pol.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    pol.verify_time = T_NOW_TEST;
    memset(&vp, 0, sizeof(vp));
    vp.policy = &pol;
    LB_CHECK_OK(noxtls_cms_verify(s_buf, len, &vp, &res));
    LB_CHECK_EQ(noxtls_cms_verify(s_buf2, framed_len, &vp, &res), NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED);

    /* The documented opt-out accepts it. */
    vp.allow_missing_signed_attrs = 1U;
    LB_CHECK_OK(noxtls_cms_verify(s_buf2, framed_len, &vp, &res));
    LB_CHECK_EQ(res.content[0], 0x31U);
    (void)noxtls_x509_certificate_chain_free(&anchors);
    (void)noxtls_x509_certificate_free(&cert);
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

static int t_cms(void)
{
#if NOXTLS_FEATURE_CMS
    x509_certificate_t ca;
    noxtls_x509_extensions_t ext;
    static uint8_t der[4096];
    uint32_t len = 0U;

    LB_RUN(make_ca(&ca));
    memset(&ext, 0, sizeof(ext));
    ext.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    ext.ext_key_usage_bits = X509_EKU_CODE_SIGNING;
    LB_RUN(make_leaf(&ca, &s_ec2, 0x21U, &ext, der, sizeof(der), &len));
    save("cms_ec_cert.der", der, len);
    LB_RUN(cms_case(&ca, &s_ec2, der, len, NOXTLS_HASH_SHA_256, "cms_ec.der", "cms_ec_det.der"));
    LB_RUN(make_leaf(&ca, &s_rsa, 0x22U, &ext, der, sizeof(der), &len));
    save("cms_rsa_cert.der", der, len);
    LB_RUN(cms_case(&ca, &s_rsa, der, len, NOXTLS_HASH_SHA_384, "cms_rsa.der", "cms_rsa_det.der"));
    LB_RUN(make_leaf(&ca, &s_ed, 0x23U, &ext, der, sizeof(der), &len));
    save("cms_ed_cert.der", der, len);
    LB_RUN(cms_case(&ca, &s_ed, der, len, NOXTLS_HASH_SHA_256, "cms_ed.der", "cms_ed_det.der"));
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

/** Verify "openssl cms -sign" output: attached, detached, without signed attributes, RSA. */
static int t_ext_cms(void)
{
#if NOXTLS_FEATURE_CMS
    static const char *const files[] = { "ossl_cms_ec.der", "ossl_cms_ec_noattr.der", "ossl_cms_rsa.der" };
    static const char *const certs[] = { "ossl_ec_cert.der", "ossl_ec_cert.der", "ossl_rsa_cert.der" };
    static uint8_t cert_der[4096];
    static uint8_t content[256];
    x509_certificate_t cert;
    noxtls_cms_verify_params_t vp;
    noxtls_cms_result_t res;
    uint32_t i;
    uint32_t len;
    uint32_t content_len = load("content.bin", content, sizeof(content));

    if(load("ossl_cms_ec.der", s_buf, BUF_LEN) == 0U) {
        return LB_SKIP;
    }
    for(i = 0U; i < 3U; i++) {
        uint32_t cert_len = load(certs[i], cert_der, sizeof(cert_der));
        (void)noxtls_x509_certificate_init(&cert);
        LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, cert_der, cert_len));
        memset(&vp, 0, sizeof(vp));
        vp.signer_cert = &cert;
        len = load(files[i], s_buf, BUF_LEN);
        LB_CHECK(len != 0U);
        if(i == 1U) {
            /* "openssl cms -sign -noattr" needs the opt-out. */
            LB_CHECK(noxtls_cms_verify(s_buf, len, &vp, &res) != NOXTLS_RETURN_SUCCESS);
            vp.allow_missing_signed_attrs = 1U;
        }
        LB_CHECK_OK(noxtls_cms_verify(s_buf, len, &vp, &res));
        (void)noxtls_x509_certificate_free(&cert);
    }
    /* Detached. */
    len = load("ossl_cms_ec_det.der", s_buf, BUF_LEN);
    LB_CHECK(len != 0U);
    (void)noxtls_x509_certificate_init(&cert);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, cert_der,
                load("ossl_ec_cert.der", cert_der, sizeof(cert_der))));
    memset(&vp, 0, sizeof(vp));
    vp.signer_cert = &cert;
    vp.detached_content = content;
    vp.detached_content_len = content_len;
    LB_CHECK_OK(noxtls_cms_verify(s_buf, len, &vp, &res));
    (void)noxtls_x509_certificate_free(&cert);
    return 0;
#else
    return LB_SKIP;
#endif
}

/** Parse requests written by openssl req. */
static int t_ext_csr(void)
{
#if NOXTLS_FEATURE_X509_CA
    static const char *const files[] = { "ossl_csr_rsa.pem", "ossl_csr_ec.pem", "ossl_csr_ed25519.pem" };
    noxtls_x509_csr_t csr;
    uint32_t i;

    if(load(files[0], s_buf, BUF_LEN) == 0U) {
        return LB_SKIP;
    }
    for(i = 0U; i < 3U; i++) {
        uint8_t type = 0U;
        const uint8_t *v = NULL;
        uint32_t n = 0U;
        uint32_t len = load(files[i], s_buf, BUF_LEN);
        LB_CHECK_OK(noxtls_x509_csr_parse_pem(&csr, s_buf, len, s_buf2, BUF_LEN));
        LB_CHECK_OK(noxtls_x509_csr_verify_signature(&csr));
        LB_CHECK_OK(noxtls_x509_csr_get_san(&csr, 1U, &type, &v, &n));
        LB_CHECK_EQ(type, NOXTLS_X509_SAN_IP);
        LB_CHECK_EQ(n, 4U);
    }
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- COSE ----------------------------------------------------------------- */

static int t_cose_rfc9052(void)
{
#if NOXTLS_FEATURE_COSE
    /* RFC 9052 Appendix C.2.1 (cose-wg sign1 example), key "11". */
    static const uint8_t msg[] = {
        0xD2U,0x84U,0x43U,0xA1U,0x01U,0x26U,0xA1U,0x04U,0x42U,0x31U,0x31U,0x54U,0x54U,0x68U,0x69U,0x73U,
        0x20U,0x69U,0x73U,0x20U,0x74U,0x68U,0x65U,0x20U,0x63U,0x6FU,0x6EU,0x74U,0x65U,0x6EU,0x74U,0x2EU,
        0x58U,0x40U,
        0x8EU,0xB3U,0x3EU,0x4CU,0xA3U,0x1DU,0x1CU,0x46U,0x5AU,0xB0U,0x5AU,0xACU,0x34U,0xCCU,0x6BU,0x23U,
        0xD5U,0x8FU,0xEFU,0x5CU,0x08U,0x31U,0x06U,0xC4U,0xD2U,0x5AU,0x91U,0xAEU,0xF0U,0xB0U,0x11U,0x7EU,
        0x2AU,0xF9U,0xA2U,0x91U,0xAAU,0x32U,0xE1U,0x4AU,0xB8U,0x34U,0xDCU,0x56U,0xEDU,0x2AU,0x22U,0x34U,
        0x44U,0x54U,0x7EU,0x01U,0xF1U,0x1DU,0x3BU,0x09U,0x16U,0xE5U,0xA4U,0xC3U,0x45U,0xCAU,0xCBU,0x36U };
    static const uint8_t point[65] = {
        0x04U,
        0xBAU,0xC5U,0xB1U,0x1CU,0xADU,0x8FU,0x99U,0xF9U,0xC7U,0x2BU,0x05U,0xCFU,0x4BU,0x9EU,0x26U,0xD2U,
        0x44U,0xDCU,0x18U,0x9FU,0x74U,0x52U,0x28U,0x25U,0x5AU,0x21U,0x9AU,0x86U,0xD6U,0xA0U,0x9EU,0xFFU,
        0x20U,0x13U,0x8BU,0xF8U,0x2DU,0xC1U,0xB6U,0xD5U,0x62U,0xBEU,0x0FU,0xA5U,0x4AU,0xB7U,0x80U,0x4AU,
        0x3AU,0x64U,0xB6U,0xD7U,0x2CU,0xCFU,0xEDU,0x6BU,0x6FU,0xB6U,0xEDU,0x28U,0xBBU,0xFCU,0x11U,0x7EU };
    static uint8_t copy[sizeof(msg)];
    uint8_t spki[128];
    uint32_t spki_len = 0U;
    x509_certificate_t key;
    noxtls_cose_verify_params_t vp;
    noxtls_cose_result_t res;
    const uint8_t *kid = NULL;
    uint32_t kid_len = 0U;
    uint32_t i;

    LB_CHECK_OK(noxtls_x509_write_spki(oid_ec_pk, sizeof(oid_ec_pk), p256_params, sizeof(p256_params),
                                       point, sizeof(point), spki, sizeof(spki), &spki_len));
    LB_CHECK_OK(noxtls_x509_public_key_view(spki, spki_len, &key));
    memset(&vp, 0, sizeof(vp));
    vp.key = &key;
    LB_CHECK_OK(noxtls_cose_sign1_verify(msg, sizeof(msg), &vp, &res));
    LB_CHECK_EQ(res.alg, NOXTLS_COSE_ALG_ES256);
    LB_CHECK_EQ(res.payload_len, 20U);
    LB_CHECK(memcmp(res.payload, "This is the content.", 20U) == 0);
    LB_CHECK_OK(noxtls_cose_sign1_get_kid(msg, sizeof(msg), &kid, &kid_len));
    LB_CHECK_EQ(kid_len, 2U);
    vp.require_alg = NOXTLS_COSE_ALG_ES384;
    LB_CHECK_EQ(noxtls_cose_sign1_verify(msg, sizeof(msg), &vp, &res), NOXTLS_RETURN_INVALID_ALGORITHM);
    vp.require_alg = 0;
    vp.external_aad = (const uint8_t *)"x";
    vp.external_aad_len = 1U;
    LB_CHECK(noxtls_cose_sign1_verify(msg, sizeof(msg), &vp, &res) != NOXTLS_RETURN_SUCCESS);
    vp.external_aad_len = 0U;
    for(i = 0U; i < sizeof(msg); i++) {
        LB_CHECK(noxtls_cose_sign1_verify(msg, i, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    }
    for(i = 1U; i < sizeof(msg); i++) {
        memcpy(copy, msg, sizeof(msg));
        copy[i] ^= 0x01U;
        /* The unprotected kid (label at offset 7, value at 9 and 10) is not signed. */
        if((i != 7U) && (i != 9U) && (i != 10U)) {
            LB_CHECK(noxtls_cose_sign1_verify(copy, sizeof(msg), &vp, &res) != NOXTLS_RETURN_SUCCESS);
        }
    }
    return 0;
#else
    return LB_SKIP;
#endif
}

static int t_cose_roundtrip(void)
{
#if NOXTLS_FEATURE_COSE
    static const uint8_t payload[] = "SUIT manifest";
    static const uint8_t crit_msg[] = { 0xD2U, 0x84U, 0x45U, 0xA2U, 0x01U, 0x27U, 0x02U, 0x80U, 0xA0U,
                                        0x41U, 0x00U, 0x41U, 0x00U };
    noxtls_x509_signer_t signer;
    noxtls_cose_sign1_params_t sp;
    noxtls_cose_verify_params_t vp;
    noxtls_cose_result_t res;
    x509_certificate_t key;
    uint32_t len = 0U;

    LB_RUN(keys_init());
    memset(&sp, 0, sizeof(sp));
    sp.payload = payload;
    sp.payload_len = sizeof(payload);
    sp.kid = (const uint8_t *)"k1";
    sp.kid_len = 2U;
    memset(&vp, 0, sizeof(vp));
    vp.key = &key;

    sp.alg = NOXTLS_COSE_ALG_ES256;
    LB_CHECK_OK(noxtls_x509_public_key_view(s_ec.spki, s_ec.spki_len, &key));
    LB_CHECK_OK(noxtls_x509_signer_init_provider(&signer, NOXTLS_X509_SIG_ECDSA_SHA256, &s_mock_prov, &s_ec));
    LB_CHECK_OK(noxtls_cose_sign1_sign(&sp, &signer, s_buf, BUF_LEN, &len));
    LB_CHECK_OK(noxtls_cose_sign1_verify(s_buf, len, &vp, &res));
    LB_CHECK_EQ(res.payload_len, sizeof(payload));
    LB_CHECK_EQ(res.kid_len, 2U);
    LB_CHECK(noxtls_cose_sign1_sign(&sp, &signer, s_buf2, 40U, &len) != NOXTLS_RETURN_SUCCESS);
    sp.alg = NOXTLS_COSE_ALG_ES384;
    LB_CHECK_EQ(noxtls_cose_sign1_sign(&sp, &signer, s_buf, BUF_LEN, &len), NOXTLS_RETURN_INVALID_ALGORITHM);

    sp.alg = NOXTLS_COSE_ALG_EDDSA;
    sp.detached = 1U;
    sp.untagged = 1U;
    LB_CHECK_OK(noxtls_x509_public_key_view(s_ed.spki, s_ed.spki_len, &key));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ed.key, s_ed.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_cose_sign1_sign(&sp, &signer, s_buf, BUF_LEN, &len));
    LB_CHECK_EQ(noxtls_cose_sign1_verify(s_buf, len, &vp, &res), NOXTLS_RETURN_INVALID_PARAM);
    vp.detached_payload = payload;
    vp.detached_payload_len = sizeof(payload);
    LB_CHECK_OK(noxtls_cose_sign1_verify(s_buf, len, &vp, &res));
    /* An EC key cannot verify EdDSA. */
    LB_CHECK_OK(noxtls_x509_public_key_view(s_ec.spki, s_ec.spki_len, &key));
    LB_CHECK_EQ(noxtls_cose_sign1_verify(s_buf, len, &vp, &res), NOXTLS_RETURN_INVALID_ALGORITHM);
    vp.detached_payload = NULL;
    vp.detached_payload_len = 0U;
    /* crit is refused. */
    LB_CHECK_OK(noxtls_x509_public_key_view(s_ed.spki, s_ed.spki_len, &key));
    LB_CHECK_EQ(noxtls_cose_sign1_verify(crit_msg, sizeof(crit_msg), &vp, &res), NOXTLS_RETURN_BAD_DATA);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- RSASSA-PSS signing --------------------------------------------------- */

#if NOXTLS_FEATURE_X509_RSASSA_PSS
/* openssl genpkey -algorithm RSA-PSS, 2048 bits, restricted to SHA-256 / MGF1-SHA-256 / salt 32. */
static const uint8_t k_pss_key[] = {
    0x30, 0x82, 0x04, 0xEE, 0x02, 0x01, 0x00, 0x30, 0x3D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
    0x0D, 0x01, 0x01, 0x0A, 0x30, 0x30, 0xA0, 0x0D, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0xA1, 0x1A, 0x30, 0x18, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
    0x0D, 0x01, 0x01, 0x08, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
    0x01, 0xA2, 0x03, 0x02, 0x01, 0x20, 0x04, 0x82, 0x04, 0xA8, 0x30, 0x82, 0x04, 0xA4, 0x02, 0x01,
    0x00, 0x02, 0x82, 0x01, 0x01, 0x00, 0xB2, 0x8E, 0x14, 0xA9, 0x8B, 0x40, 0x88, 0xC5, 0xAA, 0x2C,
    0x3B, 0x03, 0x2F, 0x8D, 0x62, 0xF4, 0xF3, 0xD4, 0xD7, 0x79, 0xA2, 0x14, 0x22, 0x8D, 0x9F, 0x0B,
    0x95, 0x12, 0x97, 0x7B, 0x3C, 0x69, 0x15, 0x73, 0x6B, 0xC1, 0xBC, 0x00, 0x56, 0xE9, 0xCA, 0x79,
    0xC9, 0x37, 0x59, 0x22, 0xF4, 0x76, 0x3C, 0xD6, 0x70, 0x86, 0x31, 0x03, 0xFD, 0xB8, 0x08, 0xD8,
    0xB0, 0x23, 0x2E, 0x9F, 0x91, 0xC1, 0x4B, 0x06, 0x7C, 0x17, 0x03, 0x29, 0x16, 0x2C, 0x55, 0x15,
    0xF1, 0x89, 0xC2, 0x89, 0x14, 0x62, 0x5C, 0x76, 0x9A, 0x47, 0x2B, 0x7B, 0x82, 0xCB, 0xBC, 0x39,
    0xA4, 0x55, 0xC5, 0x9A, 0x81, 0xBF, 0xEE, 0x7C, 0xDC, 0xD9, 0x43, 0x00, 0x0D, 0x78, 0xBB, 0x83,
    0x1C, 0xB8, 0x24, 0x76, 0x31, 0xC5, 0xF8, 0xB2, 0xD4, 0xD6, 0xED, 0x4D, 0xF3, 0x96, 0x85, 0xA0,
    0xF6, 0x08, 0x2C, 0x40, 0xF7, 0xE3, 0xC0, 0x83, 0xD0, 0x6D, 0x5B, 0xBE, 0xAD, 0x27, 0xA7, 0x05,
    0xA0, 0xDC, 0xEA, 0x10, 0x9F, 0xA5, 0xAB, 0x64, 0x54, 0xB5, 0x23, 0xBD, 0xAE, 0xDC, 0xFA, 0x02,
    0xD2, 0xFA, 0xB5, 0xE8, 0xD5, 0x79, 0xAF, 0xB0, 0x00, 0xCC, 0x9E, 0xE9, 0x3F, 0x3A, 0x61, 0x64,
    0x8E, 0x79, 0x29, 0x2B, 0x6B, 0xAC, 0x9F, 0x51, 0xF5, 0xAB, 0x0A, 0x09, 0xE5, 0xED, 0x00, 0x08,
    0x27, 0x26, 0x9C, 0x97, 0x4A, 0x69, 0xF8, 0xD6, 0x80, 0xC0, 0x3D, 0xC1, 0x04, 0x67, 0x79, 0x9C,
    0x5A, 0x22, 0x3E, 0x78, 0xE4, 0x74, 0x79, 0xED, 0x50, 0x60, 0x7D, 0x79, 0x56, 0x19, 0x7D, 0x30,
    0x48, 0xFF, 0x33, 0x4E, 0x9C, 0x2A, 0x13, 0xC7, 0xF7, 0x02, 0x51, 0xE8, 0x39, 0x80, 0xE0, 0xE1,
    0x25, 0xEB, 0x1B, 0x73, 0xBF, 0x3E, 0xA4, 0x2A, 0xF9, 0xF8, 0xA3, 0xF2, 0x75, 0x5A, 0xE6, 0x6C,
    0x3F, 0x48, 0x52, 0x68, 0x36, 0xB3, 0x02, 0x03, 0x01, 0x00, 0x01, 0x02, 0x82, 0x01, 0x00, 0x1D,
    0x62, 0xE8, 0xDF, 0xA6, 0x7D, 0x6E, 0x85, 0x29, 0xA6, 0xB1, 0xE7, 0xAA, 0x51, 0xD8, 0xB1, 0x7B,
    0xD7, 0xD1, 0xC6, 0xC0, 0xF8, 0x13, 0x5F, 0xBF, 0x87, 0x46, 0x77, 0x92, 0xDA, 0xC3, 0x6C, 0x80,
    0x0D, 0x48, 0xF4, 0xCF, 0x9E, 0x36, 0xAF, 0xAF, 0x95, 0x2F, 0x9A, 0x9E, 0x5E, 0xF4, 0x60, 0xE9,
    0x4E, 0x59, 0xA2, 0x9C, 0x3A, 0x8D, 0xED, 0x55, 0xF7, 0x63, 0xB5, 0xC6, 0x9C, 0x98, 0x7E, 0x79,
    0x7C, 0x8D, 0xBB, 0xB3, 0xD7, 0x75, 0x40, 0xC2, 0x98, 0x23, 0xF2, 0x8A, 0x43, 0xC9, 0x49, 0x0E,
    0xF2, 0xAE, 0x1D, 0x7C, 0x78, 0x8D, 0x64, 0x3E, 0x8C, 0x36, 0x11, 0xAF, 0xBD, 0xE8, 0x10, 0xD0,
    0x8D, 0x58, 0x43, 0xA1, 0x95, 0x46, 0xA2, 0x52, 0x2A, 0x17, 0xF5, 0xEE, 0x7A, 0x4D, 0x62, 0xC9,
    0xB5, 0x94, 0xF5, 0xF2, 0x84, 0x5B, 0xCC, 0xB0, 0x1D, 0x77, 0xA0, 0x8C, 0xB7, 0xFC, 0x94, 0x06,
    0xE1, 0x13, 0x78, 0x88, 0x6C, 0x11, 0x7B, 0x6F, 0x2A, 0xE3, 0xD3, 0xE5, 0x6D, 0x72, 0xEA, 0x92,
    0xD9, 0xE9, 0x1A, 0x30, 0x37, 0x96, 0xF2, 0xE2, 0x4F, 0x40, 0x45, 0x92, 0xB7, 0x35, 0x6E, 0x4C,
    0x7F, 0x41, 0x60, 0xD1, 0xF4, 0x43, 0xEB, 0x5C, 0x53, 0x12, 0xF6, 0x38, 0x70, 0xAB, 0xE3, 0xF7,
    0x58, 0x31, 0x1B, 0x3B, 0x73, 0xD5, 0x18, 0x27, 0x82, 0x38, 0x01, 0xB5, 0xD4, 0x67, 0xA2, 0xC2,
    0xFF, 0x07, 0xD3, 0xEA, 0xD0, 0x41, 0xFF, 0x10, 0xE5, 0x3D, 0x65, 0x9A, 0xDC, 0x94, 0x66, 0xAF,
    0xD9, 0x04, 0x37, 0x6B, 0x8A, 0x6B, 0xD0, 0x35, 0x02, 0x36, 0x27, 0xBD, 0x85, 0x63, 0x0B, 0x3D,
    0xDF, 0xC2, 0xF7, 0x83, 0x71, 0x5D, 0xF1, 0x49, 0x4D, 0xDD, 0xCF, 0x12, 0xA3, 0xD8, 0xCF, 0x6A,
    0x25, 0xF7, 0x64, 0x43, 0xFE, 0xCE, 0x1B, 0xCA, 0x6C, 0x7D, 0xFE, 0x77, 0x13, 0xDA, 0xB1, 0x02,
    0x81, 0x81, 0x00, 0xD6, 0xBB, 0xD9, 0xBB, 0x43, 0xE9, 0x1C, 0x83, 0x52, 0x7B, 0xD2, 0xC0, 0x28,
    0x40, 0x61, 0x6E, 0x51, 0xAC, 0x88, 0x05, 0xFD, 0x48, 0xD2, 0x20, 0xA0, 0x71, 0xB1, 0xB1, 0xF7,
    0xC4, 0x67, 0x43, 0x50, 0xDC, 0x46, 0xB4, 0x1A, 0x65, 0xFB, 0xB9, 0x75, 0x9E, 0xDA, 0x61, 0xB5,
    0xEA, 0x4B, 0x6D, 0xEF, 0xBB, 0xA5, 0xA7, 0x99, 0x14, 0x00, 0x7C, 0x25, 0x7D, 0xEF, 0x4A, 0xBA,
    0xC0, 0x69, 0x8F, 0x8A, 0x19, 0xAD, 0x35, 0x54, 0xFD, 0xB3, 0x57, 0x2E, 0x61, 0xB6, 0x7D, 0xE8,
    0x4D, 0x2F, 0x80, 0xAB, 0xA1, 0x96, 0xB5, 0xEC, 0x88, 0x59, 0x4A, 0xEA, 0x90, 0xC2, 0xEC, 0x3F,
    0x01, 0x27, 0x9D, 0x63, 0x4D, 0x70, 0xB7, 0xDB, 0x3B, 0x2E, 0x01, 0x7B, 0x36, 0x86, 0x8F, 0xDA,
    0x59, 0xEB, 0x61, 0x3F, 0xFE, 0xF0, 0xF1, 0xBB, 0x21, 0xB5, 0x03, 0x48, 0x23, 0x7B, 0x8B, 0x43,
    0x61, 0x92, 0x97, 0x02, 0x81, 0x81, 0x00, 0xD4, 0xDE, 0x5C, 0x56, 0x01, 0x82, 0x72, 0xFC, 0x52,
    0x7D, 0x4C, 0x13, 0x84, 0xB0, 0x62, 0x1A, 0x29, 0x9E, 0xD4, 0xFD, 0x28, 0x68, 0x71, 0xF7, 0x83,
    0x86, 0xB8, 0x74, 0x02, 0xCF, 0xB1, 0xEA, 0x2F, 0x39, 0xEE, 0x37, 0x02, 0x2F, 0x4B, 0x4C, 0x21,
    0x36, 0x44, 0xEF, 0xA3, 0x51, 0xBB, 0x74, 0x02, 0xFC, 0x80, 0xA2, 0xA3, 0x89, 0x82, 0xFD, 0x95,
    0xB3, 0x7A, 0xEF, 0x28, 0x90, 0xBB, 0x5F, 0x60, 0xC9, 0x62, 0xD4, 0x2F, 0xA1, 0x43, 0x1F, 0xB3,
    0x39, 0xEB, 0x95, 0xB5, 0xC4, 0xCF, 0xCA, 0x2B, 0x6F, 0xD8, 0xFC, 0x44, 0x17, 0xC8, 0xF4, 0xB7,
    0xE0, 0x56, 0xB3, 0x80, 0x7F, 0xC2, 0x49, 0xED, 0x1E, 0xBF, 0x45, 0x53, 0xC3, 0xF0, 0x85, 0x10,
    0x56, 0x62, 0xDB, 0xD6, 0x46, 0x21, 0x11, 0x1C, 0x14, 0xD5, 0x78, 0x5F, 0xEF, 0xE3, 0x74, 0x83,
    0xA5, 0xBF, 0x10, 0x57, 0x5C, 0x6C, 0x45, 0x02, 0x81, 0x80, 0x0F, 0x51, 0x59, 0x27, 0xCD, 0xA1,
    0x5C, 0x62, 0x55, 0xC8, 0xF5, 0x70, 0xB5, 0xAE, 0x5A, 0x04, 0xE7, 0x98, 0x9A, 0x1F, 0x6B, 0x40,
    0xFD, 0x94, 0x4C, 0x3D, 0xB0, 0x02, 0x54, 0xFD, 0x52, 0xAC, 0x6F, 0xA1, 0x36, 0xFD, 0xF4, 0x00,
    0x20, 0x63, 0xCB, 0x6B, 0x28, 0x82, 0xDD, 0xDA, 0x37, 0xC5, 0x40, 0xDB, 0xAE, 0xE6, 0x74, 0xBA,
    0x03, 0x8A, 0xD7, 0x95, 0xD3, 0x33, 0x0E, 0x7D, 0x59, 0x4A, 0x5E, 0xFC, 0x93, 0xE9, 0x81, 0x05,
    0x93, 0xFC, 0x7D, 0x17, 0x85, 0x50, 0x17, 0xF9, 0x21, 0x91, 0x59, 0x2C, 0xEE, 0xB6, 0x4D, 0x88,
    0x30, 0x6E, 0x72, 0xAB, 0x1E, 0xEC, 0x81, 0x56, 0x10, 0xC0, 0x5E, 0x6C, 0x10, 0xC5, 0x5C, 0xC3,
    0x2C, 0xF5, 0xF8, 0x17, 0x1C, 0xA4, 0x38, 0x5C, 0x3F, 0xB9, 0x31, 0x3A, 0x7B, 0x6F, 0x92, 0xFC,
    0xC5, 0x8F, 0xD5, 0x5E, 0x8A, 0x9A, 0x95, 0x94, 0xE9, 0x43, 0x02, 0x81, 0x81, 0x00, 0xAC, 0x04,
    0x84, 0xD9, 0x7B, 0x9E, 0xCF, 0x0C, 0xD8, 0x1C, 0x28, 0xBE, 0x1D, 0x1B, 0xEC, 0x2A, 0xF8, 0x37,
    0x42, 0x26, 0xD1, 0xE0, 0x95, 0x38, 0x4F, 0x31, 0x2F, 0x1D, 0x90, 0xA8, 0x06, 0x3E, 0x18, 0xAB,
    0xD7, 0xB4, 0xDC, 0x2F, 0x1B, 0xCA, 0x09, 0x8C, 0xB1, 0x68, 0x75, 0xB2, 0x36, 0xA9, 0x29, 0x40,
    0xA3, 0x32, 0xCA, 0xB4, 0xF5, 0x05, 0xB7, 0x53, 0xB2, 0xA4, 0x51, 0x43, 0xA4, 0x27, 0x0F, 0x2F,
    0xAE, 0x8D, 0x89, 0x6F, 0xE7, 0xAE, 0x56, 0x47, 0x17, 0xF9, 0x83, 0x49, 0xE8, 0x20, 0x97, 0xB9,
    0x6A, 0xBF, 0x70, 0xC7, 0x47, 0xBD, 0x7A, 0x59, 0xEF, 0xB6, 0x5E, 0xC0, 0xDF, 0x60, 0x9E, 0x1D,
    0x9A, 0xB3, 0x8B, 0x5D, 0x6B, 0xA0, 0x1B, 0xF3, 0xB3, 0x2F, 0xB3, 0x98, 0x38, 0x60, 0x7B, 0x30,
    0xDA, 0xD0, 0xCB, 0xB6, 0x2F, 0x38, 0x98, 0xA9, 0xF8, 0x1C, 0x5C, 0x7C, 0x73, 0x81, 0x02, 0x81,
    0x81, 0x00, 0x9A, 0xD1, 0x49, 0x5E, 0xC5, 0x72, 0xF7, 0x35, 0xBC, 0x5A, 0xFC, 0xF3, 0x21, 0x1E,
    0x80, 0xBC, 0x86, 0x61, 0x17, 0x98, 0xBD, 0x8B, 0x0C, 0x2A, 0x0E, 0x1F, 0x6A, 0xC5, 0x97, 0x3A,
    0x49, 0x2E, 0x77, 0xFC, 0x72, 0x39, 0x3F, 0xC8, 0xBF, 0x56, 0xDA, 0x52, 0x02, 0xDC, 0x5E, 0xA4,
    0x07, 0xF5, 0xDF, 0x55, 0xB0, 0x27, 0x34, 0x3B, 0x3A, 0x5D, 0x77, 0x49, 0xBC, 0x97, 0x7C, 0xA3,
    0x03, 0x36, 0xDF, 0x73, 0x72, 0xA9, 0xBA, 0xB3, 0x46, 0x7D, 0xB9, 0x18, 0x2C, 0xEE, 0x26, 0x35,
    0x09, 0x14, 0x9F, 0x85, 0xFB, 0xE5, 0x80, 0x69, 0x81, 0x82, 0xBC, 0xE7, 0xA4, 0xB8, 0x32, 0xB6,
    0xF4, 0x3A, 0x3A, 0x60, 0xEE, 0x0F, 0x5D, 0xD8, 0x1E, 0x8E, 0x5F, 0x5D, 0xD8, 0x76, 0xFB, 0x28,
    0xF9, 0xF7, 0xA4, 0xA3, 0xF4, 0x81, 0x6E, 0x90, 0x4D, 0xFC, 0x64, 0xD8, 0xF4, 0x1C, 0x9E, 0x27,
    0x8C, 0xD4,
};
#endif

#if NOXTLS_FEATURE_X509_RSASSA_PSS && NOXTLS_FEATURE_X509_CA
static uint32_t s_pss_ca_len;
static uint8_t s_pss_ca[2048];

/** Self-signed CA on the loopback RSA key, signed with RSASSA-PSS. */
static int make_pss_ca(x509_certificate_t *ca, noxtls_x509_sig_alg_t alg)
{
    static const uint8_t serial[] = { 0x05U };
    noxtls_x509_signer_t signer;
    noxtls_x509_extensions_t ext;
    noxtls_x509_cert_params_t p;
    uint8_t dn[256];
    uint32_t dn_len = 0U;

    LB_RUN(keys_init());
    LB_RUN(name_of("/CN=PSS CA", dn, sizeof(dn), &dn_len));
    memset(&ext, 0, sizeof(ext));
    ext.basic_constraints = NOXTLS_X509_BC_CA;
    ext.key_usage_bits = X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN | X509_KEY_USAGE_DIGITAL_SIGNATURE;
    ext.add_subject_key_id = 1U;
    memset(&p, 0, sizeof(p));
    p.serial = serial;
    p.serial_len = sizeof(serial);
    p.issuer_der = dn;
    p.issuer_len = dn_len;
    p.subject_der = dn;
    p.subject_len = dn_len;
    p.not_before = LB_PKI_NOT_BEFORE;
    p.not_after = T_2060;
    p.spki = s_rsa.spki;
    p.spki_len = s_rsa.spki_len;
    p.extensions = &ext;
    LB_CHECK_OK(noxtls_x509_signer_init_key_alg(&signer, s_rsa.key, s_rsa.key_len, alg));
    LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, s_pss_ca, sizeof(s_pss_ca), &s_pss_ca_len));
    (void)noxtls_x509_certificate_init(ca);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(ca, s_pss_ca, s_pss_ca_len));
    LB_CHECK_OK(noxtls_x509_certificate_verify_signature(ca, ca));
    return 0;
}
#endif

static int t_pss(void)
{
#if NOXTLS_FEATURE_X509_RSASSA_PSS && NOXTLS_FEATURE_X509_CA
    static const noxtls_x509_sig_alg_t k_algs[] = { NOXTLS_X509_SIG_RSA_PSS_SHA256, NOXTLS_X509_SIG_RSA_PSS_SHA384,
                                                    NOXTLS_X509_SIG_RSA_PSS_SHA512 };
    static const uint8_t oid_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };
    static const uint8_t serial[] = { 0x22U };
    static const uint8_t revoked_serial[] = { 0x22U };
    x509_certificate_t ca;
    x509_certificate_t leaf;
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t vpol;
    noxtls_x509_signer_t signer;
    noxtls_x509_csr_params_t cp;
    noxtls_x509_csr_t csr;
    noxtls_x509_issue_params_t ip;
    noxtls_x509_crl_params_t crlp;
    noxtls_x509_revoked_t rev;
    noxtls_x509_crl_t crl;
    ocsp_spec_t spec;
    noxtls_ocsp_verify_params_t vp;
    noxtls_ocsp_result_t res;
    test_key_t rsa_signing;
    static uint8_t resp[4096];
    uint8_t dn[128];
    uint32_t dn_len = 0U;
    uint32_t csr_len = 0U;
    uint32_t len = 0U;
    uint32_t resp_len = 0U;
    uint32_t i;

    for(i = 0U; i < 3U; i++) {
        LB_RUN(make_pss_ca(&ca, k_algs[i]));
        (void)noxtls_x509_certificate_free(&ca);
    }
    LB_RUN(make_pss_ca(&ca, NOXTLS_X509_SIG_RSA_PSS_SHA256));
    save("pss_ca.der", s_pss_ca, s_pss_ca_len);
    LB_CHECK_OK(noxtls_x509_signer_init_key_alg(&signer, s_rsa.key, s_rsa.key_len,
                                                NOXTLS_X509_SIG_RSA_PSS_SHA256));

    /* CSR signed with PSS, then issued by the PSS CA. */
    LB_RUN(name_of("/CN=pss.test", dn, sizeof(dn), &dn_len));
    memset(&cp, 0, sizeof(cp));
    cp.subject_der = dn;
    cp.subject_len = dn_len;
    cp.spki = s_rsa.spki;
    cp.spki_len = s_rsa.spki_len;
    LB_CHECK_OK(noxtls_x509_write_csr(&cp, &signer, s_buf, BUF_LEN, &csr_len));
    save("pss_csr.der", s_buf, csr_len);
    LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, s_buf, csr_len));
    LB_CHECK_OK(noxtls_x509_csr_verify_signature(&csr));
    memset(&ip, 0, sizeof(ip));
    ip.issuer = &ca;
    ip.csr = &csr;
    ip.serial = serial;
    ip.serial_len = sizeof(serial);
    ip.not_before = LB_PKI_NOT_BEFORE;
    ip.not_after = T_2030;
    {
        static const noxtls_x509_general_name_t ca_san = { NOXTLS_X509_SAN_DNS, (const uint8_t *)"pss.test", 8U };
        static noxtls_x509_extensions_t names_only;
        static noxtls_x509_issue_policy_t named;

        names_only.san = &ca_san;
        names_only.san_count = 1U;
        named.extensions = &names_only;
        ip.policy = &named;
    }
    LB_CHECK_OK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len));
    save("pss_leaf.der", s_buf2, len);
    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, s_buf2, len));
    LB_CHECK_EQ(noxtls_der_equal(leaf.signature_algorithm_oid, leaf.signature_algorithm_oid_len,
                                 oid_pss, sizeof(oid_pss)), 1);

    /* CRL signed with PSS. */
    rev.serial = revoked_serial;
    rev.serial_len = 1U;
    rev.revocation_time = LB_PKI_NOT_BEFORE + 100;
    rev.reason = NOXTLS_X509_CRL_REASON_NONE;
    memset(&crlp, 0, sizeof(crlp));
    crlp.issuer = &ca;
    crlp.this_update = LB_PKI_NOT_BEFORE;
    crlp.next_update = T_2030;
    crlp.revoked = &rev;
    crlp.revoked_count = 1U;
    LB_CHECK_OK(noxtls_x509_write_crl(&crlp, &signer, s_buf3, BUF_LEN, &len));
    save("pss_crl.der", s_buf3, len);
    (void)noxtls_x509_crl_init(&crl);
    LB_CHECK_OK(noxtls_x509_crl_parse_der_nocopy(&crl, s_buf3, len));
    (void)noxtls_x509_certificate_chain_init(&anchors);
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&anchors, &ca));
    memset(&vpol, 0, sizeof(vpol));
    vpol.trust_anchors = &anchors;
    vpol.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    vpol.verify_time = T_NOW_TEST;
    vpol.crl = &crl;
    vpol.require_crl_coverage = 1U;
    LB_CHECK_EQ(noxtls_x509_verify_cert_with_policy(&leaf, NULL, &vpol, NULL), NOXTLS_RETURN_CERT_REVOKED);
    noxtls_x509_crl_free(&crl);
    (void)noxtls_x509_certificate_chain_free(&anchors);

    /* OCSP response signed with RSASSA-PSS. */
    memset(&vp, 0, sizeof(vp));
    vp.use_verify_time = 1U;
    vp.verify_time = T_NOW_TEST;
    memset(&spec, 0, sizeof(spec));
    spec.status_tag = 0x80U;
    spec.this_update = "20270101000000Z";
    spec.next_update = "20290101000000Z";
    memset(&rsa_signing, 0, sizeof(rsa_signing));
    rsa_signing.key = s_rsa.key;
    rsa_signing.key_len = s_rsa.key_len;
    spec.signing_key = &rsa_signing;
    spec.alg = NOXTLS_X509_SIG_RSA_PSS_SHA256;
    LB_RUN(ocsp_response(&leaf, &ca, &spec, resp, &resp_len));
    LB_CHECK_OK(noxtls_ocsp_verify_response(resp, resp_len, &leaf, &ca, &vp, &res));
    LB_CHECK_EQ(res.status, NOXTLS_OCSP_STATUS_GOOD);
    resp[resp_len - 1U] ^= 1U;
    LB_CHECK(noxtls_ocsp_verify_response(resp, resp_len, &leaf, &ca, &vp, &res) != NOXTLS_RETURN_SUCCESS);
    (void)noxtls_x509_certificate_free(&leaf);
    (void)noxtls_x509_certificate_free(&ca);

    /* A restricted id-RSASSA-PSS key: PSS with SHA-256 only, never PKCS#1 v1.5. */
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, k_pss_key, sizeof(k_pss_key), NOXTLS_HASH_SHA_256));
    LB_CHECK_EQ(signer.alg, NOXTLS_X509_SIG_RSA_PSS_SHA256);
    LB_CHECK_OK(noxtls_x509_signer_sign(&signer, serial, 1U, s_buf, BUF_LEN, &len));
    LB_CHECK(noxtls_x509_signer_init_key(&signer, k_pss_key, sizeof(k_pss_key), NOXTLS_HASH_SHA_384) !=
             NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_signer_init_key_alg(&signer, k_pss_key, sizeof(k_pss_key),
                                             NOXTLS_X509_SIG_RSA_PKCS1_SHA256) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_OK(noxtls_x509_signer_init_key_alg(&signer, k_pss_key, sizeof(k_pss_key),
                                                NOXTLS_X509_SIG_RSA_PSS_SHA384));
    LB_CHECK_EQ(noxtls_x509_signer_sign(&signer, serial, 1U, s_buf, BUF_LEN, &len),
                NOXTLS_RETURN_INVALID_ALGORITHM);
    LB_CHECK(noxtls_x509_private_key_sign_data(k_pss_key, sizeof(k_pss_key), serial, 1U, NOXTLS_HASH_SHA_256,
                                               s_buf, BUF_LEN, &len) != NOXTLS_RETURN_SUCCESS);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- Issuance limits ------------------------------------------------------ */

static int t_issue_limits(void)
{
#if NOXTLS_FEATURE_X509_CA
    static const uint8_t serial[] = { 0x33U };
    /* nameConstraints: permitted dNSName "corp.test". */
    static const uint8_t oid_nc[] = { 0x55U, 0x1DU, 0x1EU };
    static const uint8_t nc_val[] = { 0x30U, 0x0FU, 0xA0U, 0x0DU, 0x30U, 0x0BU, 0x82U, 0x09U,
                                      'c', 'o', 'r', 'p', '.', 't', 'e', 's', 't' };
    x509_certificate_t ca;
    x509_certificate_t issued;
    noxtls_x509_extensions_t ca_ext;
    noxtls_x509_extensions_t want;
    noxtls_x509_custom_ext_t custom;
    noxtls_x509_general_name_t san;
    noxtls_x509_cert_params_t p;
    noxtls_x509_signer_t signer;
    noxtls_x509_issue_policy_t pol;
    noxtls_x509_issue_params_t ip;
    noxtls_x509_csr_t csr;
    static uint8_t ca_der[2048];
    static uint8_t csr_der[2048];
    uint8_t dn[128];
    uint32_t dn_len = 0U;
    uint32_t ca_len = 0U;
    uint32_t csr_len = 0U;
    uint32_t len = 0U;

    LB_RUN(keys_init());
    LB_RUN(name_of("/CN=Limited CA", dn, sizeof(dn), &dn_len));
    memset(&custom, 0, sizeof(custom));
    custom.oid = oid_nc;
    custom.oid_len = sizeof(oid_nc);
    custom.critical = 1U;
    custom.value = nc_val;
    custom.value_len = sizeof(nc_val);
    memset(&ca_ext, 0, sizeof(ca_ext));
    ca_ext.basic_constraints = NOXTLS_X509_BC_CA;
    ca_ext.has_path_len = 1U;
    ca_ext.path_len = 2U;
    ca_ext.key_usage_bits = X509_KEY_USAGE_KEY_CERT_SIGN;
    ca_ext.add_subject_key_id = 1U;
    ca_ext.custom_exts = &custom;
    ca_ext.custom_ext_count = 1U;
    memset(&p, 0, sizeof(p));
    p.serial = serial;
    p.serial_len = 1U;
    p.issuer_der = dn;
    p.issuer_len = dn_len;
    p.subject_der = dn;
    p.subject_len = dn_len;
    p.not_before = LB_PKI_NOT_BEFORE;
    p.not_after = T_2030;
    p.spki = s_ec.spki;
    p.spki_len = s_ec.spki_len;
    p.extensions = &ca_ext;
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_write_certificate(&p, &signer, ca_der, sizeof(ca_der), &ca_len));
    (void)noxtls_x509_certificate_init(&ca);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&ca, ca_der, ca_len));

    LB_RUN(name_of("/CN=device", dn, sizeof(dn), &dn_len));
    {
        noxtls_x509_csr_params_t cp;
        memset(&cp, 0, sizeof(cp));
        cp.subject_der = dn;
        cp.subject_len = dn_len;
        cp.spki = s_ec2.spki;
        cp.spki_len = s_ec2.spki_len;
        LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec2.key, s_ec2.key_len, NOXTLS_HASH_SHA_256));
        LB_CHECK_OK(noxtls_x509_write_csr(&cp, &signer, csr_der, sizeof(csr_der), &csr_len));
    }
    LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, csr_der, csr_len));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    memset(&want, 0, sizeof(want));
    memset(&san, 0, sizeof(san));
    san.type = NOXTLS_X509_SAN_DNS;
    san.value = (const uint8_t *)"a.corp.test";
    san.value_len = 11U;
    want.san = &san;
    want.san_count = 1U;
    memset(&pol, 0, sizeof(pol));
    pol.extensions = &want;
    memset(&ip, 0, sizeof(ip));
    ip.issuer = &ca;
    ip.csr = &csr;
    ip.serial = serial;
    ip.serial_len = 1U;
    ip.not_before = LB_PKI_NOT_BEFORE;
    ip.not_after = T_2060;          /* beyond the CA's 2030 */
    ip.policy = &pol;
    LB_CHECK_OK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len));
    (void)noxtls_x509_certificate_init(&issued);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&issued, s_buf2, len));
    LB_CHECK_EQ(issued.not_after_time, ca.not_after_time);
    (void)noxtls_x509_certificate_free(&issued);

    san.value = (const uint8_t *)"a.evil.test";
    LB_CHECK_EQ(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len),
                NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    LB_CHECK_EQ(len, 0U);
    san.value = (const uint8_t *)"a.corp.test";

    ip.not_before = T_2030 + 10;
    LB_CHECK_EQ(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len), NOXTLS_RETURN_CERT_EXPIRED);
    ip.not_before = LB_PKI_NOT_BEFORE;

    /* pathLenConstraint 2: a subordinate CA gets at most 1. */
    want.basic_constraints = NOXTLS_X509_BC_CA;
    LB_CHECK_OK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len));
    (void)noxtls_x509_certificate_init(&issued);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&issued, s_buf2, len));
    LB_CHECK_EQ(issued.basic_constraints_path_len, 1);
    (void)noxtls_x509_certificate_free(&issued);
    want.has_path_len = 1U;
    want.path_len = 2U;
    LB_CHECK_EQ(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len),
                NOXTLS_RETURN_CERT_VERIFY_FAILED);
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- Requested usages the policy does not allow --------------------------- */

#if NOXTLS_FEATURE_X509_CA
/** A request for @p ku and @p eku; 0 leaves the extension out. */
static int make_usage_csr(uint16_t ku, uint32_t eku, uint8_t *out, uint32_t cap, uint32_t *len)
{
    noxtls_x509_signer_t signer;
    noxtls_x509_csr_params_t p;
    noxtls_x509_extensions_t ext;
    uint8_t dn[128];
    uint32_t dn_len = 0U;

    LB_RUN(name_of("/CN=usage.test", dn, sizeof(dn), &dn_len));
    memset(&ext, 0, sizeof(ext));
    ext.key_usage_bits = ku;
    ext.ext_key_usage_bits = eku;
    memset(&p, 0, sizeof(p));
    p.subject_der = dn;
    p.subject_len = dn_len;
    p.spki = s_ec2.spki;
    p.spki_len = s_ec2.spki_len;
    if((ku != 0U) || (eku != 0U)) {
        p.extensions = &ext;
    }
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec2.key, s_ec2.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_write_csr(&p, &signer, out, cap, len));
    return 0;
}
#endif

/** A policy whose intersection with the request is empty must not issue an unrestricted certificate. */
static int t_issue_empty_usage(void)
{
#if NOXTLS_FEATURE_X509_CA
    static const uint8_t serial[] = { 0x44U };
    static const struct {
        uint32_t copy;
        uint16_t ku;
        uint32_t eku;
    } k_refused[] = {
        /* serverAuth asked of a clientAuth-only CA */
        { NOXTLS_X509_COPY_EXT_KEY_USAGE, 0U, X509_EKU_SERVER_AUTH },
        /* key usage outside the allowed set, and keyCertSign for an end entity */
        { NOXTLS_X509_COPY_KEY_USAGE, X509_KEY_USAGE_KEY_ENCIPHERMENT, 0U },
        { NOXTLS_X509_COPY_KEY_USAGE, X509_KEY_USAGE_KEY_CERT_SIGN, 0U },
        /* nothing requested at all */
        { NOXTLS_X509_COPY_EXT_KEY_USAGE, 0U, 0U },
        { NOXTLS_X509_COPY_KEY_USAGE, 0U, 0U },
    };
    static const noxtls_x509_general_name_t ca_san = { NOXTLS_X509_SAN_DNS, (const uint8_t *)"usage.test", 10U };
    x509_certificate_t ca;
    x509_certificate_t leaf;
    noxtls_x509_extensions_t ca_default;
    noxtls_x509_issue_policy_t pol;
    noxtls_x509_issue_params_t ip;
    noxtls_x509_signer_t signer;
    noxtls_x509_csr_t csr;
    static uint8_t csr_der[2048];
    uint32_t csr_len = 0U;
    uint32_t len = 0U;
    uint32_t i;

    LB_RUN(make_ca(&ca));
    memset(&pol, 0, sizeof(pol));
    pol.allowed_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE | X509_KEY_USAGE_KEY_CERT_SIGN;
    pol.allowed_ext_key_usage = X509_EKU_CLIENT_AUTH;
    memset(&ca_default, 0, sizeof(ca_default));
    ca_default.san = &ca_san;
    ca_default.san_count = 1U;
    memset(&ip, 0, sizeof(ip));
    ip.issuer = &ca;
    ip.csr = &csr;
    ip.serial = serial;
    ip.serial_len = sizeof(serial);
    ip.not_before = LB_PKI_NOT_BEFORE;
    ip.not_after = T_2030;
    ip.policy = &pol;
    for(i = 0U; i < (sizeof(k_refused) / sizeof(k_refused[0])); i++) {
        LB_RUN(make_usage_csr(k_refused[i].ku, k_refused[i].eku, csr_der, sizeof(csr_der), &csr_len));
        LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, csr_der, csr_len));
        LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
        pol.copy_flags = k_refused[i].copy;
        len = 1U;
        LB_CHECK_EQ(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len),
                    NOXTLS_RETURN_INVALID_PARAM);
        LB_CHECK_EQ(len, 0U);
    }

    /* An empty allowed set is not an intersection: the extension is left out as before. */
    pol.extensions = &ca_default;               /* names only */
    pol.allowed_ext_key_usage = 0U;
    pol.copy_flags = NOXTLS_X509_COPY_EXT_KEY_USAGE;
    LB_RUN(make_usage_csr(0U, X509_EKU_SERVER_AUTH, csr_der, sizeof(csr_der), &csr_len));
    LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, csr_der, csr_len));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len));
    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, s_buf2, len));
    LB_CHECK_EQ(leaf.ext_key_usage_bits, 0U);
    (void)noxtls_x509_certificate_free(&leaf);
    pol.allowed_ext_key_usage = X509_EKU_CLIENT_AUTH;

    /* A CA value in the policy replaces the request and is applied. */
    ca_default.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    ca_default.ext_key_usage_bits = X509_EKU_CLIENT_AUTH;
    pol.extensions = &ca_default;
    pol.copy_flags = NOXTLS_X509_COPY_KEY_USAGE | NOXTLS_X509_COPY_EXT_KEY_USAGE;
    LB_RUN(make_usage_csr(0U, X509_EKU_SERVER_AUTH, csr_der, sizeof(csr_der), &csr_len));
    LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, csr_der, csr_len));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len));
    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, s_buf2, len));
    LB_CHECK_EQ(leaf.key_usage_bits, X509_KEY_USAGE_DIGITAL_SIGNATURE);
    LB_CHECK_EQ(leaf.ext_key_usage_bits, X509_EKU_CLIENT_AUTH);
    (void)noxtls_x509_certificate_free(&leaf);
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- Names of issued certificates ----------------------------------------- */

#if NOXTLS_FEATURE_X509_CA
typedef struct
{
    const char *cn;
    const char *san;            /* or NULL */
    uint8_t san_type;
    uint32_t eku;               /* CA-chosen, or 0 */
    uint8_t refuse_wildcards;
    int san_from_ca;            /* 1: the SAN is the CA's, not the request's */
    int issued;                 /* expected outcome */
} name_case_t;

static int name_case(const x509_certificate_t *ca, const name_case_t *t, int as_ca)
{
    noxtls_x509_signer_t signer;
    noxtls_x509_csr_params_t cp;
    noxtls_x509_extensions_t req;
    noxtls_x509_extensions_t want;
    noxtls_x509_general_name_t san;
    noxtls_x509_issue_policy_t pol;
    noxtls_x509_issue_params_t ip;
    noxtls_x509_csr_t csr;
    static const uint8_t serial[] = { 0x55U };
    static uint8_t csr_der[2048];
    uint8_t dn[128];
    char subject[96];
    uint32_t dn_len = 0U;
    uint32_t csr_len = 0U;
    uint32_t len = 0U;

    (void)snprintf(subject, sizeof(subject), "/CN=%s", t->cn);
    LB_RUN(name_of(subject, dn, sizeof(dn), &dn_len));
    memset(&san, 0, sizeof(san));
    memset(&req, 0, sizeof(req));
    memset(&want, 0, sizeof(want));
    memset(&cp, 0, sizeof(cp));
    cp.subject_der = dn;
    cp.subject_len = dn_len;
    cp.spki = s_ec2.spki;
    cp.spki_len = s_ec2.spki_len;
    if(t->san != NULL) {
        noxtls_x509_extensions_t *x = (t->san_from_ca != 0) ? &want : &req;
        san.type = t->san_type;
        san.value = (const uint8_t *)t->san;
        san.value_len = (uint32_t)strlen(t->san);
        x->san = &san;
        x->san_count = 1U;
        if(t->san_from_ca == 0) {
            cp.extensions = &req;
        }
    }
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec2.key, s_ec2.key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_write_csr(&cp, &signer, csr_der, sizeof(csr_der), &csr_len));
    LB_CHECK_OK(noxtls_x509_csr_parse_der(&csr, csr_der, csr_len));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ec.key, s_ec.key_len, NOXTLS_HASH_SHA_256));

    want.ext_key_usage_bits = t->eku;
    if(as_ca != 0) {
        want.basic_constraints = NOXTLS_X509_BC_CA;
    }
    memset(&pol, 0, sizeof(pol));
    pol.copy_flags = NOXTLS_X509_COPY_SAN;
    pol.extensions = &want;
    pol.refuse_wildcard_names = t->refuse_wildcards;
    memset(&ip, 0, sizeof(ip));
    ip.issuer = ca;
    ip.csr = &csr;
    ip.serial = serial;
    ip.serial_len = sizeof(serial);
    ip.not_before = LB_PKI_NOT_BEFORE;
    ip.not_after = T_2030;
    ip.policy = &pol;
    LB_CHECK_EQ(noxtls_x509_issue_certificate(&ip, &signer, s_buf2, BUF_LEN, &len),
                (t->issued != 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK((len != 0U) == (t->issued != 0));
    return 0;
}
#endif

/** Wildcards and the commonName fallback in issued certificates. */
static int t_issue_names(void)
{
#if NOXTLS_FEATURE_X509_CA
    static const name_case_t k_cases[] = {
        { "device", "a.corp.test", NOXTLS_X509_SAN_DNS, 0U, 0U, 0, 1 },
        /* broad wildcards are never certified */
        { "device", "*.com", NOXTLS_X509_SAN_DNS, 0U, 0U, 0, 0 },
        { "device", "*.com.", NOXTLS_X509_SAN_DNS, 0U, 0U, 0, 0 },
        { "device", "*", NOXTLS_X509_SAN_DNS, 0U, 0U, 0, 0 },
        { "device", "a.*.com", NOXTLS_X509_SAN_DNS, 0U, 0U, 0, 0 },
        { "device", "*.com", NOXTLS_X509_SAN_DNS, 0U, 0U, 1, 0 },
        /* narrower ones only while the policy permits them */
        { "device", "*.corp.test", NOXTLS_X509_SAN_DNS, 0U, 0U, 0, 1 },
        { "device", "*.corp.test", NOXTLS_X509_SAN_DNS, 0U, 1U, 0, 0 },
        { "device", "*.corp.test", NOXTLS_X509_SAN_DNS, 0U, 1U, 1, 0 },
        /* no SAN: the commonName would have been the name */
        { "victim.test", NULL, 0U, 0U, 0U, 0, 0 },
        { "device", NULL, 0U, X509_EKU_CLIENT_AUTH, 0U, 0, 0 },
        /* a SAN without a dNSName leaves the commonName fallback in place */
        { "victim.test", "a@example.com", NOXTLS_X509_SAN_EMAIL, 0U, 0U, 0, 0 },
        { "*.victim.test", "a@example.com", NOXTLS_X509_SAN_EMAIL, X509_EKU_SERVER_AUTH, 0U, 0, 0 },
        { "victim.test", "a@example.com", NOXTLS_X509_SAN_EMAIL, X509_EKU_CLIENT_AUTH, 0U, 0, 1 },
        { "J. Smith", "a@example.com", NOXTLS_X509_SAN_EMAIL, 0U, 0U, 0, 1 },
    };
    static const name_case_t k_sub_ca = { "Sub CA", NULL, 0U, 0U, 0U, 0, 1 };
    x509_certificate_t ca;
    uint32_t i;

    LB_RUN(make_ca(&ca));
    for(i = 0U; i < (sizeof(k_cases) / sizeof(k_cases[0])); i++) {
        if(name_case(&ca, &k_cases[i], 0) != 0) {
            (void)printf("name case %u (%s)\n", (unsigned)i, k_cases[i].cn);
            return 1;
        }
    }
    /* A CA certificate needs no subjectAltName. */
    LB_RUN(name_case(&ca, &k_sub_ca, 1));
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- CMS EnvelopedData ---------------------------------------------------- */

#if NOXTLS_FEATURE_CMS && NOXTLS_FEATURE_AES_CBC
/** A certificate for @p subject usable as a CMS recipient. */
static int recipient_cert(const test_key_t *subject, uint16_t ku, uint8_t serial, uint8_t *der, uint32_t cap,
                          x509_certificate_t *cert)
{
    x509_certificate_t ca;
    noxtls_x509_extensions_t ext;
    uint32_t len = 0U;

    memset(&ext, 0, sizeof(ext));
    ext.basic_constraints = NOXTLS_X509_BC_END_ENTITY;
    ext.key_usage_bits = ku;
    ext.add_subject_key_id = 1U;
    memset(&ca, 0, sizeof(ca));
    LB_RUN(make_leaf(&ca, subject, serial, &ext, der, cap, &len));
    (void)noxtls_x509_certificate_init(cert);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(cert, der, len));
    return 0;
}
#endif

static int t_cms_enveloped(void)
{
#if NOXTLS_FEATURE_CMS && NOXTLS_FEATURE_AES_CBC
    static uint8_t rsa_der[2048];
    static uint8_t ec_der[2048];
    static uint8_t content[100];
    static uint8_t plain[4096];
    x509_certificate_t rsa_cert;
    x509_certificate_t ec_cert;
    const x509_certificate_t *both[2];
    noxtls_cms_encrypt_params_t ep;
    uint32_t len = 0U;
    uint32_t out_len = 0U;
    uint32_t i;
    uint32_t n;

    LB_RUN(keys_init());
    LB_RUN(recipient_cert(&s_rsa, X509_KEY_USAGE_KEY_ENCIPHERMENT, 0x41U, rsa_der, sizeof(rsa_der), &rsa_cert));
    LB_RUN(recipient_cert(&s_ec2, X509_KEY_USAGE_KEY_AGREEMENT, 0x42U, ec_der, sizeof(ec_der), &ec_cert));
    save("env_rsa_cert.der", rsa_cert.raw_data, rsa_cert.raw_data_len);
    save("env_ec_cert.der", ec_cert.raw_data, ec_cert.raw_data_len);
    save("env_rsa_key.der", s_rsa.key, s_rsa.key_len);
    save("env_ec_key.der", s_ec2.key, s_ec2.key_len);
    for(i = 0U; i < sizeof(content); i++) {
        content[i] = (uint8_t)i;
    }
    save("env_content.bin", content, sizeof(content));

    both[0] = &ec_cert;
#if NOXTLS_FEATURE_RSA_OAEP
    both[1] = &rsa_cert;
    n = 2U;
#else
    n = 1U;
#endif
    memset(&ep, 0, sizeof(ep));
    ep.recipients = both;
    ep.recipient_count = n;
    ep.content = content;
    /* Every padding length, one and two blocks. */
    for(i = 0U; i <= 33U; i++) {
        ep.content_len = i;
        LB_CHECK_OK(noxtls_cms_encrypt(&ep, s_buf, BUF_LEN, &len));
        LB_CHECK_OK(noxtls_cms_decrypt(s_buf, len, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain),
                                       &out_len));
        LB_CHECK_EQ(out_len, i);
        LB_CHECK(memcmp(plain, content, i) == 0);
    }
    ep.content_len = sizeof(content);
    for(i = 128U; i <= 256U; i += 64U) {
        ep.content_key_bits = i;
        LB_CHECK_OK(noxtls_cms_encrypt(&ep, s_buf, BUF_LEN, &len));
        LB_CHECK_OK(noxtls_cms_decrypt(s_buf, len, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain),
                                       &out_len));
        LB_CHECK_EQ(out_len, sizeof(content));
    }
#if NOXTLS_FEATURE_RSA_OAEP
    LB_CHECK_OK(noxtls_cms_decrypt(s_buf, len, &rsa_cert, s_rsa.key, s_rsa.key_len, plain, sizeof(plain),
                                   &out_len));
    LB_CHECK_EQ(out_len, sizeof(content));
    LB_CHECK(memcmp(plain, content, sizeof(content)) == 0);
    save("env_nox.der", s_buf, len);
    LB_CHECK_OK(noxtls_cms_encrypt_cbc(&ep, s_buf2, BUF_LEN, &out_len));
    save("env_nox_cbc.der", s_buf2, out_len);
    /* One message per GCM key size, all for both recipients. */
    ep.content_key_bits = 128U;
    LB_CHECK_OK(noxtls_cms_encrypt(&ep, s_buf2, BUF_LEN, &out_len));
    save("env_nox_128.der", s_buf2, out_len);
    ep.content_key_bits = 192U;
    LB_CHECK_OK(noxtls_cms_encrypt(&ep, s_buf2, BUF_LEN, &out_len));
    save("env_nox_192.der", s_buf2, out_len);
    ep.content_key_bits = 256U;
#endif
    /* Wrong key, and a certificate that is not a recipient. */
    LB_CHECK(noxtls_cms_decrypt(s_buf, len, &ec_cert, s_ec.key, s_ec.key_len, plain, sizeof(plain), &out_len) !=
             NOXTLS_RETURN_SUCCESS);
    ep.recipient_count = 1U;
    LB_CHECK_OK(noxtls_cms_encrypt(&ep, s_buf2, BUF_LEN, &len));
    LB_CHECK_EQ(noxtls_cms_decrypt(s_buf2, len, &rsa_cert, s_rsa.key, s_rsa.key_len, plain, sizeof(plain),
                                   &out_len), NOXTLS_RETURN_CERT_VERIFY_FAILED);
    /* Truncations are refused. */
    for(i = 1U; i < len; i++) {
        LB_CHECK(noxtls_cms_decrypt(s_buf2, i, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain),
                                    &out_len) != NOXTLS_RETURN_SUCCESS);
    }
    LB_CHECK_EQ(noxtls_cms_encrypt(&ep, s_buf2, 100U, &out_len), NOXTLS_RETURN_BUFFER_TOO_SMALL);
    /* A signing-only certificate is not a recipient. */
    (void)noxtls_x509_certificate_free(&rsa_cert);
    LB_RUN(recipient_cert(&s_rsa, X509_KEY_USAGE_DIGITAL_SIGNATURE, 0x43U, rsa_der, sizeof(rsa_der), &rsa_cert));
    both[0] = &rsa_cert;
    LB_CHECK_EQ(noxtls_cms_encrypt(&ep, s_buf2, BUF_LEN, &len), NOXTLS_RETURN_CERT_VERIFY_FAILED);
    (void)noxtls_x509_certificate_free(&rsa_cert);
    (void)noxtls_x509_certificate_free(&ec_cert);
    return 0;
#else
    return LB_SKIP;
#endif
}

#if NOXTLS_FEATURE_CMS && NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_GCM
/** Offset of the first @p pat in @p buf, or @p len. */
static uint32_t find_bytes(const uint8_t *buf, uint32_t len, const uint8_t *pat, uint32_t pat_len)
{
    uint32_t i;

    for(i = 0U; (i + pat_len) <= len; i++) {
        if(memcmp(&buf[i], pat, pat_len) == 0) {
            return i;
        }
    }
    return len;
}

static int all_zero(const uint8_t *p, uint32_t len)
{
    uint32_t i;

    for(i = 0U; i < len; i++) {
        if(p[i] != 0U) {
            return 0;
        }
    }
    return 1;
}
#endif

/** AuthEnvelopedData by default, CBC only on request, one error for every decryption failure. */
static int t_cms_auth_enveloped(void)
{
#if NOXTLS_FEATURE_CMS && NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_GCM
    static const uint8_t oid_aed[] = { 0x06U, 0x0BU, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U,
                                       0x10U, 0x01U, 0x17U };
    static uint8_t rsa_der[2048];
    static uint8_t ec_der[2048];
    static uint8_t content[48];
    static uint8_t plain[4096];
    x509_certificate_t rsa_cert;
    x509_certificate_t ec_cert;
    const x509_certificate_t *list[1];
    noxtls_cms_encrypt_params_t ep;
    uint32_t len = 0U;
    uint32_t out_len = 0U;
    uint32_t i;
    uint32_t r;
    uint32_t n_recipients = 1U;

    LB_RUN(keys_init());
    LB_RUN(recipient_cert(&s_ec2, X509_KEY_USAGE_KEY_AGREEMENT, 0x42U, ec_der, sizeof(ec_der), &ec_cert));
    LB_RUN(recipient_cert(&s_rsa, X509_KEY_USAGE_KEY_ENCIPHERMENT, 0x41U, rsa_der, sizeof(rsa_der), &rsa_cert));
#if NOXTLS_FEATURE_RSA_OAEP
    n_recipients = 2U;
#endif
    for(i = 0U; i < sizeof(content); i++) {
        content[i] = (uint8_t)(i + 1U);
    }
    for(r = 0U; r < n_recipients; r++) {
        const x509_certificate_t *cert = (r == 0U) ? &ec_cert : &rsa_cert;
        const test_key_t *k = (r == 0U) ? &s_ec2 : &s_rsa;
        /* Header of the encrypted content key: 40 octets wrapped, or 256 octets of RSA. */
        static const uint8_t kari_key[] = { 0x04U, 0x28U };
        static const uint8_t ktri_key[] = { 0x04U, 0x82U, 0x01U, 0x00U };
        const uint8_t *key_hdr = (r == 0U) ? kari_key : ktri_key;
        uint32_t key_hdr_len = (r == 0U) ? sizeof(kari_key) : sizeof(ktri_key);
        uint32_t at;

        list[0] = cert;
        memset(&ep, 0, sizeof(ep));
        ep.recipients = list;
        ep.recipient_count = 1U;
        ep.content = content;
        ep.content_len = sizeof(content);
        LB_CHECK_OK(noxtls_cms_encrypt(&ep, s_buf, BUF_LEN, &len));
        LB_CHECK(find_bytes(s_buf, len, oid_aed, sizeof(oid_aed)) < 8U);
        LB_CHECK_OK(noxtls_cms_decrypt(s_buf, len, cert, k->key, k->key_len, plain, sizeof(plain), &out_len));
        LB_CHECK_EQ(out_len, sizeof(content));
        LB_CHECK(memcmp(plain, content, sizeof(content)) == 0);
        /* The message ends with ciphertext || 04 10 || tag. */
        for(i = len - 18U - (uint32_t)sizeof(content); i < len; i++) {
            if((i == (len - 18U)) || (i == (len - 17U))) {
                continue;
            }
            s_buf[i] ^= 0x80U;
            memset(plain, 0xAA, sizeof(content));
            LB_CHECK_EQ(noxtls_cms_decrypt(s_buf, len, cert, k->key, k->key_len, plain, sizeof(plain), &out_len),
                        NOXTLS_RETURN_FAILED);
            LB_CHECK_EQ(out_len, 0U);
            LB_CHECK(all_zero(plain, sizeof(content)) != 0);
            s_buf[i] ^= 0x80U;
        }
        /* A damaged content key is indistinguishable from damaged content. */
        at = find_bytes(s_buf, len, key_hdr, key_hdr_len);
        LB_CHECK(at < len);
        s_buf[at + key_hdr_len + 5U] ^= 1U;
        LB_CHECK_EQ(noxtls_cms_decrypt(s_buf, len, cert, k->key, k->key_len, plain, sizeof(plain), &out_len),
                    NOXTLS_RETURN_FAILED);
        for(i = 1U; i < len; i += 3U) {
            LB_CHECK(noxtls_cms_decrypt(s_buf, i, cert, k->key, k->key_len, plain, sizeof(plain), &out_len) !=
                     NOXTLS_RETURN_SUCCESS);
        }

        /* CBC: refused unless asked for. */
        LB_CHECK_EQ(noxtls_cms_decrypt_unauthenticated_cbc(s_buf, len, cert, k->key, k->key_len, plain,
                                                           sizeof(plain), &out_len), NOXTLS_RETURN_NOT_SUPPORTED);
        LB_CHECK_OK(noxtls_cms_encrypt_cbc(&ep, s_buf, BUF_LEN, &len));
        LB_CHECK_EQ(noxtls_cms_decrypt(s_buf, len, cert, k->key, k->key_len, plain, sizeof(plain), &out_len),
                    NOXTLS_RETURN_NOT_SUPPORTED);
        LB_CHECK_OK(noxtls_cms_decrypt_unauthenticated_cbc(s_buf, len, cert, k->key, k->key_len, plain,
                                                           sizeof(plain), &out_len));
        LB_CHECK_EQ(out_len, sizeof(content));
        LB_CHECK(memcmp(plain, content, sizeof(content)) == 0);
        /* Every value of the padding length octet: 16 is right, 1 would need a last octet of 1. */
        for(i = 1U; i < 256U; i++) {
            noxtls_return_t rc;
            s_buf[len - 17U] ^= (uint8_t)i;
            rc = noxtls_cms_decrypt_unauthenticated_cbc(s_buf, len, cert, k->key, k->key_len, plain,
                                                        sizeof(plain), &out_len);
            if((16U ^ i) != 1U) {
                LB_CHECK_EQ(rc, NOXTLS_RETURN_FAILED);
                LB_CHECK_EQ(out_len, 0U);
                LB_CHECK(all_zero(plain, sizeof(content) + 16U) != 0);
            }
            s_buf[len - 17U] ^= (uint8_t)i;
        }
        at = find_bytes(s_buf, len, key_hdr, key_hdr_len);
        LB_CHECK(at < len);
        s_buf[at + key_hdr_len + 5U] ^= 1U;
        LB_CHECK_EQ(noxtls_cms_decrypt_unauthenticated_cbc(s_buf, len, cert, k->key, k->key_len, plain,
                                                           sizeof(plain), &out_len), NOXTLS_RETURN_FAILED);
    }
    (void)noxtls_x509_certificate_free(&rsa_cert);
    (void)noxtls_x509_certificate_free(&ec_cert);
    return 0;
#else
    return LB_SKIP;
#endif
}

/** authAttrs of an AuthEnvelopedData are authenticated in their SET OF encoding (RFC 5083 2.2). */
static int t_cms_auth_attrs(void)
{
#if NOXTLS_FEATURE_CMS && NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_GCM && NOXTLS_FEATURE_RSA_OAEP
    /* content-type = id-data, as SET OF (the AAD) */
    static const uint8_t attrs[] = { 0x31U, 0x1AU, 0x30U, 0x18U, 0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U,
                                     0xF7U, 0x0DU, 0x01U, 0x09U, 0x03U, 0x31U, 0x0BU, 0x06U, 0x09U, 0x2AU,
                                     0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x07U, 0x01U };
    static const uint8_t content[] = "attributed content";
    static const uint8_t key_hdr[] = { 0x04U, 0x82U, 0x01U, 0x00U };
    static const uint8_t nonce_hdr[] = { 0x04U, 0x0CU };
    static uint8_t rsa_der[2048];
    static uint8_t plain[512];
    x509_certificate_t cert;
    const x509_certificate_t *list[1];
    noxtls_cms_encrypt_params_t ep;
    x509_private_key_t pk;
    rsa_key_t rsa;
    uint8_t cek[256];
    uint8_t cipher[sizeof(content)];
    uint8_t tag[16];
    uint32_t cek_len = sizeof(cek);
    uint32_t len = 0U;
    uint32_t out_len = 0U;
    uint32_t key_at;
    uint32_t nonce_at;
    uint32_t at;
    uint32_t i;

    LB_RUN(keys_init());
    LB_RUN(recipient_cert(&s_rsa, X509_KEY_USAGE_KEY_ENCIPHERMENT, 0x41U, rsa_der, sizeof(rsa_der), &cert));
    list[0] = &cert;
    memset(&ep, 0, sizeof(ep));
    ep.recipients = list;
    ep.recipient_count = 1U;
    ep.content = content;
    ep.content_len = sizeof(content);
    LB_CHECK_OK(noxtls_cms_encrypt(&ep, s_buf, BUF_LEN, &len));

    /* Recover the content key and redo the content encryption with the attributes as AAD. */
    (void)noxtls_x509_private_key_init(&pk);
    LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, s_rsa.key, s_rsa.key_len));
    LB_CHECK_OK(noxtls_x509_private_key_to_rsa_key(&pk, &rsa));
    key_at = find_bytes(s_buf, len, key_hdr, sizeof(key_hdr));
    nonce_at = find_bytes(s_buf, len, nonce_hdr, sizeof(nonce_hdr));
    LB_CHECK((key_at < len) && (nonce_at < len));
    LB_CHECK_OK(noxtls_rsa_oaep_decrypt(&rsa, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                        &s_buf[key_at + 4U], 256U, cek, &cek_len));
    LB_CHECK_EQ(cek_len, 32U);
    LB_CHECK_OK(noxtls_aes_gcm_encrypt(cek, NOXTLS_AES_256_BIT, &s_buf[nonce_at + 2U], attrs, sizeof(attrs),
                                       content, sizeof(content), cipher, tag));
    (void)noxtls_rsa_key_free(&rsa);
    (void)noxtls_x509_private_key_free(&pk);
    at = len - 18U - (uint32_t)sizeof(content);
    memcpy(&s_buf[at], cipher, sizeof(content));
    /* Insert authAttrs [1] before the mac and grow the three enclosing lengths. */
    memmove(&s_buf[len - 18U + sizeof(attrs)], &s_buf[len - 18U], 18U);
    memcpy(&s_buf[len - 18U], attrs, sizeof(attrs));
    s_buf[len - 18U] = 0xA1U;
    memcpy(&s_buf[len - 16U + sizeof(attrs)], tag, sizeof(tag));
    len += (uint32_t)sizeof(attrs);
    {
        const uint8_t *p = s_buf;
        uint32_t offsets[3];
        /* ContentInfo, [0] and AuthEnvelopedData all use two length octets. */
        LB_CHECK((p[0] == 0x30U) && (p[1] == 0x82U) && (p[17] == 0xA0U) && (p[18] == 0x82U) &&
                 (p[21] == 0x30U) && (p[22] == 0x82U));
        offsets[0] = 2U;
        offsets[1] = 19U;
        offsets[2] = 23U;
        for(i = 0U; i < 3U; i++) {
            uint32_t v = ((uint32_t)s_buf[offsets[i]] << 8U) | s_buf[offsets[i] + 1U];
            v += (uint32_t)sizeof(attrs);
            s_buf[offsets[i]] = (uint8_t)(v >> 8U);
            s_buf[offsets[i] + 1U] = (uint8_t)v;
        }
    }
    LB_CHECK_OK(noxtls_cms_decrypt(s_buf, len, &cert, s_rsa.key, s_rsa.key_len, plain, sizeof(plain), &out_len));
    LB_CHECK_EQ(out_len, sizeof(content));
    LB_CHECK(memcmp(plain, content, sizeof(content)) == 0);
    s_buf[len - 19U] ^= 1U;                 /* last octet of the attributes */
    LB_CHECK_EQ(noxtls_cms_decrypt(s_buf, len, &cert, s_rsa.key, s_rsa.key_len, plain, sizeof(plain), &out_len),
                NOXTLS_RETURN_FAILED);
    (void)noxtls_x509_certificate_free(&cert);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- CMS field consistency ------------------------------------------------ */

#if NOXTLS_FEATURE_CMS
/** Offset of occurrence @p nth (from 0) of @p pat, or @p len. */
static uint32_t find_nth(const uint8_t *buf, uint32_t len, const uint8_t *pat, uint32_t pat_len, uint32_t nth)
{
    uint32_t i;

    for(i = 0U; (i + pat_len) <= len; i++) {
        if(memcmp(&buf[i], pat, pat_len) == 0) {
            if(nth == 0U) {
                return i;
            }
            nth--;
        }
    }
    return len;
}

/**
 * Copy the TLV at @p in, appending @p extra inside the element reached by taking the last child
 * @p depth times. Returns the length, or 0.
 */
static uint32_t der_append(const uint8_t *in, uint32_t in_len, uint32_t depth, const uint8_t *extra,
                           uint32_t extra_len, uint8_t *out)
{
    static uint8_t work[8][4096];
    const uint8_t *p = in;
    const uint8_t *val = NULL;
    const uint8_t *q = NULL;
    const uint8_t *last = NULL;
    const uint8_t *tlv = NULL;
    uint32_t len = 0U;
    uint32_t tlv_len = 0U;
    uint32_t last_len = 0U;
    uint32_t n;
    uint8_t tag = 0U;

    if((depth >= 8U) || (noxtls_der_next(&p, &in[in_len], &tag, &val, &len, NULL, NULL) == 0)) {
        return 0U;
    }
    if(depth == 0U) {
        return der_wrap(out, tag, val, len, extra, extra_len);
    }
    for(q = val; q < &val[len];) {
        if(noxtls_der_next(&q, &val[len], NULL, NULL, NULL, &tlv, &tlv_len) == 0) {
            return 0U;
        }
        last = tlv;
        last_len = tlv_len;
    }
    n = der_append(last, last_len, depth - 1U, extra, extra_len, work[depth]);
    if(n == 0U) {
        return 0U;
    }
    return der_wrap(out, tag, val, (uint32_t)(last - val), work[depth], n);
}
#endif

/** Versions, digest algorithms, trailing data and content types must be consistent. */
static int t_cms_consistency(void)
{
#if NOXTLS_FEATURE_CMS
    static const uint8_t content[] = "typed content";
    static const uint8_t version_1[] = { 0x02U, 0x01U, 0x01U };
    static const uint8_t sha2_arc[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U };
    static const uint8_t data_oid[] = { 0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x07U, 0x01U };
    static const uint8_t other_type[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x07U, 0x05U };
    static const uint8_t unsigned_attrs[] = { 0xA1U, 0x00U };
    static const uint8_t junk[] = { 0x05U, 0x00U };
    static uint8_t der[4096];
    static uint8_t msg[4096];
    static uint8_t mod[4096];
    static uint8_t framed[8192];
    x509_certificate_t ca;
    x509_certificate_t cert;
    noxtls_x509_extensions_t ext;
    noxtls_x509_signer_t signer;
    noxtls_cms_sign_params_t sp;
    noxtls_cms_verify_params_t vp;
    noxtls_cms_result_t res;
    uint32_t der_len = 0U;
    uint32_t len = 0U;
    uint32_t n = 0U;
    uint32_t at;
    uint32_t i;

    LB_RUN(make_ca(&ca));
    memset(&ext, 0, sizeof(ext));
    ext.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    LB_RUN(make_leaf(&ca, &s_ed, 0x61U, &ext, der, sizeof(der), &der_len));
    (void)noxtls_x509_certificate_init(&cert);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, der, der_len));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, s_ed.key, s_ed.key_len, NOXTLS_HASH_SHA_256));
    memset(&sp, 0, sizeof(sp));
    sp.content = content;
    sp.content_len = sizeof(content);
    sp.signer_cert = &cert;
    sp.omit_certificates = 1U;
    LB_CHECK_OK(noxtls_cms_sign(&sp, &signer, msg, sizeof(msg), &len));
    memset(&vp, 0, sizeof(vp));
    vp.signer_cert = &cert;
    LB_CHECK_OK(noxtls_cms_verify(msg, len, &vp, &res));
    LB_CHECK_EQ(res.content_type_len, sizeof(data_oid) - 2U);
    LB_CHECK(memcmp(res.content_type, &data_oid[2], res.content_type_len) == 0);

    /* SignedData version, then SignerInfo version. */
    for(i = 0U; i < 2U; i++) {
        memcpy(mod, msg, len);
        at = find_nth(mod, len, version_1, sizeof(version_1), i);
        LB_CHECK(at < len);
        /* 2 is no SignerInfo version at all, so only that check can catch it. */
        mod[at + 2U] = (i == 0U) ? 3U : 2U;
        LB_CHECK_EQ(noxtls_cms_verify(mod, len, &vp, &res), NOXTLS_RETURN_BAD_DATA);
    }
    /* digestAlgorithms lists another hash than the signer used. */
    memcpy(mod, msg, len);
    at = find_nth(mod, len, sha2_arc, sizeof(sha2_arc), 0U);
    LB_CHECK(at < len);
    mod[at + sizeof(sha2_arc)] = 0x02U;
    LB_CHECK_EQ(noxtls_cms_verify(mod, len, &vp, &res), NOXTLS_RETURN_BAD_DATA);

    /* Only unsignedAttrs may follow the signature: ContentInfo, [0], SignedData, SET, SignerInfo. */
    n = der_append(msg, len, 4U, unsigned_attrs, sizeof(unsigned_attrs), mod);
    LB_CHECK(n != 0U);
    LB_CHECK_OK(noxtls_cms_verify(mod, n, &vp, &res));
    n = der_append(msg, len, 4U, junk, sizeof(junk), mod);
    LB_CHECK(n != 0U);
    LB_CHECK_EQ(noxtls_cms_verify(mod, n, &vp, &res), NOXTLS_RETURN_BAD_DATA);

    /* Another eContentType, correctly signed. */
    memcpy(mod, msg, len);
    for(i = 0U; i < 2U; i++) {                          /* encapContentInfo, contentType attribute */
        at = find_nth(mod, len, data_oid, sizeof(data_oid), 0U);
        LB_CHECK(at < len);
        mod[at + sizeof(data_oid) - 1U] = 0x05U;
    }
    {
        static uint8_t signed_set[256];
        static const uint8_t attr_tag[] = { 0xA0U };
        uint8_t sig[64];
        uint32_t sig_len = 0U;
        uint32_t attrs_len;
        uint32_t attrs_at = 0U;

        /* signedAttrs: the last [0] before the signature algorithm and the 64 octet signature. */
        for(i = 0U; i < (len - 75U); i++) {
            if((mod[i] == attr_tag[0]) && (mod[i + 1U] < 0x80U) &&
               ((i + 2U + mod[i + 1U]) == (len - 73U))) {
                attrs_at = i;
            }
        }
        LB_CHECK(attrs_at != 0U);
        attrs_len = 2U + (uint32_t)mod[attrs_at + 1U];
        memcpy(signed_set, &mod[attrs_at], attrs_len);
        signed_set[0] = 0x31U;
        LB_CHECK_OK(noxtls_x509_signer_sign(&signer, signed_set, attrs_len, sig, sizeof(sig), &sig_len));
        LB_CHECK_EQ(sig_len, 64U);
        memcpy(&mod[len - 64U], sig, 64U);
    }
    vp.expected_content_type = other_type;
    vp.expected_content_type_len = sizeof(other_type);
    /* The version must then be 3. */
    LB_CHECK_EQ(noxtls_cms_verify(mod, len, &vp, &res), NOXTLS_RETURN_BAD_DATA);
    at = find_nth(mod, len, version_1, sizeof(version_1), 0U);
    mod[at + 2U] = 3U;
    LB_CHECK_OK(noxtls_cms_verify(mod, len, &vp, &res));
    LB_CHECK(memcmp(res.content_type, other_type, sizeof(other_type)) == 0);
    vp.expected_content_type = NULL;
    vp.expected_content_type_len = 0U;
    LB_CHECK_EQ(noxtls_cms_verify(mod, len, &vp, &res), NOXTLS_RETURN_CERT_VERIFY_FAILED);
    vp.expected_content_type = other_type;
    vp.expected_content_type_len = sizeof(other_type);
    LB_CHECK_EQ(noxtls_cms_verify(msg, len, &vp, &res), NOXTLS_RETURN_CERT_VERIFY_FAILED);

    /* Ed25519 takes SHA-512, also when the digest field is not covered by anything. */
    sp.omit_certificates = 0U;                          /* cms_reframe() expects them */
    LB_CHECK_OK(noxtls_cms_sign(&sp, &signer, mod, sizeof(mod), &n));
    LB_RUN(cms_reframe(mod, n, framed, &n));
    memset(&vp, 0, sizeof(vp));
    vp.signer_cert = &cert;
    vp.allow_missing_signed_attrs = 1U;
    for(i = 0U; i < 2U; i++) {
        at = find_nth(framed, n, sha2_arc, sizeof(sha2_arc), i);
        LB_CHECK(at < n);
        framed[at + sizeof(sha2_arc)] = 0x01U;
    }
    LB_CHECK_EQ(noxtls_cms_verify(framed, n, &vp, &res), NOXTLS_RETURN_BAD_DATA);
    (void)noxtls_x509_certificate_free(&cert);

#if NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_GCM
    {
        static uint8_t ec_der[2048];
        static uint8_t plain[256];
        x509_certificate_t ec_cert;
        const x509_certificate_t *list[1];
        noxtls_cms_encrypt_params_t ep;
        uint32_t out_len = 0U;
        uint32_t mode;

        LB_RUN(recipient_cert(&s_ec2, X509_KEY_USAGE_KEY_AGREEMENT, 0x42U, ec_der, sizeof(ec_der), &ec_cert));
        list[0] = &ec_cert;
        memset(&ep, 0, sizeof(ep));
        ep.recipients = list;
        ep.recipient_count = 1U;
        ep.content = content;
        ep.content_len = sizeof(content);
        for(mode = 0U; mode < 2U; mode++) {
            noxtls_return_t (*dec)(const uint8_t *, uint32_t, const x509_certificate_t *, const uint8_t *, uint32_t,
                                   uint8_t *, uint32_t, uint32_t *) =
                (mode == 0U) ? noxtls_cms_decrypt : noxtls_cms_decrypt_unauthenticated_cbc;
            if(mode == 0U) {
                LB_CHECK_OK(noxtls_cms_encrypt(&ep, msg, sizeof(msg), &len));
            } else {
                LB_CHECK_OK(noxtls_cms_encrypt_cbc(&ep, msg, sizeof(msg), &len));
            }
            LB_CHECK_OK(dec(msg, len, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain), &out_len));
            /* unauthAttrs [2] or unprotectedAttrs [1] are allowed; ContentInfo, [0], then the
             * (Auth)EnvelopedData. */
            {
                /* [n] { SEQUENCE { OID 1.2.3, SET { NULL } } } */
                uint8_t attrs[] = { 0xA2U, 0x0AU, 0x30U, 0x08U, 0x06U, 0x02U, 0x2AU, 0x03U, 0x31U, 0x02U,
                                    0x05U, 0x00U };
                uint8_t tail[sizeof(attrs) + sizeof(junk)];
                static const uint8_t bad[3][4] = {
                    { 0x00U, 0x00U, 0U, 0U },               /* empty SET */
                    { 0x00U, 0x02U, 0x05U, 0x00U },         /* not an Attribute */
                    { 0x00U, 0x02U, 0x30U, 0x00U },         /* Attribute without fields */
                };
                const uint8_t tag = (mode == 0U) ? 0xA2U : 0xA1U;
                uint32_t k;

                attrs[0] = tag;
                n = der_append(msg, len, 2U, attrs, sizeof(attrs), mod);
                LB_CHECK(n != 0U);
                LB_CHECK_OK(dec(mod, n, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain), &out_len));
                LB_CHECK_EQ(out_len, sizeof(content));
                /* Junk alone, junk after the attributes, and the other type's tag. */
                n = der_append(msg, len, 2U, junk, sizeof(junk), mod);
                LB_CHECK_EQ(dec(mod, n, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain), &out_len),
                            NOXTLS_RETURN_BAD_DATA);
                memcpy(tail, attrs, sizeof(attrs));
                memcpy(&tail[sizeof(attrs)], junk, sizeof(junk));
                n = der_append(msg, len, 2U, tail, sizeof(tail), mod);
                LB_CHECK_EQ(dec(mod, n, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain), &out_len),
                            NOXTLS_RETURN_BAD_DATA);
                attrs[0] = (mode == 0U) ? 0xA3U : 0xA2U;
                n = der_append(msg, len, 2U, attrs, sizeof(attrs), mod);
                LB_CHECK_EQ(dec(mod, n, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain), &out_len),
                            NOXTLS_RETURN_BAD_DATA);
                for(k = 0U; k < 3U; k++) {
                    uint8_t field[4];
                    memcpy(field, bad[k], sizeof(field));
                    field[0] = tag;
                    n = der_append(msg, len, 2U, field, 2U + (uint32_t)field[1], mod);
                    LB_CHECK_EQ(dec(mod, n, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain), &out_len),
                                NOXTLS_RETURN_BAD_DATA);
                }
            }
            /* A content type other than id-data. */
            at = find_nth(msg, len, data_oid, sizeof(data_oid), 0U);
            LB_CHECK(at < len);
            msg[at + sizeof(data_oid) - 1U] = 0x02U;
            LB_CHECK_EQ(dec(msg, len, &ec_cert, s_ec2.key, s_ec2.key_len, plain, sizeof(plain), &out_len),
                        NOXTLS_RETURN_BAD_DATA);
        }
        (void)noxtls_x509_certificate_free(&ec_cert);
    }
#endif
    (void)noxtls_x509_certificate_free(&ca);
    return 0;
#else
    return LB_SKIP;
#endif
}

/** openssl cms -encrypt output, decrypted by NoxTLS. */
static int t_ext_env(void)
{
#if NOXTLS_FEATURE_CMS && NOXTLS_FEATURE_AES_CBC
    static const char *names[] = { "ossl_env_ec.der", "ossl_env_ec128.der",
#if NOXTLS_FEATURE_RSA_OAEP
                                   "ossl_env_rsa.der", "ossl_env_rsa_sha1.der",
#endif
    };
#if NOXTLS_FEATURE_AES_GCM
    static const struct {
        const char *name;
        int ec;
    } k_gcm[] = {
        { "ossl_aenv_ec.der", 1 },
        { "ossl_aenv_ec128.der", 1 },
        { "ossl_aenv_ec192.der", 1 },
#if NOXTLS_FEATURE_RSA_OAEP
        { "ossl_aenv_rsa.der", 0 },
        { "ossl_aenv_rsa128.der", 0 },
        { "ossl_aenv_rsa192.der", 0 },
#endif
    };
#endif
    static uint8_t cert_der[2048];
    static uint8_t content[256];
    static uint8_t plain[4096];
    x509_certificate_t cert;
    uint32_t content_len;
    uint32_t i;

    LB_RUN(keys_init());
    content_len = load("env_content.bin", content, sizeof(content));
    LB_CHECK(content_len != 0U);
    for(i = 0U; i < (sizeof(names) / sizeof(names[0])); i++) {
        int ec = (i < 2U) ? 1 : 0;
        uint32_t cert_len = load(ec ? "env_ec_cert.der" : "env_rsa_cert.der", cert_der, sizeof(cert_der));
        uint32_t len = load(names[i], s_buf, BUF_LEN);
        uint32_t out_len = 0U;
        LB_CHECK(len != 0U);
        (void)noxtls_x509_certificate_init(&cert);
        LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, cert_der, cert_len));
        LB_CHECK_EQ(noxtls_cms_decrypt(s_buf, len, &cert, ec ? s_ec2.key : s_rsa.key,
                                       ec ? s_ec2.key_len : s_rsa.key_len, plain, sizeof(plain), &out_len),
                    NOXTLS_RETURN_NOT_SUPPORTED);
        LB_CHECK_OK(noxtls_cms_decrypt_unauthenticated_cbc(s_buf, len, &cert, ec ? s_ec2.key : s_rsa.key,
                                                           ec ? s_ec2.key_len : s_rsa.key_len, plain,
                                                           sizeof(plain), &out_len));
        LB_CHECK_EQ(out_len, content_len);
        LB_CHECK(memcmp(plain, content, content_len) == 0);
        (void)noxtls_x509_certificate_free(&cert);
    }
#if NOXTLS_FEATURE_AES_GCM
    /* AuthEnvelopedData needs OpenSSL 3; the script only writes these then. */
    for(i = 0U; i < (sizeof(k_gcm) / sizeof(k_gcm[0])); i++) {
        int ec = k_gcm[i].ec;
        uint32_t cert_len = load(ec ? "env_ec_cert.der" : "env_rsa_cert.der", cert_der, sizeof(cert_der));
        uint32_t len = load(k_gcm[i].name, s_buf, BUF_LEN);
        uint32_t out_len = 0U;
        if(len == 0U) {
            continue;
        }
        (void)noxtls_x509_certificate_init(&cert);
        LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, cert_der, cert_len));
        LB_CHECK_OK(noxtls_cms_decrypt(s_buf, len, &cert, ec ? s_ec2.key : s_rsa.key,
                                       ec ? s_ec2.key_len : s_rsa.key_len, plain, sizeof(plain), &out_len));
        LB_CHECK_EQ(out_len, content_len);
        LB_CHECK(memcmp(plain, content, content_len) == 0);
        (void)noxtls_x509_certificate_free(&cert);
    }
#endif
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- PKCS#12 -------------------------------------------------------------- */

#if NOXTLS_FEATURE_PKCS12
/* openssl pkcs12 -export (password "noxtls"): 3DES with SHA-1 MAC, and AES with SHA-256 MAC. */
static const uint8_t k_p12_legacy[] = {
    0x30, 0x82, 0x03, 0x7A, 0x02, 0x01, 0x03, 0x30, 0x82, 0x03, 0x40, 0x06, 0x09, 0x2A, 0x86, 0x48,
    0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x82, 0x03, 0x31, 0x04, 0x82, 0x03, 0x2D, 0x30, 0x82,
    0x03, 0x29, 0x30, 0x82, 0x02, 0x1F, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07,
    0x06, 0xA0, 0x82, 0x02, 0x10, 0x30, 0x82, 0x02, 0x0C, 0x02, 0x01, 0x00, 0x30, 0x82, 0x02, 0x05,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0x30, 0x1C, 0x06, 0x0A, 0x2A,
    0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x03, 0x30, 0x0E, 0x04, 0x08, 0xBC, 0x54, 0xC8,
    0x8F, 0xEB, 0x39, 0x8A, 0x24, 0x02, 0x02, 0x08, 0x00, 0x80, 0x82, 0x01, 0xD8, 0xBB, 0x46, 0x5C,
    0x54, 0x70, 0x40, 0xD1, 0xF4, 0xA0, 0xF9, 0xA7, 0x30, 0x0D, 0xEE, 0x03, 0x7A, 0xBF, 0xA4, 0xE9,
    0x0F, 0xCC, 0xA6, 0x84, 0xB1, 0x76, 0x76, 0x60, 0x50, 0x8E, 0x7A, 0x2F, 0x14, 0x97, 0xF5, 0x68,
    0x22, 0x10, 0xB6, 0x41, 0x5F, 0x15, 0xB5, 0x34, 0x04, 0xCF, 0x53, 0xE7, 0xC6, 0x70, 0xFA, 0xF0,
    0x57, 0xD2, 0x31, 0xCA, 0x92, 0x28, 0x11, 0x57, 0xDF, 0xB3, 0x5D, 0xC6, 0xCD, 0x5E, 0x67, 0x08,
    0xE7, 0xD5, 0x53, 0x06, 0x23, 0xED, 0xDC, 0xDE, 0xB6, 0x84, 0xB3, 0xA0, 0x3C, 0xC2, 0x40, 0x7E,
    0xC9, 0xA0, 0xBF, 0xBE, 0x94, 0x70, 0x3C, 0x8A, 0xAE, 0x8B, 0x3A, 0x26, 0x85, 0x75, 0x47, 0x18,
    0x95, 0x75, 0x83, 0x17, 0x29, 0x52, 0x5B, 0x59, 0x92, 0xD7, 0x8A, 0x8D, 0x41, 0x36, 0x83, 0x2D,
    0xBC, 0xC6, 0x1B, 0x70, 0x10, 0xAB, 0x12, 0xF1, 0xDD, 0x94, 0xCD, 0x22, 0xB1, 0xD6, 0x65, 0x0A,
    0x45, 0x7F, 0x0A, 0x46, 0x53, 0xCD, 0xF3, 0x8F, 0xC6, 0xED, 0x09, 0x43, 0x75, 0x78, 0xB1, 0x87,
    0xC2, 0x1C, 0x18, 0xD1, 0x99, 0x78, 0xEA, 0x69, 0xA3, 0x97, 0x4B, 0x0D, 0x17, 0xB0, 0x20, 0x5C,
    0x3C, 0xF7, 0xBE, 0x0A, 0x69, 0x90, 0x5C, 0xF2, 0x87, 0x38, 0xDA, 0xCD, 0xEC, 0x2E, 0x18, 0x3A,
    0x6D, 0xA8, 0x2F, 0xC6, 0xAB, 0xB0, 0x6D, 0xDA, 0xFD, 0x1C, 0x95, 0x2C, 0x5F, 0x3F, 0x5A, 0x82,
    0x0A, 0x7C, 0xDA, 0x01, 0xEA, 0xF7, 0x00, 0xD3, 0x45, 0xB5, 0x65, 0x3B, 0xAD, 0x4F, 0xCC, 0x38,
    0x2D, 0x8F, 0xEC, 0xCB, 0x43, 0x35, 0x77, 0x7E, 0xE5, 0x75, 0x28, 0x8C, 0x9E, 0xBF, 0xDB, 0xBF,
    0x1B, 0x45, 0xAB, 0x8E, 0x07, 0x91, 0x26, 0x1A, 0xBF, 0x2C, 0xEC, 0xC5, 0x8F, 0x3A, 0xD1, 0x0F,
    0x49, 0x62, 0x86, 0x92, 0xFC, 0x72, 0x19, 0x5F, 0xBC, 0x97, 0xD9, 0x32, 0x4D, 0x46, 0xF0, 0x48,
    0xAB, 0x1C, 0x1A, 0x28, 0x8C, 0x32, 0xD9, 0x1C, 0xB0, 0xC5, 0xF2, 0x39, 0xC8, 0x6C, 0x43, 0xCF,
    0x34, 0x62, 0x9C, 0x7C, 0x15, 0x5E, 0xD3, 0xFC, 0xAA, 0x39, 0x46, 0xC0, 0x13, 0xA7, 0x80, 0x61,
    0x5D, 0x79, 0x50, 0x0D, 0xBF, 0xFF, 0x39, 0x03, 0x3E, 0xCE, 0x28, 0xE7, 0x38, 0x4B, 0x31, 0x45,
    0xF7, 0xE1, 0xF9, 0x6B, 0xF2, 0xCC, 0xAD, 0x53, 0x9C, 0xB6, 0x4C, 0xD7, 0xFA, 0x85, 0xC2, 0x0A,
    0x17, 0x19, 0x92, 0x72, 0x80, 0x4D, 0x28, 0x24, 0x59, 0x5C, 0x03, 0x48, 0xA0, 0xA2, 0x32, 0x89,
    0xD4, 0x3A, 0x4F, 0x4B, 0xA8, 0xB6, 0xBE, 0x5A, 0x45, 0xF7, 0xBF, 0xCC, 0x50, 0xFB, 0xBF, 0x6C,
    0x60, 0xD0, 0xE7, 0x5A, 0x42, 0xED, 0x09, 0x1F, 0xCA, 0x4A, 0x08, 0x7D, 0x43, 0x6D, 0xEE, 0x0C,
    0xAE, 0x2D, 0xBA, 0xD6, 0x09, 0x95, 0xD0, 0xF2, 0x76, 0x87, 0xA9, 0xD1, 0x86, 0x48, 0xEB, 0xFB,
    0xF3, 0xC1, 0x9C, 0xF7, 0xB2, 0xEA, 0xB4, 0xA2, 0xEC, 0x25, 0xD3, 0x80, 0x6B, 0x41, 0x9F, 0xCC,
    0xCD, 0xE1, 0x2F, 0xD9, 0xB8, 0xC3, 0xA1, 0xFA, 0xA7, 0x8E, 0x2F, 0x1B, 0x19, 0x42, 0x2E, 0xA3,
    0x6B, 0xAB, 0x2B, 0x5D, 0x45, 0xE3, 0x3B, 0x2F, 0xF1, 0xDD, 0x83, 0xF7, 0x82, 0x6A, 0xE8, 0x9A,
    0x04, 0x28, 0xB1, 0xFB, 0x90, 0x28, 0xC7, 0x22, 0x79, 0x20, 0x8D, 0x09, 0x99, 0xE7, 0x61, 0xF4,
    0x33, 0x3A, 0x02, 0x3B, 0x94, 0xF7, 0x03, 0x4A, 0x92, 0x14, 0x60, 0x1D, 0x49, 0xF2, 0x7C, 0x87,
    0x14, 0xA6, 0xA9, 0x85, 0x40, 0x30, 0x82, 0x01, 0x02, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
    0x0D, 0x01, 0x07, 0x01, 0xA0, 0x81, 0xF4, 0x04, 0x81, 0xF1, 0x30, 0x81, 0xEE, 0x30, 0x81, 0xEB,
    0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x02, 0xA0, 0x81, 0xB4,
    0x30, 0x81, 0xB1, 0x30, 0x1C, 0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01,
    0x03, 0x30, 0x0E, 0x04, 0x08, 0x50, 0x63, 0x79, 0x1A, 0x22, 0x50, 0x9D, 0x74, 0x02, 0x02, 0x08,
    0x00, 0x04, 0x81, 0x90, 0x77, 0x06, 0x03, 0x93, 0xA1, 0x2C, 0x91, 0xFF, 0xD0, 0x3E, 0x31, 0x4F,
    0x23, 0x1C, 0xF1, 0xEC, 0x7E, 0x59, 0x84, 0x58, 0xD6, 0x39, 0x6C, 0x79, 0x44, 0x64, 0x39, 0x66,
    0x10, 0x51, 0xBE, 0x42, 0x51, 0x11, 0xCF, 0xF1, 0xD6, 0x66, 0x61, 0x43, 0x4C, 0x31, 0x66, 0xA4,
    0x46, 0xC1, 0xE9, 0x04, 0xE3, 0xAC, 0x47, 0xD4, 0x02, 0x2C, 0x58, 0x1B, 0xBB, 0xD6, 0xCB, 0x06,
    0x95, 0xC6, 0x8A, 0xEB, 0x48, 0x94, 0x5C, 0x33, 0x5B, 0x73, 0xC3, 0xBA, 0x03, 0xBA, 0xBF, 0x4A,
    0x8C, 0x4E, 0x66, 0xC0, 0xF9, 0xB0, 0x61, 0x9B, 0x0A, 0x96, 0xFE, 0x5E, 0xAC, 0xB7, 0x48, 0x89,
    0xA3, 0xC0, 0xE5, 0x85, 0xD9, 0x8C, 0x81, 0x44, 0x48, 0xFD, 0x78, 0xF7, 0xD5, 0xB1, 0x5A, 0xDB,
    0xDA, 0xD6, 0xC2, 0xF3, 0x55, 0xED, 0x42, 0xE4, 0x7B, 0x17, 0x44, 0x6C, 0x74, 0x60, 0xB6, 0xD2,
    0x7B, 0x23, 0xC4, 0xAD, 0xE7, 0xB1, 0xF3, 0x15, 0xB0, 0x0D, 0x42, 0x8F, 0x74, 0x8A, 0x98, 0xDC,
    0x8F, 0xF3, 0x19, 0xB5, 0x31, 0x25, 0x30, 0x23, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
    0x01, 0x09, 0x15, 0x31, 0x16, 0x04, 0x14, 0x89, 0x65, 0x97, 0x64, 0x40, 0x4C, 0x39, 0x8F, 0x29,
    0x43, 0xBF, 0x03, 0xEA, 0xFF, 0xE0, 0xA9, 0xB8, 0x4E, 0x3F, 0x96, 0x30, 0x31, 0x30, 0x21, 0x30,
    0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14, 0x71, 0xA0, 0x3A, 0xC0,
    0x48, 0x30, 0x1A, 0x9E, 0x7B, 0xFD, 0x9A, 0x2D, 0xF5, 0xA0, 0x56, 0xDA, 0x21, 0x16, 0xC5, 0x47,
    0x04, 0x08, 0x79, 0xAD, 0x8C, 0x45, 0x95, 0x64, 0xC8, 0x42, 0x02, 0x02, 0x08, 0x00,
};
static const uint8_t k_p12_aes[] = {
    0x30, 0x82, 0x04, 0x0C, 0x02, 0x01, 0x03, 0x30, 0x82, 0x03, 0xC2, 0x06, 0x09, 0x2A, 0x86, 0x48,
    0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x82, 0x03, 0xB3, 0x04, 0x82, 0x03, 0xAF, 0x30, 0x82,
    0x03, 0xAB, 0x30, 0x82, 0x02, 0x62, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07,
    0x06, 0xA0, 0x82, 0x02, 0x53, 0x30, 0x82, 0x02, 0x4F, 0x02, 0x01, 0x00, 0x30, 0x82, 0x02, 0x48,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0x30, 0x57, 0x06, 0x09, 0x2A,
    0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D, 0x30, 0x4A, 0x30, 0x29, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C, 0x30, 0x1C, 0x04, 0x08, 0xB5, 0xE7, 0xA4, 0x21, 0x42,
    0x47, 0xDE, 0xD4, 0x02, 0x02, 0x08, 0x00, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7,
    0x0D, 0x02, 0x09, 0x05, 0x00, 0x30, 0x1D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x01, 0x02, 0x04, 0x10, 0x20, 0x60, 0xB3, 0x41, 0x4B, 0xFC, 0x57, 0x87, 0x0E, 0xDA, 0xA1, 0x5A,
    0x95, 0x0F, 0x4C, 0xF1, 0x80, 0x82, 0x01, 0xE0, 0x73, 0x0C, 0xB0, 0x93, 0x35, 0xF2, 0xF0, 0x29,
    0x94, 0x1C, 0x58, 0x76, 0x34, 0x74, 0x5D, 0x0C, 0x73, 0x3C, 0x92, 0xA4, 0x13, 0x67, 0x08, 0x54,
    0xF3, 0xD6, 0xA6, 0xBD, 0x15, 0x0C, 0xB4, 0xB7, 0x27, 0x57, 0x7F, 0x3B, 0x2B, 0x63, 0xBE, 0x03,
    0x7B, 0xE5, 0xC3, 0x00, 0x6B, 0x9C, 0x68, 0x9F, 0x7F, 0x78, 0x30, 0xA7, 0xA2, 0x7D, 0x62, 0xD3,
    0xB4, 0x77, 0xA6, 0x8D, 0x04, 0xA5, 0x7D, 0x0D, 0xAF, 0xAB, 0x44, 0x51, 0x21, 0xAC, 0x74, 0xB7,
    0xB7, 0xA1, 0xD6, 0x65, 0xDF, 0x25, 0x09, 0x29, 0xB1, 0xFD, 0x52, 0xA2, 0x1C, 0xEA, 0x99, 0x1F,
    0x90, 0xA2, 0x38, 0xA9, 0xF1, 0xCF, 0x59, 0x6E, 0xCB, 0x84, 0xBA, 0x59, 0x0B, 0x3C, 0xC9, 0x95,
    0xB7, 0xAA, 0x24, 0x2E, 0x07, 0x37, 0xF8, 0xD5, 0x92, 0x14, 0x89, 0x68, 0x71, 0x89, 0x08, 0xCE,
    0x0D, 0x71, 0xEE, 0x13, 0x4D, 0xB9, 0x04, 0x68, 0xAD, 0x39, 0x4B, 0x2B, 0x69, 0x68, 0xE5, 0x8A,
    0xE5, 0x48, 0x18, 0xF9, 0x8C, 0x01, 0xC2, 0xFB, 0x9D, 0x9A, 0xCE, 0xA8, 0x77, 0xF1, 0x27, 0xC0,
    0x2D, 0xE1, 0xFE, 0x03, 0xE9, 0xA3, 0xA0, 0xB6, 0x22, 0xDA, 0x59, 0x77, 0x94, 0xAA, 0xC3, 0xA1,
    0xC4, 0x18, 0xD5, 0xAD, 0xAF, 0x3A, 0x0A, 0x32, 0xA6, 0x70, 0x2A, 0x6D, 0x67, 0xC9, 0xB5, 0x7D,
    0x7E, 0xE9, 0xAB, 0x31, 0xB9, 0x73, 0x62, 0xCC, 0xD5, 0x68, 0xE9, 0x7D, 0x54, 0x47, 0x56, 0x53,
    0x5F, 0x96, 0x9F, 0xE5, 0xFB, 0xA1, 0x99, 0xA1, 0xA7, 0xAF, 0x6A, 0x44, 0xC0, 0x52, 0x5A, 0x60,
    0x5F, 0x53, 0xBB, 0x93, 0x0D, 0x6E, 0xC8, 0x9B, 0x8E, 0x5A, 0x26, 0xC9, 0xCB, 0x2F, 0xF9, 0x60,
    0x63, 0x57, 0xE7, 0xA6, 0xE6, 0x3A, 0xEC, 0x53, 0x8D, 0x0D, 0x8C, 0xAE, 0x3F, 0x7B, 0xF5, 0x85,
    0xDA, 0x30, 0x76, 0x62, 0x90, 0x93, 0xE3, 0x27, 0xCB, 0x76, 0xB7, 0x36, 0x8A, 0xB4, 0xFB, 0x1F,
    0xA0, 0x9C, 0xD3, 0x81, 0x32, 0x35, 0x9C, 0xE7, 0x1F, 0x2D, 0x84, 0xCD, 0x88, 0x23, 0x51, 0x8B,
    0x85, 0xEA, 0x79, 0xD4, 0x35, 0x65, 0xF6, 0x06, 0x33, 0x22, 0x06, 0xF1, 0x57, 0x3D, 0x60, 0xBE,
    0x98, 0x27, 0x12, 0x7A, 0x5B, 0x91, 0xA1, 0xB2, 0x78, 0x7A, 0xD9, 0xC0, 0x46, 0xE9, 0x8D, 0xE6,
    0xCC, 0x27, 0x83, 0x9D, 0x1A, 0x9D, 0x33, 0xA1, 0x15, 0x86, 0x23, 0x10, 0x01, 0xCD, 0xCF, 0xC2,
    0x03, 0xFE, 0x1B, 0x5C, 0x87, 0x80, 0xAB, 0xFB, 0xE2, 0xFB, 0x25, 0x37, 0xD7, 0xDC, 0x9B, 0x39,
    0x5F, 0x22, 0x22, 0x03, 0x25, 0xBD, 0xA8, 0x68, 0x74, 0x9B, 0xA8, 0x71, 0x04, 0x2F, 0xA8, 0xF2,
    0xA3, 0xC4, 0x69, 0xA4, 0x23, 0xC5, 0xA9, 0x9B, 0x37, 0x90, 0x28, 0x90, 0x15, 0x26, 0xC7, 0x98,
    0xF2, 0x38, 0x17, 0x50, 0x0F, 0x76, 0x18, 0x6C, 0x46, 0x91, 0xFF, 0x3E, 0x96, 0x7E, 0x3A, 0xBA,
    0xDA, 0xAA, 0x88, 0x96, 0x83, 0xFC, 0xE6, 0x92, 0x05, 0x34, 0x4D, 0x4B, 0x4D, 0xDE, 0x3B, 0xB4,
    0xA0, 0x9B, 0x0F, 0x75, 0x3E, 0xBC, 0xAE, 0x58, 0x59, 0xB4, 0xA0, 0x4F, 0x99, 0x06, 0xD8, 0xEF,
    0xCD, 0xE3, 0xBD, 0x91, 0x5B, 0x74, 0x6B, 0x54, 0x3F, 0x0B, 0xFD, 0x86, 0xB1, 0x74, 0x87, 0x83,
    0xD3, 0xF6, 0xE0, 0x6A, 0x96, 0x5F, 0x5C, 0x46, 0xD1, 0xAE, 0x41, 0x60, 0x37, 0x77, 0xBC, 0x4A,
    0x43, 0xA0, 0x0C, 0xC6, 0xF2, 0x82, 0x05, 0xD6, 0xE1, 0x98, 0x4E, 0xB9, 0x56, 0xA4, 0x41, 0xD3,
    0xF7, 0x47, 0x32, 0xE4, 0xFE, 0x9E, 0x16, 0xE1, 0x30, 0x82, 0x01, 0x41, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x82, 0x01, 0x32, 0x04, 0x82, 0x01, 0x2E, 0x30,
    0x82, 0x01, 0x2A, 0x30, 0x82, 0x01, 0x26, 0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01,
    0x0C, 0x0A, 0x01, 0x02, 0xA0, 0x81, 0xEF, 0x30, 0x81, 0xEC, 0x30, 0x57, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D, 0x30, 0x4A, 0x30, 0x29, 0x06, 0x09, 0x2A, 0x86, 0x48,
    0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C, 0x30, 0x1C, 0x04, 0x08, 0xB2, 0x08, 0xF6, 0x8D, 0x40, 0x12,
    0x33, 0xF3, 0x02, 0x02, 0x08, 0x00, 0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
    0x02, 0x09, 0x05, 0x00, 0x30, 0x1D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01,
    0x2A, 0x04, 0x10, 0x73, 0x61, 0x7E, 0x59, 0xC3, 0x96, 0xC7, 0xC6, 0x13, 0x9A, 0xB5, 0xCE, 0x38,
    0xCE, 0x1C, 0xA6, 0x04, 0x81, 0x90, 0x58, 0x79, 0x61, 0x2E, 0xF4, 0x24, 0xC8, 0xF2, 0xC6, 0xED,
    0x72, 0x2D, 0x1A, 0x15, 0x27, 0x5E, 0x51, 0xC3, 0x2A, 0x3C, 0xD8, 0x27, 0x40, 0x5C, 0x44, 0x21,
    0x2D, 0x32, 0x3F, 0xD5, 0x9D, 0xA1, 0x86, 0xE0, 0xAE, 0xA6, 0x02, 0xF7, 0xB9, 0xA3, 0xBA, 0x1D,
    0x9C, 0x89, 0x5E, 0x89, 0x05, 0x6A, 0x42, 0x0D, 0xCE, 0x5B, 0x1C, 0x77, 0xBC, 0x33, 0xBE, 0x1C,
    0xAE, 0x84, 0x2D, 0x85, 0x9B, 0x46, 0x45, 0x52, 0x01, 0xA3, 0x53, 0xC1, 0xD0, 0x13, 0x87, 0xBD,
    0x4A, 0xE3, 0x7D, 0xD9, 0x7D, 0x35, 0x32, 0x66, 0x0A, 0xDE, 0x1B, 0xE8, 0xD7, 0x43, 0x14, 0x17,
    0xAF, 0xE7, 0xBD, 0x0D, 0xD9, 0x2B, 0xB2, 0x02, 0x48, 0xFA, 0xA2, 0x2E, 0x4E, 0x5D, 0x16, 0x25,
    0x2E, 0x1F, 0x65, 0x4A, 0xBD, 0xBB, 0x54, 0xA1, 0xD1, 0x16, 0xEF, 0xB6, 0x69, 0xFD, 0x20, 0xBA,
    0xD2, 0x9E, 0x96, 0x99, 0x6A, 0x01, 0x03, 0x8B, 0x03, 0x30, 0x2F, 0x57, 0xB1, 0xF7, 0xA5, 0xF2,
    0x93, 0xDE, 0xCA, 0x4D, 0x2F, 0xE9, 0x31, 0x25, 0x30, 0x23, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
    0xF7, 0x0D, 0x01, 0x09, 0x15, 0x31, 0x16, 0x04, 0x14, 0x89, 0x65, 0x97, 0x64, 0x40, 0x4C, 0x39,
    0x8F, 0x29, 0x43, 0xBF, 0x03, 0xEA, 0xFF, 0xE0, 0xA9, 0xB8, 0x4E, 0x3F, 0x96, 0x30, 0x41, 0x30,
    0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    0x04, 0x20, 0x66, 0x9B, 0x23, 0x1A, 0xC8, 0xD8, 0xA4, 0xD5, 0x86, 0x42, 0xB7, 0x71, 0x97, 0xD2,
    0xDE, 0x43, 0x81, 0x40, 0x0D, 0x49, 0x11, 0x98, 0x23, 0xF5, 0xBE, 0x6B, 0xDF, 0x33, 0x0E, 0xFF,
    0x76, 0x40, 0x04, 0x08, 0x8A, 0x7A, 0xDB, 0x38, 0x21, 0xEC, 0x6E, 0x6B, 0x02, 0x02, 0x08, 0x00,
};

static noxtls_return_t p12_open(const uint8_t *pfx, uint32_t len, const char *pw, uint8_t *out,
                                uint32_t cap, noxtls_pkcs12_contents_t *c)
{
    return noxtls_pkcs12_parse(pfx, len, (const uint8_t *)pw, (uint32_t)strlen(pw), out, cap, c);
}

/** The imported key signs and the imported certificate verifies it. */
static int p12_key_matches(const noxtls_pkcs12_contents_t *c)
{
    x509_certificate_t cert;
    noxtls_x509_signer_t signer;
    static uint8_t sig[600];
    uint32_t sig_len = 0U;

    LB_CHECK(c->key != NULL);
    LB_CHECK_EQ(c->key_cert, 0);
    (void)noxtls_x509_certificate_init(&cert);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, c->cert[0], c->cert_len[0]));
    LB_CHECK_OK(noxtls_x509_signer_init_key(&signer, c->key, c->key_len, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_signer_sign(&signer, c->cert[0], 32U, sig, sizeof(sig), &sig_len));
    {
        static const uint8_t oid_ecdsa[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U };
        LB_CHECK_OK(noxtls_x509_verify_data(&cert, oid_ecdsa, sizeof(oid_ecdsa), c->cert[0], 32U, sig, sig_len));
    }
    (void)noxtls_x509_certificate_free(&cert);
    return 0;
}
#endif

static int t_pkcs12(void)
{
#if NOXTLS_FEATURE_PKCS12
    static uint8_t out[8192];
    static uint8_t pfx[8192];
    static uint8_t mod[8192];
    noxtls_pkcs12_contents_t c;
    noxtls_pkcs12_create_params_t cp;
    const x509_certificate_t *certs[2];
    x509_certificate_t first;
    x509_certificate_t second;
    static uint8_t first_der[2048];
    uint8_t p8[256];
    uint32_t p8_len = 0U;
    uint32_t pfx_len = 0U;
    uint32_t i;

    LB_CHECK_OK(p12_open(k_p12_aes, sizeof(k_p12_aes), "noxtls", out, sizeof(out), &c));
    LB_CHECK_EQ(c.cert_count, 1U);
    LB_RUN(p12_key_matches(&c));
    LB_CHECK_EQ(p12_open(k_p12_aes, sizeof(k_p12_aes), "noxtlz", out, sizeof(out), &c), NOXTLS_RETURN_AUTH_FAILED);
    LB_CHECK(c.key == NULL);
#if NOXTLS_FEATURE_DES && NOXTLS_FEATURE_SHA1
    LB_CHECK_OK(p12_open(k_p12_legacy, sizeof(k_p12_legacy), "noxtls", out, sizeof(out), &c));
    LB_RUN(p12_key_matches(&c));
#else
    (void)k_p12_legacy;
#endif

    /* Export and import again, with a two-certificate chain and a non-ASCII password. */
    LB_CHECK_OK(p12_open(k_p12_aes, sizeof(k_p12_aes), "noxtls", out, sizeof(out), &c));
    LB_CHECK(c.key_len <= sizeof(p8));
    memcpy(p8, c.key, c.key_len);
    p8_len = c.key_len;
    memcpy(first_der, c.cert[0], c.cert_len[0]);
    (void)noxtls_x509_certificate_init(&first);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&first, first_der, c.cert_len[0]));
    (void)noxtls_x509_certificate_init(&second);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&second, lb_rsa_server_cert, lb_rsa_server_cert_len));
    certs[0] = &first;
    certs[1] = &second;
    memset(&cp, 0, sizeof(cp));
    cp.key = p8;
    cp.key_len = p8_len;
    cp.certs = certs;
    cp.cert_count = 2U;
    cp.password = (const uint8_t *)"pa\xC3\x9F";
    cp.password_len = 4U;
    cp.iterations = 2000U;
    LB_CHECK_OK(noxtls_pkcs12_create(&cp, pfx, sizeof(pfx), &pfx_len));
    save("nox.p12", pfx, pfx_len);
    cp.password = (const uint8_t *)"noxtls";
    cp.password_len = 6U;
    LB_CHECK_OK(noxtls_pkcs12_create(&cp, pfx, sizeof(pfx), &pfx_len));
    save("nox_ascii.p12", pfx, pfx_len);
    LB_CHECK_OK(p12_open(pfx, pfx_len, "noxtls", out, sizeof(out), &c));
    LB_CHECK_EQ(c.cert_count, 2U);
    LB_CHECK_EQ(c.key_len, p8_len);
    LB_CHECK(memcmp(c.key, p8, p8_len) == 0);
    LB_CHECK_EQ(c.cert_len[1], lb_rsa_server_cert_len);
    LB_RUN(p12_key_matches(&c));
    LB_CHECK_EQ(p12_open(pfx, pfx_len, "", out, sizeof(out), &c), NOXTLS_RETURN_AUTH_FAILED);
    LB_CHECK_EQ(p12_open(pfx, pfx_len, "noxtls", out, 10U, &c), NOXTLS_RETURN_BUFFER_TOO_SMALL);

    /* Truncation and any single-bit change are refused (or leave the content authenticated). */
    for(i = 1U; i < pfx_len; i += 7U) {
        LB_CHECK(p12_open(pfx, i, "noxtls", out, sizeof(out), &c) != NOXTLS_RETURN_SUCCESS);
    }
    for(i = 40U; i < (pfx_len - 120U); i += 97U) {
        memcpy(mod, pfx, pfx_len);
        mod[i] ^= 1U;
        LB_CHECK(p12_open(mod, pfx_len, "noxtls", out, sizeof(out), &c) != NOXTLS_RETURN_SUCCESS);
    }
    cp.iterations = 10U;
    LB_CHECK_EQ(noxtls_pkcs12_create(&cp, pfx, sizeof(pfx), &pfx_len), NOXTLS_RETURN_INVALID_PARAM);
    cp.iterations = 0U;
    LB_CHECK_EQ(noxtls_pkcs12_create(&cp, pfx, 200U, &pfx_len), NOXTLS_RETURN_BUFFER_TOO_SMALL);
    (void)noxtls_x509_certificate_free(&first);
    (void)noxtls_x509_certificate_free(&second);
    return 0;
#else
    return LB_SKIP;
#endif
}

/* ---- Key derivation work budget ------------------------------------------ */

#if NOXTLS_FEATURE_PBKDF2 && NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_SHA1
/** Parse an EncryptedPrivateKeyInfo with PBKDF2-HMAC-SHA1, AES-CBC (arc 0x02: 128, 0x2A: 256). */
static noxtls_return_t pbes2_with(uint32_t iterations, uint8_t aes_arc)
{
    uint8_t der[] = {
        0x30, 0x6E, 0x30, 0x4A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D, 0x30, 0x3D,
        0x30, 0x1C, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C, 0x30, 0x0F,
        0x04, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x02, 0x03, 0, 0, 0,        /* salt, iterationCount */
        0x30, 0x1D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0, 0x04, 0x10,
        1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
        0x04, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    x509_private_key_t key;
    noxtls_return_t rc;

    der[44] = (uint8_t)(iterations >> 16U);
    der[45] = (uint8_t)(iterations >> 8U);
    der[46] = (uint8_t)iterations;
    der[59] = aes_arc;
    (void)noxtls_x509_private_key_init(&key);
    rc = noxtls_x509_private_key_parse_der_with_password(&key, der, sizeof(der), (const uint8_t *)"pw", 2U);
    (void)noxtls_x509_private_key_free(&key);
    return rc;
}
#endif

/** Iteration counts from a file are bounded, in hash blocks, before any derivation. */
static int t_kdf_budget(void)
{
#if NOXTLS_FEATURE_PBKDF2 && NOXTLS_FEATURE_AES_CBC
    int ran = 0;
#if NOXTLS_FEATURE_SHA1
    /* 20 octet hash: AES-128 takes one block per iteration, AES-256 two. */
    LB_CHECK_EQ(pbes2_with(8000000U, 0x02U), NOXTLS_RETURN_NOT_SUPPORTED);
    LB_CHECK_EQ(pbes2_with(NOXTLS_CERT_KDF_MAX_WORK + 1U, 0x02U), NOXTLS_RETURN_NOT_SUPPORTED);
    LB_CHECK_EQ(pbes2_with((NOXTLS_CERT_KDF_MAX_WORK / 2U) + 1U, 0x2AU), NOXTLS_RETURN_NOT_SUPPORTED);
    /* Within the budget the (random) ciphertext is derived, decrypted and rejected. */
    LB_CHECK(pbes2_with(NOXTLS_CERT_KDF_MAX_WORK / 2U, 0x2AU) != NOXTLS_RETURN_NOT_SUPPORTED);
    LB_CHECK(pbes2_with((NOXTLS_CERT_KDF_MAX_WORK / 2U) + 1U, 0x02U) != NOXTLS_RETURN_NOT_SUPPORTED);
    ran = 1;
#endif
#if NOXTLS_FEATURE_KEY_WRITE
    {
        static const uint8_t pw[] = "correct horse";
        x509_private_key_t key;
        x509_private_key_t back;
        noxtls_key_material_t m;
        rsa_key_t rsa;
        uint32_t n = 0U;

        LB_RUN(keys_init());
        (void)noxtls_x509_private_key_init(&key);
        LB_CHECK_OK(noxtls_x509_private_key_parse_der(&key, s_ec.key, s_ec.key_len));
        LB_CHECK_OK(noxtls_key_material_from_private_key(&key, &rsa, &m));
        LB_CHECK_EQ(noxtls_key_write_encrypted_pkcs8_der(&m, pw, sizeof(pw) - 1U, NOXTLS_CERT_KDF_MAX_WORK + 1U,
                                                         s_buf, BUF_LEN, &n), NOXTLS_RETURN_INVALID_PARAM);
        /* The default count is within the budget. */
        LB_CHECK_OK(noxtls_key_write_encrypted_pkcs8_der(&m, pw, sizeof(pw) - 1U, 0U, s_buf, BUF_LEN, &n));
        (void)noxtls_x509_private_key_init(&back);
        LB_CHECK_OK(noxtls_x509_private_key_parse_der_with_password(&back, s_buf, n, pw, sizeof(pw) - 1U));
        (void)noxtls_x509_private_key_free(&back);
        (void)noxtls_x509_private_key_free(&key);
        ran = 1;
    }
#endif
#if NOXTLS_FEATURE_PKCS12
    {
        static uint8_t pfx[sizeof(k_p12_aes) + 1U];
        static uint8_t out[8192];
        noxtls_pkcs12_contents_t c;
        noxtls_pkcs12_create_params_t cp;
        x509_certificate_t cert;
        const x509_certificate_t *certs[1];
        static uint8_t p8[256];
        static uint8_t cert_der[2048];
        uint32_t pfx_len = 0U;
        uint32_t work = NOXTLS_CERT_KDF_MAX_WORK + 1U;
        uint32_t i;

        /* MacData ends "02 02 08 00"; ask for a three octet count instead. */
        memcpy(pfx, k_p12_aes, sizeof(k_p12_aes) - 4U);
        i = sizeof(k_p12_aes) - 4U;
        pfx[i] = 0x02U;
        pfx[i + 1U] = 0x03U;
        pfx[i + 2U] = (uint8_t)(work >> 16U);
        pfx[i + 3U] = (uint8_t)(work >> 8U);
        pfx[i + 4U] = (uint8_t)work;
        pfx[3] += 1U;                                   /* PFX length */
        for(i = sizeof(k_p12_aes) - 80U; i < sizeof(k_p12_aes); i++) {
            if((pfx[i] == 0x30U) && (pfx[i + 1U] == 0x41U) && (pfx[i + 2U] == 0x30U) && (pfx[i + 3U] == 0x31U)) {
                pfx[i + 1U] = 0x42U;                    /* MacData length */
                break;
            }
        }
        LB_CHECK(i < sizeof(k_p12_aes));
        LB_CHECK_EQ(p12_open(pfx, sizeof(pfx), "noxtls", out, sizeof(out), &c), NOXTLS_RETURN_NOT_SUPPORTED);

        /* The largest count create() accepts still imports. */
        LB_CHECK_OK(p12_open(k_p12_aes, sizeof(k_p12_aes), "noxtls", out, sizeof(out), &c));
        LB_CHECK(c.key_len <= sizeof(p8));
        memcpy(p8, c.key, c.key_len);
        memcpy(cert_der, c.cert[0], c.cert_len[0]);
        (void)noxtls_x509_certificate_init(&cert);
        LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&cert, cert_der, c.cert_len[0]));
        certs[0] = &cert;
        memset(&cp, 0, sizeof(cp));
        cp.key = p8;
        cp.key_len = c.key_len;
        cp.certs = certs;
        cp.cert_count = 1U;
        cp.password = (const uint8_t *)"noxtls";
        cp.password_len = 6U;
        cp.iterations = (NOXTLS_PKCS12_MAX_ITERATIONS / 4U) + 1U;
        LB_CHECK_EQ(noxtls_pkcs12_create(&cp, out, sizeof(out), &pfx_len), NOXTLS_RETURN_INVALID_PARAM);
        cp.iterations = NOXTLS_PKCS12_MAX_ITERATIONS / 4U;
        LB_CHECK_OK(noxtls_pkcs12_create(&cp, s_buf, BUF_LEN, &pfx_len));
        LB_CHECK_OK(p12_open(s_buf, pfx_len, "noxtls", out, sizeof(out), &c));
        (void)noxtls_x509_certificate_free(&cert);
        ran = 1;
    }
#endif
    return (ran != 0) ? 0 : LB_SKIP;
#else
    return LB_SKIP;
#endif
}

/** For openssl_interop.cmake: the CA private key (a test key) as DER. */
static int t_export_ca_key(void)
{
    save("ca_key.der", lb_ec_csr_key, lb_ec_csr_key_len);
    return 0;
}

static const lb_test_case_t s_tests[] = {
    { "x509_ca_dn", t_dn },
    { "x509_ca_cert_writer", t_cert_writer },
    { "x509_ca_serial_limits", t_serial_limits },
    { "x509_ca_legacy_time", t_legacy_generalized_time },
    { "x509_ca_csr_signers", t_csr_signers },
    { "x509_ca_mldsa", t_mldsa },
    { "x509_ca_legacy_csr_rsa", t_legacy_csr_rsa },
    { "x509_ca_issue", t_issue },
    { "x509_ca_crl", t_crl },
    { "x509_ca_ocsp", t_ocsp },
    { "x509_ca_cms", t_cms },
    { "x509_ca_cose_rfc9052", t_cose_rfc9052 },
    { "x509_ca_cose_roundtrip", t_cose_roundtrip },
    { "x509_ca_ext_csr", t_ext_csr },
    { "x509_ca_ext_ocsp", t_ext_ocsp },
    { "x509_ca_ext_cms", t_ext_cms },
    { "x509_ca_export_ca_key", t_export_ca_key },
    { "x509_ca_pss", t_pss },
    { "x509_ca_issue_limits", t_issue_limits },
    { "x509_ca_issue_empty_usage", t_issue_empty_usage },
    { "x509_ca_cms_signed_attrs", t_cms_signed_attrs },
    { "x509_ca_cms_auth_enveloped", t_cms_auth_enveloped },
    { "x509_ca_kdf_budget", t_kdf_budget },
    { "x509_ca_cms_auth_attrs", t_cms_auth_attrs },
    { "x509_ca_issue_names", t_issue_names },
    { "x509_ca_cms_consistency", t_cms_consistency },
    { "x509_ca_cms_enveloped", t_cms_enveloped },
    { "x509_ca_ext_enveloped", t_ext_env },
    { "x509_ca_pkcs12", t_pkcs12 },
};

int main(int argc, char **argv)
{
    if((argc > 2) && (strcmp(argv[1], "--artifacts") == 0)) {
        s_dir = argv[2];
        argv[2] = argv[0];
        argc -= 2;
        argv = &argv[2];
    }
    return lb_main(argc, argv, "x509_ca", s_tests, sizeof(s_tests) / sizeof(s_tests[0]));
}

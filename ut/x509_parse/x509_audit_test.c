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
* File:    x509_audit_test.c
* Summary: Regression tests for X.509 path validation, extension, CRL and encoding hardening
*****************************************************************************/
/** @file x509_audit_test.c
 * @brief Builds small certificates and CRLs in the test (Ed25519 and ECDSA P-256 issuers) and
 * checks: EKU / Key Usage presence, name constraints, path-building budget, trust anchor
 * constraints, strict ECDSA signature DER, mandatory Validity, strict extension walking,
 * IP-literal host matching, CRL extensions / scope / list order / issuer matching / coverage,
 * pure ML-DSA certificate signatures and the PEM buffer size helper.
 */
#include "lb_fixture.h"
#include "noxtls_config.h"
#include "common/noxtls_time.h"

#include <stdlib.h>
#include <string.h>

#include "certificates.h"
#include "asn1.h"
#include "utility/base64.h"
#include "pkc/rsa/noxtls_rsa.h"
#include "pkc/ed25519/noxtls_ed25519.h"
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif

/* 2037-01-01T00:00:00Z, inside every default validity window below. */
#define T_VALID 2114380800LL

#define KEY_EC 100  /* ECDSA P-256 key lb_ec_csr_key / lb_ec_csr_point */

static uint8_t s_tmp[32768];
static uint8_t s_tbs[32768];
#define SLOTS 40U
static uint8_t s_cert_buf[SLOTS][16384];
static uint32_t s_cert_len[SLOTS];
static x509_certificate_t s_certs[SLOTS];

/* ------------------------------------------------------------------------- */
/* Minimal DER builder                                                       */
/* ------------------------------------------------------------------------- */

/** Write tag || length || content at @p out (content may alias @p out). Returns bytes written. */
static uint32_t tlv(uint8_t *out, uint8_t tag, const uint8_t *c, uint32_t n)
{
    uint32_t h = 0U;
    uint8_t hdr[4];
    hdr[h++] = tag;
    if(n < 0x80U) {
        hdr[h++] = (uint8_t)n;
    } else if(n < 0x100U) {
        hdr[h++] = 0x81U;
        hdr[h++] = (uint8_t)n;
    } else {
        hdr[h++] = 0x82U;
        hdr[h++] = (uint8_t)(n >> 8);
        hdr[h++] = (uint8_t)n;
    }
    if(n > 0U) {
        memmove(&out[h], c, n);
    }
    memcpy(out, hdr, h);
    return h + n;
}

/** Append @p n bytes at out[*pos]. */
static void cat(uint8_t *out, uint32_t *pos, const uint8_t *c, uint32_t n)
{
    memcpy(&out[*pos], c, n);
    *pos += n;
}

/** Name with one CN attribute; @p str_tag 0x0C (UTF8String) or 0x13 (PrintableString). */
static uint32_t name_cn_tag(uint8_t *out, const char *cn, uint8_t str_tag)
{
    static const uint8_t oid_cn[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    uint8_t atv[160];
    uint32_t n = 0U;
    cat(atv, &n, oid_cn, sizeof(oid_cn));
    n += tlv(&atv[n], str_tag, (const uint8_t *)cn, (uint32_t)strlen(cn));
    n = tlv(atv, 0x30U, atv, n);
    n = tlv(atv, 0x31U, atv, n);
    return tlv(out, 0x30U, atv, n);
}

static uint32_t name_cn(uint8_t *out, const char *cn)
{
    return name_cn_tag(out, cn, 0x0CU);
}

/** Extension TLV. */
static uint32_t ext(uint8_t *out, const uint8_t *oid, uint32_t oid_len, int critical,
                    const uint8_t *val, uint32_t val_len)
{
    static const uint8_t crit_true[] = { 0x01, 0x01, 0xFF };
    static uint8_t body[16384];
    uint32_t n = 0U;
    n += tlv(&body[n], 0x06U, oid, oid_len);
    if(critical != 0) {
        cat(body, &n, crit_true, sizeof(crit_true));
    }
    n += tlv(&body[n], 0x04U, val, val_len);
    return tlv(out, 0x30U, body, n);
}

static const uint8_t k_oid_bc[] = { 0x55, 0x1D, 0x13 };
static const uint8_t k_oid_ku[] = { 0x55, 0x1D, 0x0F };
static const uint8_t k_oid_eku[] = { 0x55, 0x1D, 0x25 };
static const uint8_t k_oid_san[] = { 0x55, 0x1D, 0x11 };
static const uint8_t k_oid_nc[] = { 0x55, 0x1D, 0x1E };
static const uint8_t k_oid_crldp[] = { 0x55, 0x1D, 0x1F };
static const uint8_t k_oid_unknown[] = { 0x2A, 0x03, 0x04 }; /* 1.2.3.4 */

static const uint8_t k_bc_ca[] = { 0x30, 0x03, 0x01, 0x01, 0xFF };
static const uint8_t k_bc_ca_path0[] = { 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00 };
static const uint8_t k_bc_not_ca[] = { 0x30, 0x00 };
static const uint8_t k_ku_ca[] = { 0x03, 0x02, 0x01, 0x06 };         /* keyCertSign | cRLSign */
static const uint8_t k_ku_ds[] = { 0x03, 0x02, 0x07, 0x80 };         /* digitalSignature */
static const uint8_t k_ku_zero[] = { 0x03, 0x01, 0x00 };             /* present, no bits */
static const uint8_t k_eku_server[] = { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
static const uint8_t k_eku_docsign[] = { 0x30, 0x0C, 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x0C };
static const uint8_t k_eku_empty[] = { 0x30, 0x00 };

/** SAN with one dNSName. */
static uint32_t san_dns(uint8_t *out, const char *dns)
{
    uint8_t v[300];
    uint32_t n = tlv(v, 0x82U, (const uint8_t *)dns, (uint32_t)strlen(dns));
    n = tlv(v, 0x30U, v, n);
    return ext(out, k_oid_san, sizeof(k_oid_san), 0, v, n);
}

/** SAN with one iPAddress. */
static uint32_t san_ip(uint8_t *out, const uint8_t *ip, uint32_t ip_len)
{
    uint8_t v[64];
    uint32_t n = tlv(v, 0x87U, ip, ip_len);
    n = tlv(v, 0x30U, v, n);
    return ext(out, k_oid_san, sizeof(k_oid_san), 0, v, n);
}

/** nameConstraints with one subtree (@p gn_tag, @p base) in permitted ([0]) or excluded ([1]). */
static uint32_t nc_one(uint8_t *out, int critical, int excluded, uint8_t gn_tag, const uint8_t *base, uint32_t base_len)
{
    uint8_t v[300];
    uint32_t n = tlv(v, gn_tag, base, base_len);
    n = tlv(v, 0x30U, v, n);                                 /* GeneralSubtree */
    n = tlv(v, (excluded != 0) ? 0xA1U : 0xA0U, v, n);       /* GeneralSubtrees */
    n = tlv(v, 0x30U, v, n);                                 /* NameConstraints */
    return ext(out, k_oid_nc, sizeof(k_oid_nc), critical, v, n);
}

/* ------------------------------------------------------------------------- */
/* Keys and certificate builder                                              */
/* ------------------------------------------------------------------------- */

static void ed_seed(int key, uint8_t seed[32])
{
    memset(seed, 0x40 + key, 32);
}

static uint32_t spki(uint8_t *out, int key)
{
    if(key == KEY_EC) {
        static const uint8_t alg[] = { 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                                       0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
        uint8_t b[128];
        uint32_t n = 0U;
        uint32_t m = 0U;
        b[0] = 0x00U;
        memcpy(&b[1], lb_ec_csr_point, lb_ec_csr_point_len);
        cat(out, &n, alg, sizeof(alg));
        n += tlv(&out[n], 0x03U, b, lb_ec_csr_point_len + 1U);
        m = tlv(out, 0x30U, out, n);
        return m;
    } else {
        static const uint8_t alg[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
        uint8_t seed[32];
        uint8_t b[33];
        uint32_t n = 0U;
        ed_seed(key, seed);
        b[0] = 0x00U;
        (void)noxtls_ed25519_public_key(seed, &b[1]);
        cat(out, &n, alg, sizeof(alg));
        n += tlv(&out[n], 0x03U, b, sizeof(b));
        return tlv(out, 0x30U, out, n);
    }
}

static uint32_t sig_alg(uint8_t *out, int key)
{
    static const uint8_t ed[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
    static const uint8_t ec[] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    if(key == KEY_EC) {
        memcpy(out, ec, sizeof(ec));
        return sizeof(ec);
    }
    memcpy(out, ed, sizeof(ed));
    return sizeof(ed);
}

/** Sign @p tbs with @p key and wrap tbs || alg || BIT STRING into a Certificate/CertificateList. */
static uint32_t sign_wrap(uint8_t *out, const uint8_t *tbs, uint32_t tbs_len, int key)
{
    uint8_t sig[200];
    uint32_t sig_len = 0U;
    uint32_t n = 0U;
    if(key == KEY_EC) {
        if(noxtls_x509_private_key_sign_data(lb_ec_csr_key, lb_ec_csr_key_len, tbs, tbs_len, NOXTLS_HASH_SHA_256,
                                             &sig[1], sizeof(sig) - 1U, &sig_len) != NOXTLS_RETURN_SUCCESS) {
            return 0U;
        }
    } else {
        uint8_t seed[32];
        ed_seed(key, seed);
        if(noxtls_ed25519_sign(seed, tbs, tbs_len, &sig[1]) != NOXTLS_RETURN_SUCCESS) {
            return 0U;
        }
        sig_len = 64U;
    }
    sig[0] = 0x00U;
    cat(out, &n, tbs, tbs_len);
    n += sig_alg(&out[n], key);
    n += tlv(&out[n], 0x03U, sig, sig_len + 1U);
    return tlv(out, 0x30U, out, n);
}

typedef struct {
    const char *issuer_cn;
    const char *subject_cn;
    const uint8_t *subject_name;    /* full Name TLV overriding subject_cn, or NULL */
    uint32_t subject_name_len;
    const uint8_t *validity;        /* full Validity TLV, or NULL for the default */
    uint32_t validity_len;
    const uint8_t *exts;            /* concatenated Extension TLVs (wrapped in SEQUENCE), or NULL */
    uint32_t exts_len;
    int exts_raw;                   /* 1: exts is the full [3] contents */
    int subj_key;
    int signer_key;
    uint8_t serial;
} cspec_t;

static uint32_t build_cert(uint8_t *out, const cspec_t *c)
{
    static const uint8_t version[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
    static const uint8_t def_validity[] = { 0x30, 0x1E, 0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                            0x17, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z' };
    uint32_t n = 0U;
    uint8_t serial[3] = { 0x02, 0x01, 0x00 };
    serial[2] = c->serial;
    cat(s_tbs, &n, version, sizeof(version));
    cat(s_tbs, &n, serial, sizeof(serial));
    n += sig_alg(&s_tbs[n], c->signer_key);
    n += name_cn(&s_tbs[n], c->issuer_cn);
    if(c->validity != NULL) {
        cat(s_tbs, &n, c->validity, c->validity_len);
    } else {
        cat(s_tbs, &n, def_validity, sizeof(def_validity));
    }
    if(c->subject_name != NULL) {
        cat(s_tbs, &n, c->subject_name, c->subject_name_len);
    } else {
        n += name_cn(&s_tbs[n], c->subject_cn);
    }
    n += spki(&s_tbs[n], c->subj_key);
    if(c->exts != NULL) {
        static uint8_t e[16384];
        uint32_t en = 0U;
        if(c->exts_raw != 0) {
            memcpy(e, c->exts, c->exts_len);
            en = c->exts_len;
        } else {
            en = tlv(e, 0x30U, c->exts, c->exts_len);
        }
        n += tlv(&s_tbs[n], 0xA3U, e, en);
    }
    n = tlv(s_tbs, 0x30U, s_tbs, n);
    return sign_wrap(out, s_tbs, n, c->signer_key);
}

/** Build and parse certificate slot @p i. Returns the parse result. */
static noxtls_return_t make(uint32_t i, const cspec_t *c)
{
    s_cert_len[i] = build_cert(s_cert_buf[i], c);
    if(s_cert_len[i] == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_x509_certificate_init(&s_certs[i]);
    return noxtls_x509_certificate_parse_der_nocopy(&s_certs[i], s_cert_buf[i], s_cert_len[i]);
}

static void free_all(void)
{
    uint32_t i;
    for(i = 0U; i < SLOTS; i++) {
        (void)noxtls_x509_certificate_free(&s_certs[i]);
    }
}

/** Common CA extensions (+ optional extra extension TLVs). */
static uint32_t ca_exts(uint8_t *out, const uint8_t *extra, uint32_t extra_len)
{
    uint32_t n = 0U;
    n += ext(&out[n], k_oid_bc, sizeof(k_oid_bc), 1, k_bc_ca, sizeof(k_bc_ca));
    n += ext(&out[n], k_oid_ku, sizeof(k_oid_ku), 1, k_ku_ca, sizeof(k_ku_ca));
    if(extra != NULL) {
        cat(out, &n, extra, extra_len);
    }
    return n;
}

/** Verify @p leaf with presented intermediates (slots) and anchors (slots), serverAuth, T_VALID. */
static noxtls_return_t verify_ex(uint32_t leaf, const uint32_t *pres, uint32_t npres,
                                 const uint32_t *anch, uint32_t nanch, const noxtls_x509_crl_t *crl,
                                 uint8_t require_cov, noxtls_x509_verify_flags_t *flags)
{
    x509_certificate_chain_t anchors;
    x509_certificate_chain_t presented;
    noxtls_x509_verify_policy_t policy;
    noxtls_return_t rc;
    uint32_t i;

    (void)noxtls_x509_certificate_chain_init(&anchors);
    (void)noxtls_x509_certificate_chain_init(&presented);
    for(i = 0U; i < nanch; i++) {
        (void)noxtls_x509_certificate_chain_add_der_nocopy(&anchors, s_cert_buf[anch[i]], s_cert_len[anch[i]]);
    }
    for(i = 0U; i < npres; i++) {
        (void)noxtls_x509_certificate_chain_add_der_nocopy(&presented, s_cert_buf[pres[i]], s_cert_len[pres[i]]);
    }
    memset(&policy, 0, sizeof(policy));
    policy.trust_anchors = &anchors;
    policy.required_eku = X509_EKU_SERVER_AUTH;
    policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    policy.verify_time = T_VALID;
    policy.crl = crl;
    policy.require_crl_coverage = require_cov;
    rc = noxtls_x509_verify_cert_with_policy(&s_certs[leaf], (npres > 0U) ? &presented : NULL, &policy, flags);
    (void)noxtls_x509_certificate_chain_free(&presented);
    (void)noxtls_x509_certificate_chain_free(&anchors);
    return rc;
}

static noxtls_return_t verify(uint32_t leaf, const uint32_t *pres, uint32_t npres, const uint32_t *anch, uint32_t nanch)
{
    return verify_ex(leaf, pres, npres, anch, nanch, NULL, 0U, NULL);
}

/** Root (slot 0, key 1, CN=Root) with CA extensions. */
static int make_root(void)
{
    uint8_t e[256];
    cspec_t c;
    memset(&c, 0, sizeof(c));
    c.issuer_cn = "Root";
    c.subject_cn = "Root";
    c.exts = e;
    c.exts_len = ca_exts(e, NULL, 0U);
    c.subj_key = 1;
    c.signer_key = 1;
    c.serial = 1;
    LB_CHECK_OK(make(0U, &c));
    return 0;
}

/** Leaf in slot @p slot under issuer @p issuer_cn / @p signer with given extension TLVs. */
static noxtls_return_t make_leaf(uint32_t slot, const char *issuer_cn, int signer, const char *cn,
                                 const uint8_t *exts, uint32_t exts_len)
{
    cspec_t c;
    memset(&c, 0, sizeof(c));
    c.issuer_cn = issuer_cn;
    c.subject_cn = cn;
    c.exts = exts;
    c.exts_len = exts_len;
    c.subj_key = 9;
    c.signer_key = signer;
    c.serial = 40;
    return make(slot, &c);
}

/* ------------------------------------------------------------------------- */
/* Issue 233: required_eku 0 means no EKU constraint, with and without policy */
/* ------------------------------------------------------------------------- */

/** noxtls_x509_verify_cert_path() without a policy: global trust store, purpose @p eku. */
static noxtls_return_t verify_no_policy(uint32_t leaf, uint32_t eku)
{
    noxtls_x509_verify_params_t params;
    noxtls_x509_path_t path;
    noxtls_return_t rc;

    memset(&params, 0, sizeof(params));
    memset(&path, 0, sizeof(path));
    params.required_eku = eku;
    params.path = &path;
    rc = noxtls_x509_verify_cert_path(&s_certs[leaf], NULL, &params, NULL);
    noxtls_x509_path_free(&path);
    return rc;
}

static int t_eku_unset(void)
{
    static const uint8_t eku_code[] = { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t policy;
    noxtls_x509_verify_params_t params;
    uint8_t e[256];
    uint32_t n;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(make_root());
    (void)noxtls_x509_certificate_chain_init(&anchors);
    LB_CHECK_OK(noxtls_x509_certificate_chain_add_der_nocopy(&anchors, s_cert_buf[0], s_cert_len[0]));
    LB_CHECK_OK(noxtls_x509_trust_store_set(&anchors));

    /* codeSigning only: no purpose set accepts it, a required purpose does not. */
    n = ext(e, k_oid_eku, sizeof(k_oid_eku), 0, eku_code, sizeof(eku_code));
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_OK(verify_no_policy(1U, 0U));
    LB_CHECK_EQ(verify_no_policy(1U, X509_EKU_SERVER_AUTH), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    LB_CHECK_EQ(verify_no_policy(1U, X509_EKU_CLIENT_AUTH), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    memset(&params, 0, sizeof(params));
    LB_CHECK_OK(noxtls_x509_check_untrusted_chain(&s_certs[1], NULL, &params));
    params.required_eku = X509_EKU_SERVER_AUTH;
    LB_CHECK_EQ(noxtls_x509_check_untrusted_chain(&s_certs[1], NULL, &params),
                NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    /* The server and client trust functions always set their purpose. */
    LB_CHECK_EQ(noxtls_x509_verify_server_cert_trust(&s_certs[1], NULL), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    LB_CHECK_EQ(noxtls_x509_verify_client_cert_trust(&s_certs[1], NULL), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    /* An explicit policy with required_eku 0 means the same. */
    memset(&policy, 0, sizeof(policy));
    policy.trust_anchors = &anchors;
    policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    policy.verify_time = T_VALID;
    LB_CHECK_OK(noxtls_x509_verify_cert_with_policy(&s_certs[1], NULL, &policy, NULL));

    /* An EKU that lists no recognized purpose, and no EKU at all. */
    n = ext(e, k_oid_eku, sizeof(k_oid_eku), 0, k_eku_docsign, sizeof(k_eku_docsign));
    LB_CHECK_OK(make_leaf(2U, "Root", 1, "leaf", e, n));
    LB_CHECK_OK(verify_no_policy(2U, 0U));
    LB_CHECK_EQ(verify_no_policy(2U, X509_EKU_SERVER_AUTH), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    LB_CHECK_OK(make_leaf(3U, "Root", 1, "leaf", NULL, 0U));
    LB_CHECK_OK(verify_no_policy(3U, 0U));
    LB_CHECK_OK(verify_no_policy(3U, X509_EKU_SERVER_AUTH));

    noxtls_x509_trust_store_clear();
    (void)noxtls_x509_certificate_chain_free(&anchors);
    free_all();
    return lb_expect_no_leak(base, "eku unset");
}

/* ------------------------------------------------------------------------- */
/* Issue 93: EKU / Key Usage presence                                        */
/* ------------------------------------------------------------------------- */

static int t_eku_ku_presence(void)
{
    static const uint32_t anch[] = { 0U };
    static const uint32_t pres[] = { 2U };
    uint8_t e[512];
    uint32_t n;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(make_root());
    /* Control: serverAuth EKU and digitalSignature KU pass. */
    n = ext(e, k_oid_eku, sizeof(k_oid_eku), 0, k_eku_server, sizeof(k_eku_server));
    n += ext(&e[n], k_oid_ku, sizeof(k_oid_ku), 1, k_ku_ds, sizeof(k_ku_ds));
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_OK(verify(1U, NULL, 0U, anch, 1U));
    /* EKU listing only an unrecognized purpose (Microsoft document signing). */
    n = ext(e, k_oid_eku, sizeof(k_oid_eku), 0, k_eku_docsign, sizeof(k_eku_docsign));
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_EQ(s_certs[1].ext_key_usage_bits, 0U);
    LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    /* Empty EKU SEQUENCE. */
    n = ext(e, k_oid_eku, sizeof(k_oid_eku), 0, k_eku_empty, sizeof(k_eku_empty));
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    /* Key Usage present with no bit set. */
    n = ext(e, k_oid_ku, sizeof(k_oid_ku), 1, k_ku_zero, sizeof(k_ku_zero));
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    /* Sub-CA whose Key Usage has no bit set cannot issue. */
    {
        uint8_t ce[256];
        cspec_t c;
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "Root";
        c.subject_cn = "Sub";
        n = ext(ce, k_oid_bc, sizeof(k_oid_bc), 1, k_bc_ca, sizeof(k_bc_ca));
        n += ext(&ce[n], k_oid_ku, sizeof(k_oid_ku), 1, k_ku_zero, sizeof(k_ku_zero));
        c.exts = ce;
        c.exts_len = n;
        c.subj_key = 2;
        c.signer_key = 1;
        c.serial = 2;
        LB_CHECK_OK(make(2U, &c));
        LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", NULL, 0U));
        LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
        /* Control: the same sub-CA with keyCertSign issues. */
        c.exts_len = ca_exts(ce, NULL, 0U);
        LB_CHECK_OK(make(2U, &c));
        LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
    }
    /* Malformed Key Usage value (not a BIT STRING) rejects at parse. */
    {
        static const uint8_t bad_ku[] = { 0x04, 0x01, 0x80 };
        n = ext(e, k_oid_ku, sizeof(k_oid_ku), 1, bad_ku, sizeof(bad_ku));
        LB_CHECK(make_leaf(1U, "Root", 1, "leaf", e, n) != NOXTLS_RETURN_SUCCESS);
    }
    free_all();
    return lb_expect_no_leak(base, "eku/ku presence");
}

/* ------------------------------------------------------------------------- */
/* Issue 94: name constraints                                                */
/* ------------------------------------------------------------------------- */

/** Sub-CA (slot 2, key 2, CN=Sub) with the given nameConstraints extension. */
static int make_nc_sub(const uint8_t *nc, uint32_t nc_len)
{
    uint8_t e[512];
    cspec_t c;
    memset(&c, 0, sizeof(c));
    c.issuer_cn = "Root";
    c.subject_cn = "Sub";
    c.exts = e;
    c.exts_len = ca_exts(e, nc, nc_len);
    c.subj_key = 2;
    c.signer_key = 1;
    c.serial = 2;
    LB_CHECK_OK(make(2U, &c));
    return 0;
}

static int t_name_constraints(void)
{
    static const uint32_t anch[] = { 0U };
    static const uint32_t pres[] = { 2U };
    uint8_t nc[300];
    uint8_t e[300];
    uint32_t ncl;
    uint32_t n;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(make_root());
    /* Non-critical permitted dNSName corp.example (the audited shape). */
    ncl = nc_one(nc, 0, 0, 0x82U, (const uint8_t *)"corp.example", 12U);
    LB_RUN(make_nc_sub(nc, ncl));
    LB_CHECK(s_certs[2].ext_flags & X509_EXT_FLAG_NAME_CONSTRAINTS);
    n = san_dns(e, "bank.attacker.test");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    n = san_dns(e, "www.corp.example");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
    n = san_dns(e, "corp.example");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
    n = san_dns(e, "evilcorp.example");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    /* No SAN: a host-name-like CN is checked as a dNSName (hostname matching falls back to it). */
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "bank.attacker.test", NULL, 0U));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "host.corp.example", NULL, 0U));
    LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));

    /* Critical nameConstraints is now processed (was refused at parse). */
    ncl = nc_one(nc, 1, 0, 0x82U, (const uint8_t *)"corp.example", 12U);
    LB_RUN(make_nc_sub(nc, ncl));
    n = san_dns(e, "www.corp.example");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
    n = san_dns(e, "bank.attacker.test");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);

    /* Excluded subtree. */
    ncl = nc_one(nc, 1, 1, 0x82U, (const uint8_t *)"bad.example", 11U);
    LB_RUN(make_nc_sub(nc, ncl));
    n = san_dns(e, "x.bad.example");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    n = san_dns(e, "x.good.example");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));

    /* iPAddress: permitted 10.0.0.0/8. */
    {
        static const uint8_t net[] = { 10, 0, 0, 0, 255, 0, 0, 0 };
        static const uint8_t in_ip[] = { 10, 1, 2, 3 };
        static const uint8_t out_ip[] = { 192, 168, 1, 1 };
        ncl = nc_one(nc, 1, 0, 0x87U, net, sizeof(net));
        LB_RUN(make_nc_sub(nc, ncl));
        n = san_ip(e, in_ip, sizeof(in_ip));
        LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
        LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
        n = san_ip(e, out_ip, sizeof(out_ip));
        LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
        LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    }
    /* directoryName: permitted CN=leaf only. */
    {
        uint8_t dn[64];
        uint32_t dnl = name_cn(dn, "leaf");
        ncl = nc_one(nc, 1, 0, 0xA4U, dn, dnl);
        LB_RUN(make_nc_sub(nc, ncl));
        LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", NULL, 0U));
        LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
        LB_CHECK_OK(make_leaf(1U, "Sub", 2, "other", NULL, 0U));
        LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    }
    /* A constraint form that cannot be processed (URI) fails closed only when the name form appears. */
    {
        uint8_t v[64];
        uint32_t vn;
        ncl = nc_one(nc, 1, 0, 0x86U, (const uint8_t *)"corp.example", 12U);
        LB_RUN(make_nc_sub(nc, ncl));
        n = san_dns(e, "www.anything.example");
        LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
        LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
        vn = tlv(v, 0x86U, (const uint8_t *)"https://x.test/", 15U);
        vn = tlv(v, 0x30U, v, vn);
        n = ext(e, k_oid_san, sizeof(k_oid_san), 0, v, vn);
        LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
        LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    }
    /* Malformed nameConstraints (maximum present) rejects at parse. */
    {
        static const uint8_t bad[] = { 0x30, 0x0B, 0xA0, 0x09, 0x30, 0x07, 0x82, 0x02, 'a', 'b', 0x81, 0x01, 0x01 };
        uint8_t ce[300];
        cspec_t c;
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "Root";
        c.subject_cn = "Sub";
        n = ext(nc, k_oid_nc, sizeof(k_oid_nc), 1, bad, sizeof(bad));
        c.exts = ce;
        c.exts_len = ca_exts(ce, nc, n);
        c.subj_key = 2;
        c.signer_key = 1;
        c.serial = 2;
        LB_CHECK(make(2U, &c) != NOXTLS_RETURN_SUCCESS);
    }
    free_all();
    return lb_expect_no_leak(base, "name constraints");
}

/* ------------------------------------------------------------------------- */
/* Issue 95: presented-chain count and signature budget                      */
/* ------------------------------------------------------------------------- */

static int t_path_budget(void)
{
    uint32_t pres[NOXTLS_X509_MAX_PRESENTED_CERTS + 1U];
    uint32_t anch[32];
    uint32_t i;
    cspec_t c;
    uint8_t e[256];
    size_t base = lb_alloc_live_bytes();

    LB_RUN(make_root());
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", NULL, 0U));
    anch[0] = 0U;
    LB_CHECK_OK(verify(1U, NULL, 0U, anch, 1U));
    /* More presented certificates than NOXTLS_X509_MAX_PRESENTED_CERTS: refused before any signature. */
    for(i = 0U; i <= NOXTLS_X509_MAX_PRESENTED_CERTS; i++) {
        pres[i] = 0U;
    }
    LB_CHECK_EQ(verify(1U, pres, NOXTLS_X509_MAX_PRESENTED_CERTS + 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    LB_CHECK_OK(verify(1U, pres, NOXTLS_X509_MAX_PRESENTED_CERTS, anch, 1U));
    /* 30 same-name anchors with the wrong key ahead of the right one: the signature budget
     * (NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS) stops the search before the right anchor. */
    memset(&c, 0, sizeof(c));
    c.issuer_cn = "Root";
    c.subject_cn = "Root";
    c.exts = e;
    c.exts_len = ca_exts(e, NULL, 0U);
    c.serial = 3;
    for(i = 0U; i < 30U; i++) {
        c.subj_key = 20 + (int)i;
        c.signer_key = 20 + (int)i;
        LB_CHECK_OK(make(4U + i, &c));
        anch[i] = 4U + i;
    }
    anch[30] = 0U;
#if NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS < 31U
    LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 31U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
#else
    LB_CHECK_OK(verify(1U, NULL, 0U, anch, 31U));
#endif
    /* A few decoys within the budget do not prevent the path. */
    anch[5] = 0U;
    LB_CHECK_OK(verify(1U, NULL, 0U, anch, 6U));
    /* With the right anchor within the budget the path verifies. */
    anch[0] = 0U;
    LB_CHECK_OK(verify(1U, NULL, 0U, anch, 1U));
    free_all();
    return lb_expect_no_leak(base, "path budget");
}

/* ------------------------------------------------------------------------- */
/* Issue 96: trust anchor constraints                                        */
/* ------------------------------------------------------------------------- */

static int t_anchor_constraints(void)
{
    static const uint32_t anch[] = { 0U };
    static const uint32_t pres[] = { 2U };
    uint8_t e[256];
    uint32_t n;
    cspec_t c;
    size_t base = lb_alloc_live_bytes();

    memset(&c, 0, sizeof(c));
    c.issuer_cn = "Pinned";
    c.subject_cn = "Pinned";
    c.subj_key = 1;
    c.signer_key = 1;
    c.serial = 1;
    c.exts = e;
    /* cA=FALSE anchor (a pinned end-entity certificate). */
    n = ext(e, k_oid_bc, sizeof(k_oid_bc), 1, k_bc_not_ca, sizeof(k_bc_not_ca));
    c.exts_len = n;
    LB_CHECK_OK(make(0U, &c));
    LB_CHECK_OK(make_leaf(1U, "Pinned", 1, "victim.test", NULL, 0U));
    LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    /* The pinned certificate itself still verifies by byte identity. */
    LB_CHECK_OK(verify(0U, NULL, 0U, anch, 1U));
    /* Anchor with Key Usage digitalSignature only. */
    n = ext(e, k_oid_bc, sizeof(k_oid_bc), 1, k_bc_ca, sizeof(k_bc_ca));
    n += ext(&e[n], k_oid_ku, sizeof(k_oid_ku), 1, k_ku_ds, sizeof(k_ku_ds));
    c.exts_len = n;
    LB_CHECK_OK(make(0U, &c));
    LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    /* Anchor pathLen=0 with an intermediate below it. */
    n = ext(e, k_oid_bc, sizeof(k_oid_bc), 1, k_bc_ca_path0, sizeof(k_bc_ca_path0));
    n += ext(&e[n], k_oid_ku, sizeof(k_oid_ku), 1, k_ku_ca, sizeof(k_ku_ca));
    c.exts_len = n;
    LB_CHECK_OK(make(0U, &c));
    LB_CHECK_OK(verify(1U, NULL, 0U, anch, 1U)); /* direct leaf is fine */
    {
        uint8_t ce[256];
        cspec_t ic;
        memset(&ic, 0, sizeof(ic));
        ic.issuer_cn = "Pinned";
        ic.subject_cn = "Int";
        ic.exts = ce;
        ic.exts_len = ca_exts(ce, NULL, 0U);
        ic.subj_key = 2;
        ic.signer_key = 1;
        ic.serial = 2;
        LB_CHECK_OK(make(2U, &ic));
        LB_CHECK_OK(make_leaf(1U, "Int", 2, "victim.test", NULL, 0U));
        LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
        /* Control: an unconstrained CA anchor accepts the same intermediate. */
        c.exts_len = ca_exts(e, NULL, 0U);
        LB_CHECK_OK(make(0U, &c));
        LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
    }
    /* Legacy anchor without basicConstraints still issues. */
    c.exts = NULL;
    c.exts_len = 0U;
    LB_CHECK_OK(make(0U, &c));
    LB_CHECK_OK(make_leaf(1U, "Pinned", 1, "victim.test", NULL, 0U));
    LB_CHECK_OK(verify(1U, NULL, 0U, anch, 1U));
    free_all();
    return lb_expect_no_leak(base, "anchor constraints");
}

/* ------------------------------------------------------------------------- */
/* Issue 116: strict ECDSA signature DER                                     */
/* ------------------------------------------------------------------------- */

/** Read one TLV header at der[*pos]; returns content offset and sets *clen; advances *pos past it. */
static uint32_t tlv_read(const uint8_t *der, uint32_t *pos, uint32_t *clen)
{
    uint32_t p = *pos + 1U;
    uint32_t len = der[p++];
    if(len & 0x80U) {
        uint32_t k = len & 0x7FU;
        len = 0U;
        while(k-- > 0U) {
            len = (len << 8) | der[p++];
        }
    }
    *clen = len;
    *pos = p + len;
    return p;
}

/** Rebuild lb_ec_root_cert with the ECDSA-Sig-Value replaced by @p sig. */
static noxtls_return_t ec_root_with_sig(const uint8_t *sig, uint32_t sig_len)
{
    const uint8_t *der = lb_ec_root_cert;
    uint32_t pos = 0U;
    uint32_t clen = 0U;
    uint32_t body = tlv_read(der, &pos, &clen);
    uint32_t tbs_start = body;
    uint32_t q = body;
    uint32_t n = 0U;
    uint8_t bs[256];

    (void)tlv_read(der, &q, &clen);           /* tbs */
    (void)tlv_read(der, &q, &clen);           /* signatureAlgorithm */
    cat(s_tmp, &n, &der[tbs_start], q - tbs_start);
    bs[0] = 0x00U;
    memcpy(&bs[1], sig, sig_len);
    n += tlv(&s_tmp[n], 0x03U, bs, sig_len + 1U);
    n = tlv(s_tmp, 0x30U, s_tmp, n);
    memcpy(s_cert_buf[1], s_tmp, n);
    s_cert_len[1] = n;
    (void)noxtls_x509_certificate_init(&s_certs[1]);
    if(noxtls_x509_certificate_parse_der_nocopy(&s_certs[1], s_cert_buf[1], n) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    return noxtls_x509_certificate_verify_signature(&s_certs[1], &s_certs[0]);
}

static int t_ecdsa_sig_strict(void)
{
    const uint8_t *sig = NULL;
    uint32_t sig_len = 0U;
    uint8_t m[256];
    uint32_t pos = 0U;
    uint32_t clen = 0U;
    uint32_t r_off;
    uint32_t r_len;
    uint32_t s_off;
    uint32_t s_len;
    uint32_t seq_body;
    uint32_t n;
    size_t base = lb_alloc_live_bytes();

    LB_CHECK_OK(noxtls_x509_certificate_init(&s_certs[0]));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[0], lb_ec_root_cert, lb_ec_root_cert_len));
    LB_CHECK_OK(noxtls_x509_certificate_get_signature(&s_certs[0], &sig, &sig_len));
    LB_CHECK(sig_len < 200U);
    /* Original encoding verifies. */
    LB_CHECK_OK(ec_root_with_sig(sig, sig_len));
    (void)noxtls_x509_certificate_free(&s_certs[1]);
    /* Locate r and s. */
    seq_body = tlv_read(sig, &pos, &clen);
    pos = seq_body;
    r_off = tlv_read(sig, &pos, &r_len);
    s_off = tlv_read(sig, &pos, &s_len);
    /* Trailing byte after the SEQUENCE. */
    memcpy(m, sig, sig_len);
    m[sig_len] = 0x00U;
    LB_CHECK(ec_root_with_sig(m, sig_len + 1U) != NOXTLS_RETURN_SUCCESS);
    (void)noxtls_x509_certificate_free(&s_certs[1]);
    /* Extra INTEGER inside the SEQUENCE. */
    n = 0U;
    cat(m, &n, &sig[seq_body], sig_len - seq_body);
    m[n++] = 0x02U;
    m[n++] = 0x01U;
    m[n++] = 0x01U;
    n = tlv(m, 0x30U, m, n);
    LB_CHECK(ec_root_with_sig(m, n) != NOXTLS_RETURN_SUCCESS);
    (void)noxtls_x509_certificate_free(&s_certs[1]);
    /* Redundant leading zero on r (or a removed sign octet: negative r). */
    {
        uint8_t body[200];
        uint32_t bn = 0U;
        if(sig[r_off] == 0x00U) {
            body[bn++] = 0x02U;
            body[bn++] = (uint8_t)(r_len - 1U);
            cat(body, &bn, &sig[r_off + 1U], r_len - 1U); /* negative r */
        } else {
            body[bn++] = 0x02U;
            body[bn++] = (uint8_t)(r_len + 1U);
            body[bn++] = 0x00U;
            cat(body, &bn, &sig[r_off], r_len);           /* non-minimal r */
        }
        body[bn++] = 0x02U;
        body[bn++] = (uint8_t)s_len;
        cat(body, &bn, &sig[s_off], s_len);
        n = tlv(m, 0x30U, body, bn);
        LB_CHECK(ec_root_with_sig(m, n) != NOXTLS_RETURN_SUCCESS);
        (void)noxtls_x509_certificate_free(&s_certs[1]);
    }
    /* Non-minimal SEQUENCE length (long form for a short length). */
    {
        uint32_t bl = sig_len - seq_body;
        m[0] = 0x30U;
        m[1] = 0x81U;
        m[2] = (uint8_t)bl;
        memcpy(&m[3], &sig[seq_body], bl);
        LB_CHECK(ec_root_with_sig(m, bl + 3U) != NOXTLS_RETURN_SUCCESS);
        (void)noxtls_x509_certificate_free(&s_certs[1]);
    }
    free_all();
    return lb_expect_no_leak(base, "ecdsa strict");
}

/* ------------------------------------------------------------------------- */
/* Issue 191: Validity                                                       */
/* ------------------------------------------------------------------------- */

static int t_validity_required(void)
{
    static const uint8_t empty[] = { 0x30, 0x00 };
    static const uint8_t ia5[] = { 0x30, 0x1E, 0x16, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                   0x16, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z' };
    static const uint8_t one[] = { 0x30, 0x0F, 0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    static const uint8_t three[] = { 0x30, 0x2D,
                                     0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                     0x17, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z',
                                     0x17, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z' };
    cspec_t c;
    size_t base = lb_alloc_live_bytes();

    memset(&c, 0, sizeof(c));
    c.issuer_cn = "Root";
    c.subject_cn = "leaf";
    c.subj_key = 9;
    c.signer_key = 1;
    c.serial = 7;
    LB_CHECK_OK(make(1U, &c));
    c.validity = empty;
    c.validity_len = sizeof(empty);
    LB_CHECK_EQ(make(1U, &c), NOXTLS_RETURN_CERT_PARSE_FAILED);
    c.validity = ia5;
    c.validity_len = sizeof(ia5);
    LB_CHECK_EQ(make(1U, &c), NOXTLS_RETURN_CERT_PARSE_FAILED);
    c.validity = one;
    c.validity_len = sizeof(one);
    LB_CHECK_EQ(make(1U, &c), NOXTLS_RETURN_CERT_PARSE_FAILED);
    c.validity = three;
    c.validity_len = sizeof(three);
    LB_CHECK_EQ(make(1U, &c), NOXTLS_RETURN_CERT_PARSE_FAILED);
    free_all();
    return lb_expect_no_leak(base, "validity");
}

/* ------------------------------------------------------------------------- */
/* Issue 188: extension walker                                               */
/* ------------------------------------------------------------------------- */

static int t_ext_walker(void)
{
    static const uint8_t null_el[] = { 0x05, 0x00 };
    static const uint8_t eku_code[] = { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
    static const uint32_t anch[] = { 0U };
    uint8_t e[512];
    uint32_t n;
    cspec_t c;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(make_root());
    memset(&c, 0, sizeof(c));
    c.issuer_cn = "Root";
    c.subject_cn = "leaf";
    c.subj_key = 9;
    c.signer_key = 1;
    c.serial = 8;
    c.exts = e;
    /* Control: well-formed unknown critical extension is refused. */
    c.exts_len = ext(e, k_oid_unknown, sizeof(k_oid_unknown), 1, null_el, sizeof(null_el));
    LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
    /* Unknown critical extension with an empty extnValue. */
    c.exts_len = ext(e, k_oid_unknown, sizeof(k_oid_unknown), 1, NULL, 0U);
    LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
    /* A NULL list element hiding a critical extension. */
    n = 0U;
    cat(e, &n, null_el, sizeof(null_el));
    n += ext(&e[n], k_oid_unknown, sizeof(k_oid_unknown), 1, null_el, sizeof(null_el));
    c.exts_len = n;
    LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
    /* A NULL list element hiding an EKU restriction. */
    n = 0U;
    cat(e, &n, null_el, sizeof(null_el));
    n += ext(&e[n], k_oid_eku, sizeof(k_oid_eku), 0, eku_code, sizeof(eku_code));
    c.exts_len = n;
    LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
    /* Trailing octets inside one Extension. */
    {
        uint8_t body[64];
        uint32_t bn = 0U;
        bn += tlv(&body[bn], 0x06U, k_oid_unknown, sizeof(k_oid_unknown));
        bn += tlv(&body[bn], 0x04U, null_el, sizeof(null_el));
        cat(body, &bn, null_el, sizeof(null_el));
        c.exts_len = tlv(e, 0x30U, body, bn);
        LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
    }
    /* Extensions field that is not a SEQUENCE. */
    c.exts = null_el;
    c.exts_len = sizeof(null_el);
    c.exts_raw = 1;
    LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
    /* Control: non-critical unknown extension with an empty value is ignored; EKU codeSigning rejects. */
    c.exts = e;
    c.exts_raw = 0;
    n = ext(e, k_oid_unknown, sizeof(k_oid_unknown), 0, NULL, 0U);
    n += ext(&e[n], k_oid_eku, sizeof(k_oid_eku), 0, eku_code, sizeof(eku_code));
    c.exts_len = n;
    LB_CHECK_OK(make(1U, &c));
    LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_PURPOSE);
    free_all();
    return lb_expect_no_leak(base, "ext walker");
}

/* ------------------------------------------------------------------------- */
/* Issue 189: IP literal host names                                          */
/* ------------------------------------------------------------------------- */

static int t_ip_hostname(void)
{
    static const uint8_t ip4[] = { 10, 0, 0, 1 };
    static const uint8_t ip6[] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    static const uint8_t ip6b[] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04 };
    uint8_t e[256];
    uint32_t n;
    size_t base = lb_alloc_live_bytes();

    n = san_dns(e, "*.0.0.1");
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_EQ(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"10.0.0.1", 0U),
                NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH);
    n = san_dns(e, "10.0.0.1");
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_EQ(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"10.0.0.1", 0U),
                NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH);
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "10.0.0.1", NULL, 0U));
    LB_CHECK_EQ(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"10.0.0.1", 0U),
                NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH);
    n = san_ip(e, ip4, sizeof(ip4));
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"10.0.0.1", 0U));
    LB_CHECK_EQ(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"10.0.0.2", 0U),
                NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH);
    n = san_ip(e, ip6, sizeof(ip6));
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"::1", 0U));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"[::1]", 0U));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"0:0:0:0:0:0:0:1", 0U));
    LB_CHECK_EQ(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"::2", 0U),
                NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH);
    n = san_ip(e, ip6b, sizeof(ip6b));
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"2001:db8::1.2.3.4", 0U));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"2001:DB8::102:304", 0U));
    /* DNS names are unaffected. */
    n = san_dns(e, "*.example.test");
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"www.example.test", 0U));
    free_all();
    return lb_expect_no_leak(base, "ip hostname");
}

/* ------------------------------------------------------------------------- */
/* Issue 286: commonName host names                                          */
/* ------------------------------------------------------------------------- */

/** SAN with one GeneralName of @p tag. */
static uint32_t san_other(uint8_t *out, uint8_t tag, const uint8_t *val, uint32_t len)
{
    uint8_t v[128];
    uint32_t n = tlv(v, tag, val, len);
    n = tlv(v, 0x30U, v, n);
    return ext(out, k_oid_san, sizeof(k_oid_san), 0, v, n);
}

static int t_cn_fallback(void)
{
    static const uint8_t ip4[] = { 10, 0, 0, 1 };
    static const char *const host = "host.example.test";
    static const char *const mail = "a@example.test";
    static const char *const uri = "https://example.test/id";
    uint8_t e[256];
    uint32_t n;
    uint32_t i;
    size_t base = lb_alloc_live_bytes();

    /* A SAN without any dNSName: the matching CN must not count. */
    for(i = 0U; i < 3U; i++) {
        if(i == 0U) {
            n = san_ip(e, ip4, sizeof(ip4));
        } else if(i == 1U) {
            n = san_other(e, 0x81U, (const uint8_t *)mail, (uint32_t)strlen(mail));
        } else {
            n = san_other(e, 0x86U, (const uint8_t *)uri, (uint32_t)strlen(uri));
        }
        LB_CHECK_OK(make_leaf(1U, "Root", 1, host, e, n));
        LB_CHECK_EQ(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)host, 0U),
                    NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH);
    }
    /* No SAN at all: RFC 6125 still allows the CN. */
    LB_CHECK_EQ(noxtls_x509_get_hostname_cn_fallback(), 1);
    LB_CHECK_OK(make_leaf(1U, "Root", 1, host, NULL, 0U));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)host, 0U));
    /* RFC 9525: never. dNSName matching is unaffected. */
    noxtls_x509_set_hostname_cn_fallback(0);
    LB_CHECK_EQ(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)host, 0U),
                NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH);
    n = san_dns(e, host);
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "leaf", e, n));
    LB_CHECK_OK(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)host, 0U));
    noxtls_x509_set_hostname_cn_fallback(1);
    free_all();
    return lb_expect_no_leak(base, "cn fallback");
}

/* ------------------------------------------------------------------------- */
/* Issues 184-187: CRLs                                                      */
/* ------------------------------------------------------------------------- */

static uint8_t s_crl_buf[6][1024];
static int s_crl_signer = KEY_EC;

/**
 * Build a CRL issued by the EC root (CN=CRoot) into s_crl_buf[slot]. @p issuer_name overrides the
 * issuer Name TLV; @p serials lists revoked serials; @p entry_ext optional entry Extensions TLV;
 * @p exts optional crlExtensions Extension TLVs.
 */
static uint32_t build_crl(uint32_t slot, const uint8_t *issuer_name, uint32_t issuer_len, const char *next_update,
                          const uint8_t *serials, uint32_t nserials, const uint8_t *entry_ext, uint32_t entry_ext_len,
                          const uint8_t *exts, uint32_t exts_len)
{
    static const uint8_t version[] = { 0x02, 0x01, 0x01 };
    static const uint8_t this_upd[] = { 0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    uint32_t n = 0U;
    uint32_t i;
    cat(s_tbs, &n, version, sizeof(version));
    n += sig_alg(&s_tbs[n], s_crl_signer);
    if(issuer_name != NULL) {
        cat(s_tbs, &n, issuer_name, issuer_len);
    } else {
        n += name_cn(&s_tbs[n], "CRoot");
    }
    cat(s_tbs, &n, this_upd, sizeof(this_upd));
    n += tlv(&s_tbs[n], 0x17U, (const uint8_t *)next_update, 13U);
    if(nserials > 0U) {
        uint8_t list[512];
        uint32_t ln = 0U;
        for(i = 0U; i < nserials; i++) {
            uint8_t ent[128];
            uint32_t en = 0U;
            ent[en++] = 0x02U;
            ent[en++] = 0x01U;
            ent[en++] = serials[i];
            cat(ent, &en, this_upd, sizeof(this_upd));
            if(entry_ext != NULL) {
                cat(ent, &en, entry_ext, entry_ext_len);
            }
            ln += tlv(&list[ln], 0x30U, ent, en);
        }
        n += tlv(&s_tbs[n], 0x30U, list, ln);
    }
    if(exts != NULL) {
        uint8_t e[512];
        uint32_t en = tlv(e, 0x30U, exts, exts_len);
        n += tlv(&s_tbs[n], 0xA0U, e, en);
    }
    n = tlv(s_tbs, 0x30U, s_tbs, n);
    return sign_wrap(s_crl_buf[slot], s_tbs, n, s_crl_signer);
}

static noxtls_x509_crl_t s_crl[6];

static noxtls_return_t parse_crl(uint32_t slot, uint32_t len)
{
    (void)noxtls_x509_crl_init(&s_crl[slot]);
    return noxtls_x509_crl_parse_der_nocopy(&s_crl[slot], s_crl_buf[slot], len);
}

static void free_crls(void)
{
    uint32_t i;
    for(i = 0U; i < 6U; i++) {
        s_crl[i].next = NULL;
        noxtls_x509_crl_free(&s_crl[i]);
    }
}

static int t_crl_semantics(void)
{
    static const uint32_t anch[] = { 0U };
    static const uint8_t revoked40[] = { 40 };
    static const char *k_next = "491231235959Z";
    static const char *k_stale = "260101000000Z";
    static const uint8_t oid_delta[] = { 0x55, 0x1D, 0x1B };
    static const uint8_t oid_idp[] = { 0x55, 0x1D, 0x1C };
    static const uint8_t oid_reason[] = { 0x55, 0x1D, 0x15 };
    static const uint8_t delta_val[] = { 0x02, 0x01, 0x05 };
    static const uint8_t idp_ca_only[] = { 0x30, 0x03, 0x82, 0x01, 0xFF };
    static const uint8_t idp_user_only[] = { 0x30, 0x03, 0x81, 0x01, 0xFF };
    static const uint8_t reason_val[] = { 0x0A, 0x01, 0x01 };
    static const uint8_t null_val[] = { 0x05, 0x00 };
    uint8_t e[256];
    uint8_t x[128];
    uint32_t n;
    uint32_t l0;
    uint32_t l1;
    noxtls_x509_verify_flags_t flags = 0U;
    cspec_t c;
    size_t base = lb_alloc_live_bytes();

    /* EC root CN=CRoot (anchor, slot 0) and leaf serial 40 (slot 1). */
    memset(&c, 0, sizeof(c));
    c.issuer_cn = "CRoot";
    c.subject_cn = "CRoot";
    c.exts = e;
    c.exts_len = ca_exts(e, NULL, 0U);
    c.subj_key = KEY_EC;
    c.signer_key = KEY_EC;
    c.serial = 1;
    LB_CHECK_OK(make(0U, &c));
    LB_CHECK_OK(make_leaf(1U, "CRoot", KEY_EC, "leaf", NULL, 0U));
    LB_CHECK_OK(verify(1U, NULL, 0U, anch, 1U));

    /* 185: an older empty CRL ahead of the listing CRL no longer hides the revocation. */
    l0 = build_crl(0U, NULL, 0U, k_next, NULL, 0U, NULL, 0U, NULL, 0U);
    l1 = build_crl(1U, NULL, 0U, k_next, revoked40, 1U, NULL, 0U, NULL, 0U);
    LB_CHECK_OK(parse_crl(0U, l0));
    LB_CHECK_OK(parse_crl(1U, l1));
    s_crl[0].next = &s_crl[1];
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, &flags), NOXTLS_RETURN_CERT_REVOKED);
    s_crl[0].next = NULL;
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[1], 0U, NULL), NOXTLS_RETURN_CERT_REVOKED);
    LB_CHECK_OK(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL));
    /* A stale CRL alone still fails closed; next to a current one it does not block. */
    free_crls();
    l0 = build_crl(0U, NULL, 0U, k_stale, NULL, 0U, NULL, 0U, NULL, 0U);
    l1 = build_crl(1U, NULL, 0U, k_next, NULL, 0U, NULL, 0U, NULL, 0U);
    LB_CHECK_OK(parse_crl(0U, l0));
    LB_CHECK_OK(parse_crl(1U, l1));
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CRL_EXPIRED);
    s_crl[0].next = &s_crl[1];
    LB_CHECK_OK(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL));
    free_crls();

    /* 186: CRL issuer in PrintableString / different case still designates the CA. */
    n = name_cn_tag(x, "croot", 0x13U);
    l0 = build_crl(0U, x, n, k_next, revoked40, 1U, NULL, 0U, NULL, 0U);
    LB_CHECK_OK(parse_crl(0U, l0));
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CERT_REVOKED);
    free_crls();

    /* 184: crlExtensions are read. */
    n = ext(x, k_oid_unknown, sizeof(k_oid_unknown), 1, null_val, sizeof(null_val));
    l0 = build_crl(0U, NULL, 0U, k_next, NULL, 0U, NULL, 0U, x, n);
    LB_CHECK_EQ(parse_crl(0U, l0), NOXTLS_RETURN_CRL_PARSE_FAILED);
    n = ext(x, oid_delta, sizeof(oid_delta), 1, delta_val, sizeof(delta_val));
    l0 = build_crl(0U, NULL, 0U, k_next, NULL, 0U, NULL, 0U, x, n);
    LB_CHECK_EQ(parse_crl(0U, l0), NOXTLS_RETURN_CRL_PARSE_FAILED);
    l0 = build_crl(0U, NULL, 0U, k_next, NULL, 0U, NULL, 0U, null_val, sizeof(null_val));
    LB_CHECK_EQ(parse_crl(0U, l0), NOXTLS_RETURN_CRL_PARSE_FAILED);
    /* Non-critical unknown CRL extension and a non-critical entry reasonCode are fine. */
    n = ext(x, k_oid_unknown, sizeof(k_oid_unknown), 0, null_val, sizeof(null_val));
    {
        uint8_t ee[64];
        uint32_t een = ext(ee, oid_reason, sizeof(oid_reason), 0, reason_val, sizeof(reason_val));
        een = tlv(ee, 0x30U, ee, een);
        l0 = build_crl(0U, NULL, 0U, k_next, revoked40, 1U, ee, een, x, n);
        LB_CHECK_OK(parse_crl(0U, l0));
        LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CERT_REVOKED);
        free_crls();
        /* A critical entry extension cannot be processed: the CRL is refused. */
        een = ext(ee, k_oid_unknown, sizeof(k_oid_unknown), 1, null_val, sizeof(null_val));
        een = tlv(ee, 0x30U, ee, een);
        l0 = build_crl(0U, NULL, 0U, k_next, revoked40, 1U, ee, een, NULL, 0U);
        LB_CHECK_EQ(parse_crl(0U, l0), NOXTLS_RETURN_CRL_PARSE_FAILED);
    }
    /* IDP onlyContainsCACerts: out of scope for the leaf; it neither revokes nor covers it. */
    n = ext(x, oid_idp, sizeof(oid_idp), 1, idp_ca_only, sizeof(idp_ca_only));
    l0 = build_crl(0U, NULL, 0U, k_next, revoked40, 1U, NULL, 0U, x, n);
    LB_CHECK_OK(parse_crl(0U, l0));
    flags = 0U;
    LB_CHECK_OK(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, &flags));
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_CRL_USED) == 0U);
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED) != 0U);
    /* ... and it does not hide a later complete CRL. */
    l1 = build_crl(1U, NULL, 0U, k_next, revoked40, 1U, NULL, 0U, NULL, 0U);
    LB_CHECK_OK(parse_crl(1U, l1));
    s_crl[0].next = &s_crl[1];
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CERT_REVOKED);
    free_crls();
    /* IDP onlyContainsUserCerts applies to the leaf. */
    n = ext(x, oid_idp, sizeof(oid_idp), 1, idp_user_only, sizeof(idp_user_only));
    l0 = build_crl(0U, NULL, 0U, k_next, revoked40, 1U, NULL, 0U, x, n);
    LB_CHECK_OK(parse_crl(0U, l0));
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CERT_REVOKED);
    free_crls();
    /* IDP with a distributionPoint: in scope only for certificates naming the same point. */
    {
        static const char *uri = "http://crl.test/a.crl";
        uint8_t gn[64];
        uint8_t idp[96];
        uint8_t dp[128];
        uint32_t gnl = tlv(gn, 0x86U, (const uint8_t *)uri, (uint32_t)strlen(uri));
        uint32_t il = tlv(idp, 0xA0U, gn, gnl);        /* fullName [0] */
        il = tlv(idp, 0xA0U, idp, il);                 /* distributionPoint [0] */
        il = tlv(idp, 0x30U, idp, il);
        n = ext(x, oid_idp, sizeof(oid_idp), 1, idp, il);
        l0 = build_crl(0U, NULL, 0U, k_next, revoked40, 1U, NULL, 0U, x, n);
        LB_CHECK_OK(parse_crl(0U, l0));
        /* Leaf without cRLDistributionPoints: out of scope. */
        LB_CHECK_OK(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL));
        /* Leaf whose CRLDP names the same URI: revoked. */
        {
            uint32_t dl = tlv(dp, 0xA0U, gn, gnl);
            uint8_t le[200];
            uint32_t len_ext;
            dl = tlv(dp, 0xA0U, dp, dl);
            dl = tlv(dp, 0x30U, dp, dl);
            dl = tlv(dp, 0x30U, dp, dl);
            len_ext = ext(le, k_oid_crldp, sizeof(k_oid_crldp), 0, dp, dl);
            LB_CHECK_OK(make_leaf(2U, "CRoot", KEY_EC, "leaf", le, len_ext));
            LB_CHECK_EQ(verify_ex(2U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CERT_REVOKED);
        }
        free_crls();
    }

    /* 187: coverage. A CRL for an unrelated issuer leaves the level uncovered. */
    n = name_cn(x, "Unrelated");
    l0 = build_crl(0U, x, n, k_next, NULL, 0U, NULL, 0U, NULL, 0U);
    LB_CHECK_OK(parse_crl(0U, l0));
    flags = 0U;
    LB_CHECK_OK(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, &flags));
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED) != 0U);
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 1U, NULL), NOXTLS_RETURN_CRL_VERIFY_FAILED);
    LB_CHECK_EQ(noxtls_x509_get_crl_require_coverage(), 0);
    noxtls_x509_set_crl_require_coverage(1);
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CRL_VERIFY_FAILED);
    noxtls_x509_set_crl_require_coverage(0);
    /* A covering CRL satisfies the requirement. */
    l1 = build_crl(1U, NULL, 0U, k_next, NULL, 0U, NULL, 0U, NULL, 0U);
    LB_CHECK_OK(parse_crl(1U, l1));
    s_crl[0].next = &s_crl[1];
    flags = 0U;
    LB_CHECK_OK(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 1U, &flags));
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED) == 0U);
    free_crls();
    free_all();
    return lb_expect_no_leak(base, "crl semantics");
}

/* ------------------------------------------------------------------------- */
/* Issue 190: ML-DSA certificate signature over the TBSCertificate           */
/* ------------------------------------------------------------------------- */

#if NOXTLS_FEATURE_ML_DSA && defined(NOXTLS_HAVE_CERT_WRITE) && NOXTLS_HAVE_CERT_WRITE
static uint8_t s_mldsa_pk[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
static uint8_t s_mldsa_sk[4896];
static uint8_t s_mldsa_sig[4627];
static uint8_t s_mldsa_cert[12000];
static uint8_t s_mldsa_pkcs8[5000];

static int t_mldsa_cert_signature(void)
{
    static const uint8_t oid[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
    uint8_t seed[32];
    uint8_t alg[16];
    uint32_t alg_len;
    uint32_t pk_len = noxtls_mldsa_public_key_len(NOXTLS_MLDSA_44);
    uint32_t sk_len = noxtls_mldsa_secret_key_len(NOXTLS_MLDSA_44);
    uint32_t sig_len;
    uint32_t n = 0U;
    uint32_t tbs_len;
    uint8_t name[64];
    uint32_t name_len;
    size_t base = lb_alloc_live_bytes();

    memset(seed, 0x5A, sizeof(seed));
    LB_CHECK_OK(noxtls_mldsa_keygen_ex(NOXTLS_MLDSA_44, seed, s_mldsa_pk, s_mldsa_sk, NULL, 0U));
    alg_len = tlv(alg, 0x06U, oid, sizeof(oid));
    alg_len = tlv(alg, 0x30U, alg, alg_len);
    /* Writer round trip: a certificate the library generates verifies. */
    {
        uint8_t ver[] = { 0x02, 0x01, 0x00 };
        uint32_t k8 = 0U;
        uint32_t out_len = 0U;
        static const uint8_t serial[] = { 0x01 };
        cat(s_mldsa_pkcs8, &k8, ver, sizeof(ver));
        cat(s_mldsa_pkcs8, &k8, alg, alg_len);
        /* RFC 9881 ML-DSA-PrivateKey CHOICE (expandedKey OCTET STRING) inside PKCS#8 privateKey OCTET STRING. */
        {
            uint32_t inner_len = tlv(&s_mldsa_pkcs8[k8], 0x04U, s_mldsa_sk, sk_len);
            k8 += tlv(&s_mldsa_pkcs8[k8], 0x04U, &s_mldsa_pkcs8[k8], inner_len);
        }
        k8 = tlv(s_mldsa_pkcs8, 0x30U, s_mldsa_pkcs8, k8);
        name_len = name_cn(name, "pq");
        LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_ex(serial, sizeof(serial), name, name_len, name, name_len,
                    (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z",
                    oid, sizeof(oid), NULL, 0U, s_mldsa_pk, pk_len, oid, sizeof(oid),
                    s_mldsa_pkcs8, k8, NOXTLS_HASH_SHA_512, s_mldsa_cert, sizeof(s_mldsa_cert), &out_len));
        LB_CHECK_OK(noxtls_x509_certificate_init(&s_certs[0]));
        LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[0], s_mldsa_cert, out_len));
        LB_CHECK_OK(noxtls_x509_certificate_verify_signature(&s_certs[0], &s_certs[0]));
        (void)noxtls_x509_certificate_free(&s_certs[0]);
    }
    /* A signature over SHA-512(TBS) instead of the TBS is rejected. */
    {
        static const uint8_t version[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
        static const uint8_t validity[] = { 0x30, 0x1E, 0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                            0x17, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z' };
        static const uint8_t serial[] = { 0x02, 0x01, 0x05 };
        uint8_t hash[64];
        noxtls_sha512_ctx_t ctx;
        uint8_t *bits = NULL;
        n = 0U;
        cat(s_mldsa_cert, &n, version, sizeof(version));
        cat(s_mldsa_cert, &n, serial, sizeof(serial));
        cat(s_mldsa_cert, &n, alg, alg_len);
        cat(s_mldsa_cert, &n, name, name_len);
        cat(s_mldsa_cert, &n, validity, sizeof(validity));
        cat(s_mldsa_cert, &n, name, name_len);
        {
            uint32_t sp = 0U;
            uint8_t *spk = &s_mldsa_cert[n];
            bits = (uint8_t *)malloc(pk_len + 1U);
            LB_CHECK(bits != NULL);
            bits[0] = 0x00U;
            memcpy(&bits[1], s_mldsa_pk, pk_len);
            cat(spk, &sp, alg, alg_len);
            sp += tlv(&spk[sp], 0x03U, bits, pk_len + 1U);
            free(bits);
            sp = tlv(spk, 0x30U, spk, sp);
            n += sp;
        }
        tbs_len = tlv(s_mldsa_cert, 0x30U, s_mldsa_cert, n);
        (void)noxtls_sha512_init(&ctx, NOXTLS_HASH_SHA_512);
        (void)noxtls_sha512_update(&ctx, s_mldsa_cert, tbs_len);
        (void)noxtls_sha512_finish(&ctx, hash);
        for(n = 0U; n < 2U; n++) {
            uint32_t total = tbs_len;
            uint32_t cl;
            sig_len = sizeof(s_mldsa_sig);
            LB_CHECK_OK(noxtls_mldsa_sign(NOXTLS_MLDSA_44, s_mldsa_sk, (n == 0U) ? s_mldsa_cert : hash,
                                          (n == 0U) ? tbs_len : 64U, s_mldsa_sig, &sig_len));
            cat(s_mldsa_cert, &total, alg, alg_len);
            bits = (uint8_t *)malloc(sig_len + 1U);
            LB_CHECK(bits != NULL);
            bits[0] = 0x00U;
            memcpy(&bits[1], s_mldsa_sig, sig_len);
            total += tlv(&s_mldsa_cert[total], 0x03U, bits, sig_len + 1U);
            free(bits);
            cl = tlv(s_mldsa_cert, 0x30U, s_mldsa_cert, total);
            LB_CHECK_OK(noxtls_x509_certificate_init(&s_certs[0]));
            LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[0], s_mldsa_cert, cl));
            if(n == 0U) {
                LB_CHECK_OK(noxtls_x509_certificate_verify_signature(&s_certs[0], &s_certs[0]));
            } else {
                LB_CHECK_EQ(noxtls_x509_certificate_verify_signature(&s_certs[0], &s_certs[0]),
                            NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED);
            }
            (void)noxtls_x509_certificate_free(&s_certs[0]);
            /* Unwrap the Certificate SEQUENCE back to the TBS for the next round. */
            {
                uint32_t pos = 0U;
                uint32_t body = tlv_read(s_mldsa_cert, &pos, &cl);
                memmove(s_mldsa_cert, &s_mldsa_cert[body], tbs_len);
            }
        }
    }
    return lb_expect_no_leak(base, "mldsa cert");
}
#endif

/* ------------------------------------------------------------------------- */
/* Issue 102: PEM buffer size                                                */
/* ------------------------------------------------------------------------- */

static int t_pem_buffer_size(void)
{
    static uint8_t der[400];
    static uint8_t pem[1024];
    uint32_t len;
    uint32_t out_len = 0U;

    memset(der, 0xA5, sizeof(der));
    LB_CHECK_EQ(noxtls_certificate_pem_buffer_size(0U), 0U);
    for(len = 1U; len <= sizeof(der); len++) {
        uint32_t need = noxtls_certificate_pem_buffer_size(len);
        LB_CHECK((need > 0U) && (need <= sizeof(pem)));
        LB_CHECK_OK(noxtls_certificate_der_to_pem_ex(der, len, pem, need, &out_len));
        LB_CHECK_EQ(out_len + 1U, need);
        LB_CHECK_EQ(noxtls_certificate_der_to_pem_ex(der, len, pem, need - 1U, &out_len), NOXTLS_RETURN_FAILED);
        if(len < 80U) {
            LB_CHECK(need > (2U * len));  /* the former 2x sizing was too small here */
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* 0.3.90 audit regressions (NX-A01..A05, NX-A17, NX-A19, NX-A20, NX-A26)    */
/* ------------------------------------------------------------------------- */

static int t_audit_0390_regressions(void)
{
    static const uint32_t anch[] = { 0U };
    static const uint32_t pres[] = { 2U };
    uint8_t nc[300];
    uint8_t e[300];
    uint8_t ce[300];
    uint32_t ncl = 0U;
    uint32_t n = 0U;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(make_root());

    /* NX-A01: Subject CN with leading/trailing spaces cannot bypass Name Constraints. */
    ncl = nc_one(nc, 1, 0, 0x82U, (const uint8_t *)"corp.example", 12U);
    LB_RUN(make_nc_sub(nc, ncl));
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, " bank.attacker.test ", NULL, 0U));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    /* Non-hostname CN must not match hostname fallback. */
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "bank.attacker.test!", NULL, 0U));
    LB_CHECK(noxtls_x509_certificate_matches_hostname(&s_certs[1],
             (const uint8_t *)"bank.attacker.test!", 19U) != NOXTLS_RETURN_SUCCESS);

    /* NX-A02: Excluded dNSName admin.example.com must reject wildcard *.example.com. */
    ncl = nc_one(nc, 1, 1, 0x82U, (const uint8_t *)"admin.example.com", 17U);
    LB_RUN(make_nc_sub(nc, ncl));
    n = san_dns(e, "*.example.com");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    n = san_dns(e, "safe.example.com");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));

    /* NX-A03: Intermediate CA EKU (codeSigning only) must block serverAuth leaf. */
    {
        static const uint8_t eku_code[] = { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
        uint8_t ek[64];
        uint32_t ekl = ext(ek, k_oid_eku, sizeof(k_oid_eku), 0, eku_code, sizeof(eku_code));
        cspec_t c;
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "Root";
        c.subject_cn = "SubCode";
        c.exts = ce;
        c.exts_len = ca_exts(ce, ek, ekl);
        c.subj_key = 2;
        c.signer_key = 1;
        c.serial = 21;
        LB_CHECK_OK(make(2U, &c));
        n = ext(e, k_oid_eku, sizeof(k_oid_eku), 0, k_eku_server, sizeof(k_eku_server));
        LB_CHECK_OK(make_leaf(1U, "SubCode", 2, "www.corp.example", e, n));
        LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    }

    /* NX-A17: Duplicate SAN extension must fail closed at parse. */
    {
        cspec_t c;
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "Root";
        c.subject_cn = "dup-san";
        c.subj_key = 9;
        c.signer_key = 1;
        c.serial = 22;
        n = san_dns(e, "a.example.com");
        n += san_dns(&e[n], "b.example.com");
        c.exts = e;
        c.exts_len = n;
        LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
    }

    /* NX-A19: Invalid calendar date (Feb 30) and non-digit '+' inside time must fail validity. */
    {
        static const uint8_t feb30[] = {
            0x30, 0x20,
            0x18, 0x0F, '2','0','2','5','0','2','3','0','0','0','0','0','0','0','Z',
            0x17, 0x0D, '4','9','1','2','3','1','2','3','5','9','5','9','Z'
        };
        static const uint8_t plus_mid[] = {
            0x30, 0x1E,
            0x17, 0x0D, '2','5','0','1','0','1','+','0','0','0','0','0','Z',
            0x17, 0x0D, '4','9','1','2','3','1','2','3','5','9','5','9','Z'
        };
        cspec_t c;
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "Root";
        c.subject_cn = "bad-time";
        c.subj_key = 9;
        c.signer_key = 1;
        c.serial = 23;
        c.validity = feb30;
        c.validity_len = sizeof(feb30);
        LB_CHECK_OK(make(1U, &c));
        LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 1U), NOXTLS_RETURN_BAD_DATA);
        c.validity = plus_mid;
        c.validity_len = sizeof(plus_mid);
        LB_CHECK_OK(make(1U, &c));
        LB_CHECK_EQ(verify(1U, NULL, 0U, anch, 1U), NOXTLS_RETURN_BAD_DATA);
    }

    /* NX-A20: Public chain_verify API must enforce cA=TRUE on intermediate CA. */
    {
        x509_certificate_chain_t ch;
        /* Make non-CA intermediate (slot 2) signed by Root (slot 0), then leaf (slot 1) signed by slot 2. */
        LB_CHECK_OK(make_leaf(2U, "Root", 1, "NotCA", NULL, 0U));
        LB_CHECK_OK(make_leaf(1U, "NotCA", 9, "leaf.example", NULL, 0U));
        LB_CHECK_OK(noxtls_x509_certificate_chain_init(&ch));
        LB_CHECK_OK(noxtls_x509_certificate_chain_add(&ch, &s_certs[1]));
        LB_CHECK_OK(noxtls_x509_certificate_chain_add(&ch, &s_certs[2]));
        LB_CHECK_OK(noxtls_x509_certificate_chain_add(&ch, &s_certs[0]));
        LB_CHECK_EQ(noxtls_x509_certificate_chain_verify(&ch), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
        (void)noxtls_x509_certificate_chain_free(&ch);
    }

    /* NX-A26: Trailing-dot and empty-label wildcards must be rejected. */
    n = san_dns(e, "*.com.");
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "w1", e, n));
    LB_CHECK(noxtls_x509_certificate_matches_hostname(&s_certs[1],
             (const uint8_t *)"a.com.", 6U) != NOXTLS_RETURN_SUCCESS);
    n = san_dns(e, "*..com");
    LB_CHECK_OK(make_leaf(1U, "Root", 1, "w2", e, n));
    LB_CHECK(noxtls_x509_certificate_matches_hostname(&s_certs[1],
             (const uint8_t *)"a..com", 6U) != NOXTLS_RETURN_SUCCESS);

    free_all();
    return lb_expect_no_leak(base, "0.3.90 audit regressions");
}

/* ------------------------------------------------------------------------- */
/* Round 2 audit regressions (NX-B28..B33, NX-B51..B53, NX-B59)              */
/* ------------------------------------------------------------------------- */

static int t_audit_r2_regressions(void)
{
    static const uint8_t oid_aki[] = { 0x55, 0x1D, 0x23 };
    static const uint8_t oid_ski[] = { 0x55, 0x1D, 0x0E };
    static const uint8_t oid_idp[] = { 0x55, 0x1D, 0x1C };
    static const uint8_t k_exp_validity[] = {
        0x30, 0x1E,
        0x17, 0x0D, '2','0','0','1','0','1','0','0','0','0','0','0','Z',
        0x17, 0x0D, '2','2','0','1','0','1','0','0','0','0','0','0','Z'
    };
    static const uint8_t k_this_upd[] = { 0x17, 0x0D, '2','5','0','1','0','1','0','0','0','0','0','0','Z' };
    static const uint8_t k_next_upd[] = { 0x17, 0x0D, '4','9','1','2','3','1','2','3','5','9','5','9','Z' };
    uint8_t e[512];
    uint8_t ce[512];
    uint8_t nc[300];
    uint32_t n = 0U;
    size_t base = lb_alloc_live_bytes();

    /* --- NX-B28: Silent ASN.1 length-decode 0 bypass --- */
    {
        /* TBSCertList ending with bare truncated 0x30 (no length octet) and indefinite 0x30 0x80. */
        static const uint8_t crl_v2[] = { 0x02, 0x01, 0x01 };
        uint8_t bad_tails[2][2] = { { 0x30U, 0x00U }, { 0x30U, 0x80U } };
        uint32_t bad_lens[2] = { 1U, 2U };
        uint32_t t;
        for(t = 0U; t < 2U; t++) {
            uint32_t cl;
            n = 0U;
            cat(s_tbs, &n, crl_v2, sizeof(crl_v2));
            n += sig_alg(&s_tbs[n], 1);
            n += name_cn(&s_tbs[n], "CRoot");
            cat(s_tbs, &n, k_this_upd, sizeof(k_this_upd));
            cat(s_tbs, &n, k_next_upd, sizeof(k_next_upd));
            cat(s_tbs, &n, bad_tails[t], bad_lens[t]);
            n = tlv(s_tbs, 0x30U, s_tbs, n);
            cl = sign_wrap(s_crl_buf[0], s_tbs, n, 1);
            LB_CHECK(parse_crl(0U, cl) != NOXTLS_RETURN_SUCCESS);
        }
        free_crls();
    }

    /* --- NX-B29: CRL serial positive/negative sign collision & negative normalization --- */
    {
        /* Build CRL with revoked serials: -128 (0x80) and non-minimal -127 (0xFF 0x81). */
        static const uint8_t crl_v2[] = { 0x02, 0x01, 0x01 };
        static const uint8_t s_neg128[] = { 0x02, 0x01, 0x80 };
        static const uint8_t s_neg127_nonmin[] = { 0x02, 0x02, 0xFF, 0x81 };
        uint8_t list[256];
        uint32_t ln = 0U;
        uint8_t ent[64];
        uint32_t en = 0U;
        uint32_t cl;

        cat(ent, &en, s_neg128, sizeof(s_neg128));
        cat(ent, &en, k_this_upd, sizeof(k_this_upd));
        ln += tlv(&list[ln], 0x30U, ent, en);
        en = 0U;
        cat(ent, &en, s_neg127_nonmin, sizeof(s_neg127_nonmin));
        cat(ent, &en, k_this_upd, sizeof(k_this_upd));
        ln += tlv(&list[ln], 0x30U, ent, en);

        n = 0U;
        cat(s_tbs, &n, crl_v2, sizeof(crl_v2));
        n += sig_alg(&s_tbs[n], 1);
        n += name_cn(&s_tbs[n], "Root");
        cat(s_tbs, &n, k_this_upd, sizeof(k_this_upd));
        cat(s_tbs, &n, k_next_upd, sizeof(k_next_upd));
        n += tlv(&s_tbs[n], 0x30U, list, ln);
        n = tlv(s_tbs, 0x30U, s_tbs, n);
        cl = sign_wrap(s_crl_buf[0], s_tbs, n, 1);
        LB_CHECK_OK(parse_crl(0U, cl));

        /* Build a certificate whose serial is +128 (0x00 0x80) -> must NOT match -128 (0x80). */
        {
            static const uint8_t ver[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
            static const uint8_t ser_pos128[] = { 0x02, 0x02, 0x00, 0x80 };
            static const uint8_t ser_neg127[] = { 0x02, 0x01, 0x81 };
            static const uint8_t val[] = {
                0x30, 0x1E,
                0x17, 0x0D, '2','5','0','1','0','1','0','0','0','0','0','0','Z',
                0x17, 0x0D, '4','9','1','2','3','1','2','3','5','9','5','9','Z'
            };
            n = 0U;
            cat(s_tbs, &n, ver, sizeof(ver));
            cat(s_tbs, &n, ser_pos128, sizeof(ser_pos128));
            n += sig_alg(&s_tbs[n], 1);
            n += name_cn(&s_tbs[n], "Root");
            cat(s_tbs, &n, val, sizeof(val));
            n += name_cn(&s_tbs[n], "pos128");
            n += spki(&s_tbs[n], 9);
            n = tlv(s_tbs, 0x30U, s_tbs, n);
            s_cert_len[1] = sign_wrap(s_cert_buf[1], s_tbs, n, 1);
            (void)noxtls_x509_certificate_init(&s_certs[1]);
            LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[1], s_cert_buf[1], s_cert_len[1]));
            LB_CHECK_EQ(noxtls_x509_crl_serial_is_revoked(&s_crl[0], &s_certs[1]), 0);
            (void)noxtls_x509_certificate_free(&s_certs[1]);

            /* Canonical -127 (0x81) MUST match non-minimal -127 (0xFF 0x81) in CRL. */
            n = 0U;
            cat(s_tbs, &n, ver, sizeof(ver));
            cat(s_tbs, &n, ser_neg127, sizeof(ser_neg127));
            n += sig_alg(&s_tbs[n], 1);
            n += name_cn(&s_tbs[n], "Root");
            cat(s_tbs, &n, val, sizeof(val));
            n += name_cn(&s_tbs[n], "neg127");
            n += spki(&s_tbs[n], 9);
            n = tlv(s_tbs, 0x30U, s_tbs, n);
            s_cert_len[1] = sign_wrap(s_cert_buf[1], s_tbs, n, 1);
            (void)noxtls_x509_certificate_init(&s_certs[1]);
            LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[1], s_cert_buf[1], s_cert_len[1]));
            LB_CHECK_EQ(noxtls_x509_crl_serial_is_revoked(&s_crl[0], &s_certs[1]), 1);
            (void)noxtls_x509_certificate_free(&s_certs[1]);
        }
        free_crls();
    }

    /* --- NX-B30: Bounded DFS backtracking (cross-signed rollover) & 2-cycle (A <-> B) --- */
    {
        cspec_t c;
        /* RootOld (slot 0, EXPIRED, key 1), RootNew (slot 1, valid, key 2). */
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "RootOld"; c.subject_cn = "RootOld";
        c.validity = k_exp_validity; c.validity_len = sizeof(k_exp_validity);
        c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
        c.subj_key = 1; c.signer_key = 1; c.serial = 1;
        LB_CHECK_OK(make(0U, &c));

        memset(&c, 0, sizeof(c));
        c.issuer_cn = "RootNew"; c.subject_cn = "RootNew";
        c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
        c.subj_key = 2; c.signer_key = 2; c.serial = 2;
        LB_CHECK_OK(make(1U, &c));

        /* Cross-signed intermediates: slot 2 (CrossCA -> RootOld [expired]), slot 3 (CrossCA -> RootNew [valid]). */
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "RootOld"; c.subject_cn = "CrossCA";
        c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
        c.subj_key = 3; c.signer_key = 1; c.serial = 3;
        LB_CHECK_OK(make(2U, &c));

        memset(&c, 0, sizeof(c));
        c.issuer_cn = "RootNew"; c.subject_cn = "CrossCA";
        c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
        c.subj_key = 3; c.signer_key = 2; c.serial = 4;
        LB_CHECK_OK(make(3U, &c));

        /* Leaf (slot 4) signed by CrossCA (key 3). */
        LB_CHECK_OK(make_leaf(4U, "CrossCA", 3, "rollover.example", NULL, 0U));
        {
            static const uint32_t pres_roll[] = { 2U, 3U };  /* expired path FIRST */
            static const uint32_t anch_roll[] = { 0U, 1U };
            LB_CHECK_OK(verify(4U, pres_roll, 2U, anch_roll, 2U));
        }

        /* 2-cycle: CycleA (slot 5, issuer CycleB) <-> CycleB (slot 6, issuer CycleA), plus valid CycleA->RootNew (slot 7). */
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "CycleB"; c.subject_cn = "CycleA";
        c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
        c.subj_key = 4; c.signer_key = 5; c.serial = 5;
        LB_CHECK_OK(make(5U, &c));

        memset(&c, 0, sizeof(c));
        c.issuer_cn = "CycleA"; c.subject_cn = "CycleB";
        c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
        c.subj_key = 5; c.signer_key = 4; c.serial = 6;
        LB_CHECK_OK(make(6U, &c));

        memset(&c, 0, sizeof(c));
        c.issuer_cn = "RootNew"; c.subject_cn = "CycleA";
        c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
        c.subj_key = 4; c.signer_key = 2; c.serial = 7;
        LB_CHECK_OK(make(7U, &c));

        LB_CHECK_OK(make_leaf(8U, "CycleA", 4, "cycle.example", NULL, 0U));
        {
            static const uint32_t pres_cyc_only[] = { 5U, 6U };
            static const uint32_t pres_cyc_plus_ok[] = { 5U, 6U, 7U };
            static const uint32_t anch_new[] = { 1U };
            LB_CHECK_EQ(verify(8U, pres_cyc_only, 2U, anch_new, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
            LB_CHECK_OK(verify(8U, pres_cyc_plus_ok, 3U, anch_new, 1U));
        }
        free_all();
    }

    /* --- NX-B31: RSA private key import validation & anti-truncation --- */
#if NOXTLS_FEATURE_RSA
    {
        x509_private_key_t pk;
        rsa_key_t rk;
        /* Control: valid loopback RSA key converts cleanly. */
        LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
        LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, lb_rsa_server_key, lb_rsa_server_key_len));
        LB_CHECK_OK(noxtls_x509_private_key_to_rsa_key(&pk, &rk));
        (void)noxtls_rsa_key_free(&rk);

        /* Corrupt CRT dp (flip 1 bit) -> must fail CRT consistency check. */
        pk.rsa_exponent1[pk.rsa_exponent1_len - 1U] ^= 0x01U;
        LB_CHECK(noxtls_x509_private_key_to_rsa_key(&pk, &rk) != NOXTLS_RETURN_SUCCESS);
        pk.rsa_exponent1[pk.rsa_exponent1_len - 1U] ^= 0x01U;

        /* Corrupt CRT qi (flip 1 bit) -> must fail CRT consistency check. */
        pk.rsa_coefficient[pk.rsa_coefficient_len - 1U] ^= 0x01U;
        LB_CHECK(noxtls_x509_private_key_to_rsa_key(&pk, &rk) != NOXTLS_RETURN_SUCCESS);
        pk.rsa_coefficient[pk.rsa_coefficient_len - 1U] ^= 0x01U;

        /* Corrupt prime p (flip 1 bit so p*q != n) -> must fail. */
        pk.rsa_prime1[pk.rsa_prime1_len - 1U] ^= 0x02U;
        LB_CHECK(noxtls_x509_private_key_to_rsa_key(&pk, &rk) != NOXTLS_RETURN_SUCCESS);
        pk.rsa_prime1[pk.rsa_prime1_len - 1U] ^= 0x02U;

        /* Oversized modulus (257 bytes with leading 0x01, not 0x00) -> must fail, never truncate. */
        {
            uint8_t bad_mod[257];
            uint8_t *orig_mod = pk.rsa_modulus;
            uint32_t orig_len = pk.rsa_modulus_len;
            memset(bad_mod, 0x55, sizeof(bad_mod));
            bad_mod[0] = 0x01U;
            bad_mod[256] = 0x01U;
            pk.rsa_modulus = bad_mod;
            pk.rsa_modulus_len = sizeof(bad_mod);
            LB_CHECK(noxtls_x509_private_key_to_rsa_key(&pk, &rk) != NOXTLS_RETURN_SUCCESS);
            pk.rsa_modulus = orig_mod;
            pk.rsa_modulus_len = orig_len;
        }
        (void)noxtls_x509_private_key_free(&pk);

        /* Malformed PKCS#1: version != 0, trailing bytes, or truncated CRT fields must fail parse. */
        {
            static const uint8_t pkcs1_v1[] = {
                0x30, 0x0E, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03, 0x00, 0x00
            };
            static const uint8_t pkcs1_trunc_crt[] = {
                0x30, 0x0F, 0x02, 0x01, 0x00,
                0x02, 0x01, 0x15, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05,
                0x02, 0x01, 0x03 /* p present, q..qi missing */
            };
            static const uint8_t pkcs1_trailing[] = {
                0x30, 0x0C, 0x02, 0x01, 0x00, 0x02, 0x01, 0x15, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05, 0xFF
            };
            LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
            LB_CHECK(noxtls_x509_private_key_parse_der(&pk, pkcs1_v1, sizeof(pkcs1_v1)) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK(noxtls_x509_private_key_parse_der(&pk, pkcs1_trunc_crt, sizeof(pkcs1_trunc_crt)) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK(noxtls_x509_private_key_parse_der(&pk, pkcs1_trailing, sizeof(pkcs1_trailing)) != NOXTLS_RETURN_SUCCESS);
            (void)noxtls_x509_private_key_free(&pk);
        }
    }
#endif

    /* --- NX-B32: Name Constraints (empty rfc822Name exclude & malformed directoryName fail closed) --- */
    {
        static const uint32_t anch[] = { 0U };
        static const uint32_t pres[] = { 2U };
        uint32_t ncl;

        LB_RUN(make_root());
        /* Empty excluded rfc822Name (0x81 0x00) must exclude user@example.com. */
        ncl = nc_one(nc, 1, 1, 0x81U, NULL, 0U);
        LB_RUN(make_nc_sub(nc, ncl));
        {
            uint8_t sv[64];
            uint32_t sn = tlv(sv, 0x81U, (const uint8_t *)"user@example.com", 16U);
            sn = tlv(sv, 0x30U, sv, sn);
            n = ext(e, k_oid_san, sizeof(k_oid_san), 0, sv, sn);
            LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
            LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
        }

        /* Malformed directoryName (0xA4) inside CA nameConstraints must fail at parse time. */
        {
            static const uint8_t bad_dn[] = { 0x02, 0x01, 0x05 };
            cspec_t c;
            ncl = nc_one(nc, 1, 1, 0xA4U, bad_dn, sizeof(bad_dn));
            memset(&c, 0, sizeof(c));
            c.issuer_cn = "Root"; c.subject_cn = "BadNC";
            c.exts = ce; c.exts_len = ca_exts(ce, nc, ncl);
            c.subj_key = 2; c.signer_key = 1; c.serial = 31;
            LB_CHECK(make(2U, &c) != NOXTLS_RETURN_SUCCESS);
        }

        /* Malformed SAN directoryName (trailing byte or bad RDN) under excluded directoryName must fail closed. */
        {
            uint8_t excl_dn[64];
            uint32_t excl_dn_len = name_cn(excl_dn, "Forbidden");
            uint8_t bad_san_dn[80];
            uint32_t bsn = name_cn(bad_san_dn, "Allowed");
            uint8_t sv[128];
            uint32_t sn;

            ncl = nc_one(nc, 1, 1, 0xA4U, excl_dn, excl_dn_len);
            LB_RUN(make_nc_sub(nc, ncl));

            /* Case A: trailing byte after Name SEQUENCE inside [4] directoryName. */
            bad_san_dn[bsn++] = 0x00U;
            sn = tlv(sv, 0xA4U, bad_san_dn, bsn);
            sn = tlv(sv, 0x30U, sv, sn);
            n = ext(e, k_oid_san, sizeof(k_oid_san), 0, sv, sn);
            LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
            LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);

            /* Case B: malformed RDN (INTEGER instead of SET) inside SAN directoryName. */
            {
                static const uint8_t bad_rdn_name[] = { 0x30, 0x03, 0x02, 0x01, 0x05 };
                sn = tlv(sv, 0xA4U, bad_rdn_name, sizeof(bad_rdn_name));
                sn = tlv(sv, 0x30U, sv, sn);
                n = ext(e, k_oid_san, sizeof(k_oid_san), 0, sv, sn);
                LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
                LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
            }
        }
        free_all();
    }

    /* --- NX-B33: Base64 overflow, bounded _ex APIs & RFC 4648 Section 3.5 non-zero padding bits --- */
    {
        uint8_t out[16];
        const uint8_t in3[3] = { 'a', 'b', 'c' };
        /* Overflow guard before encoding. */
        LB_CHECK_EQ(noxtls_base64_encode(in3, 0xC0000000U, out), -1);
        LB_CHECK_EQ(noxtls_base64_encode(in3, BASE64_MAX_ENCODE_INPUT_LEN + 1U, out), -1);
        /* Bounded encode_ex. */
        memset(out, 0xAA, sizeof(out));
        LB_CHECK_EQ(noxtls_base64_encode_ex(in3, 3U, out, 3U), -1);
        LB_CHECK_EQ(out[0], 0xAAU);
        LB_CHECK_EQ(noxtls_base64_encode_ex(in3, 3U, out, 4U), 4);
        LB_CHECK(memcmp(out, "YWJj", 4U) == 0);
        /* Bounded decode_ex. */
        LB_CHECK_EQ(noxtls_base64_decode_ex((const uint8_t *)"YWJj", 4U, out, 2U), -1);
        LB_CHECK_EQ(noxtls_base64_decode_ex((const uint8_t *)"YWJj", 4U, out, 3U), 3);
        LB_CHECK(memcmp(out, "abc", 3U) == 0);
        /* Non-zero trailing pad bits rejected; canonical zero pad bits accepted. */
        LB_CHECK_EQ(noxtls_base64_decode_ex((const uint8_t *)"AB==", 4U, out, sizeof(out)), -1);
        LB_CHECK_EQ(noxtls_base64_decode_ex((const uint8_t *)"AA==", 4U, out, sizeof(out)), 1);
        LB_CHECK_EQ(noxtls_base64_decode_ex((const uint8_t *)"AAB=", 4U, out, sizeof(out)), -1);
        LB_CHECK_EQ(noxtls_base64_decode_ex((const uint8_t *)"AAA=", 4U, out, sizeof(out)), 2);
    }

    /* --- NX-B51: Extensions (A3 01 FF, empty 04 00, duplicates, AKI/SKI, non-CA pathLen), PKCS#8/SEC1 & self-issued pathLen --- */
    {
        cspec_t c;
        LB_RUN(make_root());
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "Root"; c.subject_cn = "ext-tests";
        c.subj_key = 9; c.signer_key = 1; c.serial = 41;

        /* 1-byte [3] wrapper A3 01 FF must fail. */
        {
            static const uint8_t one_byte[] = { 0xFF };
            c.exts = one_byte; c.exts_len = 1U; c.exts_raw = 1;
            LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
            c.exts_raw = 0;
        }
        /* Empty 04 00 extnValue on recognized extension (basicConstraints / keyUsage) must fail. */
        c.exts = e;
        c.exts_len = ext(e, k_oid_bc, sizeof(k_oid_bc), 0, NULL, 0U);
        LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
        c.exts_len = ext(e, k_oid_ku, sizeof(k_oid_ku), 0, NULL, 0U);
        LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);

        /* Duplicate unknown non-critical extension OID must fail. */
        {
            static const uint8_t null_el[] = { 0x05, 0x00 };
            n = ext(e, k_oid_unknown, sizeof(k_oid_unknown), 0, null_el, sizeof(null_el));
            n += ext(&e[n], k_oid_unknown, sizeof(k_oid_unknown), 0, null_el, sizeof(null_el));
            c.exts_len = n;
            LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
        }
        /* Critical AKI, malformed AKI, critical SKI, malformed SKI must fail. */
        {
            static const uint8_t good_aki[] = { 0x30, 0x06, 0x80, 0x04, 0x01, 0x02, 0x03, 0x04 };
            static const uint8_t bad_aki[] = { 0x30, 0x04, 0x80, 0x02, 0x01, 0x02, 0xFF };
            static const uint8_t good_ski[] = { 0x04, 0x04, 0x01, 0x02, 0x03, 0x04 };
            static const uint8_t bad_ski[] = { 0x04, 0x00 };
            c.exts_len = ext(e, oid_aki, sizeof(oid_aki), 1, good_aki, sizeof(good_aki));
            LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
            c.exts_len = ext(e, oid_aki, sizeof(oid_aki), 0, bad_aki, sizeof(bad_aki));
            LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
            c.exts_len = ext(e, oid_ski, sizeof(oid_ski), 1, good_ski, sizeof(good_ski));
            LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
            c.exts_len = ext(e, oid_ski, sizeof(oid_ski), 0, bad_ski, sizeof(bad_ski));
            LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
        }
        /* pathLenConstraint on non-CA (cA omitted / FALSE) must fail. */
        {
            static const uint8_t nonca_path0[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
            c.exts_len = ext(e, k_oid_bc, sizeof(k_oid_bc), 1, nonca_path0, sizeof(nonca_path0));
            LB_CHECK(make(1U, &c) != NOXTLS_RETURN_SUCCESS);
        }
        /* Self-issued intermediate exempt from pathLenConstraint (RFC 5280 6.1.4(l)). */
        {
            static const uint32_t anch[] = { 0U };
            static const uint32_t pres[] = { 2U };
            uint8_t rext[128];
            uint32_t rn = 0U;
            rn += ext(&rext[rn], k_oid_bc, sizeof(k_oid_bc), 1, k_bc_ca_path0, sizeof(k_bc_ca_path0));
            rn += ext(&rext[rn], k_oid_ku, sizeof(k_oid_ku), 1, k_ku_ca, sizeof(k_ku_ca));
            memset(&c, 0, sizeof(c));
            c.issuer_cn = "PathRoot"; c.subject_cn = "PathRoot";
            c.exts = rext; c.exts_len = rn;
            c.subj_key = 1; c.signer_key = 1; c.serial = 42;
            LB_CHECK_OK(make(0U, &c));
            /* Self-issued intermediate (Issuer == Subject == "PathRoot", new key 2). */
            memset(&c, 0, sizeof(c));
            c.issuer_cn = "PathRoot"; c.subject_cn = "PathRoot";
            c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
            c.subj_key = 2; c.signer_key = 1; c.serial = 43;
            LB_CHECK_OK(make(2U, &c));
            LB_CHECK_OK(make_leaf(1U, "PathRoot", 2, "leaf.example", NULL, 0U));
            LB_CHECK_OK(verify(1U, pres, 1U, anch, 1U));
            /* Non-self-issued intermediate under pathLen=0 root MUST still fail. */
            memset(&c, 0, sizeof(c));
            c.issuer_cn = "PathRoot"; c.subject_cn = "NonSelfSub";
            c.exts = ce; c.exts_len = ca_exts(ce, NULL, 0U);
            c.subj_key = 2; c.signer_key = 1; c.serial = 44;
            LB_CHECK_OK(make(2U, &c));
            LB_CHECK_OK(make_leaf(1U, "NonSelfSub", 2, "leaf.example", NULL, 0U));
            LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
        }
        /* PKCS#8 mismatched OID & SEC1 malformed optional / missing curve OID. */
        {
            x509_private_key_t pk;
            ecc_key_t ek;
            /* PKCS#8 with id-ecPublicKey OID wrapping a PKCS#1 RSA blob -> MUST fail. */
            static const uint8_t p8_mismatch[] = {
                0x30, 0x20,
                0x02, 0x01, 0x00,
                0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                0x04, 0x10, 0x30, 0x0E, 0x02, 0x01, 0x00, 0x02, 0x01, 0x15, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05
            };
            /* SEC1 with malformed [0] parameters (truncated) -> MUST fail parse. */
            static const uint8_t sec1_bad_opt[] = {
                0x30, 0x29, 0x02, 0x01, 0x01,
                0x04, 0x20,
                1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,
                0xA0, 0x02, 0x06, 0x05 /* truncated OID */
            };
            /* SEC1 without [0] curve OID -> to_ecc_key MUST fail (no silent P-256 default). */
            static const uint8_t sec1_no_curve[] = {
                0x30, 0x25, 0x02, 0x01, 0x01,
                0x04, 0x20,
                1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
            };
            LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
            LB_CHECK(noxtls_x509_private_key_parse_der(&pk, p8_mismatch, sizeof(p8_mismatch)) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK(noxtls_x509_private_key_parse_der(&pk, sec1_bad_opt, sizeof(sec1_bad_opt)) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, sec1_no_curve, sizeof(sec1_no_curve)));
            LB_CHECK(noxtls_x509_private_key_to_ecc_key(&pk, &ek) != NOXTLS_RETURN_SUCCESS);
            (void)noxtls_x509_private_key_free(&pk);
        }
        free_all();
    }

    /* --- NX-B52: CRL AKI rollover, DP reasons/cRLIssuer, v1 CRL extensions, missing nextUpdate, empty issuer DN, PEM caps --- */
    {
        static const uint32_t anch[] = { 0U };
        static const uint8_t ski_new[] = { 0x04, 0x04, 0xAA, 0xBB, 0xCC, 0xDD };
        static const uint8_t aki_old[] = { 0x30, 0x06, 0x80, 0x04, 0x11, 0x22, 0x33, 0x44 };
        static const uint8_t aki_new[] = { 0x30, 0x06, 0x80, 0x04, 0xAA, 0xBB, 0xCC, 0xDD };
        cspec_t c;
        uint32_t l0, l1;

        /* Root (slot 0, key KEY_EC) with SKI = AABBCCDD. */
        n = ext(e, oid_ski, sizeof(oid_ski), 0, ski_new, sizeof(ski_new));
        memset(&c, 0, sizeof(c));
        c.issuer_cn = "CRoot"; c.subject_cn = "CRoot";
        c.exts = ce; c.exts_len = ca_exts(ce, e, n);
        c.subj_key = KEY_EC; c.signer_key = KEY_EC; c.serial = 1;
        LB_CHECK_OK(make(0U, &c));
        LB_CHECK_OK(make_leaf(1U, "CRoot", KEY_EC, "leaf.example", NULL, 0U));

        /* CRL 0: same issuer DN, old AKI (11223344), signed with DIFFERENT key (key 3 -> bad sig against Root!). */
        {
            static const uint8_t crl_v2[] = { 0x02, 0x01, 0x01 };
            uint8_t cext[64];
            uint32_t cen = ext(cext, oid_aki, sizeof(oid_aki), 0, aki_old, sizeof(aki_old));
            cen = tlv(cext, 0x30U, cext, cen);
            n = 0U;
            cat(s_tbs, &n, crl_v2, sizeof(crl_v2));
            n += sig_alg(&s_tbs[n], 3);
            n += name_cn(&s_tbs[n], "CRoot");
            cat(s_tbs, &n, k_this_upd, sizeof(k_this_upd));
            cat(s_tbs, &n, k_next_upd, sizeof(k_next_upd));
            n += tlv(&s_tbs[n], 0xA0U, cext, cen);
            n = tlv(s_tbs, 0x30U, s_tbs, n);
            l0 = sign_wrap(s_crl_buf[0], s_tbs, n, 3);
            LB_CHECK_OK(parse_crl(0U, l0));
        }
        /* CRL 1: same issuer DN, matching AKI (AABBCCDD), signed by Root (KEY_EC). */
        n = ext(e, oid_aki, sizeof(oid_aki), 0, aki_new, sizeof(aki_new));
        l1 = build_crl(1U, NULL, 0U, "491231235959Z", NULL, 0U, NULL, 0U, e, n);
        LB_CHECK_OK(parse_crl(1U, l1));
        s_crl[0].next = &s_crl[1];
        /* Must skip CRL 0 (AKI mismatch) and succeed with CRL 1! */
        LB_CHECK_OK(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 1U, NULL));
        free_crls();

        /* DP entry carrying reasons [1] (0x81) must NOT match an IDP CRL. */
        {
            static const uint8_t idp_uri[] = {
                0x30, 0x16, 0xA0, 0x14, 0xA0, 0x12,
                0x86, 0x10, 'h','t','t','p',':','/','/','c','.','t','/','1','.','c','r','l'
            };
            static const uint8_t cdp_with_reasons[] = {
                0x30, 0x1B,
                0x30, 0x19,
                0xA0, 0x14, 0xA0, 0x12,
                0x86, 0x10, 'h','t','t','p',':','/','/','c','.','t','/','1','.','c','r','l',
                0x81, 0x01, 0x00 /* reasons [1] IMPLICIT ReasonFlags */
            };
            n = ext(e, k_oid_crldp, sizeof(k_oid_crldp), 0, cdp_with_reasons, sizeof(cdp_with_reasons));
            LB_CHECK_OK(make_leaf(1U, "CRoot", KEY_EC, "dp-reasons.example", e, n));
            n = ext(e, oid_idp, sizeof(oid_idp), 1, idp_uri, sizeof(idp_uri));
            l0 = build_crl(0U, NULL, 0U, "491231235959Z", NULL, 0U, NULL, 0U, e, n);
            LB_CHECK_OK(parse_crl(0U, l0));
            LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 1U, NULL), NOXTLS_RETURN_CRL_VERIFY_FAILED);
            free_crls();
        }

        /* v1 CRL with crlExtensions MUST fail parse; CRL missing nextUpdate MUST fail as expired. */
        {
            uint8_t cext[64];
            uint32_t cen = ext(cext, oid_aki, sizeof(oid_aki), 0, aki_new, sizeof(aki_new));
            cen = tlv(cext, 0x30U, cext, cen);
            /* v1 (no version field) + crlExtensions [0]. */
            n = 0U;
            n += sig_alg(&s_tbs[n], s_crl_signer);
            n += name_cn(&s_tbs[n], "CRoot");
            cat(s_tbs, &n, k_this_upd, sizeof(k_this_upd));
            cat(s_tbs, &n, k_next_upd, sizeof(k_next_upd));
            n += tlv(&s_tbs[n], 0xA0U, cext, cen);
            n = tlv(s_tbs, 0x30U, s_tbs, n);
            l0 = sign_wrap(s_crl_buf[0], s_tbs, n, KEY_EC);
            LB_CHECK(parse_crl(0U, l0) != NOXTLS_RETURN_SUCCESS);

            /* CRL missing nextUpdate -> fails closed with NOXTLS_RETURN_CRL_EXPIRED. */
            n = 0U;
            n += sig_alg(&s_tbs[n], s_crl_signer);
            n += name_cn(&s_tbs[n], "CRoot");
            cat(s_tbs, &n, k_this_upd, sizeof(k_this_upd));
            n = tlv(s_tbs, 0x30U, s_tbs, n);
            l0 = sign_wrap(s_crl_buf[0], s_tbs, n, KEY_EC);
            LB_CHECK_OK(parse_crl(0U, l0));
            LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CRL_EXPIRED);
            free_crls();
        }

        /* Empty issuer DN (30 00) rejected in both cert and CRL parse. */
        {
            static const uint8_t ver[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
            static const uint8_t ser[] = { 0x02, 0x01, 0x09 };
            static const uint8_t empty_dn[] = { 0x30, 0x00 };
            static const uint8_t val[] = {
                0x30, 0x1E,
                0x17, 0x0D, '2','5','0','1','0','1','0','0','0','0','0','0','Z',
                0x17, 0x0D, '4','9','1','2','3','1','2','3','5','9','5','9','Z'
            };
            n = 0U;
            cat(s_tbs, &n, ver, sizeof(ver));
            cat(s_tbs, &n, ser, sizeof(ser));
            n += sig_alg(&s_tbs[n], 1);
            cat(s_tbs, &n, empty_dn, sizeof(empty_dn));
            cat(s_tbs, &n, val, sizeof(val));
            n += name_cn(&s_tbs[n], "subj");
            n += spki(&s_tbs[n], 9);
            n = tlv(s_tbs, 0x30U, s_tbs, n);
            l0 = sign_wrap(s_cert_buf[5], s_tbs, n, 1);
            (void)noxtls_x509_certificate_init(&s_certs[5]);
            LB_CHECK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[5], s_cert_buf[5], l0) != NOXTLS_RETURN_SUCCESS);

            l0 = build_crl(0U, empty_dn, sizeof(empty_dn), "491231235959Z", NULL, 0U, NULL, 0U, NULL, 0U);
            LB_CHECK(parse_crl(0U, l0) != NOXTLS_RETURN_SUCCESS);
            free_crls();
        }

        /* Upfront PEM / private key size caps reject without allocating. */
        {
            x509_private_key_t pk;
            static const uint8_t dummy[16] = { 0 };
            size_t before = lb_alloc_live_bytes();
            LB_CHECK_OK(noxtls_x509_certificate_init(&s_certs[5]));
            LB_CHECK(noxtls_x509_certificate_parse_pem(&s_certs[5], dummy, (X509_MAX_CERT_SIZE * 2U) + 1U) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
            LB_CHECK(noxtls_x509_private_key_parse_der(&pk, dummy, X509_MAX_PRIVATE_KEY_SIZE + 1U) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK(noxtls_x509_private_key_parse_pem(&pk, dummy, (X509_MAX_PRIVATE_KEY_SIZE * 2U) + 1U) != NOXTLS_RETURN_SUCCESS);
            LB_CHECK_EQ(lb_alloc_live_bytes(), before);
        }
        free_all();
    }

    /* --- NX-B53: asn1.c bounds/tag31/container walk & noxtls_x509_write.c RFC 5280 conformance --- */
    {
        uint8_t out[32];
        static const uint8_t one[1] = { 0x01 };
        static const uint8_t bad_overflow[] = { 0x30, 0x03, 0x02, 0x04, 0x01, 0x02, 0x03, 0x04 };
        static const uint8_t bad_nonmin[] = { 0x30, 0x81, 0x02, 0x05, 0x00 };

        memset(out, 0xCC, sizeof(out));
        LB_CHECK_EQ(noxtls_asn1_put_bit_string(out, 2U, one, UINT32_MAX), 0U);
        LB_CHECK_EQ(out[2], 0xCCU);  /* no 1-byte OOB write */
        LB_CHECK_EQ(noxtls_asn1_put_integer(out, 2U, one, UINT32_MAX), 0U);
        LB_CHECK_EQ(noxtls_asn1_put_explicit(out, sizeof(out), 31U, one, 1U), 0U);
        LB_CHECK(noxtls_asn1_put_explicit(out, sizeof(out), 30U, one, 1U) > 0U);
        LB_CHECK_EQ(noxtls_parse_der(bad_overflow, sizeof(bad_overflow)), 1U);
        LB_CHECK_EQ(noxtls_parse_der(bad_nonmin, sizeof(bad_nonmin)), 1U);

#if defined(NOXTLS_HAVE_CERT_WRITE) && NOXTLS_HAVE_CERT_WRITE
        {
            static const uint8_t oid_ed[] = { 0x2B, 0x65, 0x70 };
            static const uint8_t zero_ser[] = { 0x00 };
            static const uint8_t ser_21b[20] = { 0x80, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19 };
            static const uint8_t ok_ser[] = { 0x01 };
            static const uint8_t *const empty_san[1] = { (const uint8_t *)"" };
            uint8_t dn[64];
            uint32_t dn_len = 0U;
            uint8_t der[2048];
            uint32_t der_len = 0U;

            LB_CHECK_OK(noxtls_x509_dn_from_cn((const uint8_t *)"writer-r2", dn, sizeof(dn), &dn_len));
            /* Zero serial & 21-octet-encoded serial rejected. */
            LB_CHECK_EQ(noxtls_x509_certificate_generate_self_signed(zero_ser, sizeof(zero_ser), dn, dn_len, dn, dn_len,
                        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z", oid_ed, sizeof(oid_ed),
                        lb_ed_server_pub, lb_ed_server_pub_len, oid_ed, sizeof(oid_ed), lb_ed_server_key, lb_ed_server_key_len,
                        NOXTLS_HASH_SHA_256, der, sizeof(der), &der_len), NOXTLS_RETURN_INVALID_PARAM);
            LB_CHECK_EQ(noxtls_x509_certificate_generate_self_signed(ser_21b, sizeof(ser_21b), dn, dn_len, dn, dn_len,
                        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z", oid_ed, sizeof(oid_ed),
                        lb_ed_server_pub, lb_ed_server_pub_len, oid_ed, sizeof(oid_ed), lb_ed_server_key, lb_ed_server_key_len,
                        NOXTLS_HASH_SHA_256, der, sizeof(der), &der_len), NOXTLS_RETURN_INVALID_PARAM);
            /* Empty san_dns rejected. */
            LB_CHECK_EQ(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(ok_ser, sizeof(ok_ser), dn, dn_len, dn, dn_len,
                        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z", oid_ed, sizeof(oid_ed),
                        lb_ed_server_pub, lb_ed_server_pub_len, oid_ed, sizeof(oid_ed), lb_ed_server_key, lb_ed_server_key_len,
                        NOXTLS_HASH_SHA_256, empty_san, 1U, 0U, -1, X509_BC_PATH_LEN_ABSENT, 0U, NULL, 0U,
                        der, sizeof(der), &der_len), NOXTLS_RETURN_INVALID_PARAM);
            /* pathLenConstraint on non-CA rejected. */
            LB_CHECK_EQ(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(ok_ser, sizeof(ok_ser), dn, dn_len, dn, dn_len,
                        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z", oid_ed, sizeof(oid_ed),
                        lb_ed_server_pub, lb_ed_server_pub_len, oid_ed, sizeof(oid_ed), lb_ed_server_key, lb_ed_server_key_len,
                        NOXTLS_HASH_SHA_256, NULL, 0U, 0U, 0, 0, 0U, NULL, 0U,
                        der, sizeof(der), &der_len), NOXTLS_RETURN_INVALID_PARAM);
            /* CA cert marks basicConstraints critical; non-CA omits cA FALSE and emits minimal keyUsage. */
            LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(ok_ser, sizeof(ok_ser), dn, dn_len, dn, dn_len,
                        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z", oid_ed, sizeof(oid_ed),
                        lb_ed_server_pub, lb_ed_server_pub_len, oid_ed, sizeof(oid_ed), lb_ed_server_key, lb_ed_server_key_len,
                        NOXTLS_HASH_SHA_256, NULL, 0U, X509_KEY_USAGE_DIGITAL_SIGNATURE, 1, 0, 0U, NULL, 0U,
                        der, sizeof(der), &der_len));
            LB_CHECK_OK(noxtls_x509_certificate_init(&s_certs[0]));
            LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[0], der, der_len));
            LB_CHECK_EQ(s_certs[0].basic_constraints_ca, 1);
            LB_CHECK_EQ(s_certs[0].basic_constraints_critical, 1U);
            LB_CHECK_EQ(s_certs[0].key_usage_bits, X509_KEY_USAGE_DIGITAL_SIGNATURE);
            (void)noxtls_x509_certificate_free(&s_certs[0]);

            LB_CHECK_OK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(ok_ser, sizeof(ok_ser), dn, dn_len, dn, dn_len,
                        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z", oid_ed, sizeof(oid_ed),
                        lb_ed_server_pub, lb_ed_server_pub_len, oid_ed, sizeof(oid_ed), lb_ed_server_key, lb_ed_server_key_len,
                        NOXTLS_HASH_SHA_256, NULL, 0U, X509_KEY_USAGE_DIGITAL_SIGNATURE, 0, X509_BC_PATH_LEN_ABSENT, 0U, NULL, 0U,
                        der, sizeof(der), &der_len));
            LB_CHECK_OK(noxtls_x509_certificate_init(&s_certs[0]));
            LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[0], der, der_len));
            LB_CHECK_EQ(s_certs[0].basic_constraints_ca, 0);
            LB_CHECK_EQ(s_certs[0].basic_constraints_critical, 0U);
            (void)noxtls_x509_certificate_free(&s_certs[0]);
        }
#endif
    }

    /* --- NX-B59: SPKI fail-closed & single-cert chain_verify self-signature --- */
    {
        static const uint8_t ver[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
        static const uint8_t ser[] = { 0x02, 0x01, 0x07 };
        static const uint8_t val[] = {
            0x30, 0x1E,
            0x17, 0x0D, '2','5','0','1','0','1','0','0','0','0','0','0','Z',
            0x17, 0x0D, '4','9','1','2','3','1','2','3','5','9','5','9','Z'
        };
        /* Malformed RSA SPKI (trailing byte inside subjectPublicKey SEQUENCE). */
        static const uint8_t bad_rsa_spki[] = {
            0x30, 0x1C,
            0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
            0x03, 0x0B, 0x00, 0x30, 0x08, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03, 0xFF, 0xFF
        };
        /* Compressed EC point (0x02 ...) -> must fail closed. */
        static const uint8_t bad_ec_spki[] = {
            0x30, 0x39,
            0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
            0x03, 0x22, 0x00,
            0x02, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
        };
        uint32_t cl;

        n = 0U;
        cat(s_tbs, &n, ver, sizeof(ver));
        cat(s_tbs, &n, ser, sizeof(ser));
        n += sig_alg(&s_tbs[n], 1);
        n += name_cn(&s_tbs[n], "Root");
        cat(s_tbs, &n, val, sizeof(val));
        n += name_cn(&s_tbs[n], "bad-rsa-spki");
        cat(s_tbs, &n, bad_rsa_spki, sizeof(bad_rsa_spki));
        n = tlv(s_tbs, 0x30U, s_tbs, n);
        cl = sign_wrap(s_cert_buf[5], s_tbs, n, 1);
        (void)noxtls_x509_certificate_init(&s_certs[5]);
        LB_CHECK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[5], s_cert_buf[5], cl) != NOXTLS_RETURN_SUCCESS);

        n = 0U;
        cat(s_tbs, &n, ver, sizeof(ver));
        cat(s_tbs, &n, ser, sizeof(ser));
        n += sig_alg(&s_tbs[n], 1);
        n += name_cn(&s_tbs[n], "Root");
        cat(s_tbs, &n, val, sizeof(val));
        n += name_cn(&s_tbs[n], "bad-ec-spki");
        cat(s_tbs, &n, bad_ec_spki, sizeof(bad_ec_spki));
        n = tlv(s_tbs, 0x30U, s_tbs, n);
        cl = sign_wrap(s_cert_buf[5], s_tbs, n, 1);
        (void)noxtls_x509_certificate_init(&s_certs[5]);
        LB_CHECK(noxtls_x509_certificate_parse_der_nocopy(&s_certs[5], s_cert_buf[5], cl) != NOXTLS_RETURN_SUCCESS);

        /* Single-cert chain_verify: valid self-signed succeeds; tampered signature fails. */
        {
            x509_certificate_chain_t ch;
            LB_RUN(make_root());
            LB_CHECK_OK(noxtls_x509_certificate_chain_init(&ch));
            LB_CHECK_OK(noxtls_x509_certificate_chain_add(&ch, &s_certs[0]));
            LB_CHECK_OK(noxtls_x509_certificate_chain_verify(&ch));
            (void)noxtls_x509_certificate_chain_free(&ch);

            /* Flip last byte of signature in s_cert_buf[0] -> must fail chain_verify(count == 1). */
            s_cert_buf[0][s_cert_len[0] - 1U] ^= 0x01U;
            LB_CHECK_OK(noxtls_x509_certificate_chain_init(&ch));
            LB_CHECK_OK(noxtls_x509_certificate_chain_add_der(&ch, s_cert_buf[0], s_cert_len[0]));
            LB_CHECK_EQ(noxtls_x509_certificate_chain_verify(&ch), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
            (void)noxtls_x509_certificate_chain_free(&ch);
        }
        free_all();
    }

    return lb_expect_no_leak(base, "round-2 audit regressions");
}

/* ------------------------------------------------------------------------- */
/* Issue 124: a CRL whose AKI differs from the issuer SKI                     */
/* ------------------------------------------------------------------------- */

static int t_crl_key_id(void)
{
    static const uint32_t anch[] = { 0U };
    static const uint8_t revoked40[] = { 40 };
    static const char *k_next = "491231235959Z";
    static const uint8_t oid_ski[] = { 0x55, 0x1D, 0x0E };
    static const uint8_t oid_aki[] = { 0x55, 0x1D, 0x23 };
    static const uint8_t ski_val[] = { 0x04, 0x04, 'A', 'A', 'A', 'A' };
    static const uint8_t aki_other[] = { 0x30, 0x06, 0x80, 0x04, 'B', 'B', 'B', 'B' };
    uint8_t e[256];
    uint8_t x[64];
    uint8_t ce[256];
    uint32_t n;
    uint32_t len;
    cspec_t c;
    noxtls_x509_verify_flags_t flags = 0U;
    size_t base = lb_alloc_live_bytes();

    n = ext(x, oid_ski, sizeof(oid_ski), 0, ski_val, sizeof(ski_val));
    memset(&c, 0, sizeof(c));
    c.issuer_cn = "CRoot";
    c.subject_cn = "CRoot";
    c.exts = ce;
    c.exts_len = ca_exts(ce, x, n);
    c.subj_key = KEY_EC;
    c.signer_key = KEY_EC;
    c.serial = 1;
    LB_CHECK_OK(make(0U, &c));
    LB_CHECK_OK(make_leaf(1U, "CRoot", KEY_EC, "leaf", NULL, 0U));

    /* Signed with the issuer key, but naming another key identifier: still applies. */
    n = ext(e, oid_aki, sizeof(oid_aki), 0, aki_other, sizeof(aki_other));
    len = build_crl(0U, NULL, 0U, k_next, revoked40, 1U, NULL, 0U, e, n);
    LB_CHECK_OK(parse_crl(0U, len));
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, NULL), NOXTLS_RETURN_CERT_REVOKED);
    free_crls();

    /* Signed with another key and saying so (rollover): not applied, status unavailable. */
    s_crl_signer = 3;
    len = build_crl(0U, NULL, 0U, k_next, revoked40, 1U, NULL, 0U, e, n);
    s_crl_signer = KEY_EC;
    LB_CHECK_OK(parse_crl(0U, len));
    LB_CHECK_OK(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 0U, &flags));
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED) != 0U);
    LB_CHECK_EQ(verify_ex(1U, NULL, 0U, anch, 1U, &s_crl[0], 1U, NULL), NOXTLS_RETURN_CRL_VERIFY_FAILED);
    free_crls();
    free_all();
    return lb_expect_no_leak(base, "crl key id");
}

/* ------------------------------------------------------------------------- */
/* Issue 125: name constraint work limits                                    */
/* ------------------------------------------------------------------------- */

/** nameConstraints: @p count excluded dNSName subtrees of @p base_len octets. */
static uint32_t nc_many(uint8_t *out, uint32_t count, uint32_t base_len)
{
    static uint8_t v[16000];
    uint8_t one[260];
    uint8_t name[200];
    uint32_t n = 0U;
    uint32_t i;
    memset(name, 'x', sizeof(name));
    for(i = 0U; i < count; i++) {
        uint32_t m = tlv(one, 0x82U, name, base_len);
        n += tlv(&v[n], 0x30U, one, m);
    }
    n = tlv(v, 0xA1U, v, n);
    n = tlv(v, 0x30U, v, n);
    return ext(out, k_oid_nc, sizeof(k_oid_nc), 1, v, n);
}

/** subjectAltName with @p count dNSName entries of @p len octets. */
static uint32_t san_many(uint8_t *out, uint32_t count, uint32_t len)
{
    static uint8_t v[16000];
    uint8_t name[200];
    uint32_t n = 0U;
    uint32_t i;
    memset(name, 'y', sizeof(name));
    name[1] = (uint8_t)'.';
    for(i = 0U; i < count; i++) {
        n += tlv(&v[n], 0x82U, name, len);
    }
    n = tlv(v, 0x30U, v, n);
    return ext(out, k_oid_san, sizeof(k_oid_san), 0, v, n);
}

/** Sub CA @p slot with subject @p cn issued by @p issuer_cn, carrying @p nc. */
static int make_nc_ca(uint32_t slot, const char *issuer_cn, int signer, const char *cn, int key,
                      const uint8_t *nc, uint32_t nc_len)
{
    static uint8_t e[16000];
    cspec_t c;
    memset(&c, 0, sizeof(c));
    c.issuer_cn = issuer_cn;
    c.subject_cn = cn;
    c.exts = e;
    c.exts_len = ca_exts(e, nc, nc_len);
    c.subj_key = key;
    c.signer_key = signer;
    c.serial = (uint8_t)(slot + 1U);
    LB_CHECK_OK(make(slot, &c));
    return 0;
}

static int t_nc_budget(void)
{
    static const uint32_t anch[] = { 0U };
    static const uint32_t pres1[] = { 2U };
    static const uint32_t pres2[] = { 3U, 2U };
    static uint8_t nc[16000];
    static uint8_t e[16000];
    uint32_t ncl;
    uint32_t n;

    LB_RUN(make_root());
    /* Subtree cap (default 128). */
    ncl = nc_many(nc, 128U, 8U);
    LB_RUN(make_nc_ca(2U, "Root", 1, "Sub", 2, nc, ncl));
    n = san_dns(e, "ok.example");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_OK(verify(1U, pres1, 1U, anch, 1U));
    ncl = nc_many(nc, 129U, 8U);
    LB_RUN(make_nc_ca(2U, "Root", 1, "Sub", 2, nc, ncl));
    LB_CHECK_EQ(verify(1U, pres1, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);

    /* SAN cap (default 256). */
    ncl = nc_many(nc, 1U, 8U);
    LB_RUN(make_nc_ca(2U, "Root", 1, "Sub", 2, nc, ncl));
    n = san_many(e, 256U, 4U);
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_OK(verify(1U, pres1, 1U, anch, 1U));
    n = san_many(e, 257U, 4U);
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, pres1, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);

    /* The comparison budget is shared by every constrained CA of the path: 150 x 128 comparisons
     * of 3 units fit once (57600 of 65536) but not twice. */
    ncl = nc_many(nc, 128U, 66U);
    LB_RUN(make_nc_ca(2U, "Root", 1, "Sub", 2, nc, ncl));
    n = san_many(e, 150U, 66U);
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_OK(verify(1U, pres1, 1U, anch, 1U));
    LB_RUN(make_nc_ca(3U, "Sub", 2, "Sub2", 3, nc, ncl));
    LB_CHECK_OK(make_leaf(1U, "Sub2", 3, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, pres2, 2U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    free_all();
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Issue 128: name constraint edge cases                                     */
/* ------------------------------------------------------------------------- */

static int t_nc_malformed(void)
{
    static const uint32_t anch[] = { 0U };
    static const uint32_t pres[] = { 2U };
    static const struct { uint8_t tag; const char *base; } bad[] = {
        { 0x82U, "bad.example." }, { 0x82U, "bad..example" }, { 0x82U, "*.example" }, { 0x82U, "." },
        { 0x82U, "http://bad.example" }, { 0x82U, "bad example" },
        { 0x81U, "example.com." }, { 0x81U, "@example.com" }, { 0x81U, "user@" }, { 0x81U, "a@b@c" },
    };
    static const char *good_email[] = { "user@example.com", "example.com", ".example.com" };
    static const uint8_t ip_short[] = { 10, 0, 0, 0 };
    static const uint8_t ip_holes[] = { 10, 0, 0, 0, 255, 0, 255, 0 };
    static const uint8_t ip_ok[] = { 10, 0, 0, 0, 255, 255, 240, 0 };
    uint8_t nc[300];
    uint8_t e[300];
    uint8_t ce[600];
    uint32_t ncl;
    uint32_t n;
    uint32_t i;
    cspec_t c;

    LB_RUN(make_root());
    memset(&c, 0, sizeof(c));
    c.issuer_cn = "Root";
    c.subject_cn = "Sub";
    c.subj_key = 2;
    c.signer_key = 1;
    c.serial = 2;
    c.exts = ce;
    /* A base that can never match must reject the CA rather than lift the exclusion. */
    for(i = 0U; i < (sizeof(bad) / sizeof(bad[0])); i++) {
        ncl = nc_one(nc, 1, 1, bad[i].tag, (const uint8_t *)bad[i].base, (uint32_t)strlen(bad[i].base));
        c.exts_len = ca_exts(ce, nc, ncl);
        if(make(2U, &c) == NOXTLS_RETURN_SUCCESS) {
            printf("accepted base '%s'\n", bad[i].base);
            return 1;
        }
    }
    for(i = 0U; i < 3U; i++) {
        ncl = nc_one(nc, 1, 1, 0x81U, (const uint8_t *)good_email[i], (uint32_t)strlen(good_email[i]));
        c.exts_len = ca_exts(ce, nc, ncl);
        LB_CHECK_OK(make(2U, &c));
    }
    ncl = nc_one(nc, 1, 1, 0x87U, ip_short, sizeof(ip_short));
    c.exts_len = ca_exts(ce, nc, ncl);
    LB_CHECK(make(2U, &c) != NOXTLS_RETURN_SUCCESS);
    ncl = nc_one(nc, 1, 1, 0x87U, ip_holes, sizeof(ip_holes));
    c.exts_len = ca_exts(ce, nc, ncl);
    LB_CHECK(make(2U, &c) != NOXTLS_RETURN_SUCCESS);
    ncl = nc_one(nc, 1, 1, 0x87U, ip_ok, sizeof(ip_ok));
    c.exts_len = ca_exts(ce, nc, ncl);
    LB_CHECK_OK(make(2U, &c));

    /* A trailing dot on the name does not escape an excluded subtree. */
    ncl = nc_one(nc, 1, 1, 0x82U, (const uint8_t *)"bad.example", 11U);
    LB_RUN(make_nc_sub(nc, ncl));
    n = san_dns(e, "x.bad.example.");
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "leaf", e, n));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "x.bad.example.", NULL, 0U));
    LB_CHECK_EQ(verify(1U, pres, 1U, anch, 1U), NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);

    /* A single-label CN is not a hostname to the matcher, so it cannot slip past constraints. */
    LB_CHECK_OK(make_leaf(1U, "Sub", 2, "localhost", NULL, 0U));
    LB_CHECK_EQ(noxtls_x509_certificate_matches_hostname(&s_certs[1], (const uint8_t *)"localhost", 9U),
                NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH);
    free_all();
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Issue 129: policyConstraints / inhibitAnyPolicy are refused when critical  */
/* ------------------------------------------------------------------------- */

static int t_policy_extensions(void)
{
    static const uint8_t oid_pc[] = { 0x55, 0x1D, 0x24 };
    static const uint8_t oid_iap[] = { 0x55, 0x1D, 0x36 };
    static const uint8_t oid_pm[] = { 0x55, 0x1D, 0x21 };
    static const uint8_t pc_val[] = { 0x30, 0x03, 0x80, 0x01, 0x00 };
    static const uint8_t iap_val[] = { 0x02, 0x01, 0x00 };
    static const uint8_t pm_val[] = { 0x30, 0x00 };
    uint8_t x[64];
    uint8_t ce[256];
    uint32_t n;
    cspec_t c;

    memset(&c, 0, sizeof(c));
    c.issuer_cn = "Root";
    c.subject_cn = "Sub";
    c.subj_key = 2;
    c.signer_key = 1;
    c.serial = 2;
    c.exts = ce;
    n = ext(x, oid_pc, sizeof(oid_pc), 1, pc_val, sizeof(pc_val));
    c.exts_len = ca_exts(ce, x, n);
    LB_CHECK(make(2U, &c) != NOXTLS_RETURN_SUCCESS);
    n = ext(x, oid_iap, sizeof(oid_iap), 1, iap_val, sizeof(iap_val));
    c.exts_len = ca_exts(ce, x, n);
    LB_CHECK(make(2U, &c) != NOXTLS_RETURN_SUCCESS);
    n = ext(x, oid_pm, sizeof(oid_pm), 1, pm_val, sizeof(pm_val));
    c.exts_len = ca_exts(ce, x, n);
    LB_CHECK(make(2U, &c) != NOXTLS_RETURN_SUCCESS);
    free_all();
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Issues 135 / 136: EncryptedPrivateKeyInfo                                 */
/* ------------------------------------------------------------------------- */

#if NOXTLS_FEATURE_AES_CBC
/* openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA1|SHA224 -iter 1000, password "noxtls". */
static const uint8_t k_p8_sha1[] = {
    0x30, 0x81, 0xDE, 0x30, 0x49, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D,
    0x30, 0x3C, 0x30, 0x1B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C, 0x30,
    0x0E, 0x04, 0x08, 0xC9, 0x18, 0x6E, 0x80, 0xD2, 0xB2, 0x06, 0xAF, 0x02, 0x02, 0x03, 0xE8, 0x30,
    0x1D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A, 0x04, 0x10, 0xFF, 0x51,
    0xA7, 0xE0, 0x92, 0xF3, 0x5F, 0x55, 0x96, 0xBB, 0xBA, 0xC4, 0x71, 0x84, 0x7C, 0x66, 0x04, 0x81,
    0x90, 0xC6, 0xE8, 0xF1, 0x8B, 0x92, 0x44, 0x73, 0x61, 0x95, 0x73, 0xA5, 0x96, 0xED, 0x60, 0x4E,
    0x62, 0x97, 0xB8, 0xB3, 0x56, 0xA6, 0x1C, 0xC6, 0xB0, 0x9C, 0x62, 0xD5, 0x72, 0xF4, 0xF4, 0xA0,
    0xA4, 0x20, 0xB6, 0xB7, 0xD8, 0x26, 0x80, 0x49, 0x83, 0x6B, 0xCB, 0xE9, 0xC0, 0x77, 0x8B, 0xC0,
    0xBC, 0x3B, 0xD8, 0x0E, 0xE9, 0xE7, 0xA9, 0xF3, 0x5B, 0xF9, 0x5A, 0x0A, 0x81, 0x42, 0x01, 0xA4,
    0x1F, 0x98, 0x27, 0x36, 0x35, 0xCE, 0xA0, 0xD4, 0x3E, 0x0A, 0xE1, 0xEB, 0x0E, 0xCD, 0xF6, 0xB1,
    0xED, 0xFC, 0xBA, 0x8A, 0xD4, 0x1D, 0x12, 0x57, 0x9B, 0x47, 0x51, 0xFC, 0x7A, 0x05, 0xD5, 0x6B,
    0x32, 0x39, 0xA6, 0x77, 0xCE, 0x40, 0x14, 0xF7, 0xB8, 0x84, 0xF7, 0x22, 0x54, 0xEA, 0xC8, 0xAF,
    0x9F, 0xD2, 0x00, 0x65, 0x90, 0x35, 0x43, 0x6F, 0x83, 0xED, 0x11, 0x6C, 0xA8, 0x47, 0x0C, 0x92,
    0xB0, 0x5D, 0x5D, 0x29, 0xBB, 0xC5, 0xFC, 0xF4, 0xBE, 0xD4, 0x87, 0x59, 0x3E, 0x4F, 0x1D, 0xD2,
    0x0F,
};
static const uint8_t k_p8_sha224[] = {
    0x30, 0x81, 0xEC, 0x30, 0x57, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D,
    0x30, 0x4A, 0x30, 0x29, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C, 0x30,
    0x1C, 0x04, 0x08, 0xC3, 0xB4, 0xAC, 0xDE, 0x44, 0xD5, 0xF2, 0xA3, 0x02, 0x02, 0x03, 0xE8, 0x30,
    0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x08, 0x05, 0x00, 0x30, 0x1D, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A, 0x04, 0x10, 0xDE, 0x9C, 0x5E, 0xE0,
    0x42, 0x74, 0x36, 0x8B, 0x9F, 0xDC, 0xAB, 0x33, 0x99, 0xC4, 0x4D, 0x8E, 0x04, 0x81, 0x90, 0xDB,
    0x12, 0x2D, 0x93, 0x7D, 0x74, 0x87, 0x91, 0x94, 0x22, 0xBA, 0x89, 0x3F, 0xD9, 0x64, 0xED, 0x40,
    0x8C, 0x2F, 0x84, 0x73, 0xC3, 0xC3, 0xAD, 0x90, 0x3E, 0x8E, 0xE4, 0x66, 0xE1, 0xE8, 0xF8, 0x77,
    0xF5, 0x42, 0x57, 0x18, 0xBD, 0xBE, 0x6C, 0x36, 0x34, 0xBB, 0xF4, 0x4A, 0x3D, 0x44, 0x0D, 0x0D,
    0x81, 0xF2, 0x40, 0xD8, 0xD8, 0xCC, 0x68, 0x3F, 0x0F, 0x1F, 0xD3, 0x42, 0xE0, 0xFD, 0x1F, 0xBF,
    0x1C, 0x5A, 0xD4, 0x47, 0x37, 0x34, 0xA3, 0x6A, 0xD0, 0x6B, 0xEA, 0x67, 0xDB, 0x2C, 0x71, 0xEB,
    0x44, 0x6D, 0x02, 0x88, 0x5C, 0xF8, 0x7D, 0x48, 0x44, 0x60, 0x5E, 0x55, 0xFE, 0xC3, 0x18, 0xE2,
    0x17, 0x97, 0xDE, 0x0B, 0x4D, 0xCC, 0xA0, 0x23, 0x94, 0x30, 0x51, 0xE4, 0x9F, 0xE1, 0xBE, 0xDF,
    0x7F, 0x8A, 0x99, 0x56, 0xD5, 0xA2, 0xF8, 0xE6, 0x4D, 0x5F, 0xE5, 0x60, 0x1E, 0x6B, 0x60, 0x22,
    0x5C, 0x4C, 0xB8, 0x17, 0xC7, 0x04, 0x80, 0x11, 0x67, 0x94, 0x56, 0x9E, 0xE8, 0x30, 0xF4,
};

static noxtls_return_t p8_parse(const uint8_t *der, uint32_t len)
{
    x509_private_key_t key;
    noxtls_return_t rc;
    (void)noxtls_x509_private_key_init(&key);
    rc = noxtls_x509_private_key_parse_der_with_password(&key, der, len, (const uint8_t *)"noxtls", 6U);
    if((rc == NOXTLS_RETURN_SUCCESS) && (key.key_type != X509_PRIVATE_KEY_ECC)) {
        rc = NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_x509_private_key_free(&key);
    return rc;
}

/**
 * Copy one TLV, appending a NULL element inside the node reached by following @p path (child
 * indexes); depth 0 means the node itself.
 */
static uint32_t inject(uint8_t *out, const uint8_t *in, uint32_t *pos, const int *path, int depth)
{
    static const uint8_t extra[] = { 0x05, 0x00 };
    uint8_t body[512];
    uint8_t tag = in[*pos];
    uint32_t clen = 0U;
    uint32_t end;
    uint32_t n = 0U;
    int child = 0;

    *pos += 1U;
    if(in[*pos] < 0x80U) {
        clen = in[(*pos)++];
    } else {
        uint32_t k = in[(*pos)++] & 0x7FU;
        while(k-- > 0U) {
            clen = (clen << 8U) | in[(*pos)++];
        }
    }
    end = *pos + clen;
    if(depth < 0) {
        n = clen;
        memcpy(body, &in[*pos], clen);
        *pos = end;
    } else {
        while(*pos < end) {
            int next = -1;
            if((depth > 0) && (child == path[0])) {
                next = depth - 1;
            }
            n += inject(&body[n], in, pos, (next >= 0) ? &path[1] : path, next);
            child++;
        }
        if(depth == 0) {
            memcpy(&body[n], extra, sizeof(extra));
            n += (uint32_t)sizeof(extra);
        }
    }
    return tlv(out, tag, body, n);
}
#endif

static int t_encrypted_pkcs8(void)
{
#if NOXTLS_FEATURE_AES_CBC
    /* { depth, child indexes }: EncryptedPrivateKeyInfo, AlgorithmIdentifier, PBES2-params,
     * keyDerivationFunc, PBKDF2-params, encryptionScheme. */
    static const struct { int depth; int path[4]; const char *what; } k_cases_p8[] = {
        { 0, { 0 }, "EncryptedPrivateKeyInfo" },
        { 1, { 0 }, "AlgorithmIdentifier" },
        { 2, { 0, 1 }, "PBES2-params" },
        { 3, { 0, 1, 0 }, "keyDerivationFunc" },
        { 4, { 0, 1, 0, 1 }, "PBKDF2-params" },
        { 3, { 0, 1, 1 }, "encryptionScheme" },
    };
    uint8_t buf[600];
    uint32_t pos;
    uint32_t n;
    uint32_t i;

    LB_CHECK_OK(p8_parse(k_p8_sha1, sizeof(k_p8_sha1)));
    for(i = 0U; i < (sizeof(k_cases_p8) / sizeof(k_cases_p8[0])); i++) {
        pos = 0U;
        n = inject(buf, k_p8_sha1, &pos, k_cases_p8[i].path, k_cases_p8[i].depth);
        LB_CHECK_EQ(n > sizeof(k_p8_sha1), 1);
        if(p8_parse(buf, n) == NOXTLS_RETURN_SUCCESS) {
            printf("trailing data accepted in %s\n", k_cases_p8[i].what);
            return 1;
        }
    }
    memcpy(buf, k_p8_sha1, sizeof(k_p8_sha1));
    buf[sizeof(k_p8_sha1)] = 0U;
    LB_CHECK(p8_parse(buf, (uint32_t)sizeof(k_p8_sha1) + 1U) != NOXTLS_RETURN_SUCCESS);
#if NOXTLS_FEATURE_PBKDF2 && NOXTLS_FEATURE_SHA224
    LB_CHECK_OK(p8_parse(k_p8_sha224, sizeof(k_p8_sha224)));
#else
    (void)k_p8_sha224;
#endif
    return 0;
#else
    return 77;
#endif
}

/* ------------------------------------------------------------------------- */
/* Issue 317: the current-clock mode and an installed clock                  */
/* ------------------------------------------------------------------------- */

static int64_t s_installed_now;

static int64_t installed_clock(void)
{
    return s_installed_now;
}

static int t_installed_clock(void)
{
    static const int64_t k_2000 = 946684800LL;  /* before notBefore of the test certificates */
    static const int64_t k_2060 = 2840140800LL; /* after their notAfter */
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t policy;
    noxtls_x509_verify_flags_t flags = 0U;
    uint32_t len;
    size_t base = lb_alloc_live_bytes();
    uint8_t e[256];
    cspec_t c;

    /* EC root CN=CRoot (slot 0), the issuer build_crl() signs for, and a leaf (slot 1). */
    memset(&c, 0, sizeof(c));
    c.issuer_cn = "CRoot";
    c.subject_cn = "CRoot";
    c.exts = e;
    c.exts_len = ca_exts(e, NULL, 0U);
    c.subj_key = KEY_EC;
    c.signer_key = KEY_EC;
    c.serial = 1;
    LB_CHECK_OK(make(0U, &c));
    LB_CHECK_OK(make_leaf(1U, "CRoot", KEY_EC, "leaf", NULL, 0U));
    (void)noxtls_x509_certificate_chain_init(&anchors);
    LB_CHECK_OK(noxtls_x509_certificate_chain_add_der_nocopy(&anchors, s_cert_buf[0], s_cert_len[0]));
    LB_CHECK_OK(noxtls_x509_trust_store_set(&anchors));
    memset(&policy, 0, sizeof(policy));
    policy.trust_anchors = &anchors; /* time_mode: NOXTLS_X509_TIME_SYSTEM */

    /* An installed clock judges validity, whatever NOXTLS_HAVE_TIME says. */
    noxtls_platform_set_time(installed_clock);
    LB_CHECK_EQ(noxtls_time_source_configured(), 1);
    s_installed_now = k_2060;
    LB_CHECK_EQ(noxtls_x509_certificate_check_validity(&s_certs[1]), NOXTLS_RETURN_CERT_EXPIRED);
    LB_CHECK_EQ(noxtls_x509_verify_server_cert_trust_ex(&s_certs[1], NULL, NULL, &flags),
                NOXTLS_RETURN_CERT_EXPIRED);
    LB_CHECK_EQ(flags & NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED, 0U);
    LB_CHECK_EQ(noxtls_x509_verify_cert_with_policy(&s_certs[1], NULL, &policy, NULL), NOXTLS_RETURN_CERT_EXPIRED);
    s_installed_now = k_2000;
    LB_CHECK_EQ(noxtls_x509_verify_server_cert_trust(&s_certs[1], NULL), NOXTLS_RETURN_CERT_NOT_YET_VALID);
    s_installed_now = T_VALID;
    LB_CHECK_OK(noxtls_x509_verify_server_cert_trust_ex(&s_certs[1], NULL, NULL, &flags));
    LB_CHECK_EQ(flags & NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED, 0U);

    /* CRL freshness as well: a current CRL covers the leaf, one that ran out in 2026 does not. */
    policy.require_crl_coverage = 1U;
    len = build_crl(1U, NULL, 0U, "491231235959Z", NULL, 0U, NULL, 0U, NULL, 0U);
    LB_CHECK_OK(parse_crl(1U, len));
    policy.crl = &s_crl[1];
    LB_CHECK_OK(noxtls_x509_verify_cert_with_policy(&s_certs[1], NULL, &policy, &flags));
    len = build_crl(0U, NULL, 0U, "260101000000Z", NULL, 0U, NULL, 0U, NULL, 0U);
    LB_CHECK_OK(parse_crl(0U, len));
    policy.crl = &s_crl[0];
    LB_CHECK_EQ(noxtls_x509_verify_cert_with_policy(&s_certs[1], NULL, &policy, &flags),
                NOXTLS_RETURN_CRL_EXPIRED);
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_CRL_EXPIRED) != 0U);

    /* A configured clock that cannot tell the time fails, it does not skip. */
    s_installed_now = -1;
    LB_CHECK(noxtls_x509_certificate_check_validity(&s_certs[1]) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_verify_server_cert_trust(&s_certs[1], NULL) != NOXTLS_RETURN_SUCCESS);

    /* Without an installed clock: libc time(), or no clock at all and a visible skip. */
    noxtls_platform_set_time(NULL);
    LB_CHECK_OK(noxtls_x509_verify_server_cert_trust_ex(&s_certs[1], NULL, NULL, &flags));
#if NOXTLS_HAVE_TIME
    LB_CHECK_EQ(noxtls_time_source_configured(), 1);
    LB_CHECK_EQ(flags & NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED, 0U);
#else
    LB_CHECK_EQ(noxtls_time_source_configured(), 0);
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED) != 0U);
    LB_CHECK_OK(noxtls_x509_certificate_check_validity(&s_certs[1]));
    /* The flag is there on a failure too, and the stale CRL is not judged. */
    LB_CHECK_OK(noxtls_x509_verify_cert_with_policy(&s_certs[1], NULL, &policy, &flags));
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED) != 0U);
    LB_CHECK_EQ(flags & NOXTLS_X509_VERIFY_FLAG_CRL_EXPIRED, 0U);
    noxtls_x509_trust_store_clear();
    LB_CHECK(noxtls_x509_verify_server_cert_trust_ex(&s_certs[1], NULL, NULL, &flags) !=
             NOXTLS_RETURN_SUCCESS);
    LB_CHECK((flags & NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED) != 0U);
    /* An explicit time does not report a skip. */
    policy.crl = NULL;
    policy.require_crl_coverage = 0U;
    policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    policy.verify_time = T_VALID;
    LB_CHECK_OK(noxtls_x509_verify_cert_with_policy(&s_certs[1], NULL, &policy, &flags));
    LB_CHECK_EQ(flags & NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED, 0U);
#endif

    noxtls_x509_trust_store_clear();
    free_crls();
    (void)noxtls_x509_certificate_chain_free(&anchors);
    free_all();
    return lb_expect_no_leak(base, "installed clock");
}

static const lb_test_case_t k_cases[] = {
    { "x509_audit_installed_clock", t_installed_clock },
    { "x509_audit_eku_ku_presence", t_eku_ku_presence },
    { "x509_audit_eku_unset", t_eku_unset },
    { "x509_audit_name_constraints", t_name_constraints },
    { "x509_audit_path_budget", t_path_budget },
    { "x509_audit_anchor_constraints", t_anchor_constraints },
    { "x509_audit_ecdsa_sig_strict", t_ecdsa_sig_strict },
    { "x509_audit_validity_required", t_validity_required },
    { "x509_audit_ext_walker", t_ext_walker },
    { "x509_audit_ip_hostname", t_ip_hostname },
    { "x509_audit_cn_fallback", t_cn_fallback },
    { "x509_audit_crl_semantics", t_crl_semantics },
    { "x509_audit_crl_key_id", t_crl_key_id },
    { "x509_audit_nc_budget", t_nc_budget },
    { "x509_audit_nc_malformed", t_nc_malformed },
    { "x509_audit_policy_extensions", t_policy_extensions },
    { "x509_audit_encrypted_pkcs8", t_encrypted_pkcs8 },
#if NOXTLS_FEATURE_ML_DSA && defined(NOXTLS_HAVE_CERT_WRITE) && NOXTLS_HAVE_CERT_WRITE
    { "x509_audit_mldsa_cert_signature", t_mldsa_cert_signature },
#endif
    { "x509_audit_pem_buffer_size", t_pem_buffer_size },
    { "x509_audit_0390_regressions", t_audit_0390_regressions },
    { "x509_audit_r2_regressions", t_audit_r2_regressions },
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "x509_audit", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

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
* File:    rsa_keys_test.c
* Summary: RSA-OAEP, RSA-PSS, RSASSA-PSS certificates, key encoding, PEM and ASN.1 tests
*****************************************************************************/
/** @file rsa_keys_test.c
 * @brief Usage: rsa_keys_test <test name> | rsa_keys_test --artifacts <dir>.
 * Exit code 77 = the feature under test is compiled out.
 * Vectors come from OpenSSL (gen_vectors.py); negative cases are built here.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noxtls_config.h"
#include "noxtls_common.h"
#include "certs/noxtls_x509.h"
#include "certs/noxtls_keys.h"
#include "certs/certificates.h"
#include "certs/asn1.h"
#include "utility/base64.h"
#include "pkc/rsa/noxtls_rsa.h"
#include "pkc/rsa/noxtls_bignum.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "rsa_keys_vectors.h"

#define SKIP 77

#define CHECK(x) do { if(!(x)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while(0)
#define OK(x) CHECK((x) == NOXTLS_RETURN_SUCCESS)

static uint8_t s_big[32768];
static uint8_t s_out[16384];

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static int load_rsa(const uint8_t *der, uint32_t len, rsa_key_t *rsa)
{
    x509_private_key_t key;

    OK(noxtls_x509_private_key_init(&key));
    OK(noxtls_x509_private_key_parse_der(&key, der, len));
    OK(noxtls_x509_private_key_to_rsa_key(&key, rsa));
    OK(noxtls_x509_private_key_free(&key));
    return 0;
}

#define LOAD_RSA(rsa) CHECK(load_rsa(kv_rsa_p8_der, sizeof(kv_rsa_p8_der), (rsa)) == 0)

/* ------------------------------------------------------------------------- */
/* RSA-OAEP                                                                  */
/* ------------------------------------------------------------------------- */
#if NOXTLS_FEATURE_RSA_OAEP

typedef struct
{
    const uint8_t *ct;
    noxtls_hash_algos_t md;
    noxtls_hash_algos_t mgf;
    const char *label;
} oaep_vector_t;

static const oaep_vector_t s_oaep[] = {
    { kv_oaep_sha1, NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA1, "" },
    { kv_oaep_sha224, NOXTLS_HASH_SHA_224, NOXTLS_HASH_SHA_224, "" },
    { kv_oaep_sha256, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, "" },
    { kv_oaep_sha256_mgf_sha1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA1, "" },
    { kv_oaep_sha384_label, NOXTLS_HASH_SHA_384, NOXTLS_HASH_SHA_384, "label" },
    { kv_oaep_sha512, NOXTLS_HASH_SHA_512, NOXTLS_HASH_SHA_512, "" },
};

static noxtls_return_t oaep_dec(const rsa_key_t *rsa, const oaep_vector_t *v, const uint8_t *ct,
                                const char *label, uint8_t *pt, uint32_t *pt_len)
{
    return noxtls_rsa_oaep_decrypt(rsa, v->md, v->mgf, (const uint8_t *)label, (uint32_t)strlen(label),
                                   ct, 256U, pt, pt_len);
}

static int t_oaep_openssl(void)
{
    rsa_key_t rsa;
    uint32_t i;
    uint8_t ct[256];
    uint8_t pt[256];
    uint32_t len;

    LOAD_RSA(&rsa);
    for(i = 0U; i < (sizeof(s_oaep) / sizeof(s_oaep[0])); i++) {
        len = sizeof(pt);
        OK(oaep_dec(&rsa, &s_oaep[i], s_oaep[i].ct, s_oaep[i].label, pt, &len));
        CHECK((len == sizeof(kv_msg)) && (memcmp(pt, kv_msg, len) == 0));
        /* Exact-size output buffer works; one byte less fails with no partial message. */
        len = sizeof(kv_msg);
        OK(oaep_dec(&rsa, &s_oaep[i], s_oaep[i].ct, s_oaep[i].label, pt, &len));
        len = sizeof(kv_msg) - 1U;
        memset(pt, 0xAA, sizeof(pt));
        CHECK(oaep_dec(&rsa, &s_oaep[i], s_oaep[i].ct, s_oaep[i].label, pt, &len) == NOXTLS_RETURN_FAILED);
        CHECK((len == 0U) && (pt[0] == 0U) && (pt[sizeof(kv_msg) - 2U] == 0U) && (pt[sizeof(kv_msg) - 1U] == 0xAA));
        /* Wrong label */
        len = sizeof(pt);
        CHECK(oaep_dec(&rsa, &s_oaep[i], s_oaep[i].ct, "other", pt, &len) == NOXTLS_RETURN_FAILED);
        CHECK(len == 0U);
        /* Corrupted ciphertext */
        memcpy(ct, s_oaep[i].ct, sizeof(ct));
        ct[200] ^= 0x01U;
        len = sizeof(pt);
        CHECK(oaep_dec(&rsa, &s_oaep[i], ct, s_oaep[i].label, pt, &len) == NOXTLS_RETURN_FAILED);
    }
    /* Ciphertext representative >= n, wrong length */
    memset(ct, 0xFF, sizeof(ct));
    len = sizeof(pt);
    CHECK(oaep_dec(&rsa, &s_oaep[2], ct, "", pt, &len) == NOXTLS_RETURN_FAILED);
    len = sizeof(pt);
    CHECK(noxtls_rsa_oaep_decrypt(&rsa, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                  kv_oaep_sha256, 255U, pt, &len) == NOXTLS_RETURN_FAILED);
    OK(noxtls_rsa_key_free(&rsa));
    return 0;
}

static int t_oaep_roundtrip(void)
{
    rsa_key_t rsa;
    uint8_t pt[256];
    uint8_t ct[256];
    uint8_t msg[256];
    uint32_t ct_len;
    uint32_t pt_len;
    const uint32_t max = 256U - (2U * 32U) - 2U;
    const uint32_t sizes[] = { 0U, 1U, 32U, 189U, 190U };
    uint32_t i;

    LOAD_RSA(&rsa);
    memset(msg, 0x5A, sizeof(msg));
    CHECK(max == 190U);
    for(i = 0U; i < 5U; i++) {
        ct_len = sizeof(ct);
        OK(noxtls_rsa_oaep_encrypt(&rsa, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                   msg, sizes[i], ct, &ct_len));
        pt_len = sizeof(pt);
        OK(noxtls_rsa_oaep_decrypt(&rsa, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                   ct, ct_len, pt, &pt_len));
        CHECK((pt_len == sizes[i]) && (memcmp(pt, msg, pt_len) == 0));
    }
    ct_len = sizeof(ct);
    CHECK(noxtls_rsa_oaep_encrypt(&rsa, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                  msg, max + 1U, ct, &ct_len) == NOXTLS_RETURN_INVALID_PARAM);
    ct_len = 255U;
    CHECK(noxtls_rsa_oaep_encrypt(&rsa, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                  msg, 1U, ct, &ct_len) != NOXTLS_RETURN_SUCCESS);
    ct_len = sizeof(ct);
    CHECK(noxtls_rsa_oaep_encrypt(&rsa, NOXTLS_HASH_MD5, NOXTLS_HASH_SHA_256, NULL, 0U,
                                  msg, 1U, ct, &ct_len) == NOXTLS_RETURN_INVALID_ALGORITHM);
    OK(noxtls_rsa_key_free(&rsa));
    return 0;
}

/* MGF1-SHA-256, used to build deliberately wrong encoded messages. */
static void test_mgf1_xor(const uint8_t *seed, uint32_t seed_len, uint8_t *out, uint32_t out_len)
{
    uint32_t block = 0U;
    uint32_t off = 0U;

    while(off < out_len) {
        noxtls_sha_ctx_t ctx;
        uint8_t c[4] = { 0U, 0U, 0U, (uint8_t)block };
        uint8_t h[32];
        uint32_t i;
        (void)noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_256);
        (void)noxtls_sha256_update(&ctx, seed, seed_len);
        (void)noxtls_sha256_update(&ctx, c, 4U);
        (void)noxtls_sha256_finish(&ctx, h);
        for(i = 0U; (i < 32U) && (off < out_len); i++) {
            out[off++] ^= h[i];
        }
        block++;
    }
}

/* Manger / Wycheproof style: every malformed EM gives the same result. */
static int t_oaep_bad_padding(void)
{
    static const uint8_t msg[3] = { 1U, 2U, 3U };
    rsa_key_t rsa;
    int variant;

    LOAD_RSA(&rsa);
    for(variant = 0; variant < 7; variant++) {
        uint8_t em[256];
        uint8_t ct[256];
        uint8_t pt[256];
        uint8_t *seed = &em[1];
        uint8_t *db = &em[33];
        const uint32_t db_len = 256U - 33U;
        uint32_t pt_len = sizeof(pt);
        noxtls_sha_ctx_t ctx;
        noxtls_return_t rc;

        memset(em, 0, sizeof(em));
        memset(seed, 0x42, 32U);
        (void)noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_256);
        (void)noxtls_sha256_finish(&ctx, db);  /* lHash of the empty label */
        db[db_len - sizeof(msg) - 1U] = 0x01U;
        memcpy(&db[db_len - sizeof(msg)], msg, sizeof(msg));
        if(variant == 1) { em[0] = 0x01U; }                                 /* Y != 0 */
        if(variant == 2) { db[0] ^= 0x80U; }                                /* lHash first octet */
        if(variant == 3) { db[31] ^= 0x01U; }                               /* lHash last octet */
        if(variant == 4) { db[40] = 0x02U; }                                /* non-zero PS */
        if(variant == 5) { memset(&db[32], 0, db_len - 32U); }              /* no 0x01 separator */
        if(variant == 6) { memset(&db[32], 0, db_len - 32U); db[32] = 0x02U; }
        test_mgf1_xor(seed, 32U, db, db_len);
        test_mgf1_xor(db, db_len, seed, 32U);
        OK(noxtls_bn_mod_exp_public(ct, em, rsa.e, rsa.e_len, rsa.n, 256U));
        rc = noxtls_rsa_oaep_decrypt(&rsa, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                     ct, 256U, pt, &pt_len);
        if(variant == 0) {
            OK(rc);  /* the hand-built block itself is well formed */
            CHECK((pt_len == sizeof(msg)) && (memcmp(pt, msg, sizeof(msg)) == 0));
        } else {
            CHECK((rc == NOXTLS_RETURN_FAILED) && (pt_len == 0U));
        }
    }
    OK(noxtls_rsa_key_free(&rsa));
    return 0;
}
#else
static int t_oaep_openssl(void) { return SKIP; }
static int t_oaep_roundtrip(void) { return SKIP; }
static int t_oaep_bad_padding(void) { return SKIP; }
#endif

/* ------------------------------------------------------------------------- */
/* RSA-PSS                                                                   */
/* ------------------------------------------------------------------------- */

static int t_pss(void)
{
    static const struct {
        const uint8_t *sig;
        noxtls_hash_algos_t md;
        noxtls_hash_algos_t mgf;
        uint32_t salt;
    } v[] = {
        { kv_pss_salt0, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, 0U },
        { kv_pss_salt_digest, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, 32U },
        { kv_pss_salt_max, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, 222U },
        { kv_pss_mgf_sha512, NOXTLS_HASH_SHA_384, NOXTLS_HASH_SHA_512, 20U },
    };
    static const uint32_t salts[] = { 0U, 1U, 20U, NOXTLS_RSA_PSS_SALTLEN_DIGEST, 222U,
                                      NOXTLS_RSA_PSS_SALTLEN_MAX };
    rsa_key_t rsa;
    uint8_t sig[256];
    uint8_t digest[32];
    uint32_t sig_len;
    uint32_t i;
    noxtls_sha_ctx_t ctx;

    LOAD_RSA(&rsa);
    for(i = 0U; i < 4U; i++) {
        OK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg), v[i].sig, 256U, v[i].md, v[i].mgf, v[i].salt));
        OK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg), v[i].sig, 256U, v[i].md, v[i].mgf,
                                    NOXTLS_RSA_PSS_SALTLEN_AUTO));
        CHECK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg), v[i].sig, 256U, v[i].md, v[i].mgf,
                                       v[i].salt + 1U) == NOXTLS_RETURN_FAILED);
        CHECK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg) - 1U, v[i].sig, 256U, v[i].md, v[i].mgf,
                                       NOXTLS_RSA_PSS_SALTLEN_AUTO) == NOXTLS_RETURN_FAILED);
    }
    /* Absurd salt lengths are rejected without arithmetic overflow. */
    CHECK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg), kv_pss_salt0, 256U, NOXTLS_HASH_SHA_256,
                                   NOXTLS_HASH_SHA_256, 0x7FFFFFFFU) == NOXTLS_RETURN_FAILED);
    CHECK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg), kv_pss_salt0, 256U, NOXTLS_HASH_SHA_256,
                                   NOXTLS_HASH_SHA_256, 0xFFFFFFE0U) == NOXTLS_RETURN_FAILED);

    (void)noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_256);
    (void)noxtls_sha256_update(&ctx, kv_msg, sizeof(kv_msg));
    (void)noxtls_sha256_finish(&ctx, digest);
    for(i = 0U; i < (sizeof(salts) / sizeof(salts[0])); i++) {
        sig_len = sizeof(sig);
        OK(noxtls_rsa_sign_pss_ex(&rsa, kv_msg, sizeof(kv_msg), sig, &sig_len, NOXTLS_HASH_SHA_256,
                                  NOXTLS_HASH_SHA_256, salts[i]));
        OK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg), sig, sig_len, NOXTLS_HASH_SHA_256,
                                    NOXTLS_HASH_SHA_256, NOXTLS_RSA_PSS_SALTLEN_AUTO));
        sig_len = sizeof(sig);
        OK(noxtls_rsa_sign_pss_digest(&rsa, digest, sizeof(digest), sig, &sig_len, NOXTLS_HASH_SHA_256,
                                      NOXTLS_HASH_SHA_256, salts[i]));
        OK(noxtls_rsa_verify_pss_digest_ex(&rsa, digest, sizeof(digest), sig, sig_len, NOXTLS_HASH_SHA_256,
                                           NOXTLS_HASH_SHA_256, NOXTLS_RSA_PSS_SALTLEN_AUTO));
        sig[10] ^= 1U;
        CHECK(noxtls_rsa_verify_pss_digest_ex(&rsa, digest, sizeof(digest), sig, sig_len, NOXTLS_HASH_SHA_256,
                                              NOXTLS_HASH_SHA_256, NOXTLS_RSA_PSS_SALTLEN_AUTO) !=
              NOXTLS_RETURN_SUCCESS);
    }
    sig_len = sizeof(sig);
    CHECK(noxtls_rsa_sign_pss_ex(&rsa, kv_msg, sizeof(kv_msg), sig, &sig_len, NOXTLS_HASH_SHA_256,
                                 NOXTLS_HASH_SHA_256, 223U) == NOXTLS_RETURN_FAILED);
    CHECK(noxtls_rsa_sign_pss_ex(&rsa, kv_msg, sizeof(kv_msg), sig, &sig_len, NOXTLS_HASH_SHA_256,
                                 NOXTLS_HASH_SHA_256, NOXTLS_RSA_PSS_SALTLEN_AUTO) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_rsa_sign_pss_digest(&rsa, digest, 31U, sig, &sig_len, NOXTLS_HASH_SHA_256,
                                     NOXTLS_HASH_SHA_256, 0U) == NOXTLS_RETURN_INVALID_PARAM);
    /* The fixed-salt API keeps its contract. */
    OK(noxtls_rsa_verify_pss(&rsa, kv_msg, sizeof(kv_msg), kv_pss_salt_digest, 256U, NOXTLS_HASH_SHA_256));
    CHECK(noxtls_rsa_verify_pss(&rsa, kv_msg, sizeof(kv_msg), kv_pss_salt0, 256U, NOXTLS_HASH_SHA_256) !=
          NOXTLS_RETURN_SUCCESS);
    OK(noxtls_rsa_key_free(&rsa));
    return 0;
}

static int t_rsa8192(void)
{
#if NOXTLS_RSA_MAX_KEY_SIZE >= 8192U
    rsa_key_t rsa;
    x509_certificate_t cert;
    uint8_t sig[1024];
    uint32_t sig_len = sizeof(sig);

    CHECK(load_rsa(kv_rsa8192_pkcs8_der, sizeof(kv_rsa8192_pkcs8_der), &rsa) == 0);
    CHECK(rsa.key_bytes == 1024U);
    OK(noxtls_rsa_sign_pss_ex(&rsa, kv_msg, sizeof(kv_msg), sig, &sig_len, NOXTLS_HASH_SHA_512,
                              NOXTLS_HASH_SHA_512, NOXTLS_RSA_PSS_SALTLEN_MAX));
    OK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg), sig, sig_len, NOXTLS_HASH_SHA_512,
                                NOXTLS_HASH_SHA_512, NOXTLS_RSA_PSS_SALTLEN_AUTO));
    OK(noxtls_rsa_key_free(&rsa));
    OK(noxtls_x509_certificate_init(&cert));
    OK(noxtls_x509_certificate_parse_der(&cert, kv_rsa8192_cert_der, sizeof(kv_rsa8192_cert_der)));
    OK(noxtls_x509_certificate_verify_signature(&cert, &cert));
    OK(noxtls_x509_certificate_free(&cert));
    return 0;
#else
    x509_private_key_t key;

    /* Above the configured maximum: rejected, not truncated. */
    (void)noxtls_x509_private_key_init(&key);
    if(noxtls_x509_private_key_parse_der(&key, kv_rsa8192_pkcs8_der, sizeof(kv_rsa8192_pkcs8_der)) ==
       NOXTLS_RETURN_SUCCESS) {
        rsa_key_t rsa;
        CHECK(noxtls_x509_private_key_to_rsa_key(&key, &rsa) != NOXTLS_RETURN_SUCCESS);
    }
    (void)noxtls_x509_private_key_free(&key);
    return 0;
#endif
}

/* ------------------------------------------------------------------------- */
/* RSASSA-PSS certificates and CRLs                                          */
/* ------------------------------------------------------------------------- */

static int parse_cert(x509_certificate_t *cert, const uint8_t *der, uint32_t len)
{
    OK(noxtls_x509_certificate_init(cert));
    OK(noxtls_x509_certificate_parse_der(cert, der, len));
    return 0;
}

#if NOXTLS_FEATURE_X509_RSASSA_PSS

static int t_x509_pss(void)
{
    x509_certificate_t ca, leaf256, leaf384, kca, kleaf;
    x509_certificate_chain_t anchors;
    noxtls_x509_crl_t crl;
    noxtls_x509_verify_policy_t policy;
    noxtls_x509_verify_flags_t flags = 0U;
    noxtls_hash_algos_t cb = NOXTLS_HASH_SHA1;
    int64_t nb = 0, na = 0;
    static uint8_t bad[2048];

    CHECK(parse_cert(&ca, kv_ca_der, sizeof(kv_ca_der)) == 0);
    CHECK(parse_cert(&leaf256, kv_leaf256_der, sizeof(kv_leaf256_der)) == 0);
    CHECK(parse_cert(&leaf384, kv_leaf384_der, sizeof(kv_leaf384_der)) == 0);
    OK(noxtls_x509_certificate_verify_signature(&ca, &ca));
    OK(noxtls_x509_certificate_verify_signature(&leaf256, &ca));
    OK(noxtls_x509_certificate_verify_signature(&leaf384, &ca));
    OK(noxtls_x509_get_channel_binding_hash_algo(&leaf384, &cb));
    CHECK(cb == NOXTLS_HASH_SHA_384);
    OK(noxtls_x509_der_get_channel_binding_hash_algo(kv_leaf384_der, sizeof(kv_leaf384_der), &cb));
    CHECK(cb == NOXTLS_HASH_SHA_384);

    /* Corrupted signature */
    memcpy(bad, kv_leaf256_der, sizeof(kv_leaf256_der));
    bad[sizeof(kv_leaf256_der) - 5U] ^= 1U;
    {
        x509_certificate_t c;
        CHECK(parse_cert(&c, bad, sizeof(kv_leaf256_der)) == 0);
        CHECK(noxtls_x509_certificate_verify_signature(&c, &ca) == NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED);
        OK(noxtls_x509_certificate_free(&c));
    }

    /* Path validation and a PSS-signed CRL */
    OK(noxtls_x509_certificate_chain_init(&anchors));
    OK(noxtls_x509_certificate_chain_add_der(&anchors, kv_ca_der, sizeof(kv_ca_der)));
    OK(noxtls_x509_crl_init(&crl));
    OK(noxtls_x509_crl_parse_der(&crl, kv_crl_der, sizeof(kv_crl_der)));
    OK(noxtls_x509_certificate_get_validity(&leaf256, &nb, &na));
    memset(&policy, 0, sizeof(policy));
    policy.trust_anchors = &anchors;
    policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    policy.verify_time = nb + 86400;
    OK(noxtls_x509_verify_cert_with_policy(&leaf256, NULL, &policy, &flags));
    policy.crl = &crl;
    policy.require_crl_coverage = 1U;
    OK(noxtls_x509_verify_cert_with_policy(&leaf256, NULL, &policy, &flags));
    noxtls_x509_crl_free(&crl);
    /* A CRL with a corrupted signature must not give coverage. */
    memcpy(bad, kv_crl_der, sizeof(kv_crl_der));
    bad[sizeof(kv_crl_der) - 5U] ^= 1U;
    OK(noxtls_x509_crl_init(&crl));
    OK(noxtls_x509_crl_parse_der(&crl, bad, sizeof(kv_crl_der)));
    CHECK(noxtls_x509_verify_cert_with_policy(&leaf256, NULL, &policy, &flags) != NOXTLS_RETURN_SUCCESS);
    noxtls_x509_crl_free(&crl);

    /* Issuer with an id-RSASSA-PSS key restricted to SHA-256, salt 32 */
    CHECK(parse_cert(&kca, kv_psskey_ca_der, sizeof(kv_psskey_ca_der)) == 0);
    CHECK(parse_cert(&kleaf, kv_psskey_leaf_der, sizeof(kv_psskey_leaf_der)) == 0);
    OK(noxtls_x509_certificate_verify_signature(&kca, &kca));
    OK(noxtls_x509_certificate_verify_signature(&kleaf, &kca));

    OK(noxtls_x509_certificate_chain_free(&anchors));
    OK(noxtls_x509_certificate_free(&ca));
    OK(noxtls_x509_certificate_free(&leaf256));
    OK(noxtls_x509_certificate_free(&leaf384));
    OK(noxtls_x509_certificate_free(&kca));
    OK(noxtls_x509_certificate_free(&kleaf));
    return 0;
}

/* --- Negative cases: correctly signed certificates with chosen parameters --- */

/** tag || length || content; content may alias out. */
static uint32_t tlv(uint8_t *out, uint8_t tag, const uint8_t *c, uint32_t n)
{
    uint8_t hdr[4];
    uint32_t h = 0U;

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
    memmove(&out[h], c, n);
    memcpy(out, hdr, h);
    return h + n;
}

static const uint8_t oid_pss[] = { 0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0A };
#define PSS_SHA1_ALG   0x30,0x09, 0x06,0x05,0x2B,0x0E,0x03,0x02,0x1A, 0x05,0x00
#define PSS_SHA256_ALG 0x30,0x0D, 0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01, 0x05,0x00
#define PSS_HASH256    0xA0,0x0F, PSS_SHA256_ALG
#define PSS_MGF256     0xA1,0x1C, 0x30,0x1A, 0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x08, PSS_SHA256_ALG
#define PSS_MGF1SHA1   0xA1,0x18, 0x30,0x16, 0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x08, PSS_SHA1_ALG
#define PSS_SALT32     0xA2,0x03, 0x02,0x01,0x20

typedef struct
{
    const char *name;
    uint8_t fields[80];          /* contents of the RSASSA-PSS-params SEQUENCE */
    uint32_t len;
    int omit_params;
    noxtls_hash_algos_t sign_md; /* what the signature really uses */
    noxtls_hash_algos_t sign_mgf;
    uint32_t sign_salt;
    int accept;
} pss_case_t;

#define F(...) { __VA_ARGS__ }, (uint32_t)sizeof((uint8_t[]){ __VA_ARGS__ })
#define H256 NOXTLS_HASH_SHA_256
#define H1 NOXTLS_HASH_SHA1

static const pss_case_t s_cases[] = {
    { "good", F(PSS_HASH256, PSS_MGF256, PSS_SALT32), 0, H256, H256, 32U, 1 },
    { "good explicit trailer", F(PSS_HASH256, PSS_MGF256, PSS_SALT32, 0xA3,0x03,0x02,0x01,0x01), 0, H256, H256, 32U, 1 },
    { "no parameters", F(PSS_HASH256), 1, H256, H256, 32U, 0 },
    { "all defaults (SHA-1)", { 0 }, 0U, 0, H1, H1, 20U, 0 },
    { "SHA-1 hash", F(PSS_MGF256, PSS_SALT32), 0, H1, H256, 32U, 0 },
    { "SHA-1 MGF", F(PSS_HASH256, PSS_SALT32), 0, H256, H1, 32U, 0 },
    { "explicit SHA-1 MGF", F(PSS_HASH256, PSS_MGF1SHA1, PSS_SALT32), 0, H256, H1, 32U, 0 },
    { "trailer 2", F(PSS_HASH256, PSS_MGF256, PSS_SALT32, 0xA3,0x03,0x02,0x01,0x02), 0, H256, H256, 32U, 0 },
    { "salt mismatch", F(PSS_HASH256, PSS_MGF256, 0xA2,0x03,0x02,0x01,0x21), 0, H256, H256, 32U, 0 },
    { "salt above emLen", F(PSS_HASH256, PSS_MGF256, 0xA2,0x04,0x02,0x02,0x00,0xDF), 0, H256, H256, 32U, 0 },
    { "salt 65535", F(PSS_HASH256, PSS_MGF256, 0xA2,0x05,0x02,0x03,0x00,0xFF,0xFF), 0, H256, H256, 32U, 0 },
    { "salt huge INTEGER", F(PSS_HASH256, PSS_MGF256, 0xA2,0x0B,0x02,0x09,0x01,0,0,0,0,0,0,0,0x20), 0, H256, H256, 32U, 0 },
    { "salt negative", F(PSS_HASH256, PSS_MGF256, 0xA2,0x03,0x02,0x01,0xFF), 0, H256, H256, 32U, 0 },
    { "unknown hash", F(0xA0,0x0F,0x30,0x0D,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x08,0x05,0x00,
                        PSS_MGF256, PSS_SALT32), 0, H256, H256, 32U, 0 },
    { "fields out of order", F(PSS_MGF256, PSS_HASH256, PSS_SALT32), 0, H256, H256, 32U, 0 },
    { "trailing field", F(PSS_HASH256, PSS_MGF256, PSS_SALT32, 0x05,0x00), 0, H256, H256, 32U, 0 },
};

/** Re-issue the leaf with a chosen signatureAlgorithm, signed by the CA key. */
static uint32_t build_leaf(const pss_case_t *c, const rsa_key_t *ca_key, uint8_t *out)
{
    static uint8_t tbs[2048];
    static uint8_t body[3072];
    uint8_t alg[128];
    uint8_t params[96];
    uint8_t sig[257];
    uint32_t sig_len = 256U;
    uint32_t alg_len = 0U;
    uint32_t tbs_len = 0U;
    uint32_t pos = 0U;
    noxtls_asn1_cursor_t cur, cert, t;
    const uint8_t *v = NULL;
    uint32_t n = 0U;
    uint8_t tag = 0U;
    uint32_t field = 0U;

    memcpy(alg, oid_pss, sizeof(oid_pss));
    alg_len = sizeof(oid_pss);
    if(c->omit_params == 0) {
        uint32_t plen = tlv(params, 0x30U, c->fields, c->len);
        memcpy(&alg[alg_len], params, plen);
        alg_len += plen;
    }
    alg_len = tlv(alg, 0x30U, alg, alg_len);

    (void)noxtls_asn1_cursor_init(&cur, kv_leaf256_der, sizeof(kv_leaf256_der));
    (void)noxtls_asn1_get_sequence(&cur, &cert);
    (void)noxtls_asn1_get_sequence(&cert, &t);
    while(noxtls_asn1_remaining(&t) != 0U) {
        const uint8_t *start = t.ptr;
        (void)noxtls_asn1_get_tlv(&t, &tag, &v, &n);
        if(field == 2U) {  /* version, serial, signature */
            memcpy(&tbs[tbs_len], alg, alg_len);
            tbs_len += alg_len;
        } else {
            memcpy(&tbs[tbs_len], start, (size_t)(t.ptr - start));
            tbs_len += (uint32_t)(t.ptr - start);
        }
        field++;
    }
    tbs_len = tlv(tbs, 0x30U, tbs, tbs_len);
    if(noxtls_rsa_sign_pss_ex(ca_key, tbs, tbs_len, &sig[1], &sig_len, c->sign_md, c->sign_mgf,
                              c->sign_salt) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    sig[0] = 0U;
    memcpy(body, tbs, tbs_len);
    pos = tbs_len;
    memcpy(&body[pos], alg, alg_len);
    pos += alg_len;
    pos += tlv(&body[pos], 0x03U, sig, sig_len + 1U);
    return tlv(out, 0x30U, body, pos);
}

/** Replace signatureAlgorithm with sha256WithRSAEncryption and sign with PKCS#1 v1.5. */
static uint32_t build_leaf_v15(const rsa_key_t *ca_key, uint8_t *out)
{
    static const uint8_t alg[] = { 0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B,0x05,0x00 };
    static uint8_t tbs[2048];
    static uint8_t body[3072];
    uint8_t sig[257];
    uint32_t sig_len = 256U;
    uint32_t tbs_len = 0U;
    uint32_t pos = 0U;
    noxtls_asn1_cursor_t cur, cert, t;
    const uint8_t *v = NULL;
    uint32_t n = 0U;
    uint8_t tag = 0U;
    uint32_t field = 0U;

    (void)noxtls_asn1_cursor_init(&cur, kv_leaf256_der, sizeof(kv_leaf256_der));
    (void)noxtls_asn1_get_sequence(&cur, &cert);
    (void)noxtls_asn1_get_sequence(&cert, &t);
    while(noxtls_asn1_remaining(&t) != 0U) {
        const uint8_t *start = t.ptr;
        (void)noxtls_asn1_get_tlv(&t, &tag, &v, &n);
        if(field == 2U) {
            memcpy(&tbs[tbs_len], alg, sizeof(alg));
            tbs_len += (uint32_t)sizeof(alg);
        } else {
            memcpy(&tbs[tbs_len], start, (size_t)(t.ptr - start));
            tbs_len += (uint32_t)(t.ptr - start);
        }
        field++;
    }
    tbs_len = tlv(tbs, 0x30U, tbs, tbs_len);
    if(noxtls_rsa_sign(ca_key, tbs, tbs_len, &sig[1], &sig_len, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    sig[0] = 0U;
    memcpy(body, tbs, tbs_len);
    pos = tbs_len;
    memcpy(&body[pos], alg, sizeof(alg));
    pos += (uint32_t)sizeof(alg);
    pos += tlv(&body[pos], 0x03U, sig, sig_len + 1U);
    return tlv(out, 0x30U, body, pos);
}

static int verify_built(uint32_t len, const uint8_t *der, const x509_certificate_t *issuer, int accept)
{
    x509_certificate_t leaf;
    noxtls_return_t rc;

    CHECK(len != 0U);
    CHECK(parse_cert(&leaf, der, len) == 0);
    rc = noxtls_x509_certificate_verify_signature(&leaf, issuer);
    OK(noxtls_x509_certificate_free(&leaf));
    CHECK((rc == NOXTLS_RETURN_SUCCESS) == (accept != 0));
    return 0;
}

static int t_x509_pss_negative(void)
{
    static uint8_t der[4096];
    x509_certificate_t ca, leaf;
    rsa_key_t rsa;
    uint32_t i;

    LOAD_RSA(&rsa);
    CHECK(parse_cert(&ca, kv_ca_der, sizeof(kv_ca_der)) == 0);
    for(i = 0U; i < (sizeof(s_cases) / sizeof(s_cases[0])); i++) {
        uint32_t len = build_leaf(&s_cases[i], &rsa, der);
        noxtls_return_t rc;

        CHECK(len != 0U);
        OK(noxtls_x509_certificate_init(&leaf));
        OK(noxtls_x509_certificate_parse_der(&leaf, der, len));
        rc = noxtls_x509_certificate_verify_signature(&leaf, &ca);
        if((rc == NOXTLS_RETURN_SUCCESS) != (s_cases[i].accept != 0)) {
            printf("FAIL case '%s': rc=%u\n", s_cases[i].name, (unsigned)rc);
            return 1;
        }
        OK(noxtls_x509_certificate_free(&leaf));
    }
    /* The v1.5 construction is accepted from an rsaEncryption issuer key. */
    CHECK(verify_built(build_leaf_v15(&rsa, der), der, &ca, 1) == 0);
    OK(noxtls_x509_certificate_free(&ca));
    OK(noxtls_rsa_key_free(&rsa));

    /* Issuer key id-RSASSA-PSS with parameters SHA-256 / MGF1-SHA-256 / salt >= 32. */
    {
        static const pss_case_t key_cases[] = {
            { "meets key params", F(PSS_HASH256, PSS_MGF256, PSS_SALT32), 0, H256, H256, 32U, 1 },
            { "salt below key minimum", F(PSS_HASH256, PSS_MGF256, 0xA2,0x03,0x02,0x01,0x14), 0, H256, H256, 20U, 0 },
        };
        CHECK(parse_cert(&ca, kv_psskey_ca_der, sizeof(kv_psskey_ca_der)) == 0);
        CHECK(load_rsa(kv_psskey_pkcs8_der, sizeof(kv_psskey_pkcs8_der), &rsa) == 0);
        for(i = 0U; i < 2U; i++) {
            CHECK(verify_built(build_leaf(&key_cases[i], &rsa, der), der, &ca, key_cases[i].accept) == 0);
        }
        /* A PSS key never makes PKCS#1 v1.5 signatures. */
        CHECK(verify_built(build_leaf_v15(&rsa, der), der, &ca, 0) == 0);
        OK(noxtls_x509_certificate_free(&ca));
        OK(noxtls_rsa_key_free(&rsa));
    }
    return 0;
}
#else
static int t_x509_pss(void) { return SKIP; }
static int t_x509_pss_negative(void) { return SKIP; }
#endif

/* ------------------------------------------------------------------------- */
/* Public keys, PEM bundles, base64url, ASN.1                                */
/* ------------------------------------------------------------------------- */

static int t_public_key_parse(void)
{
    static const struct {
        const uint8_t *der;
        uint32_t len;
        noxtls_key_type_t type;
    } v[] = {
        { kv_rsa_spki_der, sizeof(kv_rsa_spki_der), NOXTLS_KEY_TYPE_RSA },
        { kv_rsa_p1pub_der, sizeof(kv_rsa_p1pub_der), NOXTLS_KEY_TYPE_RSA },
        { kv_ec_spki_der, sizeof(kv_ec_spki_der), NOXTLS_KEY_TYPE_EC },
        { kv_ed25519_spki_der, sizeof(kv_ed25519_spki_der), NOXTLS_KEY_TYPE_ED25519 },
        { kv_x25519_spki_der, sizeof(kv_x25519_spki_der), NOXTLS_KEY_TYPE_X25519 },
        { kv_x448_spki_der, sizeof(kv_x448_spki_der), NOXTLS_KEY_TYPE_X448 },
    };
    noxtls_public_key_t key;
    rsa_key_t rsa;
    uint32_t i;
    uint32_t n;

    for(i = 0U; i < (sizeof(v) / sizeof(v[0])); i++) {
        OK(noxtls_public_key_parse_der(&key, v[i].der, v[i].len));
        CHECK(key.type == v[i].type);
        noxtls_public_key_free(&key);
        /* Every truncation and a trailing byte fail. */
        for(n = 0U; n < v[i].len; n++) {
            CHECK(noxtls_public_key_parse_der(&key, v[i].der, n) != NOXTLS_RETURN_SUCCESS);
        }
        memcpy(s_big, v[i].der, v[i].len);
        s_big[v[i].len] = 0U;
        CHECK(noxtls_public_key_parse_der(&key, s_big, v[i].len + 1U) != NOXTLS_RETURN_SUCCESS);
    }
    OK(noxtls_public_key_parse_pem(&key, kv_rsa_pub_pem, sizeof(kv_rsa_pub_pem)));
    OK(noxtls_public_key_to_rsa_key(&key, &rsa));
    OK(noxtls_rsa_verify_pss_ex(&rsa, kv_msg, sizeof(kv_msg), kv_pss_salt_digest, 256U, NOXTLS_HASH_SHA_256,
                                NOXTLS_HASH_SHA_256, 32U));
    OK(noxtls_rsa_key_free(&rsa));
    noxtls_public_key_free(&key);

    OK(noxtls_public_key_parse_der(&key, kv_ec_spki_der, sizeof(kv_ec_spki_der)));
    CHECK(key.param == (uint32_t)NOXTLS_ECC_SECP384R1);
    {
        ecc_key_t ecc;
        OK(noxtls_public_key_to_ecc_key(&key, &ecc));
        CHECK(memcmp(ecc.Q.x, &key.key[1], 48U) == 0);
        OK(noxtls_ecc_key_free(&ecc));
        CHECK(noxtls_public_key_to_rsa_key(&key, &rsa) == NOXTLS_RETURN_INVALID_PARAM);
    }
    noxtls_public_key_free(&key);
    /* A point that is not on the curve is rejected. */
    memcpy(s_big, kv_ec_spki_der, sizeof(kv_ec_spki_der));
    s_big[sizeof(kv_ec_spki_der) - 1U] ^= 1U;
    CHECK(noxtls_public_key_parse_der(&key, s_big, sizeof(kv_ec_spki_der)) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_public_key_parse_pem(&key, kv_rsa_key_pem, sizeof(kv_rsa_key_pem)) != NOXTLS_RETURN_SUCCESS);
    return 0;
}

static int t_pem(void)
{
    x509_certificate_chain_t chain;
    static uint8_t bundle[8192];
    uint32_t pos = 0U;
    uint32_t n = 0U;
    uint32_t added = 0U;
    uint32_t failed = 0U;
    uint32_t offset = 0U;
    noxtls_pem_block_t block;
    static const uint8_t junk[] = "# comment\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";

#define ADD(label, der) do { \
        OK(noxtls_pem_encode((const uint8_t *)(label), (der), sizeof(der), &bundle[pos], \
                             (uint32_t)sizeof(bundle) - pos, &n)); pos += n; } while(0)
    ADD("CERTIFICATE", kv_ca_der);
    memcpy(&bundle[pos], junk, sizeof(junk) - 1U);
    pos += sizeof(junk) - 1U;
    ADD("CERTIFICATE", kv_leaf256_der);

    OK(noxtls_pem_next(bundle, pos, &offset, &block));
    CHECK(noxtls_pem_label_is(&block, (const uint8_t *)"CERTIFICATE") != 0);
    OK(noxtls_pem_decode(&block, s_out, sizeof(s_out), &n));
    CHECK((n == sizeof(kv_ca_der)) && (memcmp(s_out, kv_ca_der, n) == 0));

    OK(noxtls_x509_certificate_chain_init(&chain));
    OK(noxtls_x509_certificate_chain_add_pem(&chain, bundle, pos, &added, &failed));
    CHECK((added == 2U) && (failed == 0U) && (chain.count == 2U));
    OK(noxtls_x509_certificate_chain_free(&chain));

    OK(noxtls_x509_trust_store_set_pem(bundle, pos, &added, &failed));
    CHECK((added == 2U) && (noxtls_x509_trust_store_has_anchors() != 0));
    noxtls_x509_trust_store_clear();

    /* One broken certificate: the others load and the failure is reported. */
    {
        static const uint8_t broken[] = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        memcpy(&bundle[pos], broken, sizeof(broken) - 1U);
        OK(noxtls_x509_certificate_chain_init(&chain));
        CHECK(noxtls_x509_certificate_chain_add_pem(&chain, bundle, pos + (uint32_t)sizeof(broken) - 1U,
                                                    &added, &failed) == NOXTLS_RETURN_CERT_PARSE_FAILED);
        CHECK((added == 2U) && (failed == 1U));
        OK(noxtls_x509_certificate_chain_free(&chain));
    }
    /* Missing END line, no certificate at all, small output */
    OK(noxtls_x509_certificate_chain_init(&chain));
    CHECK(noxtls_x509_certificate_chain_add_pem(&chain, bundle, 100U, &added, &failed) == NOXTLS_RETURN_BAD_DATA);
    CHECK(noxtls_x509_certificate_chain_add_pem(&chain, junk, sizeof(junk) - 1U, &added, &failed) ==
          NOXTLS_RETURN_CERT_PARSE_FAILED);
    OK(noxtls_x509_certificate_chain_free(&chain));
    CHECK(noxtls_pem_encode((const uint8_t *)"CERTIFICATE", kv_ca_der, sizeof(kv_ca_der), s_out, 100U, &n) ==
          NOXTLS_RETURN_FAILED);
    return 0;
#undef ADD
}

static int t_base64url(void)
{
    static const char *plain[] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    static const char *enc[] = { "", "Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmE", "Zm9vYmFy" };
    static const uint8_t hi[3] = { 0xFBU, 0xFFU, 0xBFU };
    uint8_t out[16];
    uint32_t i;

    for(i = 0U; i < 7U; i++) {
        int32_t n = noxtls_base64url_encode((const uint8_t *)plain[i], (uint32_t)strlen(plain[i]), out, sizeof(out));
        CHECK((n == (int32_t)strlen(enc[i])) && (memcmp(out, enc[i], (size_t)n) == 0));
        n = noxtls_base64url_decode((const uint8_t *)enc[i], (uint32_t)strlen(enc[i]), out, sizeof(out));
        CHECK((n == (int32_t)strlen(plain[i])) && (memcmp(out, plain[i], (size_t)n) == 0));
    }
    CHECK(noxtls_base64url_encode(hi, 3U, out, sizeof(out)) == 4);
    CHECK(memcmp(out, "-_-_", 4U) == 0);
    CHECK(noxtls_base64url_decode((const uint8_t *)"-_-_", 4U, out, sizeof(out)) == 3);
    CHECK(memcmp(out, hi, 3U) == 0);
    CHECK(noxtls_base64url_decode((const uint8_t *)"Zg==", 4U, out, sizeof(out)) == -1);
    CHECK(noxtls_base64url_decode((const uint8_t *)"Zm9v+", 5U, out, sizeof(out)) == -1);
    CHECK(noxtls_base64url_decode((const uint8_t *)"Z", 1U, out, sizeof(out)) == -1);
    CHECK(noxtls_base64url_decode((const uint8_t *)"Zh", 2U, out, sizeof(out)) == -1);
    CHECK(noxtls_base64url_decode((const uint8_t *)"Zm9v", 4U, out, 2U) == -1);
    CHECK(noxtls_base64url_encode((const uint8_t *)"foo", 3U, out, 3U) == -1);
    return 0;
}

static int t_asn1(void)
{
    static const uint8_t der[] = {
        0x30, 0x29,
          0x02, 0x02, 0x01, 0x00,                    /* INTEGER 256 */
          0x01, 0x01, 0xFF,                          /* BOOLEAN TRUE */
          0x06, 0x03, 0x2B, 0x65, 0x70,              /* OID */
          0x03, 0x03, 0x04, 0xAB, 0xC0,              /* BIT STRING, 4 unused */
          0x04, 0x02, 0xDE, 0xAD,                    /* OCTET STRING */
          0x17, 0x0D, '7','0','0','1','0','2','0','0','0','0','0','0','Z',
          0x31, 0x03, 0x02, 0x01, 0x05               /* SET */
    };
    static const uint8_t bad_len[] = { 0x04, 0x81, 0x01, 0x00 };    /* non-minimal length */
    static const uint8_t overrun[] = { 0x30, 0x05, 0x02, 0x01, 0x00 };
    static const uint8_t pad_int[] = { 0x02, 0x02, 0x00, 0x01 };
    static const uint8_t indefinite[] = { 0x30, 0x80, 0x00, 0x00 };
    static const uint8_t bad_bits[] = { 0x03, 0x02, 0x04, 0x01 };
    noxtls_asn1_cursor_t c, seq, set;
    const uint8_t *v = NULL;
    uint32_t n = 0U;
    uint32_t u = 0U;
    int b = 0;
    int64_t t = 0;
    uint8_t unused = 0U;
    uint8_t tag = 0U;

    OK(noxtls_asn1_cursor_init(&c, der, sizeof(der)));
    OK(noxtls_asn1_get_sequence(&c, &seq));
    CHECK(noxtls_asn1_remaining(&c) == 0U);
    CHECK(noxtls_asn1_get_oid(&seq, &v, &n) == NOXTLS_RETURN_BAD_DATA);  /* cursor unchanged */
    OK(noxtls_asn1_get_uint32(&seq, &u));
    CHECK(u == 256U);
    OK(noxtls_asn1_get_boolean(&seq, &b));
    CHECK(b == 1);
    OK(noxtls_asn1_get_oid(&seq, &v, &n));
    CHECK((n == 3U) && (v[2] == 0x70U));
    OK(noxtls_asn1_get_bit_string(&seq, &v, &n, &unused));
    CHECK((n == 2U) && (unused == 4U) && (v[0] == 0xABU));
    OK(noxtls_asn1_get_octet_string(&seq, &v, &n));
    CHECK((n == 2U) && (v[0] == 0xDEU));
    OK(noxtls_asn1_get_time(&seq, &t));
    CHECK(t == 86400);
    OK(noxtls_asn1_peek_tag(&seq, &tag));
    CHECK(tag == 0x31U);
    OK(noxtls_asn1_get_set(&seq, &set));
    OK(noxtls_asn1_get_integer(&set, &v, &n));
    CHECK((n == 1U) && (v[0] == 5U) && (noxtls_asn1_remaining(&set) == 0U) && (noxtls_asn1_remaining(&seq) == 0U));
    CHECK(noxtls_asn1_get_tlv(&seq, &tag, &v, &n) == NOXTLS_RETURN_BAD_DATA);

    OK(noxtls_asn1_cursor_init(&c, bad_len, sizeof(bad_len)));
    CHECK(noxtls_asn1_get_tlv(&c, &tag, &v, &n) == NOXTLS_RETURN_BAD_DATA);
    OK(noxtls_asn1_cursor_init(&c, overrun, sizeof(overrun)));
    CHECK(noxtls_asn1_get_sequence(&c, &seq) == NOXTLS_RETURN_BAD_DATA);
    OK(noxtls_asn1_cursor_init(&c, pad_int, sizeof(pad_int)));
    CHECK(noxtls_asn1_get_integer(&c, &v, &n) == NOXTLS_RETURN_BAD_DATA);
    CHECK(noxtls_asn1_remaining(&c) == sizeof(pad_int));
    OK(noxtls_asn1_cursor_init(&c, indefinite, sizeof(indefinite)));
    CHECK(noxtls_asn1_get_sequence(&c, &seq) == NOXTLS_RETURN_BAD_DATA);
    OK(noxtls_asn1_cursor_init(&c, bad_bits, sizeof(bad_bits)));
    CHECK(noxtls_asn1_get_bit_string(&c, &v, &n, &unused) == NOXTLS_RETURN_BAD_DATA);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Key writers                                                               */
/* ------------------------------------------------------------------------- */
#if NOXTLS_FEATURE_KEY_WRITE

/** Parse a private key and write it back; the output must equal @p want byte for byte. */
static int rewrite(const uint8_t *in, uint32_t in_len, noxtls_key_format_t format,
                   const uint8_t *want, uint32_t want_len)
{
    x509_private_key_t key;
    noxtls_key_material_t m;
    rsa_key_t rsa;
    uint32_t n = 0U;

    OK(noxtls_x509_private_key_init(&key));
    OK(noxtls_x509_private_key_parse_der(&key, in, in_len));
    OK(noxtls_key_material_from_private_key(&key, &rsa, &m));
    OK(noxtls_key_write_private_der(&m, format, s_out, sizeof(s_out), &n));
    CHECK((n == want_len) && (memcmp(s_out, want, n) == 0));
    /* Exact-size buffer works, one byte less fails and leaves nothing behind. */
    OK(noxtls_key_write_private_der(&m, format, s_out, want_len, &n));
    CHECK(noxtls_key_write_private_der(&m, format, s_out, want_len - 1U, &n) == NOXTLS_RETURN_FAILED);
    CHECK((n == 0U) && (s_out[0] == 0U) && (s_out[want_len - 2U] == 0U));
    if(m.rsa != NULL) {
        OK(noxtls_rsa_key_free(&rsa));
    }
    OK(noxtls_x509_private_key_free(&key));
    return 0;
}

#define REWRITE(in, fmt, want) CHECK(rewrite((in), sizeof(in), (fmt), (want), sizeof(want)) == 0)

static int rewrite_public(const uint8_t *spki, uint32_t len)
{
    noxtls_public_key_t pub;
    noxtls_key_material_t m;
    rsa_key_t rsa;
    uint32_t n = 0U;

    OK(noxtls_public_key_parse_der(&pub, spki, len));
    memset(&m, 0, sizeof(m));
    m.type = pub.type;
    m.param = pub.param;
    if(pub.type == NOXTLS_KEY_TYPE_RSA) {
        OK(noxtls_public_key_to_rsa_key(&pub, &rsa));
        m.rsa = &rsa;
    } else {
        m.pub = pub.key;
        m.pub_len = pub.key_len;
    }
    OK(noxtls_key_write_public_der(&m, NOXTLS_KEY_FORMAT_SPKI, s_out, sizeof(s_out), &n));
    CHECK((n == len) && (memcmp(s_out, spki, n) == 0));
    if(pub.type == NOXTLS_KEY_TYPE_RSA) {
        OK(noxtls_key_write_public_der(&m, NOXTLS_KEY_FORMAT_PKCS1_PUBLIC, s_out, sizeof(s_out), &n));
        CHECK((n == sizeof(kv_rsa_p1pub_der)) && (memcmp(s_out, kv_rsa_p1pub_der, n) == 0));
        CHECK(noxtls_key_write_private_der(&m, NOXTLS_KEY_FORMAT_PKCS8, s_out, sizeof(s_out), &n) ==
              NOXTLS_RETURN_INVALID_PARAM);
        OK(noxtls_rsa_key_free(&rsa));
    }
    noxtls_public_key_free(&pub);
    return 0;
}

static int t_key_write(void)
{
    REWRITE(kv_rsa_p8_der, NOXTLS_KEY_FORMAT_PKCS8, kv_rsa_p8_der);
    REWRITE(kv_rsa_p8_der, NOXTLS_KEY_FORMAT_TRADITIONAL, kv_rsa_p1_der);
    REWRITE(kv_rsa_p1_der, NOXTLS_KEY_FORMAT_PKCS8, kv_rsa_p8_der);
    REWRITE(kv_ec_pkcs8_der, NOXTLS_KEY_FORMAT_PKCS8, kv_ec_pkcs8_der);
    REWRITE(kv_ec_pkcs8_der, NOXTLS_KEY_FORMAT_TRADITIONAL, kv_ec_sec1_der);
    REWRITE(kv_ec_sec1_der, NOXTLS_KEY_FORMAT_PKCS8, kv_ec_pkcs8_der);
    REWRITE(kv_ed25519_pkcs8_der, NOXTLS_KEY_FORMAT_PKCS8, kv_ed25519_pkcs8_der);
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    REWRITE(kv_ed448_pkcs8_der, NOXTLS_KEY_FORMAT_PKCS8, kv_ed448_pkcs8_der);
    CHECK(rewrite_public(kv_ed448_spki_der, sizeof(kv_ed448_spki_der)) == 0);
#endif
    REWRITE(kv_x25519_pkcs8_der, NOXTLS_KEY_FORMAT_PKCS8, kv_x25519_pkcs8_der);
    REWRITE(kv_x448_pkcs8_der, NOXTLS_KEY_FORMAT_PKCS8, kv_x448_pkcs8_der);
    CHECK(rewrite_public(kv_rsa_spki_der, sizeof(kv_rsa_spki_der)) == 0);
    CHECK(rewrite_public(kv_ec_spki_der, sizeof(kv_ec_spki_der)) == 0);
    CHECK(rewrite_public(kv_ed25519_spki_der, sizeof(kv_ed25519_spki_der)) == 0);
    CHECK(rewrite_public(kv_x25519_spki_der, sizeof(kv_x25519_spki_der)) == 0);
    CHECK(rewrite_public(kv_x448_spki_der, sizeof(kv_x448_spki_der)) == 0);
    return 0;
}

/* PQ keys have no OpenSSL fixture: write, parse, compare. */
static int pq_roundtrip(noxtls_key_type_t type, uint32_t param, uint32_t priv_len, uint32_t pub_len)
{
    static uint8_t priv[8192];
    static uint8_t pubk[8192];
    noxtls_key_material_t m, back;
    x509_private_key_t key;
    noxtls_public_key_t pub;
    rsa_key_t rsa;
    uint32_t n = 0U;
    uint32_t i;

    for(i = 0U; i < priv_len; i++) {
        priv[i] = (uint8_t)(i * 7U + 1U);
    }
    for(i = 0U; i < pub_len; i++) {
        pubk[i] = (uint8_t)(i * 5U + 3U);
    }
    memset(&m, 0, sizeof(m));
    m.type = type;
    m.param = param;
    m.priv = priv;
    m.priv_len = priv_len;
    m.pub = pubk;
    m.pub_len = pub_len;
    OK(noxtls_key_write_private_der(&m, NOXTLS_KEY_FORMAT_PKCS8, s_out, sizeof(s_out), &n));
    OK(noxtls_x509_private_key_init(&key));
    OK(noxtls_x509_private_key_parse_der(&key, s_out, n));
    OK(noxtls_key_material_from_private_key(&key, &rsa, &back));
    CHECK((back.type == type) && (back.param == param) && (back.priv_len == priv_len) &&
          (memcmp(back.priv, priv, priv_len) == 0));
    OK(noxtls_x509_private_key_free(&key));
    OK(noxtls_key_write_public_der(&m, NOXTLS_KEY_FORMAT_SPKI, s_out, sizeof(s_out), &n));
    OK(noxtls_public_key_parse_der(&pub, s_out, n));
    CHECK((pub.type == type) && (pub.param == param) && (pub.key_len == pub_len) &&
          (memcmp(pub.key, pubk, pub_len) == 0));
    noxtls_public_key_free(&pub);
    return 0;
}

static int t_key_write_pq(void)
{
    int ran = 0;
#if NOXTLS_FEATURE_ML_DSA
    static const noxtls_mldsa_param_t p[] = { NOXTLS_MLDSA_44, NOXTLS_MLDSA_65, NOXTLS_MLDSA_87 };
    uint32_t i;
    for(i = 0U; i < 3U; i++) {
        CHECK(pq_roundtrip(NOXTLS_KEY_TYPE_ML_DSA, (uint32_t)p[i], noxtls_mldsa_secret_key_len(p[i]),
                           noxtls_mldsa_public_key_len(p[i])) == 0);
    }
    ran = 1;
#endif
#if NOXTLS_FEATURE_SLH_DSA
    CHECK(pq_roundtrip(NOXTLS_KEY_TYPE_SLH_DSA, (uint32_t)NOXTLS_SLHDSA_SHA2_128S,
                       noxtls_slhdsa_secret_key_len(NOXTLS_SLHDSA_SHA2_128S),
                       noxtls_slhdsa_public_key_len(NOXTLS_SLHDSA_SHA2_128S)) == 0);
    ran = 1;
#endif
#if NOXTLS_FEATURE_FALCON
    CHECK(pq_roundtrip(NOXTLS_KEY_TYPE_FALCON, (uint32_t)NOXTLS_FALCON_512,
                       noxtls_falcon_secret_key_len(NOXTLS_FALCON_512),
                       noxtls_falcon_public_key_len(NOXTLS_FALCON_512)) == 0);
    ran = 1;
#endif
    return (ran != 0) ? 0 : SKIP;
}

static int t_key_write_encrypted(void)
{
#if NOXTLS_FEATURE_PBKDF2 && NOXTLS_FEATURE_AES_CBC
    static const uint8_t pw[] = "correct horse";
    x509_private_key_t key, back;
    noxtls_key_material_t m;
    rsa_key_t rsa;
    uint32_t n = 0U;

    OK(noxtls_x509_private_key_init(&key));
    OK(noxtls_x509_private_key_parse_der(&key, kv_rsa_p8_der, sizeof(kv_rsa_p8_der)));
    OK(noxtls_key_material_from_private_key(&key, &rsa, &m));
    OK(noxtls_key_write_encrypted_pkcs8_pem(&m, pw, sizeof(pw) - 1U, 1000U, s_big, sizeof(s_big), &n));
    CHECK(memcmp(s_big, "-----BEGIN ENCRYPTED PRIVATE KEY-----", 37U) == 0);
    OK(noxtls_x509_private_key_init(&back));
    OK(noxtls_x509_private_key_parse_pem_with_password(&back, s_big, n, pw, sizeof(pw) - 1U));
    CHECK(back.key_type == X509_PRIVATE_KEY_RSA);
    OK(noxtls_x509_private_key_free(&back));
    CHECK(noxtls_x509_private_key_parse_pem_with_password(&back, s_big, n, pw, sizeof(pw) - 2U) !=
          NOXTLS_RETURN_SUCCESS);
    OK(noxtls_x509_private_key_free(&back));
    CHECK(noxtls_key_write_encrypted_pkcs8_der(&m, pw, sizeof(pw) - 1U, 999U, s_out, sizeof(s_out), &n) ==
          NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_key_write_encrypted_pkcs8_der(&m, pw, 0U, 0U, s_out, sizeof(s_out), &n) ==
          NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_key_write_encrypted_pkcs8_der(&m, pw, sizeof(pw) - 1U, 1000U, s_out, 100U, &n) ==
          NOXTLS_RETURN_FAILED);
    OK(noxtls_rsa_key_free(&rsa));
    OK(noxtls_x509_private_key_free(&key));
    return 0;
#else
    return SKIP;
#endif
}
#else
static int t_key_write(void) { return SKIP; }
static int t_key_write_pq(void) { return SKIP; }
static int t_key_write_encrypted(void) { return SKIP; }
#endif

static int t_legacy_pem(void)
{
    static const uint8_t pw[] = "secret";
    x509_private_key_t key;
    const uint8_t *pems[2] = { kv_legacy_aes128_pem, kv_legacy_aes256_pem };
    const uint32_t lens[2] = { sizeof(kv_legacy_aes128_pem), sizeof(kv_legacy_aes256_pem) };
    int i;

    for(i = 0; i < 2; i++) {
        OK(noxtls_x509_private_key_init(&key));
#if NOXTLS_FEATURE_PEM_LEGACY_ENCRYPTION
        OK(noxtls_x509_private_key_parse_pem_with_password(&key, pems[i], lens[i], pw, 6U));
        CHECK(key.key_type == X509_PRIVATE_KEY_RSA);
        OK(noxtls_x509_private_key_free(&key));
        CHECK(noxtls_x509_private_key_parse_pem_with_password(&key, pems[i], lens[i], pw, 5U) !=
              NOXTLS_RETURN_SUCCESS);
        OK(noxtls_x509_private_key_free(&key));
        CHECK(noxtls_x509_private_key_parse_pem_with_password(&key, pems[i], lens[i], NULL, 0U) !=
              NOXTLS_RETURN_SUCCESS);
#else
        /* Off: legacy encrypted keys stay rejected. */
        CHECK(noxtls_x509_private_key_parse_pem_with_password(&key, pems[i], lens[i], pw, 6U) !=
              NOXTLS_RETURN_SUCCESS);
#endif
        OK(noxtls_x509_private_key_free(&key));
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Artifacts for openssl_crosscheck.cmake                                    */
/* ------------------------------------------------------------------------- */
#if NOXTLS_FEATURE_KEY_WRITE && NOXTLS_FEATURE_RSA_OAEP && NOXTLS_FEATURE_PBKDF2
static int put(const char *dir, const char *name, const uint8_t *data, uint32_t len)
{
    char path[1024];
    FILE *fp;

    (void)snprintf(path, sizeof(path), "%s/%s", dir, name);
    fp = fopen(path, "wb");
    CHECK(fp != NULL);
    CHECK(fwrite(data, 1U, len, fp) == len);
    CHECK(fclose(fp) == 0);
    return 0;
}

static int artifacts(const char *dir)
{
    static const uint8_t pw[] = "secret";
    static const struct {
        const char *name;
        const uint8_t *der;
        uint32_t len;
    } keys[] = {
        { "rsa", kv_rsa_p8_der, sizeof(kv_rsa_p8_der) },
        { "ec", kv_ec_pkcs8_der, sizeof(kv_ec_pkcs8_der) },
        { "ed25519", kv_ed25519_pkcs8_der, sizeof(kv_ed25519_pkcs8_der) },
        { "x448", kv_x448_pkcs8_der, sizeof(kv_x448_pkcs8_der) },
    };
    char name[64];
    rsa_key_t rsa;
    uint32_t i;
    uint32_t n = 0U;
    uint8_t ct[256];
    uint8_t sig[256];
    uint32_t len = sizeof(ct);

    CHECK(put(dir, "msg.bin", kv_msg, sizeof(kv_msg)) == 0);
    for(i = 0U; i < 4U; i++) {
        x509_private_key_t key;
        noxtls_key_material_t m;
        rsa_key_t tmp;

        OK(noxtls_x509_private_key_init(&key));
        OK(noxtls_x509_private_key_parse_der(&key, keys[i].der, keys[i].len));
        OK(noxtls_key_material_from_private_key(&key, &tmp, &m));
        OK(noxtls_key_write_private_pem(&m, NOXTLS_KEY_FORMAT_PKCS8, s_big, sizeof(s_big), &n));
        (void)snprintf(name, sizeof(name), "%s.pem", keys[i].name);
        CHECK(put(dir, name, s_big, n) == 0);
        OK(noxtls_key_write_encrypted_pkcs8_pem(&m, pw, 6U, 1000U, s_big, sizeof(s_big), &n));
        (void)snprintf(name, sizeof(name), "%s.enc.pem", keys[i].name);
        CHECK(put(dir, name, s_big, n) == 0);
        if((m.type == NOXTLS_KEY_TYPE_RSA) || (m.type == NOXTLS_KEY_TYPE_EC)) {
            OK(noxtls_key_write_private_pem(&m, NOXTLS_KEY_FORMAT_TRADITIONAL, s_big, sizeof(s_big), &n));
            (void)snprintf(name, sizeof(name), "%s.trad.pem", keys[i].name);
            CHECK(put(dir, name, s_big, n) == 0);
        }
        if(m.rsa != NULL) {
            OK(noxtls_key_write_public_pem(&m, NOXTLS_KEY_FORMAT_SPKI, s_big, sizeof(s_big), &n));
            CHECK(put(dir, "rsa.pub.pem", s_big, n) == 0);
            OK(noxtls_rsa_key_free(&tmp));
        }
        OK(noxtls_x509_private_key_free(&key));
    }
    LOAD_RSA(&rsa);
    OK(noxtls_rsa_oaep_encrypt(&rsa, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384, (const uint8_t *)"label", 5U,
                               kv_msg, sizeof(kv_msg), ct, &len));
    CHECK(put(dir, "oaep.bin", ct, len) == 0);
    len = sizeof(sig);
    OK(noxtls_rsa_sign_pss_ex(&rsa, kv_msg, sizeof(kv_msg), sig, &len, NOXTLS_HASH_SHA_256,
                              NOXTLS_HASH_SHA_256, 17U));
    CHECK(put(dir, "pss.bin", sig, len) == 0);
    OK(noxtls_rsa_key_free(&rsa));
    return 0;
}
#else
static int artifacts(const char *dir) { (void)dir; return SKIP; }
#endif

typedef struct
{
    const char *name;
    int (*fn)(void);
} test_t;

static const test_t s_tests[] = {
    { "rsa_oaep_openssl", t_oaep_openssl },
    { "rsa_oaep_roundtrip", t_oaep_roundtrip },
    { "rsa_oaep_bad_padding", t_oaep_bad_padding },
    { "rsa_pss_salt", t_pss },
    { "rsa_8192", t_rsa8192 },
    { "x509_rsassa_pss", t_x509_pss },
    { "x509_rsassa_pss_negative", t_x509_pss_negative },
    { "public_key_parse", t_public_key_parse },
    { "pem_bundle", t_pem },
    { "base64url", t_base64url },
    { "asn1_reader", t_asn1 },
    { "key_write", t_key_write },
    { "key_write_pq", t_key_write_pq },
    { "key_write_encrypted", t_key_write_encrypted },
    { "pem_legacy", t_legacy_pem },
};

int main(int argc, char **argv)
{
    size_t i;

    if((argc == 3) && (strcmp(argv[1], "--artifacts") == 0)) {
        return artifacts(argv[2]);
    }
    for(i = 0U; (argc == 2) && (i < (sizeof(s_tests) / sizeof(s_tests[0]))); i++) {
        if(strcmp(argv[1], s_tests[i].name) == 0) {
            int rc = s_tests[i].fn();
            printf("[%s] %s\n", s_tests[i].name, (rc == 0) ? "PASS" : ((rc == SKIP) ? "SKIP" : "FAIL"));
            return rc;
        }
    }
    printf("usage: %s <test name> | --artifacts <dir>\n", argv[0]);
    return 2;
}

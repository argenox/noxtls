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
* File:    noxtls_selftest_pkc.c
* Summary: Public-key known-answer tests
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_selftest_internal.h"

#if NOXTLS_FEATURE_PKC

#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "mdigest/noxtls_hash.h"
#if NOXTLS_FEATURE_RSA
#include "pkc/rsa/noxtls_rsa.h"
#endif
#if NOXTLS_FEATURE_ECC
#include "pkc/ecc/noxtls_ecc.h"
#if NOXTLS_FEATURE_ECDSA
#include "pkc/ecdsa/noxtls_ecdsa.h"
#endif
#if NOXTLS_FEATURE_ECDH
#include "pkc/ecdh/noxtls_ecdh.h"
#endif
#endif
#if NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif
#if NOXTLS_FEATURE_ED448
#include "pkc/ed448/noxtls_ed448.h"
#endif
#if NOXTLS_FEATURE_X25519
#include "pkc/x25519/noxtls_x25519.h"
#endif
#if NOXTLS_FEATURE_X448
#include "pkc/x448/noxtls_x448.h"
#endif
#if NOXTLS_FEATURE_DH
#include "pkc/dh/noxtls_dh.h"
#endif
#include "noxtls_selftest_vectors_pkc.h"

#if NOXTLS_FEATURE_RSA
/* Fill a key structure with the embedded RSA-2048 test key (e = 65537). */
static noxtls_return_t st_rsa_key(rsa_key_t *key)
{
    noxtls_return_t rc = noxtls_rsa_key_init(key, RSA_2048_BIT);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(key->n, sizeof(st_rsa_n), st_rsa_n, sizeof(st_rsa_n));
        noxtls_copy_u8(key->d, sizeof(st_rsa_d), st_rsa_d, sizeof(st_rsa_d));
        noxtls_copy_u8(key->p, sizeof(st_rsa_p), st_rsa_p, sizeof(st_rsa_p));
        noxtls_copy_u8(key->q, sizeof(st_rsa_q), st_rsa_q, sizeof(st_rsa_q));
        noxtls_copy_u8(key->dp, sizeof(st_rsa_dp), st_rsa_dp, sizeof(st_rsa_dp));
        noxtls_copy_u8(key->dq, sizeof(st_rsa_dq), st_rsa_dq, sizeof(st_rsa_dq));
        noxtls_copy_u8(key->qi, sizeof(st_rsa_qi), st_rsa_qi, sizeof(st_rsa_qi));
    }
    return rc;
}

noxtls_return_t noxtls_st_rsa_sign(void)
{
    rsa_key_t key;
    uint8_t sig[sizeof(st_rsa_sig)];
    uint32_t sig_len = (uint32_t)sizeof(sig);
    noxtls_return_t rc = st_rsa_key(&key);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_rsa_sign(&key, st_rsa_msg, (uint32_t)sizeof(st_rsa_msg), sig, &sig_len,
                         NOXTLS_HASH_SHA_256);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(sig, st_rsa_sig, sizeof(st_rsa_sig));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_rsa_verify(&key, st_rsa_msg, (uint32_t)sizeof(st_rsa_msg), st_rsa_sig,
                               (uint32_t)sizeof(st_rsa_sig), NOXTLS_HASH_SHA_256);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_rsa_verify_pss(&key, st_rsa_msg, (uint32_t)sizeof(st_rsa_msg), st_rsa_pss_sig,
                                   (uint32_t)sizeof(st_rsa_pss_sig), NOXTLS_HASH_SHA_256);
    }
    (void)noxtls_rsa_key_free(&key);
    return rc;
}

noxtls_return_t noxtls_st_rsa_decrypt(void)
{
    rsa_key_t key;
    uint8_t out[sizeof(st_rsa_ct)];
    uint32_t out_len = (uint32_t)sizeof(out);
    noxtls_return_t rc = st_rsa_key(&key);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_rsa_decrypt(&key, st_rsa_ct, (uint32_t)sizeof(st_rsa_ct), out, &out_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = (out_len == (uint32_t)sizeof(st_rsa_msg))
             ? noxtls_st_equal(out, st_rsa_msg, sizeof(st_rsa_msg)) : NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero(out, sizeof(out));
    (void)noxtls_rsa_key_free(&key);
    return rc;
}

#if NOXTLS_FEATURE_RSA_OAEP
/* Known ciphertext (SHA-256, MGF1-SHA-256, empty label), then a round trip of the
 * randomized encryption direction. */
noxtls_return_t noxtls_st_rsa_oaep(void)
{
    rsa_key_t key;
    uint8_t out[sizeof(st_rsa_oaep_ct)];
    uint8_t ct[sizeof(st_rsa_oaep_ct)];
    uint32_t out_len = (uint32_t)sizeof(out);
    uint32_t ct_len = (uint32_t)sizeof(ct);
    noxtls_return_t rc = st_rsa_key(&key);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_rsa_oaep_decrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                 st_rsa_oaep_ct, (uint32_t)sizeof(st_rsa_oaep_ct), out, &out_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = (out_len == (uint32_t)sizeof(st_rsa_msg))
             ? noxtls_st_equal(out, st_rsa_msg, sizeof(st_rsa_msg)) : NOXTLS_RETURN_FAILED;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_rsa_oaep_encrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                     st_rsa_msg, (uint32_t)sizeof(st_rsa_msg), ct, &ct_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        out_len = (uint32_t)sizeof(out);
        rc = noxtls_rsa_oaep_decrypt(&key, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_256, NULL, 0U,
                                     ct, ct_len, out, &out_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = (out_len == (uint32_t)sizeof(st_rsa_msg))
             ? noxtls_st_equal(out, st_rsa_msg, sizeof(st_rsa_msg)) : NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero(out, sizeof(out));
    (void)noxtls_rsa_key_free(&key);
    return rc;
}
#endif
#endif /* NOXTLS_FEATURE_RSA */

#if NOXTLS_FEATURE_ECC && (NOXTLS_FEATURE_ECDSA || NOXTLS_FEATURE_ECDH)
typedef struct
{
    ecc_curve_t curve;
    const uint8_t *d;    /* private scalar */
    const uint8_t *q;    /* X || Y of d * G */
    const uint8_t *peer; /* X || Y of a second public key */
    const uint8_t *z;    /* shared x coordinate */
    const uint8_t *sig;  /* r || s over st_ecdsa_msg with SHA-256 */
    uint32_t size;       /* coordinate size */
    uint32_t sig_size;   /* size of r and of s */
} st_curve_t;

#define ST_CURVE(id, name) \
    { (id), st_##name##_d, st_##name##_q, st_##name##_peer, st_##name##_z, st_##name##_sig, \
      (uint32_t)sizeof(st_##name##_d), (uint32_t)sizeof(st_##name##_sig) / 2U }

static const st_curve_t st_curves[] = {
#if NOXTLS_ECC_ENABLE_SECP192R1
    ST_CURVE(NOXTLS_ECC_SECP192R1, secp192r1),
#endif
#if NOXTLS_ECC_ENABLE_SECP224R1
    ST_CURVE(NOXTLS_ECC_SECP224R1, secp224r1),
#endif
#if NOXTLS_ECC_ENABLE_SECP256R1
    ST_CURVE(NOXTLS_ECC_SECP256R1, secp256r1),
#endif
#if NOXTLS_ECC_ENABLE_SECP384R1
    ST_CURVE(NOXTLS_ECC_SECP384R1, secp384r1),
#endif
#if NOXTLS_ECC_ENABLE_SECP521R1
    ST_CURVE(NOXTLS_ECC_SECP521R1, secp521r1),
#endif
#if NOXTLS_ECC_ENABLE_BP256R1
    ST_CURVE(NOXTLS_ECC_BP256R1, bp256r1),
#endif
#if NOXTLS_ECC_ENABLE_BP384R1
    ST_CURVE(NOXTLS_ECC_BP384R1, bp384r1),
#endif
#if NOXTLS_ECC_ENABLE_BP512R1
    ST_CURVE(NOXTLS_ECC_BP512R1, bp512r1),
#endif
#if NOXTLS_ECC_ENABLE_SECP192K1
    ST_CURVE(NOXTLS_ECC_SECP192K1, secp192k1),
#endif
#if NOXTLS_ECC_ENABLE_SECP224K1
    ST_CURVE(NOXTLS_ECC_SECP224K1, secp224k1),
#endif
#if NOXTLS_ECC_ENABLE_SECP256K1
    ST_CURVE(NOXTLS_ECC_SECP256K1, secp256k1),
#endif
    { NOXTLS_ECC_SECP256R1, NULL, NULL, NULL, NULL, NULL, 0U, 0U } /* terminator */
};

/* Import the private scalar and check the derived public key. */
static noxtls_return_t st_ecc_key(ecc_key_t *key, const st_curve_t *c)
{
    noxtls_return_t rc = noxtls_ecc_key_import_private(key, c->curve, c->d, c->size);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(key->Q.x, c->q, c->size);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(key->Q.y, &c->q[c->size], c->size);
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDSA
static noxtls_return_t st_ecdsa_curve(const st_curve_t *c)
{
    ecc_key_t key;
    ecdsa_signature_t sig;
    noxtls_return_t rc;

    noxtls_secure_zero(&key, sizeof(key));
    rc = st_ecc_key(&key, c);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecdsa_signature_init(&sig, c->sig_size);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(sig.r, sizeof(sig.r), c->sig, c->sig_size);
        noxtls_copy_u8(sig.s, sizeof(sig.s), &c->sig[c->sig_size], c->sig_size);
        rc = noxtls_ecdsa_verify(&key, st_ecdsa_msg, (uint32_t)sizeof(st_ecdsa_msg), &sig,
                                 NOXTLS_HASH_SHA_256);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecdsa_sign(&key, st_ecdsa_msg, (uint32_t)sizeof(st_ecdsa_msg), &sig,
                               NOXTLS_HASH_SHA_256);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecdsa_verify(&key, st_ecdsa_msg, (uint32_t)sizeof(st_ecdsa_msg), &sig,
                                 NOXTLS_HASH_SHA_256);
    }
    (void)noxtls_ecc_key_free(&key);
    return rc;
}

noxtls_return_t noxtls_st_ecdsa(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    size_t i = 0U;

    for(i = 0U; (st_curves[i].d != NULL) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        rc = st_ecdsa_curve(&st_curves[i]);
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDH
static noxtls_return_t st_ecdh_curve(const st_curve_t *c)
{
    ecc_key_t key;
    ecc_point_t peer;
    uint8_t secret[ECC_MAX_KEY_SIZE];
    uint32_t secret_len = (uint32_t)sizeof(secret);
    noxtls_return_t rc;

    noxtls_secure_zero(&key, sizeof(key));
    rc = st_ecc_key(&key, c);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_point_init(&peer, c->size);
        noxtls_copy_u8(peer.x, sizeof(peer.x), c->peer, c->size);
        noxtls_copy_u8(peer.y, sizeof(peer.y), &c->peer[c->size], c->size);
        rc = noxtls_ecdh_compute_shared_secret(&key, &peer, secret, &secret_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = (secret_len == c->size) ? noxtls_st_equal(secret, c->z, c->size) : NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero(secret, sizeof(secret));
    (void)noxtls_ecc_key_free(&key);
    return rc;
}

noxtls_return_t noxtls_st_ecdh(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    size_t i = 0U;

    for(i = 0U; (st_curves[i].d != NULL) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        rc = st_ecdh_curve(&st_curves[i]);
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_ED25519
noxtls_return_t noxtls_st_ed25519(void)
{
    uint8_t sig[NOXTLS_ED25519_SIGNATURE_SIZE];
    noxtls_return_t rc;

    rc = noxtls_ed25519_sign(st_ed25519_sk, st_ed25519_msg, (uint32_t)sizeof(st_ed25519_msg), sig);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(sig, st_ed25519_sig, sizeof(sig));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ed25519_verify(st_ed25519_pk, st_ed25519_msg, (uint32_t)sizeof(st_ed25519_msg),
                                   st_ed25519_sig);
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_ED448
noxtls_return_t noxtls_st_ed448(void)
{
    uint8_t sig[NOXTLS_ED448_SIGNATURE_SIZE];
    noxtls_return_t rc;

    rc = noxtls_ed448_sign(st_ed448_sk, st_ed448_msg, (uint32_t)sizeof(st_ed448_msg), sig);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(sig, st_ed448_sig, sizeof(sig));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ed448_verify(st_ed448_pk, st_ed448_msg, (uint32_t)sizeof(st_ed448_msg),
                                 st_ed448_sig);
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_X25519
noxtls_return_t noxtls_st_x25519(void)
{
    uint8_t out[NOXTLS_X25519_KEY_SIZE];
    noxtls_return_t rc;

    rc = noxtls_x25519_public_key(st_x25519_sk, out);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_x25519_pk, sizeof(out));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x25519_shared_secret(st_x25519_sk, st_x25519_peer, out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_x25519_z, sizeof(out));
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#if NOXTLS_FEATURE_X448
noxtls_return_t noxtls_st_x448(void)
{
    uint8_t out[NOXTLS_X448_KEY_SIZE];
    noxtls_return_t rc;

    rc = noxtls_x448_public_key(st_x448_sk, out);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_x448_pk, sizeof(out));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x448_shared_secret(st_x448_sk, st_x448_peer, out);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(out, st_x448_z, sizeof(out));
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}
#endif

#if NOXTLS_FEATURE_DH
#define ST_DH_FFDHE2048 0x0100U /* TLS NamedGroup */

noxtls_return_t noxtls_st_dh(void)
{
    const uint8_t *p = NULL;
    const uint8_t *g = NULL;
    uint32_t p_len = 0U;
    uint8_t *secret = NULL;
    noxtls_return_t rc;

    rc = noxtls_dh_ffdhe_params(ST_DH_FFDHE2048, &p, &g, &p_len);
    if((rc == NOXTLS_RETURN_SUCCESS) && (p_len != (uint32_t)sizeof(st_dh_z))) {
        rc = NOXTLS_RETURN_FAILED;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        secret = (uint8_t *)NOXTLS_CALLOC(sizeof(st_dh_z), 1U);
        if(secret == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_dh_shared_secret(st_dh_priv, (uint32_t)sizeof(st_dh_priv), st_dh_peer,
                                     (uint32_t)sizeof(st_dh_peer), p, p_len, secret);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_st_equal(secret, st_dh_z, sizeof(st_dh_z));
    }
    NOXTLS_SECURE_FREE(secret, sizeof(st_dh_z));
    return rc;
}
#endif

#endif /* NOXTLS_FEATURE_PKC */

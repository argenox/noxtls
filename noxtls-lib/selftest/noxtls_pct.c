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
* File:    noxtls_pct.c
* Summary: Pairwise consistency tests for newly generated key pairs
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_pct.h"
#include "noxtls_selftest_state.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "mdigest/noxtls_hash.h"
#if NOXTLS_FEATURE_PKC
#include "pkc/noxtls_pkc_rng.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC && NOXTLS_FEATURE_ECDSA
#include "pkc/ecdsa/noxtls_ecdsa.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
#include "pkc/ed25519/noxtls_ed25519.h"
#endif
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
#include "pkc/ed448/noxtls_ed448.h"
#endif

/* Message (or ML-KEM encapsulation seed) used by the tests; any fixed value works. */
static const uint8_t pct_msg[32] = {
    0x4EU, 0x6FU, 0x78U, 0x54U, 0x4CU, 0x53U, 0x20U, 0x70U, 0x61U, 0x69U, 0x72U, 0x77U, 0x69U, 0x73U, 0x65U, 0x20U,
    0x63U, 0x6FU, 0x6EU, 0x73U, 0x69U, 0x73U, 0x74U, 0x65U, 0x6EU, 0x63U, 0x79U, 0x20U, 0x74U, 0x65U, 0x73U, 0x74U
};

/*
 * Only a proven mismatch may enter the sticky error state: the verification of a
 * freshly made signature fails, the encapsulated and decapsulated secrets (or the
 * given and recomputed public keys) differ, or an ML-KEM key check refuses the
 * generated pair. Each round sets @p mismatch in
 * those cases and no other, so argument, random number and primitive errors are
 * only returned to the caller.
 *
 * The verify functions report allocation failures and wrong signatures alike as
 * NOXTLS_RETURN_FAILED. A mismatch therefore latches only when it shows again on
 * a second run during which no random request failed, and memory of the size the
 * operation needs can still be allocated.
 */
static void pct_confirm(int mismatch_again, size_t probe_size, uint32_t rng_mark)
{
    const uint32_t failures = noxtls_pkc_rng_failures();

    if((mismatch_again != 0) && (failures == rng_mark)) {
        void *probe = noxtls_malloc(probe_size);

        if(probe != NULL) {
            noxtls_free(probe);
            noxtls_selftest_set_error();
        }
    }
}

#define PCT_EC_PROBE_BYTES 4096U

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
#if NOXTLS_FEATURE_SHA256
#define PCT_RSA_HASH NOXTLS_HASH_SHA_256
#else
#define PCT_RSA_HASH NOXTLS_HASH_SHA_512
#endif

static noxtls_return_t pct_rsa_round(const rsa_key_t *key, int *mismatch)
{
    uint32_t sig_len = key->key_bytes;
    uint8_t *sig = (uint8_t *)NOXTLS_CALLOC(key->key_bytes, 1U);
    uint32_t fault = 0U;
    noxtls_return_t rc;

    if(sig == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    /* Signing already verifies its result (fault check); that verification counts too. */
    rc = noxtls_rsa_pct_sign(key, pct_msg, (uint32_t)sizeof(pct_msg), sig, &sig_len, PCT_RSA_HASH, &fault);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_rsa_verify(key, pct_msg, (uint32_t)sizeof(pct_msg), sig, sig_len, PCT_RSA_HASH);
        fault = (rc == NOXTLS_RETURN_FAILED) ? 1U : 0U;
    }
    if(fault != 0U) {
        *mismatch = 1;
    }
    noxtls_secure_zero(sig, key->key_bytes);
    noxtls_free(sig);
    return rc;
}

noxtls_return_t noxtls_pct_rsa(const rsa_key_t *key)
{
    noxtls_return_t rc;
    uint32_t rng_mark;
    int mismatch = 0;

    if(key == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_selftest_keygen_allowed() == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = pct_rsa_round(key, &mismatch);
    if(mismatch != 0) {
        rng_mark = noxtls_pkc_rng_failures();
        mismatch = 0;
        (void)pct_rsa_round(key, &mismatch);
        pct_confirm(mismatch, (size_t)key->key_bytes * 8U, rng_mark);
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ECC
#if !NOXTLS_FEATURE_ECDSA || NOXTLS_ECDSA_SIGN_SELF_VERIFY
/* Recompute the public key from the private key (SP 800-56A 5.6.2.1.4). */
static noxtls_return_t pct_ecc_public_check(const ecc_key_t *key, int *mismatch)
{
    ecc_point_t q;
    noxtls_return_t rc;

    (void)noxtls_ecc_point_init(&q, key->curve->size);
    rc = noxtls_ecc_point_multiply(&q, key->d, &key->curve->G, key->curve);
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       ((noxtls_ct_memcmp(q.x, key->Q.x, key->curve->size) != 0) ||
        (noxtls_ct_memcmp(q.y, key->Q.y, key->curve->size) != 0))) {
        *mismatch = 1;
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}
#endif

static noxtls_return_t pct_ecc_round(const ecc_key_t *key, int *mismatch)
{
    noxtls_return_t rc;
#if NOXTLS_FEATURE_ECDSA
    ecdsa_signature_t sig;

    /* The digest is the fixed message itself, so no hash feature is needed. */
    rc = noxtls_ecdsa_sign_digest(key, pct_msg, (uint32_t)sizeof(pct_msg), &sig);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecdsa_verify_digest(key, pct_msg, (uint32_t)sizeof(pct_msg), &sig);
        if(rc == NOXTLS_RETURN_FAILED) {
            *mismatch = 1;
        }
    }
#if NOXTLS_ECDSA_SIGN_SELF_VERIFY
    else if(rc == NOXTLS_RETURN_FAILED) {
        /* The signer's own verification hides a mismatch behind a signing failure. */
        (void)pct_ecc_public_check(key, mismatch);
    } else {
        /* MISRA 15.7: any other signing error */
    }
#endif
    noxtls_secure_zero(&sig, sizeof(sig));
#else
    rc = pct_ecc_public_check(key, mismatch);
#endif
    return rc;
}

noxtls_return_t noxtls_pct_ecc(const ecc_key_t *key)
{
    noxtls_return_t rc;
    uint32_t rng_mark;
    int mismatch = 0;

    if((key == NULL) || (key->curve == NULL) || (key->d == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_selftest_keygen_allowed() == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = pct_ecc_round(key, &mismatch);
    if(mismatch != 0) {
        rng_mark = noxtls_pkc_rng_failures();
        mismatch = 0;
        (void)pct_ecc_round(key, &mismatch);
        pct_confirm(mismatch, PCT_EC_PROBE_BYTES, rng_mark);
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED25519
static noxtls_return_t pct_ed25519_round(const uint8_t *private_key, const uint8_t *public_key, int *mismatch)
{
    uint8_t sig[NOXTLS_ED25519_SIGNATURE_SIZE];
    noxtls_return_t rc;

    rc = noxtls_ed25519_sign(private_key, pct_msg, (uint32_t)sizeof(pct_msg), sig);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ed25519_verify(public_key, pct_msg, (uint32_t)sizeof(pct_msg), sig);
        if(rc == NOXTLS_RETURN_FAILED) {
            *mismatch = 1;
        }
    }
    noxtls_secure_zero(sig, sizeof(sig));
    return rc;
}

noxtls_return_t noxtls_pct_ed25519(const uint8_t *private_key, const uint8_t *public_key)
{
    noxtls_return_t rc;
    uint32_t rng_mark;
    int mismatch = 0;

    if((private_key == NULL) || (public_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_selftest_keygen_allowed() == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = pct_ed25519_round(private_key, public_key, &mismatch);
    if(mismatch != 0) {
        rng_mark = noxtls_pkc_rng_failures();
        mismatch = 0;
        (void)pct_ed25519_round(private_key, public_key, &mismatch);
        pct_confirm(mismatch, PCT_EC_PROBE_BYTES, rng_mark);
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ED448
static noxtls_return_t pct_ed448_round(const uint8_t *private_key, const uint8_t *public_key, int *mismatch)
{
    uint8_t sig[NOXTLS_ED448_SIGNATURE_SIZE];
    noxtls_return_t rc;

    rc = noxtls_ed448_sign(private_key, pct_msg, (uint32_t)sizeof(pct_msg), sig);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ed448_verify(public_key, pct_msg, (uint32_t)sizeof(pct_msg), sig);
        if(rc == NOXTLS_RETURN_FAILED) {
            *mismatch = 1;
        }
    }
    noxtls_secure_zero(sig, sizeof(sig));
    return rc;
}

noxtls_return_t noxtls_pct_ed448(const uint8_t *private_key, const uint8_t *public_key)
{
    noxtls_return_t rc;
    uint32_t rng_mark;
    int mismatch = 0;

    if((private_key == NULL) || (public_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_selftest_keygen_allowed() == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = pct_ed448_round(private_key, public_key, &mismatch);
    if(mismatch != 0) {
        rng_mark = noxtls_pkc_rng_failures();
        mismatch = 0;
        (void)pct_ed448_round(private_key, public_key, &mismatch);
        pct_confirm(mismatch, PCT_EC_PROBE_BYTES, rng_mark);
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ML_KEM
/*
 * The FIPS 203 key checks on the generated pair, and that the decapsulation key carries the
 * given encapsulation key. A refusal is a consistency failure (encapsulation or decapsulation
 * would reject the pair); an error of a check itself, such as a failing hash, is not.
 */
static noxtls_return_t pct_mlkem_key_check(noxtls_mlkem_param_t param, const uint8_t *public_key,
                                           const uint8_t *secret_key, int *mismatch)
{
    /* dk = dkPKE || ek || H(ek) || z, and ek is 32 bytes longer than dkPKE. */
    const uint32_t ek_len = noxtls_mlkem_public_key_len(param);
    noxtls_return_t rc = noxtls_mlkem_check_public_key(param, public_key);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_check_secret_key(param, secret_key);
    }
    if((rc == NOXTLS_RETURN_BAD_DATA) ||
       ((rc == NOXTLS_RETURN_SUCCESS) &&
        (noxtls_ct_memcmp(public_key, &secret_key[ek_len - NOXTLS_MLKEM_SHARED_SECRET_LEN], ek_len) != 0))) {
        *mismatch = 1;
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}

static noxtls_return_t pct_mlkem_round(noxtls_mlkem_param_t param, const uint8_t *public_key,
                                       const uint8_t *secret_key, int *mismatch)
{
    const uint32_t ct_len = noxtls_mlkem_ciphertext_len(param);
    uint8_t *ct;
    uint8_t ss_enc[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    uint8_t ss_dec[NOXTLS_MLKEM_SHARED_SECRET_LEN];
    noxtls_return_t rc;

    ct = (uint8_t *)NOXTLS_CALLOC(ct_len, 1U);
    if(ct == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = pct_mlkem_key_check(param, public_key, secret_key, mismatch);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_encaps_derand(param, public_key, pct_msg, ct, ss_enc);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_decaps(param, public_key, secret_key, ct, ss_dec);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(noxtls_ct_memcmp(ss_enc, ss_dec, sizeof(ss_enc)) != 0) {
            *mismatch = 1;
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    noxtls_secure_zero(ss_enc, sizeof(ss_enc));
    noxtls_secure_zero(ss_dec, sizeof(ss_dec));
    noxtls_secure_zero(ct, ct_len);
    noxtls_free(ct);
    return rc;
}

noxtls_return_t noxtls_pct_mlkem(noxtls_mlkem_param_t param, const uint8_t *public_key,
                                 const uint8_t *secret_key)
{
    noxtls_return_t rc;
    uint32_t rng_mark;
    int mismatch = 0;

    if((public_key == NULL) || (secret_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_selftest_keygen_allowed() == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_mlkem_ciphertext_len(param) == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = pct_mlkem_round(param, public_key, secret_key, &mismatch);
    if(mismatch != 0) {
        rng_mark = noxtls_pkc_rng_failures();
        mismatch = 0;
        (void)pct_mlkem_round(param, public_key, secret_key, &mismatch);
        pct_confirm(mismatch, (size_t)noxtls_mlkem_ciphertext_len(param) * 4U, rng_mark);
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_ML_DSA
static noxtls_return_t pct_mldsa_round(noxtls_mldsa_param_t param, const uint8_t *public_key,
                                       const uint8_t *secret_key, void *ws, uint32_t ws_len, int *mismatch)
{
    static const uint8_t rnd[NOXTLS_MLDSA_RND_LEN] = { 0U };
    const uint32_t sig_cap = noxtls_mldsa_signature_len(param);
    uint32_t sig_len = sig_cap;
    uint8_t *sig;
    noxtls_return_t rc;

    sig = (uint8_t *)NOXTLS_CALLOC(sig_cap, 1U);
    if(sig == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_mldsa_sign_ex(param, secret_key, pct_msg, (uint32_t)sizeof(pct_msg), NULL, 0U, rnd,
                              sig, &sig_len, ws, ws_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mldsa_verify_ex(param, public_key, pct_msg, (uint32_t)sizeof(pct_msg), NULL, 0U,
                                    sig, sig_len, ws, ws_len);
        if(rc == NOXTLS_RETURN_FAILED) {
            *mismatch = 1;
        }
    }
    noxtls_secure_zero(sig, sig_cap);
    noxtls_free(sig);
    return rc;
}

noxtls_return_t noxtls_pct_mldsa(noxtls_mldsa_param_t param, const uint8_t *public_key,
                                 const uint8_t *secret_key, void *ws, uint32_t ws_len)
{
    noxtls_return_t rc;
    uint32_t rng_mark;
    int mismatch = 0;

    if((public_key == NULL) || (secret_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_selftest_keygen_allowed() == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_mldsa_signature_len(param) == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = pct_mldsa_round(param, public_key, secret_key, ws, ws_len, &mismatch);
    if(mismatch != 0) {
        rng_mark = noxtls_pkc_rng_failures();
        mismatch = 0;
        (void)pct_mldsa_round(param, public_key, secret_key, ws, ws_len, &mismatch);
        pct_confirm(mismatch, (size_t)noxtls_mldsa_workspace_len(param), rng_mark);
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}
#endif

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
* File:    noxtls_hqc_backend.inc
* Summary: HQC parameterized reference backend wrapper template.
*
*
*****************************************************************************/
#include "noxtls_hqc_internal.h"
#include "common/noxtls_memory.h"

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#error The HQC reference backend requires a little-endian target.
#endif

/* Parameter-specific functions have internal linkage. Each reference body is
 * compiled once per parameter set without exporting its original names. */
#include "ref/symmetric.inc"
#include "ref/vector.inc"
#include "ref/parsing.inc"
#include "ref/gf.inc"
#include "ref/gf2x.inc"
#include "ref/reed_muller.inc"
#include "ref/reed_solomon.inc"
#include "ref/code.inc"
#include "ref/hqc.inc"

#define HQC_PKE_WORDS (HQC_MUL_WORDS + 6U * VEC_N_SIZE_64)

typedef struct {
    uint64_t pke[HQC_PKE_WORDS];
    uint64_t u[VEC_N_PKE_WORDS];
    uint64_t v[VEC_N1N2_PKE_WORDS];
} hqc_encaps_workspace_t;

typedef struct {
    hqc_encaps_workspace_t ciphertext;
    uint64_t u_check[VEC_N_PKE_WORDS];
    uint64_t v_check[VEC_N1N2_PKE_WORDS];
    uint8_t regenerated_key[PUBLIC_KEY_BYTES_PKE];
} hqc_workspace_t;

/**
 * @internal
 * @brief HQC keygen ref.
 * @param seed Seed buffer.
 * @param pk Pk parameter.
 * @param sk Sk parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t hqc_keygen_ref(const uint8_t *seed, uint8_t *pk, uint8_t *sk)
{
    uint8_t pke_seed[SEED_BYTES];
    uint8_t pke_private[SECRET_KEY_BYTES_PKE];
    shake256_xof_ctx ctx;
    uint8_t failed;
    uint64_t *workspace = (uint64_t *)NOXTLS_MALLOC(HQC_PKE_WORDS * sizeof(uint64_t));
    if(workspace == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    xof_init_dom_sep(&ctx, seed, SEED_BYTES, PARAM_K);
    xof_get_bytes(&ctx, pke_seed, SEED_BYTES);
    failed = hqc_pke_keygen(pk, pke_private, pke_seed, workspace);
    if(failed == 0U) {
        memcpy(sk, seed, SEED_BYTES);
    } else {
        memset_zero(pk, PUBLIC_KEY_BYTES_PKE);
    }

    memset_zero(pke_seed, sizeof(pke_seed));
    memset_zero(pke_private, sizeof(pke_private));
    memset_zero(&ctx, sizeof(ctx));
    NOXTLS_SECURE_FREE(workspace, HQC_PKE_WORDS * sizeof(uint64_t));
    return (failed == 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

/**
 * @internal
 * @brief HQC encaps ref.
 * @param pk Pk input.
 * @param message Input message buffer.
 * @param salt Salt buffer.
 * @param ct Ciphertext buffer.
 * @param secret Secret parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t hqc_encaps_ref(const uint8_t *pk, const uint8_t *message,
                                      const uint8_t *salt, uint8_t *ct, uint8_t *secret)
{
    uint8_t pk_hash[SEED_BYTES];
    uint8_t secret_theta[SHARED_SECRET_BYTES_KEM + SEED_BYTES];
    uint64_t message_words[PARAM_K / sizeof(uint64_t)];
    hqc_encaps_workspace_t *workspace = (hqc_encaps_workspace_t *)NOXTLS_MALLOC(sizeof(*workspace));
    if(workspace == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    memcpy(message_words, message, sizeof(message_words));
    hash_h(pk_hash, pk);
    hash_g(secret_theta, pk_hash, message, salt);
    hqc_pke_encrypt(workspace->u, workspace->v, pk, message_words,
                    &secret_theta[SHARED_SECRET_BYTES_KEM], workspace->pke);
    hqc_c_kem_to_string(ct, workspace->u, workspace->v, salt);
    memcpy(secret, secret_theta, SHARED_SECRET_BYTES_KEM);

    memset_zero(message_words, sizeof(message_words));
    memset_zero(secret_theta, sizeof(secret_theta));
    NOXTLS_SECURE_FREE(workspace, sizeof(*workspace));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief HQC decaps ref.
 * @param sk Sk input.
 * @param ct Ciphertext buffer.
 * @param secret Secret parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t hqc_decaps_ref(const uint8_t *sk, const uint8_t *ct, uint8_t *secret)
{
    uint8_t pke_seed[SEED_BYTES];
    uint8_t pke_private[SECRET_KEY_BYTES_PKE];
    uint8_t sigma[PARAM_K];
    uint8_t salt[SALT_BYTES];
    uint8_t pk_hash[SEED_BYTES];
    uint8_t secret_theta[SHARED_SECRET_BYTES_KEM + SEED_BYTES];
    uint8_t fallback[SHARED_SECRET_BYTES_KEM];
    uint64_t message[PARAM_K / sizeof(uint64_t)];
    shake256_xof_ctx ctx;
    uint8_t mismatch;
    uint8_t valid_mask;
    hqc_workspace_t *workspace = (hqc_workspace_t *)NOXTLS_MALLOC(sizeof(*workspace));
    if(workspace == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    hqc_encaps_workspace_t *scratch = &workspace->ciphertext;

    xof_init_dom_sep(&ctx, sk, SEED_BYTES, PARAM_K);
    xof_get_bytes(&ctx, pke_seed, SEED_BYTES);
    xof_get_bytes(&ctx, sigma, PARAM_K);
    mismatch = hqc_pke_keygen(workspace->regenerated_key, pke_private, pke_seed, scratch->pke);
    /* Parsing copies only the serialized byte count of each polynomial. */
    scratch->u[VEC_N_PKE_WORDS - 1U] = 0U;
    scratch->v[VEC_N1N2_PKE_WORDS - 1U] = 0U;
    hqc_c_kem_from_string(scratch->u, scratch->v, salt, ct);
    mismatch |= hqc_pke_decrypt(message, pke_private, scratch->u, scratch->v, scratch->pke);
    hash_h(pk_hash, workspace->regenerated_key);
    hash_g(secret_theta, pk_hash, (const uint8_t *)message, salt);
    hqc_pke_encrypt(workspace->u_check, workspace->v_check, workspace->regenerated_key,
                    message, &secret_theta[SHARED_SECRET_BYTES_KEM], scratch->pke);

    hash_j(fallback, pk_hash, sigma, scratch->u, scratch->v, salt);
    mismatch |= vect_compare((const uint8_t *)scratch->u, (const uint8_t *)workspace->u_check,
                             VEC_N_SIZE_BYTES);
    mismatch |= vect_compare((const uint8_t *)scratch->v, (const uint8_t *)workspace->v_check,
                             VEC_N1N2_SIZE_BYTES);
    valid_mask = (uint8_t)(mismatch - 1U);
    for(uint32_t i = 0U; i < SHARED_SECRET_BYTES_KEM; ++i) {
        secret[i] = (secret_theta[i] & valid_mask) | (fallback[i] & (uint8_t)~valid_mask);
    }

    memset_zero(pke_seed, sizeof(pke_seed));
    memset_zero(pke_private, sizeof(pke_private));
    memset_zero(sigma, sizeof(sigma));
    memset_zero(secret_theta, sizeof(secret_theta));
    memset_zero(fallback, sizeof(fallback));
    memset_zero(message, sizeof(message));
    memset_zero(&ctx, sizeof(ctx));
    NOXTLS_SECURE_FREE(workspace, sizeof(*workspace));
    return NOXTLS_RETURN_SUCCESS;
}

const hqc_backend_t NOXTLS_HQC_BACKEND = {
    PUBLIC_KEY_BYTES_KEM, CIPHERTEXT_BYTES_KEM, PARAM_K,
    (uint8_t)BITMASK(PARAM_N, 8),
    hqc_keygen_ref, hqc_encaps_ref, hqc_decaps_ref
};

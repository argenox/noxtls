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
* File:    noxtls_hqc.c
* Summary: HQC key encapsulation mechanism public API dispatcher.
*
*
*****************************************************************************/
#include "noxtls_hqc_internal.h"

#if NOXTLS_FEATURE_HQC
#include "common/noxtls_ct.h"
#include "pkc/noxtls_pkc_rng.h"

/**
 * @internal
 * @brief HQC backend.
 * @param param Algorithm parameter set identifier.
 * @return Pointer to the resulting object, or NULL on failure.
 */
static const hqc_backend_t *hqc_backend(noxtls_hqc_param_t param)
{
    switch(param) {
        case NOXTLS_HQC_128:
            return &noxtls_hqc128_backend;
        case NOXTLS_HQC_192:
            return &noxtls_hqc192_backend;
        case NOXTLS_HQC_256:
            return &noxtls_hqc256_backend;
        default:
            return NULL;
    }
}

/**
 * @brief HQC public key len.
 * @param param Algorithm parameter set identifier.
 * @return Computed result or status value.
 */
uint32_t noxtls_hqc_public_key_len(noxtls_hqc_param_t param)
{
    const hqc_backend_t *backend = hqc_backend(param);
    return (backend != NULL) ? backend->public_key_len : 0U;
}

/**
 * @brief HQC ciphertext len.
 * @param param Algorithm parameter set identifier.
 * @return Computed result or status value.
 */
uint32_t noxtls_hqc_ciphertext_len(noxtls_hqc_param_t param)
{
    const hqc_backend_t *backend = hqc_backend(param);
    return (backend != NULL) ? backend->ciphertext_len : 0U;
}

/**
 * @brief HQC message len.
 * @param param Algorithm parameter set identifier.
 * @return Computed result or status value.
 */
uint32_t noxtls_hqc_message_len(noxtls_hqc_param_t param)
{
    const hqc_backend_t *backend = hqc_backend(param);
    return (backend != NULL) ? backend->message_len : 0U;
}

/**
 * @internal
 * @brief HQC check keygen.
 * @param backend Backend input.
 * @param pk Pk input.
 * @param pk_capacity Pk capacity in bytes.
 * @param sk Sk input.
 * @param sk_capacity Sk capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t hqc_check_keygen(const hqc_backend_t *backend,
                                        const uint8_t *pk, uint32_t pk_capacity,
                                        const uint8_t *sk, uint32_t sk_capacity)
{
    if((pk == NULL) || (sk == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(backend == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((pk_capacity < backend->public_key_len) || (sk_capacity < NOXTLS_HQC_SECRET_KEY_LEN)) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief HQC check encaps.
 * @param backend Backend input.
 * @param pk Pk input.
 * @param pk_len Pk len in bytes.
 * @param ct Ciphertext buffer.
 * @param ct_capacity Constant-time capacity in bytes.
 * @param ss Ss input.
 * @param ss_capacity Ss capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t hqc_check_encaps(const hqc_backend_t *backend,
                                        const uint8_t *pk, uint32_t pk_len,
                                        const uint8_t *ct, uint32_t ct_capacity,
                                        const uint8_t *ss, uint32_t ss_capacity)
{
    if((pk == NULL) || (ct == NULL) || (ss == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(backend == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((pk_len != backend->public_key_len) ||
       ((pk[pk_len - 1U] & (uint8_t)~backend->last_key_byte_mask) != 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((ct_capacity < backend->ciphertext_len) || (ss_capacity < NOXTLS_HQC_SHARED_SECRET_LEN)) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief HQC keygen.
 * @param param Algorithm parameter set identifier.
 * @param pk Pk parameter.
 * @param pk_capacity Pk capacity in bytes.
 * @param sk Sk parameter.
 * @param sk_capacity Sk capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_keygen(noxtls_hqc_param_t param,
                                  uint8_t *pk, uint32_t pk_capacity,
                                  uint8_t *sk, uint32_t sk_capacity)
{
    uint8_t seed[NOXTLS_HQC_KEY_SEED_LEN];
    const hqc_backend_t *backend = hqc_backend(param);
    noxtls_return_t rc = hqc_check_keygen(backend, pk, pk_capacity, sk, sk_capacity);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_HQC, seed, sizeof(seed) * 8U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = backend->keygen(seed, pk, sk);
        }
        noxtls_secure_zero(seed, sizeof(seed));
    }
    return rc;
}

/**
 * @brief HQC keygen derand.
 * @param param Algorithm parameter set identifier.
 * @param seed Seed buffer.
 * @param seed_len Seed length in bytes.
 * @param pk Pk parameter.
 * @param pk_capacity Pk capacity in bytes.
 * @param sk Sk parameter.
 * @param sk_capacity Sk capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_keygen_derand(noxtls_hqc_param_t param,
                                         const uint8_t *seed, uint32_t seed_len,
                                         uint8_t *pk, uint32_t pk_capacity,
                                         uint8_t *sk, uint32_t sk_capacity)
{
    const hqc_backend_t *backend = hqc_backend(param);
    noxtls_return_t rc = hqc_check_keygen(backend, pk, pk_capacity, sk, sk_capacity);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(seed == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(seed_len != NOXTLS_HQC_KEY_SEED_LEN) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return backend->keygen(seed, pk, sk);
}

/**
 * @brief HQC encaps.
 * @param param Algorithm parameter set identifier.
 * @param pk Pk input.
 * @param pk_len Pk len in bytes.
 * @param ct Ciphertext buffer.
 * @param ct_capacity Constant-time capacity in bytes.
 * @param ss Ss parameter.
 * @param ss_capacity Ss capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_encaps(noxtls_hqc_param_t param,
                                  const uint8_t *pk, uint32_t pk_len,
                                  uint8_t *ct, uint32_t ct_capacity,
                                  uint8_t *ss, uint32_t ss_capacity)
{
    uint8_t randomness[NOXTLS_HQC_SHARED_SECRET_LEN + NOXTLS_HQC_SALT_LEN];
    const hqc_backend_t *backend = hqc_backend(param);
    noxtls_return_t rc = hqc_check_encaps(backend, pk, pk_len, ct, ct_capacity, ss, ss_capacity);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        const uint32_t random_bytes = backend->message_len + NOXTLS_HQC_SALT_LEN;
        rc = noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_HQC, randomness, random_bytes * 8U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = backend->encaps(pk, randomness, &randomness[backend->message_len], ct, ss);
        }
        noxtls_secure_zero(randomness, sizeof(randomness));
    }
    return rc;
}

/**
 * @brief HQC encaps derand.
 * @param param Algorithm parameter set identifier.
 * @param pk Pk input.
 * @param pk_len Pk len in bytes.
 * @param message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param salt Salt buffer.
 * @param salt_len Salt length in bytes.
 * @param ct Ciphertext buffer.
 * @param ct_capacity Constant-time capacity in bytes.
 * @param ss Ss parameter.
 * @param ss_capacity Ss capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_encaps_derand(noxtls_hqc_param_t param,
                                         const uint8_t *pk, uint32_t pk_len,
                                         const uint8_t *message, uint32_t message_len,
                                         const uint8_t *salt, uint32_t salt_len,
                                         uint8_t *ct, uint32_t ct_capacity,
                                         uint8_t *ss, uint32_t ss_capacity)
{
    const hqc_backend_t *backend = hqc_backend(param);
    noxtls_return_t rc = hqc_check_encaps(backend, pk, pk_len, ct, ct_capacity, ss, ss_capacity);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((message == NULL) || (salt == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((message_len != backend->message_len) || (salt_len != NOXTLS_HQC_SALT_LEN)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    return backend->encaps(pk, message, salt, ct, ss);
}

/**
 * @brief HQC decaps.
 * @param param Algorithm parameter set identifier.
 * @param sk Sk input.
 * @param sk_len Sk len in bytes.
 * @param ct Ciphertext buffer.
 * @param ct_len Ciphertext length in bytes.
 * @param ss Ss parameter.
 * @param ss_capacity Ss capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_decaps(noxtls_hqc_param_t param,
                                  const uint8_t *sk, uint32_t sk_len,
                                  const uint8_t *ct, uint32_t ct_len,
                                  uint8_t *ss, uint32_t ss_capacity)
{
    const hqc_backend_t *backend = hqc_backend(param);
    if((sk == NULL) || (ct == NULL) || (ss == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(backend == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((sk_len != NOXTLS_HQC_SECRET_KEY_LEN) || (ct_len != backend->ciphertext_len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(ss_capacity < NOXTLS_HQC_SHARED_SECRET_LEN) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    return backend->decaps(sk, ct, ss);
}
#endif /* NOXTLS_FEATURE_HQC */

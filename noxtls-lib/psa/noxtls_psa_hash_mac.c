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
* File:    noxtls_psa_hash_mac.c
* Summary: PSA frontend: hash and MAC operations
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_psa_internal.h"

/* Largest piece handed to the uint32_t length APIs in one call. */
#define PSA_I_CHUNK 0x40000000U

typedef struct
{
    psa_algorithm_t psa;
    noxtls_hash_algos_t noxtls;
    uint8_t length;
} psa_i_hash_t;

static const psa_i_hash_t psa_i_hashes[] = {
#if NOXTLS_FEATURE_MD5
    { PSA_ALG_MD5, NOXTLS_HASH_MD5, 16U },
#endif
#if NOXTLS_FEATURE_RIPEMD160
    { PSA_ALG_RIPEMD160, NOXTLS_HASH_RIPEMD160, 20U },
#endif
#if NOXTLS_FEATURE_SHA1
    { PSA_ALG_SHA_1, NOXTLS_HASH_SHA1, 20U },
#endif
#if NOXTLS_FEATURE_SHA224
    { PSA_ALG_SHA_224, NOXTLS_HASH_SHA_224, 28U },
#endif
#if NOXTLS_FEATURE_SHA256
    { PSA_ALG_SHA_256, NOXTLS_HASH_SHA_256, 32U },
#endif
#if NOXTLS_FEATURE_SHA384
    { PSA_ALG_SHA_384, NOXTLS_HASH_SHA_384, 48U },
#endif
#if NOXTLS_FEATURE_SHA512
    { PSA_ALG_SHA_512, NOXTLS_HASH_SHA_512, 64U },
    { PSA_ALG_SHA_512_224, NOXTLS_HASH_SHA_512_224, 28U },
    { PSA_ALG_SHA_512_256, NOXTLS_HASH_SHA_512_256, 32U },
#endif
#if NOXTLS_FEATURE_SHA3
    { PSA_ALG_SHA3_224, NOXTLS_HASH_SHA3_224, 28U },
    { PSA_ALG_SHA3_256, NOXTLS_HASH_SHA3_256, 32U },
    { PSA_ALG_SHA3_384, NOXTLS_HASH_SHA3_384, 48U },
    { PSA_ALG_SHA3_512, NOXTLS_HASH_SHA3_512, 64U },
#endif
    { PSA_ALG_NONE, NOXTLS_HASH_SHA_256, 0U }
};

int psa_i_hash(psa_algorithm_t alg, noxtls_hash_algos_t *algo, size_t *length)
{
    int found = 0;
    size_t i = 0U;

    for(i = 0U; psa_i_hashes[i].psa != PSA_ALG_NONE; i += 1U) {
        if(psa_i_hashes[i].psa == alg) {
            *algo = psa_i_hashes[i].noxtls;
            *length = psa_i_hashes[i].length;
            found = 1;
        }
    }
    return found;
}

/* ---- Hash ------------------------------------------------------------------ */

psa_hash_operation_t psa_hash_operation_init(void)
{
    const psa_hash_operation_t operation = PSA_HASH_OPERATION_INIT;
    return operation;
}

psa_status_t psa_hash_abort(psa_hash_operation_t *operation)
{
    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    noxtls_secure_zero(operation, sizeof(*operation));
    return PSA_SUCCESS;
}

psa_status_t psa_hash_setup(psa_hash_operation_t *operation, psa_algorithm_t alg)
{
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t length = 0U;
    psa_status_t status = psa_i_ready();

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(operation->alg != PSA_ALG_NONE) {
        (void)psa_hash_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    if(!PSA_ALG_IS_HASH(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_hash(alg, &algo, &length) == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    status = psa_i_status(noxtls_sha_init(&operation->ctx, algo));
    if(status == PSA_SUCCESS) {
        operation->alg = alg;
    }
    return status;
}

psa_status_t psa_hash_update(psa_hash_operation_t *operation, const uint8_t *input,
                             size_t input_length)
{
    size_t offset = 0U;
    psa_status_t status = PSA_SUCCESS;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_hash_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    if((input == NULL) && (input_length != 0U)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    }
    while((status == PSA_SUCCESS) && (offset < input_length)) {
        const size_t left = input_length - offset;
        const uint32_t n = (left > PSA_I_CHUNK) ? PSA_I_CHUNK : (uint32_t)left;

        status = psa_i_status(noxtls_sha_update(&operation->ctx, &input[offset], n));
        offset += n;
    }
    if(status != PSA_SUCCESS) {
        (void)psa_hash_abort(operation);
    }
    return status;
}

psa_status_t psa_hash_finish(psa_hash_operation_t *operation, uint8_t *hash, size_t hash_size,
                             size_t *hash_length)
{
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t length = 0U;
    psa_status_t status;

    if((operation == NULL) || (hash_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *hash_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_hash_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    /* Setup accepted the algorithm, so the lookup succeeds. */
    (void)psa_i_hash(operation->alg, &algo, &length);
    if((hash == NULL) || (hash_size < length)) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    } else {
        status = psa_i_status(noxtls_sha_finish(&operation->ctx, hash));
        if(status == PSA_SUCCESS) {
            *hash_length = length;
        }
    }
    (void)psa_hash_abort(operation);
    return status;
}

psa_status_t psa_hash_verify(psa_hash_operation_t *operation, const uint8_t *hash,
                             size_t hash_length)
{
    uint8_t actual[PSA_HASH_MAX_SIZE];
    size_t actual_length = 0U;
    psa_status_t status = psa_hash_finish(operation, actual, sizeof(actual), &actual_length);

    if(status == PSA_SUCCESS) {
        int reject = ((hash == NULL) ||
                      (hash_length != actual_length)) ? 1 : 0;
        if(reject == 0) {
            reject = (noxtls_ct_memcmp(actual, hash, actual_length) != 0) ? 1 : 0;
        }
        if(reject != 0) {
            status = PSA_ERROR_INVALID_SIGNATURE;
        }
    }
    noxtls_secure_zero(actual, sizeof(actual));
    return status;
}

psa_status_t psa_hash_clone(const psa_hash_operation_t *source_operation,
                            psa_hash_operation_t *target_operation)
{
    if((source_operation == NULL) || (target_operation == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((source_operation->alg == PSA_ALG_NONE) || (target_operation->alg != PSA_ALG_NONE)) {
        return PSA_ERROR_BAD_STATE;
    }
    /* The NoxTLS hash contexts are self-contained (no pointers into themselves). */
    *target_operation = *source_operation;
    return PSA_SUCCESS;
}

psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *input, size_t input_length,
                              uint8_t *hash, size_t hash_size, size_t *hash_length)
{
    psa_hash_operation_t operation = PSA_HASH_OPERATION_INIT;
    psa_status_t status;

    if(hash_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *hash_length = 0U;
    status = psa_hash_setup(&operation, alg);
    if(status == PSA_SUCCESS) {
        status = psa_hash_update(&operation, input, input_length);
    }
    if(status == PSA_SUCCESS) {
        status = psa_hash_finish(&operation, hash, hash_size, hash_length);
    }
    (void)psa_hash_abort(&operation);
    return status;
}

psa_status_t psa_hash_compare(psa_algorithm_t alg, const uint8_t *input, size_t input_length,
                              const uint8_t *hash, size_t hash_length)
{
    psa_hash_operation_t operation = PSA_HASH_OPERATION_INIT;
    psa_status_t status = psa_hash_setup(&operation, alg);

    if(status == PSA_SUCCESS) {
        status = psa_hash_update(&operation, input, input_length);
    }
    if(status == PSA_SUCCESS) {
        status = psa_hash_verify(&operation, hash, hash_length);
    }
    (void)psa_hash_abort(&operation);
    return status;
}

/* ---- MAC ------------------------------------------------------------------- */

psa_mac_operation_t psa_mac_operation_init(void)
{
    const psa_mac_operation_t operation = PSA_MAC_OPERATION_INIT;
    return operation;
}

psa_status_t psa_mac_abort(psa_mac_operation_t *operation)
{
    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    noxtls_secure_zero(operation, sizeof(*operation));
    return PSA_SUCCESS;
}

static psa_status_t psa_i_mac_setup(psa_mac_operation_t *operation, psa_key_id_t key,
                                    psa_algorithm_t alg, int is_sign)
{
    const psa_i_slot_t *slot = NULL;
    size_t full_length = 0U;
    size_t length;
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(operation->alg != PSA_ALG_NONE) {
        (void)psa_mac_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    if(!PSA_ALG_IS_MAC(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, (is_sign != 0) ? PSA_KEY_USAGE_SIGN_MESSAGE
                                              : PSA_KEY_USAGE_VERIFY_MESSAGE, alg, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }

    status = PSA_ERROR_NOT_SUPPORTED;
    if(PSA_ALG_IS_HMAC(alg)) {
        noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;

        if(slot->attr.type != PSA_KEY_TYPE_HMAC) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if(psa_i_hash(PSA_ALG_HMAC_GET_HASH(alg), &algo, &full_length) != 0) {
            /* noxtls_hmac rejects the hashes it cannot use. */
            status = psa_i_status(noxtls_hmac_init(&operation->ctx.hmac, algo, slot->data,
                                                   (uint32_t)slot->data_length));
            if(status == PSA_ERROR_INVALID_ARGUMENT) {
                status = PSA_ERROR_NOT_SUPPORTED;
            }
        }
    }
#if NOXTLS_FEATURE_AES_CMAC
    else if(PSA_ALG_FULL_LENGTH_MAC(alg) == PSA_ALG_CMAC) {
        noxtls_aes_type_t type = NOXTLS_AES_128_BIT;

        if(slot->attr.type != PSA_KEY_TYPE_AES) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if(slot->data_length == 24U) {
            type = NOXTLS_AES_192_BIT;
        } else if(slot->data_length == 32U) {
            type = NOXTLS_AES_256_BIT;
        } else {
            type = NOXTLS_AES_128_BIT;
        }
        full_length = 16U;
        status = psa_i_status(noxtls_aes_cmac_init(&operation->ctx.cmac, slot->data, type));
    }
#endif
    else {
        status = PSA_ERROR_NOT_SUPPORTED;
    }

    length = PSA_MAC_TRUNCATED_LENGTH(alg);
    if(length == 0U) {
        length = full_length;
    }
    if((status == PSA_SUCCESS) && ((length < 4U) || (length > full_length))) {
        status = PSA_ERROR_NOT_SUPPORTED;
    }
    if(status == PSA_SUCCESS) {
        operation->alg = alg;
        operation->is_sign = (uint8_t)is_sign;
        operation->mac_length = (uint8_t)length;
    } else {
        (void)psa_mac_abort(operation);
    }
    return status;
}

psa_status_t psa_mac_sign_setup(psa_mac_operation_t *operation, psa_key_id_t key,
                                psa_algorithm_t alg)
{
    return psa_i_mac_setup(operation, key, alg, 1);
}

psa_status_t psa_mac_verify_setup(psa_mac_operation_t *operation, psa_key_id_t key,
                                  psa_algorithm_t alg)
{
    return psa_i_mac_setup(operation, key, alg, 0);
}

psa_status_t psa_mac_update(psa_mac_operation_t *operation, const uint8_t *input,
                            size_t input_length)
{
    size_t offset = 0U;
    psa_status_t status = PSA_SUCCESS;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_mac_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    if((input == NULL) && (input_length != 0U)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    }
    while((status == PSA_SUCCESS) && (offset < input_length)) {
        const size_t left = input_length - offset;
        const uint32_t n = (left > PSA_I_CHUNK) ? PSA_I_CHUNK : (uint32_t)left;

        if(PSA_ALG_IS_HMAC(operation->alg)) {
            status = psa_i_status(noxtls_hmac_update(&operation->ctx.hmac, &input[offset], n));
        }
#if NOXTLS_FEATURE_AES_CMAC
        else {
            status = psa_i_status(noxtls_aes_cmac_update(&operation->ctx.cmac, &input[offset], n));
        }
#endif
        offset += n;
    }
    if(status != PSA_SUCCESS) {
        (void)psa_mac_abort(operation);
    }
    return status;
}

/* Compute the full-length MAC of an active operation. */
static psa_status_t psa_i_mac_final(psa_mac_operation_t *operation, uint8_t *mac)
{
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;

    if(PSA_ALG_IS_HMAC(operation->alg)) {
        uint32_t length = PSA_MAC_MAX_SIZE;

        status = psa_i_status(noxtls_hmac_final(&operation->ctx.hmac, mac, &length));
    }
#if NOXTLS_FEATURE_AES_CMAC
    else {
        status = psa_i_status(noxtls_aes_cmac_final(&operation->ctx.cmac, mac));
    }
#endif
    return status;
}

psa_status_t psa_mac_sign_finish(psa_mac_operation_t *operation, uint8_t *mac, size_t mac_size,
                                 size_t *mac_length)
{
    uint8_t full[PSA_MAC_MAX_SIZE];
    psa_status_t status;

    if((operation == NULL) || (mac_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *mac_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_mac_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->is_sign == 0U)) {
        (void)psa_mac_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    if((mac == NULL) || (mac_size < operation->mac_length)) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    } else {
        status = psa_i_mac_final(operation, full);
        if(status == PSA_SUCCESS) {
            noxtls_copy_u8(mac, mac_size, full, operation->mac_length);
            *mac_length = operation->mac_length;
        }
    }
    noxtls_secure_zero(full, sizeof(full));
    (void)psa_mac_abort(operation);
    return status;
}

psa_status_t psa_mac_verify_finish(psa_mac_operation_t *operation, const uint8_t *mac,
                                   size_t mac_length)
{
    uint8_t full[PSA_MAC_MAX_SIZE];
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_mac_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->is_sign != 0U)) {
        (void)psa_mac_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    status = psa_i_mac_final(operation, full);
    if(status == PSA_SUCCESS) {
        int reject = ((mac == NULL) ||
                      (mac_length != operation->mac_length)) ? 1 : 0;
        if(reject == 0) {
            reject = (noxtls_ct_memcmp(full, mac, mac_length) != 0) ? 1 : 0;
        }
        if(reject != 0) {
            status = PSA_ERROR_INVALID_SIGNATURE;
        }
    }
    noxtls_secure_zero(full, sizeof(full));
    (void)psa_mac_abort(operation);
    return status;
}

psa_status_t psa_mac_compute(psa_key_id_t key, psa_algorithm_t alg,
                             const uint8_t *input, size_t input_length,
                             uint8_t *mac, size_t mac_size, size_t *mac_length)
{
    psa_mac_operation_t operation = PSA_MAC_OPERATION_INIT;
    psa_status_t status;

    if(mac_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *mac_length = 0U;
    status = psa_mac_sign_setup(&operation, key, alg);
    if(status == PSA_SUCCESS) {
        status = psa_mac_update(&operation, input, input_length);
    }
    if(status == PSA_SUCCESS) {
        status = psa_mac_sign_finish(&operation, mac, mac_size, mac_length);
    }
    (void)psa_mac_abort(&operation);
    return status;
}

psa_status_t psa_mac_verify(psa_key_id_t key, psa_algorithm_t alg,
                            const uint8_t *input, size_t input_length,
                            const uint8_t *mac, size_t mac_length)
{
    psa_mac_operation_t operation = PSA_MAC_OPERATION_INIT;
    psa_status_t status = psa_mac_verify_setup(&operation, key, alg);

    if(status == PSA_SUCCESS) {
        status = psa_mac_update(&operation, input, input_length);
    }
    if(status == PSA_SUCCESS) {
        status = psa_mac_verify_finish(&operation, mac, mac_length);
    }
    (void)psa_mac_abort(&operation);
    return status;
}

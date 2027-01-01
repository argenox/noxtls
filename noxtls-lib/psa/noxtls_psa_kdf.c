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
* File:    noxtls_psa_kdf.c
* Summary: PSA frontend: key derivation (HKDF, TLS 1.2 PRF, PBKDF2-HMAC)
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_psa_internal.h"

/* Steps received. */
#define PSA_I_IN_SECRET 0x01U
#define PSA_I_IN_SALT   0x02U
#define PSA_I_IN_INFO   0x04U /* HKDF info, PRF seed */
#define PSA_I_IN_LABEL  0x08U
#define PSA_I_IN_COST   0x10U

/* flags */
#define PSA_I_SECRET_FROM_KEY 0x01U /* secret came from a key or an agreement */
#define PSA_I_MAY_OUTPUT      0x02U
#define PSA_I_MAY_VERIFY      0x04U
#define PSA_I_STARTED         0x08U /* output has begun: no more inputs */

#define PSA_I_MAX_INPUT 0x10000U

#define PSA_I_KDF_HKDF   1
#define PSA_I_KDF_PRF    2
#define PSA_I_KDF_PBKDF2 3

/* Kind and hash of the derivation part of an algorithm; 0 when unsupported. */
static int psa_i_kdf(psa_algorithm_t alg, noxtls_hash_algos_t *algo, size_t *length)
{
    const psa_algorithm_t kdf = PSA_ALG_IS_KEY_AGREEMENT(alg)
                                ? PSA_ALG_KEY_AGREEMENT_GET_KDF(alg) : alg;
    const psa_algorithm_t hash = PSA_ALG_CATEGORY_HASH | (kdf & PSA_ALG_HASH_MASK);
    int kind = 0;

    if(PSA_ALG_IS_HKDF(kdf)) {
        kind = PSA_I_KDF_HKDF;
    } else if(PSA_ALG_IS_TLS12_PRF(kdf)) {
        kind = ((hash == PSA_ALG_SHA_256) || (hash == PSA_ALG_SHA_384)) ? PSA_I_KDF_PRF : 0;
    }
#if NOXTLS_FEATURE_PBKDF2
    else if(PSA_ALG_IS_PBKDF2_HMAC(kdf)) {
        kind = PSA_I_KDF_PBKDF2;
    }
#endif
    else {
        kind = 0;
    }
    /* noxtls_hmac supports MD5, SHA-1, SHA-256, SHA-384 and SHA-512. */
    if((hash != PSA_ALG_SHA_1) && (hash != PSA_ALG_SHA_256) && (hash != PSA_ALG_SHA_384) &&
       (hash != PSA_ALG_SHA_512)) {
        kind = 0;
    }
    if(kind != 0) {
        const int available = psa_i_hash(hash, algo, length);

        if(available == 0) {
            kind = 0;
        }
    }
    return kind;
}

static void psa_i_buffer_free(struct noxtls_psa_buffer_s *buffer)
{
    if(buffer->data != NULL) {
        noxtls_secure_zero(buffer->data, buffer->length);
        noxtls_free(buffer->data);
    }
    buffer->data = NULL;
    buffer->length = 0U;
}

/* Append to a buffer (an empty input stores nothing). */
static psa_status_t psa_i_buffer_add(struct noxtls_psa_buffer_s *buffer, const uint8_t *data,
                                     size_t length)
{
    uint8_t *grown;
    size_t total;

    if(length == 0U) {
        return PSA_SUCCESS;
    }
    if((length > PSA_I_MAX_INPUT) || ((buffer->length + length) > PSA_I_MAX_INPUT)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    total = buffer->length + length;
    grown = (uint8_t *)NOXTLS_CALLOC(total, 1U);
    if(grown == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }
    if(buffer->length != 0U) {
        noxtls_copy_u8(grown, total, buffer->data, buffer->length);
    }
    noxtls_copy_u8(&grown[buffer->length], length, data, length);
    psa_i_buffer_free(buffer);
    buffer->data = grown;
    buffer->length = total;
    return PSA_SUCCESS;
}

/* HMAC(key, a || b || c || d); any part may be empty. */
static psa_status_t psa_i_hmac4(noxtls_hmac_context_t *hmac,
                                const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
                                const uint8_t *c, size_t c_len, uint8_t *mac)
{
    uint32_t mac_len = PSA_MAC_MAX_SIZE;
    noxtls_return_t rc = noxtls_hmac_reset(hmac);

    if((rc == NOXTLS_RETURN_SUCCESS) && (a_len != 0U)) {
        rc = noxtls_hmac_update(hmac, a, (uint32_t)a_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (b_len != 0U)) {
        rc = noxtls_hmac_update(hmac, b, (uint32_t)b_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (c_len != 0U)) {
        rc = noxtls_hmac_update(hmac, c, (uint32_t)c_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_final(hmac, mac, &mac_len);
    }
    return psa_i_status(rc);
}

psa_key_derivation_operation_t psa_key_derivation_operation_init(void)
{
    const psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    return operation;
}

psa_status_t psa_key_derivation_abort(psa_key_derivation_operation_t *operation)
{
    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    psa_i_buffer_free(&operation->secret);
    psa_i_buffer_free(&operation->salt);
    psa_i_buffer_free(&operation->label);
    psa_i_buffer_free(&operation->info);
    noxtls_secure_zero(operation, sizeof(*operation));
    return PSA_SUCCESS;
}

psa_status_t psa_key_derivation_setup(psa_key_derivation_operation_t *operation, psa_algorithm_t alg)
{
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t length = 0U;
    int kind;
    psa_status_t status = psa_i_ready();

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(operation->alg != PSA_ALG_NONE) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    if(PSA_ALG_IS_KEY_AGREEMENT(alg)) {
        if(PSA_ALG_IS_RAW_KEY_AGREEMENT(alg)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if(PSA_ALG_KEY_AGREEMENT_GET_BASE(alg) != PSA_ALG_ECDH) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
    } else if(!PSA_ALG_IS_KEY_DERIVATION(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    } else {
        /* plain derivation */
    }
    kind = psa_i_kdf(alg, &algo, &length);
    if((kind == 0) || (PSA_ALG_IS_KEY_AGREEMENT(alg) && (kind == PSA_I_KDF_PBKDF2))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    noxtls_secure_zero(operation, sizeof(*operation));
    operation->alg = alg;
    if(kind == PSA_I_KDF_HKDF) {
        operation->capacity = 255U * length;
    } else if(kind == PSA_I_KDF_PBKDF2) {
        operation->capacity = 0xFFFFFFFFU;
    } else {
        operation->capacity = PSA_KEY_DERIVATION_UNLIMITED_CAPACITY;
    }
    return PSA_SUCCESS;
}

psa_status_t psa_key_derivation_get_capacity(const psa_key_derivation_operation_t *operation,
                                             size_t *capacity)
{
    if((operation == NULL) || (capacity == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    *capacity = operation->capacity;
    return PSA_SUCCESS;
}

psa_status_t psa_key_derivation_set_capacity(psa_key_derivation_operation_t *operation,
                                             size_t capacity)
{
    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    if(capacity > operation->capacity) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    operation->capacity = capacity;
    return PSA_SUCCESS;
}

/* Accept one input; @p secret_flags is non-zero when the data comes from a key. */
static psa_status_t psa_i_input(psa_key_derivation_operation_t *operation,
                                psa_key_derivation_step_t step, const uint8_t *data, size_t length,
                                uint8_t secret_flags)
{
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t hash_length = 0U;
    const int kind = psa_i_kdf(operation->alg, &algo, &hash_length);
    const uint8_t got = operation->inputs;
    psa_status_t status = PSA_SUCCESS;

    if((operation->flags & PSA_I_STARTED) != 0U) {
        return PSA_ERROR_BAD_STATE;
    }
    if((data == NULL) && (length != 0U)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if(kind == PSA_I_KDF_HKDF) {
        if(step == PSA_KEY_DERIVATION_INPUT_SALT) {
            if((got & (PSA_I_IN_SALT | PSA_I_IN_SECRET)) != 0U) {
                return PSA_ERROR_BAD_STATE;
            }
            status = psa_i_buffer_add(&operation->salt, data, length);
            operation->inputs |= PSA_I_IN_SALT;
        } else if(step == PSA_KEY_DERIVATION_INPUT_SECRET) {
            noxtls_hmac_context_t hmac;
            const uint8_t zeros[PSA_HASH_MAX_SIZE] = { 0U };
            uint8_t prk[PSA_MAC_MAX_SIZE];
            const uint8_t *salt = operation->salt.data;
            size_t salt_length = operation->salt.length;

            if((got & PSA_I_IN_SECRET) != 0U) {
                return PSA_ERROR_BAD_STATE;
            }
            /* HKDF-Extract (RFC 5869 2.2): an absent salt is hash_length zeros. */
            if(salt_length == 0U) {
                salt = zeros;
                salt_length = hash_length;
            }
            status = psa_i_status(noxtls_hmac_init(&hmac, algo, salt, (uint32_t)salt_length));
            if(status == PSA_SUCCESS) {
                status = psa_i_hmac4(&hmac, data, length, NULL, 0U, NULL, 0U, prk);
            }
            if(status == PSA_SUCCESS) {
                status = psa_i_buffer_add(&operation->secret, prk, hash_length);
            }
            (void)noxtls_hmac_free(&hmac);
            noxtls_secure_zero(prk, sizeof(prk));
            operation->inputs |= PSA_I_IN_SECRET;
            operation->flags |= secret_flags;
        } else if(step == PSA_KEY_DERIVATION_INPUT_INFO) {
            if((got & PSA_I_IN_INFO) != 0U) {
                return PSA_ERROR_BAD_STATE;
            }
            status = psa_i_buffer_add(&operation->info, data, length);
            operation->inputs |= PSA_I_IN_INFO;
        } else {
            status = PSA_ERROR_INVALID_ARGUMENT;
        }
    } else if(kind == PSA_I_KDF_PRF) {
        /* Order: SEED, SECRET, LABEL. */
        if(step == PSA_KEY_DERIVATION_INPUT_SEED) {
            if(got != 0U) {
                return PSA_ERROR_BAD_STATE;
            }
            status = psa_i_buffer_add(&operation->info, data, length);
            operation->inputs |= PSA_I_IN_INFO;
        } else if(step == PSA_KEY_DERIVATION_INPUT_SECRET) {
            if(got != PSA_I_IN_INFO) {
                return PSA_ERROR_BAD_STATE;
            }
            status = psa_i_buffer_add(&operation->secret, data, length);
            operation->inputs |= PSA_I_IN_SECRET;
            operation->flags |= secret_flags;
        } else if(step == PSA_KEY_DERIVATION_INPUT_LABEL) {
            if(got != (PSA_I_IN_INFO | PSA_I_IN_SECRET)) {
                return PSA_ERROR_BAD_STATE;
            }
            status = psa_i_buffer_add(&operation->label, data, length);
            operation->inputs |= PSA_I_IN_LABEL;
        } else {
            status = PSA_ERROR_INVALID_ARGUMENT;
        }
    } else if(kind == PSA_I_KDF_PBKDF2) {
        /* Order: COST, SALT (one or more), PASSWORD. */
        if(step == PSA_KEY_DERIVATION_INPUT_SALT) {
            if(((got & PSA_I_IN_COST) == 0U) || ((got & PSA_I_IN_SECRET) != 0U)) {
                return PSA_ERROR_BAD_STATE;
            }
            status = psa_i_buffer_add(&operation->salt, data, length);
            operation->inputs |= PSA_I_IN_SALT;
        } else if(step == PSA_KEY_DERIVATION_INPUT_PASSWORD) {
            if(got != (PSA_I_IN_COST | PSA_I_IN_SALT)) {
                return PSA_ERROR_BAD_STATE;
            }
            status = psa_i_buffer_add(&operation->secret, data, length);
            operation->inputs |= PSA_I_IN_SECRET;
            operation->flags |= secret_flags;
        } else {
            status = PSA_ERROR_INVALID_ARGUMENT;
        }
    } else {
        status = PSA_ERROR_BAD_STATE;
    }
    return status;
}

psa_status_t psa_key_derivation_input_bytes(psa_key_derivation_operation_t *operation,
                                            psa_key_derivation_step_t step,
                                            const uint8_t *data, size_t data_length)
{
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    status = psa_i_input(operation, step, data, data_length, 0U);
    if((status == PSA_SUCCESS) && ((step == PSA_KEY_DERIVATION_INPUT_SECRET) ||
                                   (step == PSA_KEY_DERIVATION_INPUT_PASSWORD))) {
        /* A secret passed as bytes may produce output, but not keys. */
        operation->flags |= PSA_I_MAY_OUTPUT | PSA_I_MAY_VERIFY;
    }
    if(status != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
    }
    return status;
}

psa_status_t psa_key_derivation_input_integer(psa_key_derivation_operation_t *operation,
                                              psa_key_derivation_step_t step, uint64_t value)
{
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t hash_length = 0U;
    psa_status_t status = PSA_SUCCESS;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    if((psa_i_kdf(operation->alg, &algo, &hash_length) != PSA_I_KDF_PBKDF2) ||
       (step != PSA_KEY_DERIVATION_INPUT_COST) || (value == 0U)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else if(operation->inputs != 0U) {
        status = PSA_ERROR_BAD_STATE;
    } else if(value > 0xFFFFFFFFU) {
        status = PSA_ERROR_NOT_SUPPORTED;
    } else {
        operation->cost = value;
        operation->inputs |= PSA_I_IN_COST;
    }
    if(status != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
    }
    return status;
}

psa_status_t psa_key_derivation_input_key(psa_key_derivation_operation_t *operation,
                                          psa_key_derivation_step_t step, psa_key_id_t key)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    status = psa_i_get_key(key, 0U, operation->alg, &slot);
    if((status == PSA_SUCCESS) &&
       ((slot->attr.usage & (PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_VERIFY_DERIVATION)) == 0U)) {
        status = PSA_ERROR_NOT_PERMITTED;
    }
    if(status == PSA_SUCCESS) {
        const int secret_step = ((step == PSA_KEY_DERIVATION_INPUT_SECRET) ||
                                 (step == PSA_KEY_DERIVATION_INPUT_PASSWORD)) ? 1 : 0;
        /* Password inputs also accept password keys. */
        const int type_ok = ((slot->attr.type == PSA_KEY_TYPE_DERIVE) ||
                             ((step == PSA_KEY_DERIVATION_INPUT_PASSWORD) &&
                              (slot->attr.type == PSA_KEY_TYPE_PASSWORD))) ? 1 : 0;

        if((secret_step == 0) || (type_ok == 0)) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        } else {
            status = psa_i_input(operation, step, slot->data, slot->data_length,
                                 PSA_I_SECRET_FROM_KEY);
        }
    }
    if(status == PSA_SUCCESS) {
        if((slot->attr.usage & PSA_KEY_USAGE_DERIVE) != 0U) {
            operation->flags |= PSA_I_MAY_OUTPUT;
        }
        if((slot->attr.usage & PSA_KEY_USAGE_VERIFY_DERIVATION) != 0U) {
            operation->flags |= PSA_I_MAY_VERIFY;
        }
    } else {
        (void)psa_key_derivation_abort(operation);
    }
    return status;
}

psa_status_t psa_key_derivation_key_agreement(psa_key_derivation_operation_t *operation,
                                              psa_key_derivation_step_t step,
                                              psa_key_id_t private_key,
                                              const uint8_t *peer_key, size_t peer_key_length)
{
    const psa_i_slot_t *slot = NULL;
    uint8_t shared[PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE];
    size_t shared_length = 0U;
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || !PSA_ALG_IS_KEY_AGREEMENT(operation->alg)) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    status = psa_i_get_key(private_key, PSA_KEY_USAGE_DERIVE, operation->alg, &slot);
    if((status == PSA_SUCCESS) && (step != PSA_KEY_DERIVATION_INPUT_SECRET)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    }
    if(status == PSA_SUCCESS) {
        status = psa_i_agree(slot, peer_key, peer_key_length, shared, sizeof(shared),
                             &shared_length);
    }
    if(status == PSA_SUCCESS) {
        status = psa_i_input(operation, step, shared, shared_length, PSA_I_SECRET_FROM_KEY);
    }
    if(status == PSA_SUCCESS) {
        operation->flags |= PSA_I_MAY_OUTPUT | PSA_I_MAY_VERIFY;
    } else {
        (void)psa_key_derivation_abort(operation);
    }
    noxtls_secure_zero(shared, sizeof(shared));
    return status;
}

/* Produce the next output block into operation->block. */
static psa_status_t psa_i_next_block(psa_key_derivation_operation_t *operation, int kind,
                                     noxtls_hmac_context_t *hmac, size_t hash_length)
{
    psa_status_t status = PSA_SUCCESS;

    if(kind == PSA_I_KDF_HKDF) {
        /* T(i) = HMAC(PRK, T(i-1) || info || i) */
        const size_t previous = (operation->counter == 0U) ? 0U : hash_length;
        uint8_t counter;

        operation->counter += 1U;
        counter = operation->counter;
        status = psa_i_hmac4(hmac, operation->block, previous, operation->info.data,
                             operation->info.length, &counter, 1U, operation->block);
    } else if(kind == PSA_I_KDF_PRF) {
        /* A(0) = label || seed, A(i) = HMAC(A(i-1)); block = HMAC(A(i) || label || seed) */
        if(operation->counter == 0U) {
            status = psa_i_hmac4(hmac, operation->label.data, operation->label.length,
                                 operation->info.data, operation->info.length, NULL, 0U,
                                 operation->chain);
            operation->counter = 1U;
        } else {
            status = psa_i_hmac4(hmac, operation->chain, hash_length, NULL, 0U, NULL, 0U,
                                 operation->chain);
        }
        if(status == PSA_SUCCESS) {
            status = psa_i_hmac4(hmac, operation->chain, hash_length, operation->label.data,
                                 operation->label.length, operation->info.data,
                                 operation->info.length, operation->block);
        }
    } else {
        /* PBKDF2 (RFC 8018 5.2): T_i = U_1 xor ... xor U_c */
        uint8_t u[PSA_MAC_MAX_SIZE];
        uint8_t block_number[4];
        uint64_t round = 0U;
        size_t i = 0U;

        operation->block_index += 1U;
        block_number[0] = (uint8_t)(operation->block_index >> 24);
        block_number[1] = (uint8_t)(operation->block_index >> 16);
        block_number[2] = (uint8_t)(operation->block_index >> 8);
        block_number[3] = (uint8_t)operation->block_index;
        status = psa_i_hmac4(hmac, operation->salt.data, operation->salt.length, block_number,
                             sizeof(block_number), NULL, 0U, u);
        noxtls_copy_u8(operation->block, sizeof(operation->block), u, hash_length);
        for(round = 1U; (round < operation->cost) && (status == PSA_SUCCESS); round += 1U) {
            status = psa_i_hmac4(hmac, u, hash_length, NULL, 0U, NULL, 0U, u);
            for(i = 0U; i < hash_length; i += 1U) {
                operation->block[i] ^= u[i];
            }
        }
        noxtls_secure_zero(u, sizeof(u));
    }
    return status;
}

/* Derive @p length bytes without checking the output/verify permission. */
static psa_status_t psa_i_derive(psa_key_derivation_operation_t *operation, uint8_t *output,
                                 size_t length)
{
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;
    size_t hash_length = 0U;
    const int kind = psa_i_kdf(operation->alg, &algo, &hash_length);
    const uint8_t required = (kind == PSA_I_KDF_HKDF) ? (PSA_I_IN_SECRET | PSA_I_IN_INFO)
                           : ((kind == PSA_I_KDF_PRF) ? (PSA_I_IN_SECRET | PSA_I_IN_INFO | PSA_I_IN_LABEL)
                                                      : (PSA_I_IN_SECRET | PSA_I_IN_SALT | PSA_I_IN_COST));
    noxtls_hmac_context_t hmac;
    size_t done = 0U;
    psa_status_t status;

    if((operation->inputs & required) != required) {
        return PSA_ERROR_BAD_STATE;
    }
    if(length > operation->capacity) {
        operation->capacity = 0U;
        return PSA_ERROR_INSUFFICIENT_DATA;
    }
    if((operation->capacity == 0U) && (length == 0U)) {
        return PSA_ERROR_INSUFFICIENT_DATA;
    }
    if((operation->flags & PSA_I_STARTED) == 0U) {
        operation->flags |= PSA_I_STARTED;
        operation->block_used = (uint8_t)hash_length;
    }
    status = psa_i_status(noxtls_hmac_init(&hmac, algo, operation->secret.data,
                                           (uint32_t)operation->secret.length));
    while((status == PSA_SUCCESS) && (done < length)) {
        size_t take;

        if((size_t)operation->block_used == hash_length) {
            status = psa_i_next_block(operation, kind, &hmac, hash_length);
            operation->block_used = 0U;
            if(status != PSA_SUCCESS) {
                break;
            }
        }
        take = hash_length - (size_t)operation->block_used;
        if(take > (length - done)) {
            take = length - done;
        }
        noxtls_copy_u8(&output[done], take, &operation->block[operation->block_used], take);
        operation->block_used = (uint8_t)(operation->block_used + take);
        done += take;
    }
    (void)noxtls_hmac_free(&hmac);
    if((status == PSA_SUCCESS) && (operation->capacity != PSA_KEY_DERIVATION_UNLIMITED_CAPACITY)) {
        operation->capacity -= length;
    }
    return status;
}

/* Errors other than exhausted capacity abort the operation. */
static psa_status_t psa_i_derive_done(psa_key_derivation_operation_t *operation,
                                      psa_status_t status)
{
    if((status != PSA_SUCCESS) && (status != PSA_ERROR_INSUFFICIENT_DATA)) {
        (void)psa_key_derivation_abort(operation);
    }
    return status;
}

psa_status_t psa_key_derivation_output_bytes(psa_key_derivation_operation_t *operation,
                                             uint8_t *output, size_t output_length)
{
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        if(output != NULL) {
            noxtls_secure_zero(output, output_length);
        }
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    if((output == NULL) && (output_length != 0U)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else if(((operation->inputs & PSA_I_IN_SECRET) != 0U) &&
              ((operation->flags & PSA_I_MAY_OUTPUT) == 0U)) {
        status = PSA_ERROR_NOT_PERMITTED;
    } else {
        status = psa_i_derive(operation, output, output_length);
    }
    if((status != PSA_SUCCESS) && (output != NULL) && (output_length != 0U)) {
        noxtls_secure_zero(output, output_length);
    }
    return psa_i_derive_done(operation, status);
}

psa_status_t psa_key_derivation_output_key(const psa_key_attributes_t *attributes,
                                           psa_key_derivation_operation_t *operation,
                                           psa_key_id_t *key)
{
    uint8_t *data;
    size_t length;
    psa_status_t status;

    if(key == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *key = PSA_KEY_ID_NULL;
    if((attributes == NULL) || (operation == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    if(((operation->flags & PSA_I_SECRET_FROM_KEY) == 0U) ||
       ((operation->flags & PSA_I_MAY_OUTPUT) == 0U)) {
        return psa_i_derive_done(operation, PSA_ERROR_NOT_PERMITTED);
    }
    if(!PSA_KEY_TYPE_IS_UNSTRUCTURED(attributes->type)) {
        return psa_i_derive_done(operation, PSA_ERROR_NOT_SUPPORTED);
    }
    if((attributes->bits == 0U) || ((attributes->bits % 8U) != 0U) ||
       (attributes->bits > (PSA_I_MAX_KEY_DATA * 8U))) {
        return psa_i_derive_done(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    length = attributes->bits / 8U;
    data = (uint8_t *)NOXTLS_CALLOC(length, 1U);
    if(data == NULL) {
        return psa_i_derive_done(operation, PSA_ERROR_INSUFFICIENT_MEMORY);
    }
    status = psa_i_derive(operation, data, length);
    if(status == PSA_SUCCESS) {
        status = psa_import_key(attributes, data, length, key);
    }
    noxtls_secure_zero(data, length);
    noxtls_free(data);
    return psa_i_derive_done(operation, status);
}

psa_status_t psa_key_derivation_verify_bytes(psa_key_derivation_operation_t *operation,
                                             const uint8_t *expected, size_t expected_length)
{
    uint8_t chunk[32];
    size_t offset = 0U;
    uint8_t different = 0U;
    psa_status_t status = PSA_SUCCESS;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    if((expected == NULL) && (expected_length != 0U)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else if((operation->flags & PSA_I_MAY_VERIFY) == 0U) {
        status = ((operation->inputs & PSA_I_IN_SECRET) != 0U) ? PSA_ERROR_NOT_PERMITTED
                                                               : PSA_ERROR_BAD_STATE;
    } else if(expected_length > operation->capacity) {
        operation->capacity = 0U;
        status = PSA_ERROR_INSUFFICIENT_DATA;
    } else {
        /* nothing to reject */
    }
    while((status == PSA_SUCCESS) && (offset < expected_length)) {
        const size_t left = expected_length - offset;
        const size_t n = (left > sizeof(chunk)) ? sizeof(chunk) : left;

        status = psa_i_derive(operation, chunk, n);
        if(status == PSA_SUCCESS) {
            different |= (uint8_t)((noxtls_ct_memcmp(chunk, &expected[offset], n) != 0) ? 1U : 0U);
        }
        offset += n;
    }
    noxtls_secure_zero(chunk, sizeof(chunk));
    if((status == PSA_SUCCESS) && (different != 0U)) {
        status = PSA_ERROR_INVALID_SIGNATURE;
    }
    return psa_i_derive_done(operation, status);
}

psa_status_t psa_key_derivation_verify_key(psa_key_derivation_operation_t *operation,
                                           psa_key_id_t expected)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_key_derivation_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if(operation->alg == PSA_ALG_NONE) {
        return PSA_ERROR_BAD_STATE;
    }
    status = psa_i_get_key(expected, PSA_KEY_USAGE_VERIFY_DERIVATION, operation->alg, &slot);
    if((status == PSA_SUCCESS) && (slot->attr.type != PSA_KEY_TYPE_PASSWORD_HASH)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    }
    if(status != PSA_SUCCESS) {
        return psa_i_derive_done(operation, status);
    }
    return psa_key_derivation_verify_bytes(operation, slot->data, slot->data_length);
}

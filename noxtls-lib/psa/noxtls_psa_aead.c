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
* File:    noxtls_psa_aead.c
* Summary: PSA frontend: single-part and multipart AEAD
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_psa_internal.h"
#if NOXTLS_FEATURE_AES_GCM
#include "encryption/aes/noxtls_aes_gcm.h"
#endif
#if NOXTLS_FEATURE_AES_CCM
#include "encryption/aes/noxtls_aes_ccm.h"
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
#include "encryption/chacha20/noxtls_chacha20_poly1305.h"
#endif

#define PSA_I_TAG_MAX 16U
#define PSA_I_GCM_NONCE 12U

typedef struct
{
    psa_algorithm_t base;          /* algorithm with the default tag length */
    const uint8_t *key;
    size_t key_length;
    const uint8_t *nonce;
    size_t nonce_length;
    const uint8_t *aad;
    size_t aad_length;
    size_t tag_length;
} psa_i_aead_t;

/* Key type and tag length of @p alg; @p base gets it with the default tag. */
static psa_status_t psa_i_aead_alg(psa_key_type_t type, psa_algorithm_t alg, psa_algorithm_t *base)
{
    const size_t tag = PSA_ALG_AEAD_GET_TAG_LENGTH(alg);

    *base = PSA_ALG_AEAD_WITH_SHORTENED_TAG(alg, PSA_I_TAG_MAX);
    if(*base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
        if((type != PSA_KEY_TYPE_AES) ||
           !((tag == 4U) || (tag == 8U) || ((tag >= 12U) && (tag <= 16U)))) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    } else if(*base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
        if((type != PSA_KEY_TYPE_AES) || (tag < 4U) || (tag > 16U) || ((tag % 2U) != 0U)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    } else if(*base == PSA_ALG_CHACHA20_POLY1305) {
        if((type != PSA_KEY_TYPE_CHACHA20) || (tag != 16U)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    } else {
        /* Other AEAD algorithms are not offered through PSA. */
        return PSA_ERROR_NOT_SUPPORTED;
    }
    return PSA_SUCCESS;
}

static psa_status_t psa_i_aead_nonce(psa_algorithm_t base, size_t nonce_length)
{
    psa_status_t status = PSA_SUCCESS;

    if(base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
        if(nonce_length == 0U) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        } else if(nonce_length != PSA_I_GCM_NONCE) { /* only 96-bit nonces */
            status = PSA_ERROR_NOT_SUPPORTED;
        } else {
            status = PSA_SUCCESS;
        }
    } else if(base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
        if((nonce_length < 7U) || (nonce_length > 13U)) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        }
    } else if(nonce_length != 12U) {
        status = PSA_ERROR_NOT_SUPPORTED;
    } else {
        status = PSA_SUCCESS;
    }
    return status;
}

/* Look up the key and validate algorithm, nonce and lengths. */
static psa_status_t psa_i_aead_check(psa_i_aead_t *aead, psa_key_id_t key, psa_algorithm_t alg,
                                     psa_key_usage_t usage, const uint8_t *nonce,
                                     size_t nonce_length, const uint8_t *aad, size_t aad_length,
                                     size_t data_length)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(!PSA_ALG_IS_AEAD(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, usage, alg, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if((nonce == NULL) || ((aad == NULL) && (aad_length != 0U))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if((aad_length > 0x7FFFFFFFU) || (data_length > 0x7FFFFFFFU)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    status = psa_i_aead_alg(slot->attr.type, alg, &aead->base);
    if(status == PSA_SUCCESS) {
        status = psa_i_aead_nonce(aead->base, nonce_length);
    }
    if(status != PSA_SUCCESS) {
        return status;
    }
    aead->key = slot->data;
    aead->key_length = slot->data_length;
    aead->nonce = nonce;
    aead->nonce_length = nonce_length;
    aead->aad = aad;
    aead->aad_length = aad_length;
    aead->tag_length = PSA_ALG_AEAD_GET_TAG_LENGTH(alg);
    return PSA_SUCCESS;
}

static noxtls_aes_type_t psa_i_aes_type(size_t key_length)
{
    noxtls_aes_type_t type = NOXTLS_AES_128_BIT;

    if(key_length == 24U) {
        type = NOXTLS_AES_192_BIT;
    } else if(key_length == 32U) {
        type = NOXTLS_AES_256_BIT;
    } else {
        type = NOXTLS_AES_128_BIT;
    }
    return type;
}

/* Encrypt with a full-length (GCM, ChaCha20-Poly1305) or requested-length (CCM) tag. */
static psa_status_t psa_i_seal(const psa_i_aead_t *aead, const uint8_t *input, size_t length,
                               uint8_t *output, uint8_t *tag)
{
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;

#if NOXTLS_FEATURE_AES_GCM
    if(aead->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
        status = psa_i_status(noxtls_aes_gcm_encrypt(aead->key, psa_i_aes_type(aead->key_length),
                                                     aead->nonce, aead->aad, (uint32_t)aead->aad_length,
                                                     input, (uint32_t)length, output, tag));
    }
#endif
#if NOXTLS_FEATURE_AES_CCM
    if(aead->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
        status = psa_i_status(noxtls_aes_ccm_encrypt(aead->key, psa_i_aes_type(aead->key_length),
                                                     aead->nonce, (uint32_t)aead->nonce_length,
                                                     aead->aad, (uint32_t)aead->aad_length,
                                                     input, (uint32_t)length, output, tag,
                                                     (uint32_t)aead->tag_length));
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    if(aead->base == PSA_ALG_CHACHA20_POLY1305) {
        status = psa_i_status(noxtls_chacha20_poly1305_encrypt(aead->key, aead->nonce, aead->aad,
                                                               (uint32_t)aead->aad_length, input,
                                                               (uint32_t)length, output, tag));
    }
#endif
    return status;
}

/* Decrypt and verify; PSA_ERROR_INVALID_SIGNATURE on a tag mismatch. */
static psa_status_t psa_i_open(const psa_i_aead_t *aead, const uint8_t *input, size_t length,
                               const uint8_t *tag, uint8_t *output)
{
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

#if NOXTLS_FEATURE_AES_GCM
    if(aead->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
        if(aead->tag_length == PSA_I_TAG_MAX) {
            rc = noxtls_aes_gcm_decrypt(aead->key, psa_i_aes_type(aead->key_length), aead->nonce,
                                        aead->aad, (uint32_t)aead->aad_length, input,
                                        (uint32_t)length, tag, output);
        } else {
            /* Shortened tag: GCM decryption is the same keystream as encryption, and
             * re-encrypting the result gives the tag to compare. */
            uint8_t full[PSA_I_TAG_MAX];
            uint8_t *work = (uint8_t *)NOXTLS_CALLOC((length != 0U) ? length : 1U, 1U);

            if(work == NULL) {
                return PSA_ERROR_INSUFFICIENT_MEMORY;
            }
            status = psa_i_seal(aead, input, length, work, full);
            if(status == PSA_SUCCESS) {
                noxtls_copy_u8(output, length, work, length);
                status = psa_i_seal(aead, output, length, work, full);
            }
            int matched = (status == PSA_SUCCESS) ? 1 : 0;
            if(matched != 0) {
                matched = (noxtls_ct_memcmp(full, tag, aead->tag_length) != 0) ? 1 : 0;
            }
            if(matched != 0) {
                status = PSA_ERROR_INVALID_SIGNATURE;
            }
            noxtls_secure_zero(full, sizeof(full));
            noxtls_secure_zero(work, length);
            noxtls_free(work);
            if(status != PSA_SUCCESS) {
                noxtls_secure_zero(output, length);
            }
            return status;
        }
    }
#endif
#if NOXTLS_FEATURE_AES_CCM
    if(aead->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
        rc = noxtls_aes_ccm_decrypt(aead->key, psa_i_aes_type(aead->key_length), aead->nonce,
                                    (uint32_t)aead->nonce_length, aead->aad,
                                    (uint32_t)aead->aad_length, input, (uint32_t)length, tag,
                                    (uint32_t)aead->tag_length, output);
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    if(aead->base == PSA_ALG_CHACHA20_POLY1305) {
        rc = noxtls_chacha20_poly1305_decrypt(aead->key, aead->nonce, aead->aad,
                                              (uint32_t)aead->aad_length, input, (uint32_t)length,
                                              tag, output);
    }
#endif
    if(rc == NOXTLS_RETURN_SUCCESS) {
        status = PSA_SUCCESS;
    } else {
        noxtls_secure_zero(output, length);
        status = ((rc == NOXTLS_RETURN_NOT_SUPPORTED) || (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY))
                 ? psa_i_status(rc) : PSA_ERROR_INVALID_SIGNATURE;
    }
    return status;
}

psa_status_t psa_aead_encrypt(psa_key_id_t key, psa_algorithm_t alg,
                              const uint8_t *nonce, size_t nonce_length,
                              const uint8_t *additional_data, size_t additional_data_length,
                              const uint8_t *plaintext, size_t plaintext_length,
                              uint8_t *ciphertext, size_t ciphertext_size,
                              size_t *ciphertext_length)
{
    psa_i_aead_t aead;
    uint8_t tag[PSA_I_TAG_MAX];
    uint8_t empty = 0U;
    psa_status_t status;

    if(ciphertext_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *ciphertext_length = 0U;
    status = psa_i_aead_check(&aead, key, alg, PSA_KEY_USAGE_ENCRYPT, nonce, nonce_length,
                              additional_data, additional_data_length, plaintext_length);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if((plaintext == NULL) && (plaintext_length != 0U)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if((ciphertext == NULL) || (ciphertext_size < aead.tag_length) ||
       ((ciphertext_size - aead.tag_length) < plaintext_length)) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    status = psa_i_seal(&aead, (plaintext_length != 0U) ? plaintext : &empty, plaintext_length,
                        ciphertext, tag);
    if(status == PSA_SUCCESS) {
        noxtls_copy_u8(&ciphertext[plaintext_length], aead.tag_length, tag, aead.tag_length);
        *ciphertext_length = plaintext_length + aead.tag_length;
    }
    noxtls_secure_zero(tag, sizeof(tag));
    return status;
}

psa_status_t psa_aead_decrypt(psa_key_id_t key, psa_algorithm_t alg,
                              const uint8_t *nonce, size_t nonce_length,
                              const uint8_t *additional_data, size_t additional_data_length,
                              const uint8_t *ciphertext, size_t ciphertext_length,
                              uint8_t *plaintext, size_t plaintext_size,
                              size_t *plaintext_length)
{
    psa_i_aead_t aead;
    uint8_t empty = 0U;
    size_t length;
    psa_status_t status;

    if(plaintext_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *plaintext_length = 0U;
    status = psa_i_aead_check(&aead, key, alg, PSA_KEY_USAGE_DECRYPT, nonce, nonce_length,
                              additional_data, additional_data_length, ciphertext_length);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(ciphertext_length < aead.tag_length) {
        return PSA_ERROR_INVALID_SIGNATURE;
    }
    if(ciphertext == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    length = ciphertext_length - aead.tag_length;
    if((length != 0U) && ((plaintext == NULL) || (plaintext_size < length))) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    status = psa_i_open(&aead, ciphertext, length, &ciphertext[length],
                        (length != 0U) ? plaintext : &empty);
    if(status == PSA_SUCCESS) {
        *plaintext_length = length;
    }
    return status;
}

/* ---- Multipart ------------------------------------------------------------- */

/* Longest associated data or message of one multipart operation. */
#define PSA_I_AEAD_MAX_LENGTH 0x7FFFFFFFU

psa_aead_operation_t psa_aead_operation_init(void)
{
    const psa_aead_operation_t operation = PSA_AEAD_OPERATION_INIT;
    return operation;
}

psa_status_t psa_aead_abort(psa_aead_operation_t *operation)
{
    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* The streaming contexts own no other resources: wiping releases them. */
    noxtls_secure_zero(operation, sizeof(*operation));
    return PSA_SUCCESS;
}

/* Abort on any failure, as the specification requires. */
static psa_status_t psa_i_aead_done(psa_aead_operation_t *operation, psa_status_t status)
{
    if(status != PSA_SUCCESS) {
        (void)psa_aead_abort(operation);
    }
    return status;
}

static int psa_i_aead_streams(psa_algorithm_t base)
{
    int supported = 0;

#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
    if(base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
        supported = 1;
    }
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
    if(base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
        supported = 1;
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    if(base == PSA_ALG_CHACHA20_POLY1305) {
        supported = 1;
    }
#endif
    (void)base;
    return supported;
}

static psa_status_t psa_i_aead_setup(psa_aead_operation_t *operation, psa_key_id_t key,
                                     psa_algorithm_t alg, int encrypt)
{
    const psa_i_slot_t *slot = NULL;
    psa_algorithm_t base = PSA_ALG_NONE;
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(operation->alg != PSA_ALG_NONE) {
        return psa_i_aead_done(operation, PSA_ERROR_BAD_STATE);
    }
    if(!PSA_ALG_IS_AEAD(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, (encrypt != 0) ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT,
                           alg, &slot);
    if(status == PSA_SUCCESS) {
        status = psa_i_aead_alg(slot->attr.type, alg, &base);
    }
    if((status == PSA_SUCCESS) && ((psa_i_aead_streams(base) == 0) ||
                                   (slot->data_length > sizeof(operation->key)))) {
        status = PSA_ERROR_NOT_SUPPORTED;
    }
    if(status != PSA_SUCCESS) {
        return status;
    }
    operation->alg = alg;
    operation->base = base;
    operation->encrypt = (uint8_t)encrypt;
    operation->tag_length = (uint8_t)PSA_ALG_AEAD_GET_TAG_LENGTH(alg);
    operation->key_length = (uint8_t)slot->data_length;
    noxtls_copy_u8(operation->key, sizeof(operation->key), slot->data, slot->data_length);
    return PSA_SUCCESS;
}

psa_status_t psa_aead_encrypt_setup(psa_aead_operation_t *operation, psa_key_id_t key,
                                    psa_algorithm_t alg)
{
    return psa_i_aead_setup(operation, key, alg, 1);
}

psa_status_t psa_aead_decrypt_setup(psa_aead_operation_t *operation, psa_key_id_t key,
                                    psa_algorithm_t alg)
{
    return psa_i_aead_setup(operation, key, alg, 0);
}

psa_status_t psa_aead_set_nonce(psa_aead_operation_t *operation, const uint8_t *nonce,
                                size_t nonce_length)
{
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_aead_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->nonce_set != 0U)) {
        return psa_i_aead_done(operation, PSA_ERROR_BAD_STATE);
    }
    status = (nonce == NULL) ? PSA_ERROR_INVALID_ARGUMENT
                             : psa_i_aead_nonce(operation->base, nonce_length);
    if(status == PSA_SUCCESS) {
        noxtls_copy_u8(operation->nonce, sizeof(operation->nonce), nonce, nonce_length);
        operation->nonce_length = (uint8_t)nonce_length;
        operation->nonce_set = 1U;
    }
    return psa_i_aead_done(operation, status);
}

psa_status_t psa_aead_generate_nonce(psa_aead_operation_t *operation, uint8_t *nonce,
                                     size_t nonce_size, size_t *nonce_length)
{
    size_t length = PSA_I_GCM_NONCE;
    psa_status_t status;

    if((operation == NULL) || (nonce_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *nonce_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_aead_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->encrypt == 0U) ||
       (operation->nonce_set != 0U)) {
        return psa_i_aead_done(operation, PSA_ERROR_BAD_STATE);
    }
    if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
        length = 13U;
    }
    if((nonce == NULL) || (nonce_size < length)) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    } else {
        status = psa_i_random(nonce, length);
    }
    if(status == PSA_SUCCESS) {
        status = psa_aead_set_nonce(operation, nonce, length);
    }
    if(status == PSA_SUCCESS) {
        *nonce_length = length;
    }
    return psa_i_aead_done(operation, status);
}

psa_status_t psa_aead_set_lengths(psa_aead_operation_t *operation, size_t ad_length,
                                  size_t plaintext_length)
{
    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_aead_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->lengths_set != 0U) ||
       (operation->started != 0U)) {
        return psa_i_aead_done(operation, PSA_ERROR_BAD_STATE);
    }
    if((ad_length > PSA_I_AEAD_MAX_LENGTH) || (plaintext_length > PSA_I_AEAD_MAX_LENGTH)) {
        return psa_i_aead_done(operation, PSA_ERROR_NOT_SUPPORTED);
    }
    operation->ad_expected = ad_length;
    operation->data_expected = plaintext_length;
    operation->lengths_set = 1U;
    return PSA_SUCCESS;
}

/* Start the streaming context once the nonce (and for CCM the lengths) is known. */
static psa_status_t psa_i_aead_start(psa_aead_operation_t *operation)
{
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;
    const noxtls_aead_dir_t dir = (operation->encrypt != 0U) ? NOXTLS_AEAD_ENCRYPT
                                                             : NOXTLS_AEAD_DECRYPT_UNVERIFIED;

    if(operation->started != 0U) {
        return PSA_SUCCESS;
    }
    if(operation->nonce_set == 0U) {
        return PSA_ERROR_BAD_STATE;
    }
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
    if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
        status = psa_i_status(noxtls_gcm_init(&operation->ctx.gcm, NOXTLS_CIPHER_AES, operation->key,
                                              operation->key_length, dir, operation->nonce,
                                              operation->nonce_length));
    }
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
    if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
        if(operation->lengths_set == 0U) {
            status = PSA_ERROR_BAD_STATE;
        } else {
            status = psa_i_status(noxtls_ccm_init(&operation->ctx.ccm, NOXTLS_CIPHER_AES,
                                                  operation->key, operation->key_length, dir,
                                                  operation->nonce, operation->nonce_length,
                                                  (uint32_t)operation->ad_expected,
                                                  (uint32_t)operation->data_expected,
                                                  operation->tag_length));
        }
    }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
    if(operation->base == PSA_ALG_CHACHA20_POLY1305) {
        status = psa_i_status(noxtls_chacha20_poly1305_init(&operation->ctx.chacha, operation->key,
                                                            operation->nonce,
                                                            operation->nonce_length, dir));
    }
#endif
    (void)dir;
    if(status == PSA_SUCCESS) {
        noxtls_secure_zero(operation->key, sizeof(operation->key));
        operation->started = 1U;
    }
    return status;
}

/* The bytes still allowed for a running total. */
static size_t psa_i_aead_room(const psa_aead_operation_t *operation, size_t expected, size_t used)
{
    return ((operation->lengths_set != 0U) ? expected : (size_t)PSA_I_AEAD_MAX_LENGTH) - used;
}

psa_status_t psa_aead_update_ad(psa_aead_operation_t *operation, const uint8_t *input,
                                size_t input_length)
{
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_aead_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->data_started != 0U)) {
        return psa_i_aead_done(operation, PSA_ERROR_BAD_STATE);
    }
    if(((input == NULL) && (input_length != 0U)) ||
       (input_length > psa_i_aead_room(operation, operation->ad_expected, operation->ad_length))) {
        return psa_i_aead_done(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    status = psa_i_aead_start(operation);
    if((status == PSA_SUCCESS) && (input_length != 0U)) {
        status = PSA_ERROR_NOT_SUPPORTED;
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
        if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
            status = psa_i_status(noxtls_gcm_update_aad(&operation->ctx.gcm, input,
                                                        (uint32_t)input_length));
        }
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
        if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
            status = psa_i_status(noxtls_ccm_update_aad(&operation->ctx.ccm, input,
                                                        (uint32_t)input_length));
        }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
        if(operation->base == PSA_ALG_CHACHA20_POLY1305) {
            status = psa_i_status(noxtls_chacha20_poly1305_update_aad(&operation->ctx.chacha, input,
                                                                      (uint32_t)input_length));
        }
#endif
    }
    if(status == PSA_SUCCESS) {
        operation->ad_length += input_length;
    }
    return psa_i_aead_done(operation, status);
}

psa_status_t psa_aead_update(psa_aead_operation_t *operation,
                             const uint8_t *input, size_t input_length,
                             uint8_t *output, size_t output_size, size_t *output_length)
{
    psa_status_t status;

    if((operation == NULL) || (output_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *output_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_aead_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) ||
       ((operation->lengths_set != 0U) && (operation->ad_length != operation->ad_expected))) {
        return psa_i_aead_done(operation, (operation->alg == PSA_ALG_NONE) ? PSA_ERROR_BAD_STATE
                                                                           : PSA_ERROR_INVALID_ARGUMENT);
    }
    if(((input == NULL) && (input_length != 0U)) ||
       (input_length > psa_i_aead_room(operation, operation->data_expected, operation->data_length))) {
        return psa_i_aead_done(operation, PSA_ERROR_INVALID_ARGUMENT);
    }
    if((input_length != 0U) && ((output == NULL) || (output_size < input_length))) {
        return psa_i_aead_done(operation, PSA_ERROR_BUFFER_TOO_SMALL);
    }
    status = psa_i_aead_start(operation);
    if(status == PSA_SUCCESS) {
        operation->data_started = 1U;
    }
    if((status == PSA_SUCCESS) && (input_length != 0U)) {
        status = PSA_ERROR_NOT_SUPPORTED;
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
        if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
            status = psa_i_status(noxtls_gcm_update(&operation->ctx.gcm, input,
                                                    (uint32_t)input_length, output));
        }
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
        if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
            status = psa_i_status(noxtls_ccm_update(&operation->ctx.ccm, input,
                                                    (uint32_t)input_length, output));
        }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
        if(operation->base == PSA_ALG_CHACHA20_POLY1305) {
            status = psa_i_status(noxtls_chacha20_poly1305_update(&operation->ctx.chacha, input,
                                                                  (uint32_t)input_length, output));
        }
#endif
    }
    if(status == PSA_SUCCESS) {
        operation->data_length += input_length;
        *output_length = input_length;
    }
    return psa_i_aead_done(operation, status);
}

/* Common checks of finish and verify; starts an operation that saw no data. */
static psa_status_t psa_i_aead_close(psa_aead_operation_t *operation, int encrypt)
{
    if((operation->alg == PSA_ALG_NONE) || ((int)operation->encrypt != encrypt)) {
        return PSA_ERROR_BAD_STATE;
    }
    if((operation->lengths_set != 0U) && ((operation->ad_length != operation->ad_expected) ||
                                          (operation->data_length != operation->data_expected))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return psa_i_aead_start(operation);
}

psa_status_t psa_aead_finish(psa_aead_operation_t *operation,
                             uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length,
                             uint8_t *tag, size_t tag_size, size_t *tag_length)
{
    psa_status_t status;

    (void)ciphertext;
    (void)ciphertext_size;
    if((operation == NULL) || (ciphertext_length == NULL) || (tag_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *ciphertext_length = 0U;
    *tag_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_aead_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    status = psa_i_aead_close(operation, 1);
    if((status == PSA_SUCCESS) && ((tag == NULL) || (tag_size < operation->tag_length))) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if(status == PSA_SUCCESS) {
        status = PSA_ERROR_NOT_SUPPORTED;
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
        if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
            status = psa_i_status(noxtls_gcm_finish(&operation->ctx.gcm, tag, operation->tag_length));
        }
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
        if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
            status = psa_i_status(noxtls_ccm_finish(&operation->ctx.ccm, tag, operation->tag_length));
        }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
        if(operation->base == PSA_ALG_CHACHA20_POLY1305) {
            status = psa_i_status(noxtls_chacha20_poly1305_finish(&operation->ctx.chacha, tag));
        }
#endif
    }
    if(status == PSA_SUCCESS) {
        *tag_length = operation->tag_length;
    }
    (void)psa_aead_abort(operation);
    return status;
}

psa_status_t psa_aead_verify(psa_aead_operation_t *operation,
                             uint8_t *plaintext, size_t plaintext_size, size_t *plaintext_length,
                             const uint8_t *tag, size_t tag_length)
{
    psa_status_t status;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    (void)plaintext;
    (void)plaintext_size;
    if((operation == NULL) || (plaintext_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *plaintext_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_aead_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    status = psa_i_aead_close(operation, 0);
    if((status == PSA_SUCCESS) && ((tag == NULL) || (tag_length != operation->tag_length))) {
        status = PSA_ERROR_INVALID_SIGNATURE;
    }
    if(status == PSA_SUCCESS) {
#if NOXTLS_AEAD_HAVE_AES_GCM_CORE
        if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, PSA_I_TAG_MAX)) {
            rc = noxtls_gcm_verify_finish(&operation->ctx.gcm, tag, operation->tag_length);
        }
#endif
#if NOXTLS_AEAD_HAVE_AES_CCM_CORE
        if(operation->base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, PSA_I_TAG_MAX)) {
            rc = noxtls_ccm_verify_finish(&operation->ctx.ccm, tag, operation->tag_length);
        }
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
        if(operation->base == PSA_ALG_CHACHA20_POLY1305) {
            rc = noxtls_chacha20_poly1305_verify_finish(&operation->ctx.chacha, tag);
        }
#endif
        status = (rc == NOXTLS_RETURN_BAD_DATA) ? PSA_ERROR_INVALID_SIGNATURE : psa_i_status(rc);
    }
    (void)psa_aead_abort(operation);
    return status;
}

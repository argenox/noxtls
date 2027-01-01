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
* File:    noxtls_psa_cipher.c
* Summary: PSA frontend: unauthenticated ciphers
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_psa_internal.h"

#define PSA_I_BLOCK 16U
#define PSA_I_CHUNK 0x40000000U

psa_cipher_operation_t psa_cipher_operation_init(void)
{
    const psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
    return operation;
}

psa_status_t psa_cipher_abort(psa_cipher_operation_t *operation)
{
    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    noxtls_secure_zero(operation, sizeof(*operation));
    return PSA_SUCCESS;
}

/* ECB and CBC work on whole blocks and may buffer input. */
static int psa_i_block_mode(psa_algorithm_t alg)
{
    return ((alg == PSA_ALG_ECB_NO_PADDING) || (alg == PSA_ALG_CBC_NO_PADDING) ||
            (alg == PSA_ALG_CBC_PKCS7)) ? 1 : 0;
}

static int psa_i_aes_mode(psa_algorithm_t alg, noxtls_aes_mode_t *mode)
{
    int supported = 1;

    switch(alg) {
#if NOXTLS_FEATURE_AES_ECB
        case PSA_ALG_ECB_NO_PADDING: *mode = NOXTLS_AES_ECB; break;
#endif
#if NOXTLS_FEATURE_AES_CBC
        case PSA_ALG_CBC_NO_PADDING:
        case PSA_ALG_CBC_PKCS7:      *mode = NOXTLS_AES_CBC; break;
#endif
#if NOXTLS_FEATURE_AES_CTR
        case PSA_ALG_CTR:            *mode = NOXTLS_AES_CTR; break;
#endif
#if NOXTLS_FEATURE_AES_CFB
        case PSA_ALG_CFB:            *mode = NOXTLS_AES_CFB; break;
#endif
#if NOXTLS_FEATURE_AES_OFB
        case PSA_ALG_OFB:            *mode = NOXTLS_AES_OFB; break;
#endif
        default:                     supported = 0; break;
    }
    return supported;
}

#if NOXTLS_FEATURE_ARIA || NOXTLS_FEATURE_CAMELLIA
/* Index of @p alg in the ARIA and Camellia mode enumerations; 0 when unsupported.
 * The value is 1 + the index: ECB, CBC, CTR, CFB, OFB. */
static uint32_t psa_i_alt_mode(psa_algorithm_t alg)
{
    uint32_t mode = 0U;

    switch(alg) {
        case PSA_ALG_ECB_NO_PADDING: mode = 1U; break;
        case PSA_ALG_CBC_NO_PADDING:
        case PSA_ALG_CBC_PKCS7:      mode = 2U; break;
        case PSA_ALG_CTR:            mode = 3U; break;
        case PSA_ALG_CFB:            mode = 4U; break;
        case PSA_ALG_OFB:            mode = 5U; break;
        default:                     mode = 0U; break;
    }
    return mode;
}
#endif

/* Non-zero when a block cipher key of @p type can run @p alg. */
static int psa_i_block_cipher(psa_key_type_t type, psa_algorithm_t alg)
{
    int supported = 0;
    noxtls_aes_mode_t mode = NOXTLS_AES_ECB;

    if(type == PSA_KEY_TYPE_AES) {
        supported = psa_i_aes_mode(alg, &mode);
    }
#if NOXTLS_FEATURE_ARIA
    else if(type == PSA_KEY_TYPE_ARIA) {
        supported = (psa_i_alt_mode(alg) != 0U) ? 1 : 0;
    }
#endif
#if NOXTLS_FEATURE_CAMELLIA
    else if(type == PSA_KEY_TYPE_CAMELLIA) {
        supported = (psa_i_alt_mode(alg) != 0U) ? 1 : 0;
    }
#endif
    else {
        supported = 0;
    }
    return supported;
}

#if NOXTLS_FEATURE_ARIA
static psa_status_t psa_i_aria_start(psa_cipher_operation_t *operation, const uint8_t *iv)
{
    static const noxtls_aria_mode_t modes[5] = { NOXTLS_ARIA_ECB, NOXTLS_ARIA_CBC, NOXTLS_ARIA_CTR,
                                                 NOXTLS_ARIA_CFB, NOXTLS_ARIA_OFB };
    const noxtls_aria_type_t type = (operation->key_length == 24U) ? NOXTLS_ARIA_192_BIT :
        ((operation->key_length == 32U) ? NOXTLS_ARIA_256_BIT : NOXTLS_ARIA_128_BIT);

    return psa_i_status(noxtls_aria_init(&operation->ctx.aria, operation->key, iv, type,
                                         modes[psa_i_alt_mode(operation->alg) - 1U],
                                         (operation->encrypt != 0U) ? NOXTLS_ARIA_OP_ENCRYPT
                                                                    : NOXTLS_ARIA_OP_DECRYPT));
}
#endif

#if NOXTLS_FEATURE_CAMELLIA
static psa_status_t psa_i_camellia_start(psa_cipher_operation_t *operation, const uint8_t *iv)
{
    static const noxtls_camellia_mode_t modes[5] = { NOXTLS_CAMELLIA_ECB, NOXTLS_CAMELLIA_CBC,
                                                     NOXTLS_CAMELLIA_CTR, NOXTLS_CAMELLIA_CFB,
                                                     NOXTLS_CAMELLIA_OFB };
    const noxtls_camellia_type_t type = (operation->key_length == 24U) ? NOXTLS_CAMELLIA_192_BIT :
        ((operation->key_length == 32U) ? NOXTLS_CAMELLIA_256_BIT : NOXTLS_CAMELLIA_128_BIT);

    return psa_i_status(noxtls_camellia_init(&operation->ctx.camellia, operation->key, iv, type,
                                             modes[psa_i_alt_mode(operation->alg) - 1U],
                                             (operation->encrypt != 0U) ? NOXTLS_CAMELLIA_OP_ENCRYPT
                                                                        : NOXTLS_CAMELLIA_OP_DECRYPT));
}
#endif

/* Start the underlying context once the IV is known (iv is NULL for ECB). */
static psa_status_t psa_i_cipher_start(psa_cipher_operation_t *operation, const uint8_t *iv)
{
    psa_status_t status = PSA_ERROR_NOT_SUPPORTED;

    if(operation->alg == PSA_ALG_STREAM_CIPHER) {
#if NOXTLS_FEATURE_CHACHA20_POLY1305
        status = psa_i_status(noxtls_chacha20_init(&operation->ctx.chacha, operation->key, iv, 0U));
#else
        (void)iv;
#endif
    }
#if NOXTLS_FEATURE_ARIA
    else if(operation->key_type == PSA_KEY_TYPE_ARIA) {
        status = psa_i_aria_start(operation, iv);
    }
#endif
#if NOXTLS_FEATURE_CAMELLIA
    else if(operation->key_type == PSA_KEY_TYPE_CAMELLIA) {
        status = psa_i_camellia_start(operation, iv);
    }
#endif
    else {
        noxtls_aes_mode_t mode = NOXTLS_AES_ECB;
        noxtls_aes_type_t type = NOXTLS_AES_128_BIT;

        if(operation->key_length == 24U) {
            type = NOXTLS_AES_192_BIT;
        } else if(operation->key_length == 32U) {
            type = NOXTLS_AES_256_BIT;
        } else {
            type = NOXTLS_AES_128_BIT;
        }
        if(psa_i_aes_mode(operation->alg, &mode) != 0) {
            status = psa_i_status(noxtls_aes_init(&operation->ctx.aes, operation->key, iv, type, mode,
                                                  (operation->encrypt != 0U) ? NOXTLS_AES_OP_ENCRYPT
                                                                             : NOXTLS_AES_OP_DECRYPT));
        }
    }
    if(status == PSA_SUCCESS) {
        noxtls_secure_zero(operation->key, sizeof(operation->key));
        operation->iv_set = 1U;
    }
    return status;
}

static psa_status_t psa_i_cipher_setup(psa_cipher_operation_t *operation, psa_key_id_t key,
                                       psa_algorithm_t alg, int encrypt)
{
    const psa_i_slot_t *slot = NULL;
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(operation->alg != PSA_ALG_NONE) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    if(!PSA_ALG_IS_CIPHER(alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    status = psa_i_get_key(key, (encrypt != 0) ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT,
                           alg, &slot);
    if(status != PSA_SUCCESS) {
        return status;
    }
    if(alg == PSA_ALG_STREAM_CIPHER) {
        if(slot->attr.type != PSA_KEY_TYPE_CHACHA20) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
#if !NOXTLS_FEATURE_CHACHA20_POLY1305
        return PSA_ERROR_NOT_SUPPORTED;
#endif
    } else if(psa_i_block_cipher(slot->attr.type, alg) == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    } else {
        /* A supported block cipher and mode. */
    }
    operation->alg = alg;
    operation->key_type = slot->attr.type;
    operation->encrypt = (uint8_t)encrypt;
    operation->iv_required = (alg == PSA_ALG_ECB_NO_PADDING) ? 0U : 1U;
    operation->key_length = (uint8_t)slot->data_length;
    noxtls_copy_u8(operation->key, sizeof(operation->key), slot->data, slot->data_length);
    if(operation->iv_required == 0U) {
        status = psa_i_cipher_start(operation, NULL);
        if(status != PSA_SUCCESS) {
            (void)psa_cipher_abort(operation);
        }
    }
    return status;
}

psa_status_t psa_cipher_encrypt_setup(psa_cipher_operation_t *operation, psa_key_id_t key,
                                      psa_algorithm_t alg)
{
    return psa_i_cipher_setup(operation, key, alg, 1);
}

psa_status_t psa_cipher_decrypt_setup(psa_cipher_operation_t *operation, psa_key_id_t key,
                                      psa_algorithm_t alg)
{
    return psa_i_cipher_setup(operation, key, alg, 0);
}

static size_t psa_i_iv_length(psa_algorithm_t alg)
{
    return (alg == PSA_ALG_STREAM_CIPHER) ? 12U : PSA_I_BLOCK;
}

psa_status_t psa_cipher_set_iv(psa_cipher_operation_t *operation, const uint8_t *iv,
                               size_t iv_length)
{
    psa_status_t status;

    if(operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->iv_required == 0U) || (operation->iv_set != 0U)) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    if((iv == NULL) || (iv_length != psa_i_iv_length(operation->alg))) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else {
        status = psa_i_cipher_start(operation, iv);
    }
    if(status != PSA_SUCCESS) {
        (void)psa_cipher_abort(operation);
    }
    return status;
}

psa_status_t psa_cipher_generate_iv(psa_cipher_operation_t *operation, uint8_t *iv, size_t iv_size,
                                    size_t *iv_length)
{
    size_t length;
    psa_status_t status;

    if((operation == NULL) || (iv_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *iv_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->encrypt == 0U) ||
       (operation->iv_required == 0U) || (operation->iv_set != 0U)) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    length = psa_i_iv_length(operation->alg);
    if((iv == NULL) || (iv_size < length)) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    } else {
        status = psa_i_random(iv, length);
        if(status == PSA_SUCCESS) {
            status = psa_i_cipher_start(operation, iv);
        }
    }
    if(status == PSA_SUCCESS) {
        *iv_length = length;
    } else {
        (void)psa_cipher_abort(operation);
    }
    return status;
}

/* Run whole blocks (or any length in stream modes) through the context. */
static psa_status_t psa_i_cipher_process(psa_cipher_operation_t *operation, const uint8_t *input,
                                         size_t length, uint8_t *output)
{
    size_t offset = 0U;
    psa_status_t status = PSA_SUCCESS;

    while((status == PSA_SUCCESS) && (offset < length)) {
        const size_t left = length - offset;
        const uint32_t n = (left > PSA_I_CHUNK) ? PSA_I_CHUNK : (uint32_t)left;

        if(operation->alg == PSA_ALG_STREAM_CIPHER) {
#if NOXTLS_FEATURE_CHACHA20_POLY1305
            status = psa_i_status(noxtls_chacha20_process(&operation->ctx.chacha, &input[offset],
                                                          &output[offset], n));
#else
            status = PSA_ERROR_NOT_SUPPORTED;
#endif
        } else {
            uint32_t produced = 0U;

#if NOXTLS_FEATURE_ARIA
            if(operation->key_type == PSA_KEY_TYPE_ARIA) {
                status = psa_i_status(noxtls_aria_update(&operation->ctx.aria, &input[offset], n,
                                                         &output[offset], &produced));
            } else
#endif
#if NOXTLS_FEATURE_CAMELLIA
            if(operation->key_type == PSA_KEY_TYPE_CAMELLIA) {
                status = psa_i_status(noxtls_camellia_update(&operation->ctx.camellia, &input[offset],
                                                             n, &output[offset], &produced));
            } else
#endif
            {
                status = psa_i_status(noxtls_aes_update(&operation->ctx.aes, &input[offset], n,
                                                        &output[offset], &produced));
            }
            if((status == PSA_SUCCESS) && (produced != n)) {
                status = PSA_ERROR_GENERIC_ERROR;
            }
        }
        offset += n;
    }
    return status;
}

psa_status_t psa_cipher_update(psa_cipher_operation_t *operation,
                               const uint8_t *input, size_t input_length,
                               uint8_t *output, size_t output_size, size_t *output_length)
{
    size_t total;
    size_t ready;
    size_t consumed = 0U;
    size_t produced = 0U;
    psa_status_t status = PSA_SUCCESS;

    if((operation == NULL) || (output_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *output_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->iv_set == 0U)) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    if(input_length == 0U) {
        return PSA_SUCCESS;
    }
    if((input == NULL) || (input_length > (SIZE_MAX - PSA_I_BLOCK))) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if(psa_i_block_mode(operation->alg) == 0) {
        if((output == NULL) || (output_size < input_length)) {
            status = PSA_ERROR_BUFFER_TOO_SMALL;
        } else {
            status = psa_i_cipher_process(operation, input, input_length, output);
            produced = input_length;
        }
    } else {
        total = (size_t)operation->buffer_length + input_length;
        ready = total - (total % PSA_I_BLOCK);
        /* PKCS#7 decryption keeps the last block: it may carry the padding. */
        if((operation->alg == PSA_ALG_CBC_PKCS7) && (operation->encrypt == 0U) &&
           (ready == total) && (ready != 0U)) {
            ready -= PSA_I_BLOCK;
        }
        if((ready != 0U) && ((output == NULL) || (output_size < ready))) {
            status = PSA_ERROR_BUFFER_TOO_SMALL;
        }
        if((status == PSA_SUCCESS) && (ready != 0U) && (operation->buffer_length != 0U)) {
            /* Complete the buffered block first. */
            consumed = PSA_I_BLOCK - (size_t)operation->buffer_length;
            noxtls_copy_u8(&operation->buffer[operation->buffer_length], consumed, input, consumed);
            status = psa_i_cipher_process(operation, operation->buffer, PSA_I_BLOCK, output);
            produced = PSA_I_BLOCK;
            operation->buffer_length = 0U;
        }
        if((status == PSA_SUCCESS) && (produced < ready)) {
            const size_t bulk = ready - produced;

            status = psa_i_cipher_process(operation, &input[consumed], bulk, &output[produced]);
            consumed += bulk;
            produced += bulk;
        }
        if((status == PSA_SUCCESS) && (consumed < input_length)) {
            const size_t rest = input_length - consumed;

            noxtls_copy_u8(&operation->buffer[operation->buffer_length], rest, &input[consumed], rest);
            operation->buffer_length = (uint8_t)(operation->buffer_length + rest);
        }
    }
    if(status == PSA_SUCCESS) {
        *output_length = produced;
    } else {
        (void)psa_cipher_abort(operation);
    }
    return status;
}

/* Remove PKCS#7 padding; the check does not branch on the padding bytes. */
static uint32_t psa_i_unpad(const uint8_t *block, uint32_t *data_length)
{
    const uint32_t pad = block[PSA_I_BLOCK - 1U];
    uint32_t bad = ((pad - 1U) >> 8) | ((PSA_I_BLOCK - pad) >> 8); /* pad == 0 or > 16 */
    uint32_t i = 0U;

    for(i = 0U; i < PSA_I_BLOCK; i += 1U) {
        /* all ones when byte i belongs to the padding (i >= 16 - pad) */
        const uint32_t in_pad = ~(((i + pad) - PSA_I_BLOCK) >> 8) & 0x00FFFFFFU;

        bad |= (((uint32_t)block[i] ^ pad) & in_pad);
    }
    *data_length = PSA_I_BLOCK - (pad & 0x1FU);
    return bad;
}

psa_status_t psa_cipher_finish(psa_cipher_operation_t *operation, uint8_t *output,
                               size_t output_size, size_t *output_length)
{
    uint8_t block[PSA_I_BLOCK];
    size_t produced = 0U;
    psa_status_t status = PSA_SUCCESS;

    if((operation == NULL) || (output_length == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *output_length = 0U;
    if(psa_i_state() != PSA_SUCCESS) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_SERVICE_FAILURE;
    }
    if((operation->alg == PSA_ALG_NONE) || (operation->iv_set == 0U)) {
        (void)psa_cipher_abort(operation);
        return PSA_ERROR_BAD_STATE;
    }
    noxtls_secure_zero(block, sizeof(block));

    if(operation->alg == PSA_ALG_CBC_PKCS7) {
        if(operation->encrypt != 0U) {
            const uint32_t pad = PSA_I_BLOCK - (uint32_t)operation->buffer_length;
            uint32_t i = 0U;

            for(i = operation->buffer_length; i < PSA_I_BLOCK; i += 1U) {
                operation->buffer[i] = (uint8_t)pad;
            }
            if((output == NULL) || (output_size < PSA_I_BLOCK)) {
                status = PSA_ERROR_BUFFER_TOO_SMALL;
            } else {
                status = psa_i_cipher_process(operation, operation->buffer, PSA_I_BLOCK, output);
                produced = PSA_I_BLOCK;
            }
        } else if(operation->buffer_length != PSA_I_BLOCK) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        } else {
            uint32_t length = 0U;

            status = psa_i_cipher_process(operation, operation->buffer, PSA_I_BLOCK, block);
            if(status == PSA_SUCCESS) {
                const uint32_t bad = psa_i_unpad(block, &length);

                status = (bad == 0U) ? PSA_SUCCESS : PSA_ERROR_INVALID_PADDING;
            }
            if(status == PSA_SUCCESS) {
                if((length != 0U) && ((output == NULL) || (output_size < length))) {
                    status = PSA_ERROR_BUFFER_TOO_SMALL;
                } else if(length != 0U) {
                    noxtls_copy_u8(output, output_size, block, length);
                    produced = length;
                } else {
                    produced = 0U;
                }
            }
        }
    } else if((psa_i_block_mode(operation->alg) != 0) && (operation->buffer_length != 0U)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else {
        /* Nothing is pending in the stream modes. */
    }

    noxtls_secure_zero(block, sizeof(block));
    if(status == PSA_SUCCESS) {
        *output_length = produced;
    }
    (void)psa_cipher_abort(operation);
    return status;
}

psa_status_t psa_cipher_encrypt(psa_key_id_t key, psa_algorithm_t alg,
                                const uint8_t *input, size_t input_length,
                                uint8_t *output, size_t output_size, size_t *output_length)
{
    psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
    size_t iv_length = 0U;
    size_t update_length = 0U;
    size_t finish_length = 0U;
    psa_status_t status;

    if(output_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *output_length = 0U;
    status = psa_cipher_encrypt_setup(&operation, key, alg);
    if((status == PSA_SUCCESS) && (operation.iv_required != 0U)) {
        status = psa_cipher_generate_iv(&operation, output, output_size, &iv_length);
    }
    if(status == PSA_SUCCESS) {
        status = psa_cipher_update(&operation, input, input_length,
                                   (output != NULL) ? &output[iv_length] : NULL,
                                   output_size - iv_length, &update_length);
    }
    if(status == PSA_SUCCESS) {
        const size_t used = iv_length + update_length;

        status = psa_cipher_finish(&operation, (output != NULL) ? &output[used] : NULL,
                                   output_size - used, &finish_length);
    }
    (void)psa_cipher_abort(&operation);
    if(status == PSA_SUCCESS) {
        *output_length = iv_length + update_length + finish_length;
    }
    return status;
}

psa_status_t psa_cipher_decrypt(psa_key_id_t key, psa_algorithm_t alg,
                                const uint8_t *input, size_t input_length,
                                uint8_t *output, size_t output_size, size_t *output_length)
{
    psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
    size_t iv_length = 0U;
    size_t update_length = 0U;
    size_t finish_length = 0U;
    psa_status_t status;

    if(output_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *output_length = 0U;
    status = psa_cipher_decrypt_setup(&operation, key, alg);
    if((status == PSA_SUCCESS) && (operation.iv_required != 0U)) {
        iv_length = psa_i_iv_length(alg);
        if(input_length < iv_length) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        } else {
            status = psa_cipher_set_iv(&operation, input, iv_length);
        }
    }
    if(status == PSA_SUCCESS) {
        status = psa_cipher_update(&operation, (input != NULL) ? &input[iv_length] : NULL,
                                   input_length - iv_length, output, output_size, &update_length);
    }
    if(status == PSA_SUCCESS) {
        status = psa_cipher_finish(&operation, (output != NULL) ? &output[update_length] : NULL,
                                   output_size - update_length, &finish_length);
    }
    (void)psa_cipher_abort(&operation);
    if(status == PSA_SUCCESS) {
        *output_length = update_length + finish_length;
    } else if((output != NULL) && (update_length != 0U)) {
        noxtls_secure_zero(output, update_length);
    } else {
        /* nothing was written */
    }
    return status;
}

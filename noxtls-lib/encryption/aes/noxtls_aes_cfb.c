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
* File:    noxtls_aes_cfb.c
* Summary: AES Cipher Feedback (CFB) Mode Implementation
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stdint.h>
#include <string.h>
#include "noxtls_aes.h"
#include "noxtls_aes_internal.h"
#include "common/noxtls_ct.h"
#include "noxtls_common.h"

#if NOXTLS_FEATURE_AES_CFB

/**
 * @brief AES Encrypt in CFB Mode
 *
 * Cipher Feedback mode: The previous ciphertext block (or IV for first block)
 * is encrypted to produce a keystream, which is XORed with the plaintext.
 * Supports arbitrary-length data.
 *
 * @param key is a pointer to the encryption key
 * @param data is a pointer to the plaintext to be encrypted
 * @param data_len is the length of the plaintext in bytes
 * @param iv is the Initialization Vector (16 bytes). Required.
 * @param output is the output buffer where the encrypted plaintext will be placed
 * @param type is the AES variant, 128, 192, 256
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure
 */
/* Block-indexed CFB walk; extents follow caller data_len / AES block size. */
noxtls_return_t noxtls_aes_encrypt_cfb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type)
{
    if ((key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    uint32_t cur_block = 0U;
    uint8_t keystream[NOXTLS_AES_BLOCK_LENGTH];
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;

    /* CFB Mode requires IV */
    if (iv == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    /* Expand the key once for the whole buffer (wiped on every exit). */
    if (data_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    noxtls_aes_context_t actx;
    {
        noxtls_return_t prep_rc = noxtls_aes_prepare_context(&actx, key, type);
        if (prep_rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(&actx, sizeof(actx));
            noxtls_secure_zero(output, (size_t)data_len);
            return prep_rc;
        }
    }

    for (cur_block = 0U; cur_block < data_len; cur_block += block_sz) {
        uint32_t remain = (uint32_t)(data_len - cur_block);
        uint32_t block_len = (uint32_t)((remain < block_sz) ? remain : block_sz);

        if (cur_block == 0U) {
            /* Encrypt IV for first block */
            NOXTLS_AES_CHECK_CTX(noxtls_aes_encrypt_block_ctx_internal(&actx, iv, keystream), &actx, output, data_len);
        } else {
            /* Encrypt previous ciphertext block */
            NOXTLS_AES_CHECK_CTX(noxtls_aes_encrypt_block_ctx_internal(&actx, &output[cur_block - NOXTLS_AES_BLOCK_LENGTH], keystream), &actx, output, data_len);
        }

        /* XOR keystream with plaintext */
        for (uint32_t byte_index = 0U; byte_index < block_len; byte_index += 1U) {
            output[cur_block + byte_index] = (uint8_t)(data[cur_block + byte_index] ^ keystream[byte_index]);
        }
    }

    noxtls_secure_zero(&actx, sizeof(actx));
    noxtls_secure_zero(keystream, sizeof(keystream));
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_AES_CFB_SEGMENT

/**
 * @brief CFB with 1-bit or 8-bit segments. @p units counts segments.
 */
static noxtls_return_t aes_cfb_segment(const uint8_t *key, const uint8_t *data, uint32_t units,
                                       const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type,
                                       uint32_t seg_bits, uint32_t decrypt)
{
    noxtls_aes_context_t actx;
    uint8_t reg[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t ks[NOXTLS_AES_BLOCK_LENGTH];
    uint32_t bytes;
    uint32_t n;
    uint32_t i;
    noxtls_return_t rc;

    if ((key == NULL) || (iv == NULL) || (((data == NULL) || (output == NULL)) && (units > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    bytes = (seg_bits == 8U) ? units : ((units / 8U) + (((units % 8U) != 0U) ? 1U : 0U));
    rc = noxtls_aes_prepare_context(&actx, key, type);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(&actx, sizeof(actx));
        noxtls_secure_zero(output, (size_t)bytes);
        return rc;
    }
    noxtls_copy_u8(reg, sizeof(reg), iv, sizeof(reg));

    for (n = 0U; (n < units) && (rc == NOXTLS_RETURN_SUCCESS); n += 1U) {
        rc = noxtls_aes_encrypt_block_ctx_internal(&actx, reg, ks);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(output, (size_t)bytes);
        } else if (seg_bits == 8U) {
            const uint8_t in = data[n];
            const uint8_t out = (uint8_t)(in ^ ks[0]);

            output[n] = out;
            for (i = 0U; i < (NOXTLS_AES_BLOCK_LENGTH - 1U); i += 1U) {
                reg[i] = reg[i + 1U];
            }
            reg[NOXTLS_AES_BLOCK_LENGTH - 1U] = (decrypt != 0U) ? in : out;
        } else {
            const uint32_t byte = n / 8U;
            const uint32_t shift = 7U - (n % 8U);
            uint32_t in;
            uint32_t out;
            uint32_t feedback;

            in = ((uint32_t)data[byte] >> shift) & 1U;
            out = in ^ ((uint32_t)ks[0] >> 7U);
            /* Clear this bit and every lower one (not yet produced); when the
             * operation is in place those input bits must survive. */
            output[byte] = (uint8_t)(((uint32_t)output[byte] & ~((uint32_t)1U << shift)) | (out << shift));
            feedback = (decrypt != 0U) ? in : out;
            for (i = 0U; i < (NOXTLS_AES_BLOCK_LENGTH - 1U); i += 1U) {
                reg[i] = (uint8_t)(((uint32_t)reg[i] << 1U) | ((uint32_t)reg[i + 1U] >> 7U));
            }
            reg[NOXTLS_AES_BLOCK_LENGTH - 1U] =
                (uint8_t)(((uint32_t)reg[NOXTLS_AES_BLOCK_LENGTH - 1U] << 1U) | feedback);
        }
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (seg_bits == 1U) && ((units % 8U) != 0U)) {
        output[bytes - 1U] &= (uint8_t)(0xFF00U >> (units % 8U));
    }
    noxtls_secure_zero(&actx, sizeof(actx));
    noxtls_secure_zero(ks, sizeof(ks));
    noxtls_secure_zero(reg, sizeof(reg));
    return rc;
}

noxtls_return_t noxtls_aes_encrypt_cfb8(const uint8_t *key, const uint8_t *data, uint32_t data_len,
                                        const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type)
{
    return aes_cfb_segment(key, data, data_len, iv, output, type, 8U, 0U);
}

noxtls_return_t noxtls_aes_decrypt_cfb8(const uint8_t *key, const uint8_t *data, uint32_t data_len,
                                        const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type)
{
    return aes_cfb_segment(key, data, data_len, iv, output, type, 8U, 1U);
}

noxtls_return_t noxtls_aes_encrypt_cfb1(const uint8_t *key, const uint8_t *data, uint32_t bit_len,
                                        const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type)
{
    return aes_cfb_segment(key, data, bit_len, iv, output, type, 1U, 0U);
}

noxtls_return_t noxtls_aes_decrypt_cfb1(const uint8_t *key, const uint8_t *data, uint32_t bit_len,
                                        const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type)
{
    return aes_cfb_segment(key, data, bit_len, iv, output, type, 1U, 1U);
}

#endif /* NOXTLS_FEATURE_AES_CFB_SEGMENT */

#endif /* NOXTLS_FEATURE_AES_CFB */

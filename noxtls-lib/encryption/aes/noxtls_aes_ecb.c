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
* File:    noxtls_aes_ecb.c
* Summary: AES Electronic Codebook (ECB) Mode Implementation
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stdint.h>
#include <string.h>
#include "noxtls_aes.h"
#include "noxtls_aes_accel.h"
#include "noxtls_aes_internal.h"
#include "noxtls_common.h"
#include "common/noxtls_accel_port.h"

#if NOXTLS_FEATURE_AES_ECB

#if defined(__GNUC__) || defined(__clang__)
#define NOXTLS_AES_ECB_NOINLINE __attribute__((noinline))
#else
#define NOXTLS_AES_ECB_NOINLINE
#endif

static NOXTLS_AES_ECB_NOINLINE noxtls_return_t noxtls_aes_ecb_sw_fallback(const uint8_t *key,
                                                                           const uint8_t *data,
                                                                           uint32_t data_len,
                                                                           uint8_t *output,
                                                                           noxtls_aes_type_t type,
                                                                           uint8_t decrypt)
{
    noxtls_aes_context_t actx;
    {
        noxtls_return_t prep_rc = noxtls_aes_prepare_context(&actx, key, type);
        if (prep_rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(&actx, sizeof(actx));
            noxtls_secure_zero(output, (size_t)data_len);
            return prep_rc;
        }
    }

    {
        uint32_t cur_block = (data_len + ((uint32_t)NOXTLS_AES_BLOCK_LENGTH - 1U)) / (uint32_t)NOXTLS_AES_BLOCK_LENGTH;
        if (decrypt != 0U) {
            NOXTLS_AES_CHECK_CTX(noxtls_aes_decrypt_blocks_ctx_internal(&actx, data, output, cur_block), &actx, output, data_len);
        } else {
            NOXTLS_AES_CHECK_CTX(noxtls_aes_encrypt_blocks_ctx_internal(&actx, data, output, cur_block), &actx, output, data_len);
        }
    }

    noxtls_secure_zero(&actx, sizeof(actx));
    return NOXTLS_RETURN_SUCCESS;
}

static NOXTLS_AES_ECB_NOINLINE noxtls_return_t noxtls_aes_ecb_slow(const uint8_t *key,
                                                                    const uint8_t *data,
                                                                    uint32_t data_len,
                                                                    uint8_t *output,
                                                                    noxtls_aes_type_t type,
                                                                    uint8_t decrypt)
{
    if ((data_len % NOXTLS_AES_BLOCK_LENGTH) != 0U) {
        return NOXTLS_RETURN_INVALID_BLOCK_SIZE;
    }
    if (data_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_PORT_AES_MODE_ACCEL
    {
        noxtls_return_t port_rc = noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_ECB, decrypt, key, type, NULL, data, data_len, output);
        if (port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            if (port_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(output, (size_t)data_len);
            }
            return port_rc;
        }
    }
#endif
    return noxtls_aes_ecb_sw_fallback(key, data, data_len, output, type, decrypt);
}

/**
 * @brief AES Encrypt in ECB Mode
 *
 * Electronic Codebook mode: Each block is encrypted independently.
 * No IV is required or used.
 *
 * @param key is a pointer to the encryption key
 * @param data is a pointer to the plaintext to be encrypted
 * @param data_len is the length of the plaintext in bytes
 * @param iv is not used (can be NULL)
 * @param output is the output buffer where the encrypted plaintext will be placed
 * @param type is the AES variant, 128, 192, 256
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure
 */
/* Block-indexed ECB walk; extents follow caller data_len / AES block size. */
noxtls_return_t noxtls_aes_encrypt_ecb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type)
{
    if ((key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    (void)iv; /* IV not used in ECB mode */
    if (data_len == NOXTLS_AES_BLOCK_LENGTH) {
#if NOXTLS_PORT_AES_MODE_ACCEL
        noxtls_return_t port_rc = noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_ECB, 0U, key, type, NULL, data, data_len, output);
        if (port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            if (port_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(output, NOXTLS_AES_BLOCK_LENGTH);
            }
            return port_rc;
        }
#endif
        {
            noxtls_return_t blk_rc = noxtls_aes_encrypt_block_internal(key, data, output, type);
            if (blk_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(output, NOXTLS_AES_BLOCK_LENGTH);
            }
            return blk_rc;
        }
    }

    return noxtls_aes_ecb_slow(key, data, data_len, output, type, 0U);
}

/**
 * @brief AES Decrypt in ECB Mode
 *
 * Electronic Codebook mode: Each block is decrypted independently.
 * No IV is required or used.
 *
 * @param key is a pointer to the decryption key
 * @param data is a pointer to the ciphertext to be decrypted
 * @param data_len is the length of the ciphertext in bytes (must be multiple of 16)
 * @param iv is not used (can be NULL)
 * @param output is the output buffer where the decrypted plaintext will be placed
 * @param type is the AES variant, 128, 192, 256
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure
 */
noxtls_return_t noxtls_aes_decrypt_ecb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type)
{
    if ((key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    (void)iv; /* IV not used in ECB mode */
    if (data_len == NOXTLS_AES_BLOCK_LENGTH) {
#if NOXTLS_PORT_AES_MODE_ACCEL
        noxtls_return_t port_rc = noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_ECB, 1U, key, type, NULL, data, data_len, output);
        if (port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            if (port_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(output, NOXTLS_AES_BLOCK_LENGTH);
            }
            return port_rc;
        }
#endif
        {
            noxtls_return_t blk_rc = noxtls_aes_decrypt_block_internal(key, data, output, type);
            if (blk_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(output, NOXTLS_AES_BLOCK_LENGTH);
            }
            return blk_rc;
        }
    }

    return noxtls_aes_ecb_slow(key, data, data_len, output, type, 1U);
}

#endif /* NOXTLS_FEATURE_AES_ECB */

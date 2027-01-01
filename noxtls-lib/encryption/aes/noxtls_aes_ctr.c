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
* File:    noxtls_aes_ctr.c
* Summary: AES Counter (CTR) Mode Implementation
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stdint.h>
#include "common/noxtls_ct.h"
#include <string.h>
#include "noxtls_aes.h"
#include "noxtls_aes_accel.h"
#include "noxtls_aes_internal.h"
#include "noxtls_common.h"
#include "common/noxtls_accel_port.h"

#if NOXTLS_FEATURE_AES_CTR

#if defined(__GNUC__) || defined(__clang__)
#define NOXTLS_AES_CTR_NOINLINE __attribute__((noinline))
#else
#define NOXTLS_AES_CTR_NOINLINE
#endif

static NOXTLS_AES_CTR_NOINLINE noxtls_return_t noxtls_aes_ctr_sw_fallback(const uint8_t *key,
                                                                           const uint8_t *data,
                                                                           uint32_t data_len,
                                                                           const uint8_t *iv,
                                                                           uint8_t *output,
                                                                           noxtls_aes_type_t type)
{
#if (NOXTLS_FEATURE_AES_ACCEL_NI || NOXTLS_FEATURE_AES_ACCEL_APPLE)
#define AES_CTR_BATCH_BLOCKS 8U
#else
#define AES_CTR_BATCH_BLOCKS 4U
#endif

    int32_t i;
    uint32_t cur_block = 0U;
    uint32_t group_len = 0U;
    uint8_t counter_block[NOXTLS_AES_BLOCK_LENGTH];
    /* Counter blocks of one group, encrypted in place into its keystream. */
    uint8_t keystream[AES_CTR_BATCH_BLOCKS * NOXTLS_AES_BLOCK_LENGTH];
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;
    noxtls_aes_context_t actx;

    /* Initialize counter from IV */
    noxtls_copy_u8(counter_block, sizeof(counter_block), iv, (size_t)block_sz);

    {
        noxtls_return_t prep_rc = noxtls_aes_prepare_context(&actx, key, type);
        if (prep_rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(&actx, sizeof(actx));
            noxtls_secure_zero(output, (size_t)data_len);
            return prep_rc;
        }
    }

    /* Up to AES_CTR_BATCH_BLOCKS counter blocks per core call. */
    for (cur_block = 0U; cur_block < data_len; cur_block += group_len) {
        uint32_t remain = (uint32_t)(data_len - cur_block);
        uint32_t group_blocks = (remain + (block_sz - 1U)) / block_sz;
        uint32_t b = 0U;
        uint32_t done = 0U;

        if (group_blocks > AES_CTR_BATCH_BLOCKS) {
            group_blocks = AES_CTR_BATCH_BLOCKS;
        }
        group_len = group_blocks * block_sz;
        if (group_len > remain) {
            group_len = remain;
        }
        for (b = 0U; b < group_blocks; b += 1U) {
            (void)memcpy(&keystream[(size_t)b * block_sz], counter_block, (size_t)block_sz);
            /* Increment counter (big-endian) */
            for (i = (int32_t)block_sz - 1; i >= 0; i -= 1) {
                counter_block[i] = (uint8_t)(counter_block[i] + 1U);
                if (counter_block[i] != 0U) {
                    break;
                }
            }
        }

        /* Encrypt the counters to produce keystream */
        {
            const noxtls_return_t block_rc = noxtls_aes_encrypt_blocks_ctx_nowipe_internal(&actx, keystream, keystream, group_blocks);
            if (block_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_aes_wipe_stack_internal();
                noxtls_secure_zero(&actx, sizeof(actx));
                noxtls_secure_zero(keystream, sizeof(keystream));
                noxtls_secure_zero(output, (size_t)data_len);
                return block_rc;
            }
        }

        /* XOR keystream with plaintext: whole blocks word-wise, then the tail. */
        for (done = 0U; (done + block_sz) <= group_len; done += block_sz) {
            noxtls_aes_xor_block(&output[cur_block + done], &data[cur_block + done], &keystream[done]);
        }
        for (; done < group_len; done += 1U) {
            output[cur_block + done] = (uint8_t)(data[cur_block + done] ^ keystream[done]);
        }
    }

    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(&actx, sizeof(actx));
    noxtls_secure_zero(keystream, sizeof(keystream));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief AES Encrypt in CTR Mode
 *
 * Counter Mode: A counter is encrypted to produce a keystream,
 * which is XORed with the plaintext. Supports arbitrary-length data.
 *
 * @param key is a pointer to the encryption key
 * @param data is a pointer to the plaintext to be encrypted
 * @param data_len is the length of the plaintext in bytes
 * @param iv is the Initialization Vector (16 bytes) used as the initial counter. Required.
 * @param output is the output buffer where the encrypted plaintext will be placed
 * @param type is the AES variant, 128, 192, 256
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure
 */
/* Block-indexed CTR walk; extents follow caller data_len / AES block size. */
noxtls_return_t noxtls_aes_encrypt_ctr(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aes_type_t type)
{
    /* Counter Mode requires IV */
    if ((iv == NULL) || (data == NULL) || (output == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if (data_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

#if NOXTLS_PORT_AES_MODE_ACCEL
    {
        noxtls_return_t port_rc = noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CTR, 0U, key, type, iv, data, data_len, output);
        if (port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            return port_rc;
        }
    }
#endif

    return noxtls_aes_ctr_sw_fallback(key, data, data_len, iv, output, type);
}

#endif /* NOXTLS_FEATURE_AES_CTR */

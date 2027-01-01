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
* File:    noxtls_aes_cbc.c
* Summary: AES Cipher Block Chaining (CBC) Mode Implementation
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
#include "noxtls_ct.h"

#if NOXTLS_FEATURE_AES_CBC

#if defined(__GNUC__) || defined(__clang__)
typedef uint32_t __attribute__((may_alias)) cbc_u32_alias_t;
#endif

/**
 * @brief XOR two 16-byte blocks without calling libc memcpy on strict-align targets.
 */
static inline void cbc_xor_block_fast(uint8_t *dst, const uint8_t *a, const uint8_t *b)
{
#if defined(__GNUC__) || defined(__clang__)
    if (((((uintptr_t)dst) | ((uintptr_t)a) | ((uintptr_t)b)) & 3U) == 0U) {
        cbc_u32_alias_t *dw = (cbc_u32_alias_t *)(void *)dst;
        const cbc_u32_alias_t *aw = (const cbc_u32_alias_t *)(const void *)a;
        const cbc_u32_alias_t *bw = (const cbc_u32_alias_t *)(const void *)b;
        dw[0] = aw[0] ^ bw[0];
        dw[1] = aw[1] ^ bw[1];
        dw[2] = aw[2] ^ bw[2];
        dw[3] = aw[3] ^ bw[3];
        return;
    }
#endif
    {
        uint32_t k = 0U;
        for (k = 0U; k < NOXTLS_AES_BLOCK_LENGTH; k += 1U) {
            dst[k] = (uint8_t)(a[k] ^ b[k]);
        }
    }
}

/**
 * @brief Copy a 16-byte block via 4 word transfers when aligned, else byte-wise.
 */
static inline void cbc_copy_block_fast(uint8_t *dst, const uint8_t *src)
{
#if defined(__GNUC__) || defined(__clang__)
    if (((((uintptr_t)dst) | ((uintptr_t)src)) & 3U) == 0U) {
        cbc_u32_alias_t *dw = (cbc_u32_alias_t *)(void *)dst;
        const cbc_u32_alias_t *sw = (const cbc_u32_alias_t *)(const void *)src;
        dw[0] = sw[0];
        dw[1] = sw[1];
        dw[2] = sw[2];
        dw[3] = sw[3];
        return;
    }
#endif
    {
        uint32_t k = 0U;
        for (k = 0U; k < NOXTLS_AES_BLOCK_LENGTH; k += 1U) {
            dst[k] = src[k];
        }
    }
}

/**
 * @brief AES Encrypt in CBC Mode
 *
 * Cipher Block Chaining mode: Each block is XORed with the previous
 * ciphertext (or IV for the first block) before encryption.
 *
 * @param key is a pointer to the encryption key
 * @param data is a pointer to the plaintext to be encrypted
 * @param data_len is the length of the plaintext in bytes
 * @param iv is the Initialization Vector (16 bytes). NULL is rejected with NOXTLS_RETURN_NULL (earlier releases used a zero IV).
 * @param output is the output buffer where the encrypted plaintext will be placed
 * @param type is the AES variant, 128, 192, 256
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure
 */
/* Block-indexed CBC encrypt; extents follow caller data_len / AES block size. */
noxtls_return_t noxtls_aes_encrypt_cbc(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type)
{
    if ((key == NULL) || (data == NULL) || (iv == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if (data_len > UINT32_MAX - (NOXTLS_AES_BLOCK_LENGTH - 1U)) {
        return NOXTLS_RETURN_INVALID_BLOCK_SIZE;
    }

    /* Preserve the existing zero-padding contract for CBC encryption. */
    const uint32_t output_span = ((data_len + NOXTLS_AES_BLOCK_LENGTH - 1U) /
        NOXTLS_AES_BLOCK_LENGTH) * NOXTLS_AES_BLOCK_LENGTH;

    uint32_t i;
    uint32_t cur_block = 0U;
    const uint8_t * iv_src = iv;
    uint32_t temp_words[NOXTLS_AES_BLOCK_LENGTH / 4U] = {0U};
    uint8_t * const temp_block = (uint8_t *)(void *)temp_words;
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;
    const uint32_t full_end = data_len - (data_len % block_sz);

#if NOXTLS_PORT_AES_MODE_ACCEL
    {
        noxtls_return_t port_rc = noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 0U, key, type, iv, data, data_len, output);
        if(port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            return port_rc;
        }
    }
#endif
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

    /* Fast loop over complete 16-byte blocks: word-wise XOR when aligned, no per-block memcpy. */
    for (cur_block = 0U; cur_block < full_end; cur_block += block_sz) {
        cbc_xor_block_fast(temp_block, &data[cur_block], iv_src);
        {
            const noxtls_return_t block_rc = noxtls_aes_encrypt_block_ctx_nowipe_internal(&actx, temp_block, &output[cur_block]);
            if (block_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_aes_wipe_stack_internal();
                noxtls_secure_zero(&actx, sizeof(actx));
                noxtls_secure_zero(temp_words, sizeof(temp_words));
                noxtls_secure_zero(output, (size_t)output_span);
                return block_rc;
            }
        }
        iv_src = &output[cur_block];
    }

    /* Optional partial final block (zero-padded to 16 bytes). */
    if (cur_block < data_len) {
        uint32_t block_len = data_len - cur_block;
        noxtls_copy_u8(temp_block, NOXTLS_AES_BLOCK_LENGTH, &data[cur_block], (size_t)block_len);
        noxtls_secure_zero(&temp_block[block_len], (size_t)(block_sz - block_len));
        for (i = 0U; i < block_sz; i += 1U) {
            temp_block[i] = (uint8_t)(temp_block[i] ^ iv_src[i]);
        }
        {
            const noxtls_return_t block_rc = noxtls_aes_encrypt_block_ctx_nowipe_internal(&actx, temp_block, &output[cur_block]);
            if (block_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_aes_wipe_stack_internal();
                noxtls_secure_zero(&actx, sizeof(actx));
                noxtls_secure_zero(temp_words, sizeof(temp_words));
                noxtls_secure_zero(output, (size_t)output_span);
                return block_rc;
            }
        }
    }

    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(&actx, sizeof(actx));
    noxtls_secure_zero(temp_words, sizeof(temp_words));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief AES Decrypt in CBC Mode
 *
 * Cipher Block Chaining mode: Each ciphertext block is decrypted, then XORed
 * with the previous ciphertext block (or IV for the first block).
 *
 * @param key is a pointer to the decryption key
 * @param data is a pointer to the ciphertext to be decrypted
 * @param data_len is the length of the ciphertext in bytes (must be multiple of 16)
 * @param iv is the Initialization Vector (16 bytes). NULL is rejected with NOXTLS_RETURN_NULL (earlier releases used a zero IV).
 * @param output is the output buffer where the decrypted plaintext will be placed
 * @param type is the AES variant, 128, 192, 256
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_* on failure
 */
/* Block-indexed CBC decrypt; extents follow caller data_len / AES block size. */
noxtls_return_t noxtls_aes_decrypt_cbc(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t* iv,
                    uint8_t* output,
                    noxtls_aes_type_t type)
{
    if ((key == NULL) || (data == NULL) || (iv == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if ((data_len % NOXTLS_AES_BLOCK_LENGTH) != 0U) {
        return NOXTLS_RETURN_INVALID_BLOCK_SIZE;
    }

#if (NOXTLS_FEATURE_AES_ACCEL_NI || NOXTLS_FEATURE_AES_ACCEL_APPLE)
#define AES_CBC_DEC_BATCH_BLOCKS 8U
#else
#define AES_CBC_DEC_BATCH_BLOCKS 4U
#endif
    uint32_t cur_block = 0U;
    uint32_t group_len = 0U;
    uint32_t blk = 0U;
    uint32_t dec_schedule[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS];
    uint32_t temp_words[AES_CBC_DEC_BATCH_BLOCKS * (NOXTLS_AES_BLOCK_LENGTH / 4U)] = {0U};
    uint8_t * const temp_blocks = (uint8_t *)(void *)temp_words;
    uint32_t chain_words[NOXTLS_AES_BLOCK_LENGTH / 4U] = {0U};
    uint8_t * const chain = (uint8_t *)(void *)chain_words;
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;

#if NOXTLS_PORT_AES_MODE_ACCEL
    {
        noxtls_return_t port_rc = noxtls_aes_mode_accel_port(NOXTLS_AES_ACCEL_MODE_CBC, 1U, key, type, iv, data, data_len, output);
        if(port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            return port_rc;
        }
    }
#endif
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

    /* Decrypt up to AES_CBC_DEC_BATCH_BLOCKS ciphertext blocks per core call into temp_blocks, then
     * XOR each with the previous ciphertext block. chain holds that block (the IV
     * for the first one). Each ciphertext block is saved before the output block at
     * the same position is written, so exact in-place use (output == data) is safe. */
    cbc_copy_block_fast(chain, iv);
    {
        const noxtls_return_t sched_rc = noxtls_aes_decrypt_schedule_internal(&actx, dec_schedule);
        if (sched_rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(&actx, sizeof(actx));
            noxtls_secure_zero(dec_schedule, sizeof(dec_schedule));
            noxtls_secure_zero(output, (size_t)data_len);
            return sched_rc;
        }
    }
    for (cur_block = 0U; cur_block < data_len; cur_block += group_len) {
        uint32_t remain = (uint32_t)(data_len - cur_block);
        uint32_t group_blocks = remain / block_sz;

        if (group_blocks > AES_CBC_DEC_BATCH_BLOCKS) {
            group_blocks = AES_CBC_DEC_BATCH_BLOCKS;
        }
        group_len = group_blocks * block_sz;
        {
            const noxtls_return_t block_rc = noxtls_aes_decrypt_blocks_sched_nowipe_internal(&actx, dec_schedule, &data[cur_block], temp_blocks, group_blocks);
            if (block_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_aes_wipe_stack_internal();
                noxtls_secure_zero(dec_schedule, sizeof(dec_schedule));
                noxtls_secure_zero(&actx, sizeof(actx));
                noxtls_secure_zero(temp_words, sizeof(temp_words));
                noxtls_secure_zero(output, (size_t)data_len);
                return block_rc;
            }
        }
        for (blk = 0U; blk < group_len; blk += block_sz) {
            uint32_t next_chain_w[NOXTLS_AES_BLOCK_LENGTH / 4U] = {0U};
            uint8_t * const next_chain = (uint8_t *)(void *)next_chain_w;

            cbc_copy_block_fast(next_chain, &data[cur_block + blk]);
            cbc_xor_block_fast(&output[cur_block + blk], &temp_blocks[blk], chain);
            chain_words[0] = next_chain_w[0];
            chain_words[1] = next_chain_w[1];
            chain_words[2] = next_chain_w[2];
            chain_words[3] = next_chain_w[3];
        }
    }

    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(dec_schedule, sizeof(dec_schedule));
    noxtls_secure_zero(temp_words, sizeof(temp_words));
    noxtls_secure_zero(&actx, sizeof(actx));
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_AES_CBC_PKCS7

noxtls_return_t noxtls_aes_encrypt_cbc_pkcs7(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *iv,
                                             const uint8_t *data, uint32_t data_len,
                                             uint8_t *output, uint32_t output_cap, uint32_t *output_len)
{
    uint8_t last[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t chain[NOXTLS_AES_BLOCK_LENGTH];
    uint32_t full;
    uint32_t tail;
    uint32_t i;
    noxtls_return_t rc;

    if ((key == NULL) || (iv == NULL) || (output == NULL) || (output_len == NULL) ||
        ((data == NULL) && (data_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    *output_len = 0U;
    if (data_len > (UINT32_MAX - NOXTLS_AES_BLOCK_LENGTH)) {
        return NOXTLS_RETURN_INVALID_BLOCK_SIZE;
    }
    tail = data_len % NOXTLS_AES_BLOCK_LENGTH;
    full = data_len - tail;
    if (output_cap < (full + NOXTLS_AES_BLOCK_LENGTH)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    for (i = 0U; i < NOXTLS_AES_BLOCK_LENGTH; i += 1U) {
        last[i] = (i < tail) ? data[full + i] : (uint8_t)(NOXTLS_AES_BLOCK_LENGTH - tail);
    }

    rc = (full > 0U) ? noxtls_aes_encrypt_cbc(key, data, full, iv, output, type) : NOXTLS_RETURN_SUCCESS;
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(chain, sizeof(chain), (full > 0U) ? &output[full - NOXTLS_AES_BLOCK_LENGTH] : iv,
                       sizeof(chain));
        rc = noxtls_aes_encrypt_cbc(key, last, NOXTLS_AES_BLOCK_LENGTH, chain, &output[full], type);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        *output_len = full + NOXTLS_AES_BLOCK_LENGTH;
    } else {
        noxtls_secure_zero(output, (size_t)(full + NOXTLS_AES_BLOCK_LENGTH));
    }
    noxtls_secure_zero(last, sizeof(last));
    return rc;
}

noxtls_return_t noxtls_aes_decrypt_cbc_pkcs7(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *iv,
                                             const uint8_t *data, uint32_t data_len,
                                             uint8_t *output, uint32_t output_cap, uint32_t *output_len)
{
    uint32_t pad;
    uint32_t bad;
    uint32_t i;
    noxtls_return_t rc;

    if ((key == NULL) || (iv == NULL) || (data == NULL) || (output == NULL) || (output_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *output_len = 0U;
    if ((data_len == 0U) || ((data_len % NOXTLS_AES_BLOCK_LENGTH) != 0U)) {
        return NOXTLS_RETURN_INVALID_BLOCK_SIZE;
    }
    if (output_cap < data_len) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    rc = noxtls_aes_decrypt_cbc(key, data, data_len, iv, output, type);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(output, (size_t)data_len);
        return rc;
    }

    /* Constant time: the whole last block is read, no secret-dependent branch. */
    pad = (uint32_t)output[data_len - 1U];
    bad = ((pad - 1U) >> 31U) | ((NOXTLS_AES_BLOCK_LENGTH - pad) >> 31U); /* pad == 0 or > 16 */
    for (i = 0U; i < NOXTLS_AES_BLOCK_LENGTH; i += 1U) {
        const uint32_t in_pad = (i - pad) >> 31U; /* 1 when i < pad */
        const uint32_t diff = (uint32_t)output[data_len - 1U - i] ^ pad;

        bad |= (0U - in_pad) & diff;
    }
    bad = (bad | (0U - bad)) >> 31U; /* 0 or 1 */

    if (bad != 0U) {
        noxtls_secure_zero(output, (size_t)data_len);
        return NOXTLS_RETURN_BAD_DATA;
    }
    *output_len = data_len - pad;
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_AES_CBC_PKCS7 */

#endif /* NOXTLS_FEATURE_AES_CBC */

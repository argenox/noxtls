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
* File:    noxtls_aes_xts.c
* Summary: AES XEX-based Tweaked CodeBook mode with ciphertext Stealing (XTS)
*          as specified by IEEE Std 1619-2007 / NIST SP 800-38E.
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stdint.h>
#include "common/noxtls_ct.h"
#include <string.h>
#include "noxtls_aes.h"
#include "noxtls_aes_internal.h"
#include "noxtls_common.h"

#if NOXTLS_FEATURE_AES_XTS

/** Direction selector for the shared XTS walk. */
#define AES_XTS_DIR_ENCRYPT (0U)
#define AES_XTS_DIR_DECRYPT (1U)

#if (NOXTLS_FEATURE_AES_ACCEL_NI || NOXTLS_FEATURE_AES_ACCEL_APPLE)
#define AES_XTS_BATCH_BLOCKS 8U
#else
#define AES_XTS_BATCH_BLOCKS 4U
#endif

#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define AES_XTS_LE_NATIVE 1
#else
#define AES_XTS_LE_NATIVE 0
#endif

#if defined(UINTPTR_MAX) && (UINTPTR_MAX > 0xFFFFFFFFU)
static inline uint64_t xts_load_le64(const uint8_t *p)
{
#if AES_XTS_LE_NATIVE
    uint64_t v = 0U;
    (void)memcpy((uint8_t *)&v, p, sizeof(v));
    return v;
#else
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8U) | ((uint64_t)p[2] << 16U) | ((uint64_t)p[3] << 24U) |
           ((uint64_t)p[4] << 32U) | ((uint64_t)p[5] << 40U) | ((uint64_t)p[6] << 48U) | ((uint64_t)p[7] << 56U);
#endif
}

static inline void xts_store_le64(uint8_t *p, uint64_t v)
{
#if AES_XTS_LE_NATIVE
    (void)memcpy(p, (const uint8_t *)&v, sizeof(v));
#else
    p[0] = (uint8_t)v;        p[1] = (uint8_t)(v >> 8U);  p[2] = (uint8_t)(v >> 16U); p[3] = (uint8_t)(v >> 24U);
    p[4] = (uint8_t)(v >> 32U); p[5] = (uint8_t)(v >> 40U); p[6] = (uint8_t)(v >> 48U); p[7] = (uint8_t)(v >> 56U);
#endif
}
#else
static inline uint32_t xts_load_le32(const uint8_t *p)
{
#if AES_XTS_LE_NATIVE
    uint32_t v = 0U;
    (void)memcpy((uint8_t *)&v, p, sizeof(v));
    return v;
#else
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8U) | ((uint32_t)p[2] << 16U) | ((uint32_t)p[3] << 24U);
#endif
}

static inline void xts_store_le32(uint8_t *p, uint32_t v)
{
#if AES_XTS_LE_NATIVE
    (void)memcpy(p, (const uint8_t *)&v, sizeof(v));
#else
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8U); p[2] = (uint8_t)(v >> 16U); p[3] = (uint8_t)(v >> 24U);
#endif
}
#endif

/**
 * @brief Multiply an XTS tweak by alpha (x) in GF(2^128), IEEE 1619-2007 5.2.
 *
 * Word-wise branch-free shift and masked reduction (0x87 into byte 0 when x^127 was set).
 *
 * @param block Tweak to update in place.
 */
static void gf128_multiply_alpha(uint8_t block[NOXTLS_AES_BLOCK_LENGTH])
{
#if defined(UINTPTR_MAX) && (UINTPTR_MAX > 0xFFFFFFFFU)
    uint64_t lo = xts_load_le64(&block[0]);
    uint64_t hi = xts_load_le64(&block[8]);
    uint64_t carry = hi >> 63U;

    hi = (hi << 1U) | (lo >> 63U);
    lo = (lo << 1U) ^ ((0ULL - carry) & 0x87ULL);
    xts_store_le64(&block[0], lo);
    xts_store_le64(&block[8], hi);
#else
    uint32_t w0 = xts_load_le32(&block[0]);
    uint32_t w1 = xts_load_le32(&block[4]);
    uint32_t w2 = xts_load_le32(&block[8]);
    uint32_t w3 = xts_load_le32(&block[12]);
    uint32_t carry = w3 >> 31U;

    w3 = (w3 << 1U) | (w2 >> 31U);
    w2 = (w2 << 1U) | (w1 >> 31U);
    w1 = (w1 << 1U) | (w0 >> 31U);
    w0 = (w0 << 1U) ^ ((0U - carry) & 0x87U);
    xts_store_le32(&block[0], w0);
    xts_store_le32(&block[4], w1);
    xts_store_le32(&block[8], w2);
    xts_store_le32(&block[12], w3);
#endif
}

/**
 * @brief Validate the AES key size selector for XTS.
 *
 * Key1 and Key2 are each one AES key of the selected size.
 *
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED for a disabled
 *         key size or NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown selector.
 */
static noxtls_return_t aes_xts_check_type(noxtls_aes_type_t type)
{
    switch (type) {
        case NOXTLS_AES_128_BIT:
#if NOXTLS_FEATURE_AES_128
            return NOXTLS_RETURN_SUCCESS;
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        case NOXTLS_AES_192_BIT:
#if NOXTLS_FEATURE_AES_192
            return NOXTLS_RETURN_SUCCESS;
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        case NOXTLS_AES_256_BIT:
#if NOXTLS_FEATURE_AES_256
            return NOXTLS_RETURN_SUCCESS;
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        default:
            return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }
}

/**
 * @brief Process one XTS block (for ciphertext stealing tail): out = E/D_K1(in ^ T) ^ T.
 */
static noxtls_return_t aes_xts_block(const noxtls_aes_context_t *actx,
                                     const uint32_t *dec_sched,
                                     const uint8_t tweak[NOXTLS_AES_BLOCK_LENGTH],
                                     const uint8_t *in,
                                     uint8_t *out,
                                     uint32_t dir)
{
    noxtls_return_t rc;
    uint8_t x[NOXTLS_AES_BLOCK_LENGTH];

    noxtls_aes_xor_block(x, in, tweak);
    if (dir == AES_XTS_DIR_DECRYPT) {
        rc = noxtls_aes_decrypt_blocks_sched_nowipe_internal(actx, dec_sched, x, x, 1U);
    } else {
        rc = noxtls_aes_encrypt_block_ctx_nowipe_internal(actx, x, x);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_aes_xor_block(out, x, tweak);
    }
    noxtls_secure_zero(x, sizeof(x));
    return rc;
}

/**
 * @brief Shared IEEE 1619 XTS-AES walk (encrypt or decrypt).
 */
static noxtls_return_t aes_xts_crypt(const uint8_t *data_key,
                                     const uint8_t *tweak_key,
                                     const uint8_t *data,
                                     uint32_t data_len,
                                     const uint8_t *iv,
                                     uint8_t *output,
                                     noxtls_aes_type_t type,
                                     uint32_t dir)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    noxtls_aes_context_t actx;
    uint32_t dec_sched[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS];
    uint8_t tweak[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t prev_tweak[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t steal[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t last[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t tweaks[AES_XTS_BATCH_BLOCKS * NOXTLS_AES_BLOCK_LENGTH];
    uint8_t xbuf[AES_XTS_BATCH_BLOCKS * NOXTLS_AES_BLOCK_LENGTH];
    uint32_t num_blocks = 0U;
    uint32_t full_blocks = 0U;
    uint32_t tail_len = 0U;
    uint32_t cur_block = 0U;
    uint32_t i = 0U;
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;

    if ((data_key == NULL) || (tweak_key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = aes_xts_check_type(type);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* XTS requires the 128-bit tweak (data unit sequence number). */
    if (iv == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    /* IEEE 1619: a data unit is at least one full block (128 bits). */
    if (data_len < block_sz) {
        return NOXTLS_RETURN_INVALID_BLOCK_SIZE;
    }

    num_blocks = data_len / block_sz;
    tail_len = data_len % block_sz;
    full_blocks = (tail_len == 0U) ? num_blocks : (num_blocks - 1U);

    /* T_0 = E_K2(i); then re-key the same context with Key1 for the data. */
    rc = noxtls_aes_prepare_context(&actx, tweak_key, type);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_encrypt_block_ctx_nowipe_internal(&actx, iv, tweak);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_prepare_context(&actx, data_key, type);
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (dir == AES_XTS_DIR_DECRYPT)) {
        rc = noxtls_aes_decrypt_schedule_internal(&actx, dec_sched);
    }

    while ((rc == NOXTLS_RETURN_SUCCESS) && (cur_block < full_blocks)) {
        uint32_t batch = full_blocks - cur_block;
        uint32_t b = 0U;

        if (batch > AES_XTS_BATCH_BLOCKS) {
            batch = AES_XTS_BATCH_BLOCKS;
        }
        for (b = 0U; b < batch; b += 1U) {
            uint32_t base = (cur_block + b) * block_sz;
            uint32_t boff = b * block_sz;
            (void)memcpy(&tweaks[boff], tweak, (size_t)block_sz);
            noxtls_aes_xor_block(&xbuf[boff], &data[base], &tweaks[boff]);
            gf128_multiply_alpha(tweak);
        }
        if (dir == AES_XTS_DIR_DECRYPT) {
            rc = noxtls_aes_decrypt_blocks_sched_nowipe_internal(&actx, dec_sched, xbuf, xbuf, batch);
        } else {
            rc = noxtls_aes_encrypt_blocks_ctx_nowipe_internal(&actx, xbuf, xbuf, batch);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            for (b = 0U; b < batch; b += 1U) {
                uint32_t base = (cur_block + b) * block_sz;
                uint32_t boff = b * block_sz;
                noxtls_aes_xor_block(&output[base], &xbuf[boff], &tweaks[boff]);
            }
            cur_block += batch;
        }
    }

    if ((rc == NOXTLS_RETURN_SUCCESS) && (tail_len != 0U)) {
        /* Here tweak == T_{m-1} (index of the last full block, num_blocks - 1). */
        uint32_t prev_base = (num_blocks - 1U) * block_sz;
        uint32_t tail_base = num_blocks * block_sz;

        noxtls_copy_u8(prev_tweak, sizeof(prev_tweak), tweak, (size_t)block_sz);
        gf128_multiply_alpha(tweak); /* tweak == T_m */

        if (dir == AES_XTS_DIR_DECRYPT) {
            /* PP = XTS^-1(K1, C_{m-1}, T_m) */
            rc = aes_xts_block(&actx, dec_sched, tweak, &data[prev_base], steal, dir);
        } else {
            /* CC = XTS(K1, P_{m-1}, T_{m-1}) */
            rc = aes_xts_block(&actx, dec_sched, prev_tweak, &data[prev_base], steal, dir);
        }

        if (rc == NOXTLS_RETURN_SUCCESS) {
            /* Read the short input block before the output (it may alias) is written. */
            for (i = 0U; i < tail_len; i += 1U) {
                last[i] = data[tail_base + i];
            }
            for (i = tail_len; i < block_sz; i += 1U) {
                last[i] = steal[i];
            }
            /* Short output block = first tail_len bytes of the stolen block. */
            for (i = 0U; i < tail_len; i += 1U) {
                output[tail_base + i] = steal[i];
            }
            if (dir == AES_XTS_DIR_DECRYPT) {
                /* P_{m-1} = XTS^-1(K1, C_m || PP[b..16), T_{m-1}) */
                rc = aes_xts_block(&actx, dec_sched, prev_tweak, last, &output[prev_base], dir);
            } else {
                /* C_{m-1} = XTS(K1, P_m || CC[b..16), T_m) */
                rc = aes_xts_block(&actx, dec_sched, tweak, last, &output[prev_base], dir);
            }
        }
    }

    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(output, (size_t)data_len);
    }
    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(dec_sched, sizeof(dec_sched));
    noxtls_secure_zero(&actx, sizeof(actx));
    noxtls_secure_zero(tweaks, sizeof(tweaks));
    noxtls_secure_zero(xbuf, sizeof(xbuf));
    noxtls_secure_zero(tweak, sizeof(tweak));
    noxtls_secure_zero(prev_tweak, sizeof(prev_tweak));
    noxtls_secure_zero(steal, sizeof(steal));
    noxtls_secure_zero(last, sizeof(last));
    return rc;
}

static uint32_t aes_xts_key_len(noxtls_aes_type_t type)
{
    switch (type) {
        case NOXTLS_AES_128_BIT: return 16U;
        case NOXTLS_AES_192_BIT: return 24U;
        case NOXTLS_AES_256_BIT: return 32U;
        default: return 0U;
    }
}

/**
 * @brief XTS-AES encryption with independent data (Key1) and tweak (Key2) keys.
 *
 * Enforces FIPS 140-3 IG C.I / SP 800-38E: Key1 != Key2 (constant-time compare, NX-B50).
 */
noxtls_return_t noxtls_aes_xts_encrypt(const uint8_t *data_key,
                                       const uint8_t *tweak_key,
                                       const uint8_t *data,
                                       uint32_t data_len,
                                       const uint8_t *tweak,
                                       uint8_t *output,
                                       noxtls_aes_type_t type)
{
    uint32_t klen = aes_xts_key_len(type);

    if ((data_key != NULL) && (tweak_key != NULL) && (klen != 0U)) {
        if (noxtls_ct_memcmp(data_key, tweak_key, (size_t)klen) == 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    return aes_xts_crypt(data_key, tweak_key, data, data_len, tweak, output, type, AES_XTS_DIR_ENCRYPT);
}

/**
 * @brief XTS-AES decryption with independent data (Key1) and tweak (Key2) keys.
 *
 * Enforces FIPS 140-3 IG C.I / SP 800-38E: Key1 != Key2 (constant-time compare, NX-B50).
 */
noxtls_return_t noxtls_aes_xts_decrypt(const uint8_t *data_key,
                                       const uint8_t *tweak_key,
                                       const uint8_t *data,
                                       uint32_t data_len,
                                       const uint8_t *tweak,
                                       uint8_t *output,
                                       noxtls_aes_type_t type)
{
    uint32_t klen = aes_xts_key_len(type);

    if ((data_key != NULL) && (tweak_key != NULL) && (klen != 0U)) {
        if (noxtls_ct_memcmp(data_key, tweak_key, (size_t)klen) == 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    return aes_xts_crypt(data_key, tweak_key, data, data_len, tweak, output, type, AES_XTS_DIR_DECRYPT);
}

/**
 * @brief AES Encrypt in XTS Mode (single key used as both Key1 and Key2).
 */
noxtls_return_t noxtls_aes_encrypt_xts(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type)
{
    return aes_xts_crypt(key, key, data, data_len, iv, output, type, AES_XTS_DIR_ENCRYPT);
}

/**
 * @brief AES Decrypt in XTS Mode (single key used as both Key1 and Key2).
 */
noxtls_return_t noxtls_aes_decrypt_xts(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type)
{
    return aes_xts_crypt(key, key, data, data_len, iv, output, type, AES_XTS_DIR_DECRYPT);
}

#endif /* NOXTLS_FEATURE_AES_XTS */

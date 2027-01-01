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
* File:    noxtls_aes_accel_apple.c
* Summary: ARMv8 AES Crypto Extensions backend (Apple Silicon, Linux/Windows/Android ARM64)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#if NOXTLS_FEATURE_AES_ACCEL_APPLE && \
    (defined(__aarch64__) || defined(__arm64__) || defined(_M_ARM64)) && \
    defined(__ARM_FEATURE_CRYPTO)

#include <stdint.h>
#include <string.h>

#include <arm_neon.h>

#include "noxtls_aes.h"
#include "noxtls_aes_accel.h"
#include "noxtls_ct.h"

static inline uint8x16_t aes_arm_load_rk(const uint64_t *rks, uint32_t round)
{
    return vld1q_u8((const uint8_t *)(const void *)&rks[round * 2U]);
}

static inline void aes_arm_store_rk(uint64_t *rks, uint32_t round, uint8x16_t v)
{
    vst1q_u8((uint8_t *)(void *)&rks[round * 2U], v);
}

static noxtls_return_t aes_arm_get_rounds_and_nk(noxtls_aes_type_t type, int *rounds, int *nk)
{
    if ((rounds == NULL) || (nk == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    switch ((uint32_t)type) {
        case (uint32_t)NOXTLS_AES_128_BIT:
#if NOXTLS_FEATURE_AES_128
            *rounds = (int)NOXTLS_AES_128_ROUNDS;
            *nk = 4;
            return NOXTLS_RETURN_SUCCESS;
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        case (uint32_t)NOXTLS_AES_192_BIT:
#if NOXTLS_FEATURE_AES_192
            *rounds = (int)NOXTLS_AES_192_ROUNDS;
            *nk = 6;
            return NOXTLS_RETURN_SUCCESS;
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        case (uint32_t)NOXTLS_AES_256_BIT:
#if NOXTLS_FEATURE_AES_256
            *rounds = (int)NOXTLS_AES_256_ROUNDS;
            *nk = 8;
            return NOXTLS_RETURN_SUCCESS;
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        default:
            return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }
}

static void aes_arm_word_to_bytes_be(uint32_t word, uint8_t out[4])
{
    out[0] = (uint8_t)((word >> 24U) & 0xFFU);
    out[1] = (uint8_t)((word >> 16U) & 0xFFU);
    out[2] = (uint8_t)((word >> 8U) & 0xFFU);
    out[3] = (uint8_t)(word & 0xFFU);
}

/**
 * @brief Expand ARMv8 AES CE encryption and decryption round keys into cached context buffers.
 */
noxtls_return_t noxtls_aes_accel_apple_expand_ctx(const uint8_t *key,
                                                  noxtls_aes_type_t type,
                                                  uint64_t *enc_rks,
                                                  uint64_t *dec_rks,
                                                  uint8_t *rounds_out)
{
    uint32_t words[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS];
    uint8_t rk_bytes[16];
    int rounds = 0;
    int nk = 0;
    uint32_t r = 0U;
    noxtls_return_t rc;

    if ((key == NULL) || (enc_rks == NULL) || (rounds_out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = aes_arm_get_rounds_and_nk(type, &rounds, &nk);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = noxtls_aes_key_expansion(key, words, nk, rounds);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        for (r = 0U; r <= (uint32_t)rounds; r += 1U) {
            uint32_t col = 0U;
            for (col = 0U; col < 4U; col += 1U) {
                aes_arm_word_to_bytes_be(words[(r * 4U) + col], &rk_bytes[col * 4U]);
            }
            aes_arm_store_rk(enc_rks, r, vld1q_u8(rk_bytes));
        }

        if (dec_rks != NULL) {
            aes_arm_store_rk(dec_rks, 0U, aes_arm_load_rk(enc_rks, (uint32_t)rounds));
            for (r = 1U; r < (uint32_t)rounds; r += 1U) {
                aes_arm_store_rk(dec_rks, r, vaesimcq_u8(aes_arm_load_rk(enc_rks, (uint32_t)rounds - r)));
            }
            aes_arm_store_rk(dec_rks, (uint32_t)rounds, aes_arm_load_rk(enc_rks, 0U));
        }
        *rounds_out = (uint8_t)rounds;
    }

    noxtls_secure_zero(words, sizeof(words));
    noxtls_secure_zero(rk_bytes, sizeof(rk_bytes));
    return rc;
}

/**
 * @brief Encrypt @p blocks consecutive AES blocks with cached ARMv8 AES CE round keys (8/4/1-block pipelined).
 */
void noxtls_aes_accel_apple_encrypt_blocks_ctx(const uint64_t *enc_rks,
                                               uint8_t rounds,
                                               const uint8_t *data,
                                               uint8_t *output,
                                               uint32_t blocks)
{
    const uint32_t nr = (uint32_t)rounds;
    const uint8x16_t rk_penult = aes_arm_load_rk(enc_rks, nr - 1U);
    const uint8x16_t rk_last = aes_arm_load_rk(enc_rks, nr);
    const uint8_t *in = data;
    uint8_t *out = output;
    uint32_t left = blocks;
    uint32_t r = 0U;

    while (left >= 8U) {
        uint8x16_t b0 = vld1q_u8(&in[0U]);
        uint8x16_t b1 = vld1q_u8(&in[16U]);
        uint8x16_t b2 = vld1q_u8(&in[32U]);
        uint8x16_t b3 = vld1q_u8(&in[48U]);
        uint8x16_t b4 = vld1q_u8(&in[64U]);
        uint8x16_t b5 = vld1q_u8(&in[80U]);
        uint8x16_t b6 = vld1q_u8(&in[96U]);
        uint8x16_t b7 = vld1q_u8(&in[112U]);

        for (r = 0U; r < (nr - 1U); r += 1U) {
            const uint8x16_t rk = aes_arm_load_rk(enc_rks, r);
            b0 = vaesmcq_u8(vaeseq_u8(b0, rk));
            b1 = vaesmcq_u8(vaeseq_u8(b1, rk));
            b2 = vaesmcq_u8(vaeseq_u8(b2, rk));
            b3 = vaesmcq_u8(vaeseq_u8(b3, rk));
            b4 = vaesmcq_u8(vaeseq_u8(b4, rk));
            b5 = vaesmcq_u8(vaeseq_u8(b5, rk));
            b6 = vaesmcq_u8(vaeseq_u8(b6, rk));
            b7 = vaesmcq_u8(vaeseq_u8(b7, rk));
        }

        vst1q_u8(&out[0U],   veorq_u8(vaeseq_u8(b0, rk_penult), rk_last));
        vst1q_u8(&out[16U],  veorq_u8(vaeseq_u8(b1, rk_penult), rk_last));
        vst1q_u8(&out[32U],  veorq_u8(vaeseq_u8(b2, rk_penult), rk_last));
        vst1q_u8(&out[48U],  veorq_u8(vaeseq_u8(b3, rk_penult), rk_last));
        vst1q_u8(&out[64U],  veorq_u8(vaeseq_u8(b4, rk_penult), rk_last));
        vst1q_u8(&out[80U],  veorq_u8(vaeseq_u8(b5, rk_penult), rk_last));
        vst1q_u8(&out[96U],  veorq_u8(vaeseq_u8(b6, rk_penult), rk_last));
        vst1q_u8(&out[112U], veorq_u8(vaeseq_u8(b7, rk_penult), rk_last));

        in = &in[128U];
        out = &out[128U];
        left -= 8U;
    }

    while (left >= 4U) {
        uint8x16_t b0 = vld1q_u8(&in[0U]);
        uint8x16_t b1 = vld1q_u8(&in[16U]);
        uint8x16_t b2 = vld1q_u8(&in[32U]);
        uint8x16_t b3 = vld1q_u8(&in[48U]);

        for (r = 0U; r < (nr - 1U); r += 1U) {
            const uint8x16_t rk = aes_arm_load_rk(enc_rks, r);
            b0 = vaesmcq_u8(vaeseq_u8(b0, rk));
            b1 = vaesmcq_u8(vaeseq_u8(b1, rk));
            b2 = vaesmcq_u8(vaeseq_u8(b2, rk));
            b3 = vaesmcq_u8(vaeseq_u8(b3, rk));
        }

        vst1q_u8(&out[0U],  veorq_u8(vaeseq_u8(b0, rk_penult), rk_last));
        vst1q_u8(&out[16U], veorq_u8(vaeseq_u8(b1, rk_penult), rk_last));
        vst1q_u8(&out[32U], veorq_u8(vaeseq_u8(b2, rk_penult), rk_last));
        vst1q_u8(&out[48U], veorq_u8(vaeseq_u8(b3, rk_penult), rk_last));

        in = &in[64U];
        out = &out[64U];
        left -= 4U;
    }

    while (left > 0U) {
        uint8x16_t b0 = vld1q_u8(in);

        for (r = 0U; r < (nr - 1U); r += 1U) {
            b0 = vaesmcq_u8(vaeseq_u8(b0, aes_arm_load_rk(enc_rks, r)));
        }

        vst1q_u8(out, veorq_u8(vaeseq_u8(b0, rk_penult), rk_last));
        in = &in[16U];
        out = &out[16U];
        left -= 1U;
    }
}

/**
 * @brief Decrypt @p blocks consecutive AES blocks with cached ARMv8 AES CE round keys (8/4/1-block pipelined).
 */
void noxtls_aes_accel_apple_decrypt_blocks_ctx(const uint64_t *dec_rks,
                                               uint8_t rounds,
                                               const uint8_t *data,
                                               uint8_t *output,
                                               uint32_t blocks)
{
    const uint32_t nr = (uint32_t)rounds;
    const uint8x16_t rk_penult = aes_arm_load_rk(dec_rks, nr - 1U);
    const uint8x16_t rk_last = aes_arm_load_rk(dec_rks, nr);
    const uint8_t *in = data;
    uint8_t *out = output;
    uint32_t left = blocks;
    uint32_t r = 0U;

    while (left >= 8U) {
        uint8x16_t b0 = vld1q_u8(&in[0U]);
        uint8x16_t b1 = vld1q_u8(&in[16U]);
        uint8x16_t b2 = vld1q_u8(&in[32U]);
        uint8x16_t b3 = vld1q_u8(&in[48U]);
        uint8x16_t b4 = vld1q_u8(&in[64U]);
        uint8x16_t b5 = vld1q_u8(&in[80U]);
        uint8x16_t b6 = vld1q_u8(&in[96U]);
        uint8x16_t b7 = vld1q_u8(&in[112U]);

        for (r = 0U; r < (nr - 1U); r += 1U) {
            const uint8x16_t rk = aes_arm_load_rk(dec_rks, r);
            b0 = vaesimcq_u8(vaesdq_u8(b0, rk));
            b1 = vaesimcq_u8(vaesdq_u8(b1, rk));
            b2 = vaesimcq_u8(vaesdq_u8(b2, rk));
            b3 = vaesimcq_u8(vaesdq_u8(b3, rk));
            b4 = vaesimcq_u8(vaesdq_u8(b4, rk));
            b5 = vaesimcq_u8(vaesdq_u8(b5, rk));
            b6 = vaesimcq_u8(vaesdq_u8(b6, rk));
            b7 = vaesimcq_u8(vaesdq_u8(b7, rk));
        }

        vst1q_u8(&out[0U],   veorq_u8(vaesdq_u8(b0, rk_penult), rk_last));
        vst1q_u8(&out[16U],  veorq_u8(vaesdq_u8(b1, rk_penult), rk_last));
        vst1q_u8(&out[32U],  veorq_u8(vaesdq_u8(b2, rk_penult), rk_last));
        vst1q_u8(&out[48U],  veorq_u8(vaesdq_u8(b3, rk_penult), rk_last));
        vst1q_u8(&out[64U],  veorq_u8(vaesdq_u8(b4, rk_penult), rk_last));
        vst1q_u8(&out[80U],  veorq_u8(vaesdq_u8(b5, rk_penult), rk_last));
        vst1q_u8(&out[96U],  veorq_u8(vaesdq_u8(b6, rk_penult), rk_last));
        vst1q_u8(&out[112U], veorq_u8(vaesdq_u8(b7, rk_penult), rk_last));

        in = &in[128U];
        out = &out[128U];
        left -= 8U;
    }

    while (left >= 4U) {
        uint8x16_t b0 = vld1q_u8(&in[0U]);
        uint8x16_t b1 = vld1q_u8(&in[16U]);
        uint8x16_t b2 = vld1q_u8(&in[32U]);
        uint8x16_t b3 = vld1q_u8(&in[48U]);

        for (r = 0U; r < (nr - 1U); r += 1U) {
            const uint8x16_t rk = aes_arm_load_rk(dec_rks, r);
            b0 = vaesimcq_u8(vaesdq_u8(b0, rk));
            b1 = vaesimcq_u8(vaesdq_u8(b1, rk));
            b2 = vaesimcq_u8(vaesdq_u8(b2, rk));
            b3 = vaesimcq_u8(vaesdq_u8(b3, rk));
        }

        vst1q_u8(&out[0U],  veorq_u8(vaesdq_u8(b0, rk_penult), rk_last));
        vst1q_u8(&out[16U], veorq_u8(vaesdq_u8(b1, rk_penult), rk_last));
        vst1q_u8(&out[32U], veorq_u8(vaesdq_u8(b2, rk_penult), rk_last));
        vst1q_u8(&out[48U], veorq_u8(vaesdq_u8(b3, rk_penult), rk_last));

        in = &in[64U];
        out = &out[64U];
        left -= 4U;
    }

    while (left > 0U) {
        uint8x16_t b0 = vld1q_u8(in);

        for (r = 0U; r < (nr - 1U); r += 1U) {
            b0 = vaesimcq_u8(vaesdq_u8(b0, aes_arm_load_rk(dec_rks, r)));
        }

        vst1q_u8(out, veorq_u8(vaesdq_u8(b0, rk_penult), rk_last));
        in = &in[16U];
        out = &out[16U];
        left -= 1U;
    }
}

/**
 * @brief Encrypt one AES block with ARMv8 AES CE backend.
 */
noxtls_return_t noxtls_aes_accel_apple_encrypt_block(const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type)
{
    uint64_t enc_rks[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS / 2U];
    uint8_t rounds = 0U;
    noxtls_return_t rc;

    if ((key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = noxtls_aes_accel_apple_expand_ctx(key, type, enc_rks, NULL, &rounds);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_aes_accel_apple_encrypt_blocks_ctx(enc_rks, rounds, data, output, 1U);
    }

    noxtls_secure_zero(enc_rks, sizeof(enc_rks));
    return rc;
}

/**
 * @brief Decrypt one AES block with ARMv8 AES CE backend.
 */
noxtls_return_t noxtls_aes_accel_apple_decrypt_block(const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type)
{
    uint64_t enc_rks[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS / 2U];
    uint64_t dec_rks[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS / 2U];
    uint8_t rounds = 0U;
    noxtls_return_t rc;

    if ((key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = noxtls_aes_accel_apple_expand_ctx(key, type, enc_rks, dec_rks, &rounds);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_aes_accel_apple_decrypt_blocks_ctx(dec_rks, rounds, data, output, 1U);
    }

    noxtls_secure_zero(enc_rks, sizeof(enc_rks));
    noxtls_secure_zero(dec_rks, sizeof(dec_rks));
    return rc;
}

#endif /* NOXTLS_FEATURE_AES_ACCEL_APPLE */

/** @} */

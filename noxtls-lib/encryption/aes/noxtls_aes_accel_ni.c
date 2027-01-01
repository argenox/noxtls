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
* File:    noxtls_aes_accel_ni.c
* Summary: AES-NI backend for cached round keys and pipelined block encrypt/decrypt
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#if NOXTLS_FEATURE_AES_ACCEL_NI && \
    (defined(__AES__) || defined(_MSC_VER)) && \
    (defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86))

#include <stdint.h>
#include <string.h>

#if defined(_MSC_VER)
#include <intrin.h>
#include <wmmintrin.h>
#else
#include <wmmintrin.h>
#endif

#include "noxtls_aes.h"
#include "noxtls_aes_accel.h"
#include "noxtls_ct.h"

static inline __m128i aes_ni_load_rk(const uint64_t *rks, uint32_t round)
{
    return _mm_loadu_si128((const __m128i *)(const void *)&rks[round * 2U]);
}

static inline void aes_ni_store_rk(uint64_t *rks, uint32_t round, __m128i v)
{
    _mm_storeu_si128((__m128i *)(void *)&rks[round * 2U], v);
}

#if NOXTLS_FEATURE_AES_128 || NOXTLS_FEATURE_AES_256
static inline __m128i aes_ni_assist_128(__m128i temp1, __m128i temp2)
{
    __m128i temp3;

    temp2 = _mm_shuffle_epi32(temp2, 0xFF);
    temp3 = _mm_slli_si128(temp1, 0x04);
    temp1 = _mm_xor_si128(temp1, temp3);
    temp3 = _mm_slli_si128(temp3, 0x04);
    temp1 = _mm_xor_si128(temp1, temp3);
    temp3 = _mm_slli_si128(temp3, 0x04);
    temp1 = _mm_xor_si128(temp1, temp3);
    temp1 = _mm_xor_si128(temp1, temp2);
    return temp1;
}
#endif

#if NOXTLS_FEATURE_AES_256
static inline __m128i aes_ni_assist_256_2(__m128i temp1, __m128i temp3)
{
    __m128i temp2;
    __m128i temp4;

    temp4 = _mm_aeskeygenassist_si128(temp1, 0x00);
    temp2 = _mm_shuffle_epi32(temp4, 0xAA);
    temp4 = _mm_slli_si128(temp3, 0x04);
    temp3 = _mm_xor_si128(temp3, temp4);
    temp4 = _mm_slli_si128(temp4, 0x04);
    temp3 = _mm_xor_si128(temp3, temp4);
    temp4 = _mm_slli_si128(temp4, 0x04);
    temp3 = _mm_xor_si128(temp3, temp4);
    temp3 = _mm_xor_si128(temp3, temp2);
    return temp3;
}
#endif

#if NOXTLS_FEATURE_AES_192
static inline void aes_ni_assist_192(__m128i *temp1, __m128i temp2, __m128i *temp3)
{
    __m128i temp4;

    temp2 = _mm_shuffle_epi32(temp2, 0x55);
    temp4 = _mm_slli_si128(*temp1, 0x04);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    temp4 = _mm_slli_si128(temp4, 0x04);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    temp4 = _mm_slli_si128(temp4, 0x04);
    *temp1 = _mm_xor_si128(*temp1, temp4);
    *temp1 = _mm_xor_si128(*temp1, temp2);
    temp2 = _mm_shuffle_epi32(*temp1, 0xFF);
    temp4 = _mm_slli_si128(*temp3, 0x04);
    *temp3 = _mm_xor_si128(*temp3, temp4);
    *temp3 = _mm_xor_si128(*temp3, temp2);
}

static inline __m128i aes_ni_pack_192_lo(__m128i a, __m128i b)
{
    return _mm_castpd_si128(_mm_shuffle_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b), 0));
}

static inline __m128i aes_ni_pack_192_hi(__m128i a, __m128i b)
{
    return _mm_castpd_si128(_mm_shuffle_pd(_mm_castsi128_pd(a), _mm_castsi128_pd(b), 1));
}
#endif

/**
 * @brief Expand AES-NI encryption and decryption round keys directly using AESKEYGENASSIST / AESIMC.
 *
 * @param key Raw AES key bytes.
 * @param type AES key size selector.
 * @param enc_rks Output buffer for 15 x 16B encryption round keys.
 * @param dec_rks Optional output buffer for 15 x 16B decryption round keys (may be NULL).
 * @param rounds_out Output round count (10, 12, or 14).
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
noxtls_return_t noxtls_aes_accel_ni_expand_ctx(const uint8_t *key,
                                               noxtls_aes_type_t type,
                                               uint64_t *enc_rks,
                                               uint64_t *dec_rks,
                                               uint8_t *rounds_out)
{
    uint32_t rounds = 0U;
    uint32_t r = 0U;

    if ((key == NULL) || (enc_rks == NULL) || (rounds_out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    switch ((uint32_t)type) {
        case (uint32_t)NOXTLS_AES_128_BIT:
#if NOXTLS_FEATURE_AES_128
        {
            __m128i t = _mm_loadu_si128((const __m128i *)(const void *)key);
            rounds = NOXTLS_AES_128_ROUNDS;
            aes_ni_store_rk(enc_rks, 0U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x01)); aes_ni_store_rk(enc_rks, 1U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x02)); aes_ni_store_rk(enc_rks, 2U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x04)); aes_ni_store_rk(enc_rks, 3U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x08)); aes_ni_store_rk(enc_rks, 4U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x10)); aes_ni_store_rk(enc_rks, 5U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x20)); aes_ni_store_rk(enc_rks, 6U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x40)); aes_ni_store_rk(enc_rks, 7U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x80)); aes_ni_store_rk(enc_rks, 8U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x1B)); aes_ni_store_rk(enc_rks, 9U, t);
            t = aes_ni_assist_128(t, _mm_aeskeygenassist_si128(t, 0x36)); aes_ni_store_rk(enc_rks, 10U, t);
            break;
        }
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        case (uint32_t)NOXTLS_AES_192_BIT:
#if NOXTLS_FEATURE_AES_192
        {
            __m128i t1 = _mm_loadu_si128((const __m128i *)(const void *)key);
            __m128i t3 = _mm_loadl_epi64((const __m128i *)(const void *)&key[16]);
            __m128i prev_t3;

            rounds = NOXTLS_AES_192_ROUNDS;
            aes_ni_store_rk(enc_rks, 0U, t1);

            prev_t3 = t3;
            aes_ni_assist_192(&t1, _mm_aeskeygenassist_si128(t3, 0x01), &t3);
            aes_ni_store_rk(enc_rks, 1U, aes_ni_pack_192_lo(prev_t3, t1));
            aes_ni_store_rk(enc_rks, 2U, aes_ni_pack_192_hi(t1, t3));

            aes_ni_assist_192(&t1, _mm_aeskeygenassist_si128(t3, 0x02), &t3);
            aes_ni_store_rk(enc_rks, 3U, t1);

            prev_t3 = t3;
            aes_ni_assist_192(&t1, _mm_aeskeygenassist_si128(t3, 0x04), &t3);
            aes_ni_store_rk(enc_rks, 4U, aes_ni_pack_192_lo(prev_t3, t1));
            aes_ni_store_rk(enc_rks, 5U, aes_ni_pack_192_hi(t1, t3));

            aes_ni_assist_192(&t1, _mm_aeskeygenassist_si128(t3, 0x08), &t3);
            aes_ni_store_rk(enc_rks, 6U, t1);

            prev_t3 = t3;
            aes_ni_assist_192(&t1, _mm_aeskeygenassist_si128(t3, 0x10), &t3);
            aes_ni_store_rk(enc_rks, 7U, aes_ni_pack_192_lo(prev_t3, t1));
            aes_ni_store_rk(enc_rks, 8U, aes_ni_pack_192_hi(t1, t3));

            aes_ni_assist_192(&t1, _mm_aeskeygenassist_si128(t3, 0x20), &t3);
            aes_ni_store_rk(enc_rks, 9U, t1);

            prev_t3 = t3;
            aes_ni_assist_192(&t1, _mm_aeskeygenassist_si128(t3, 0x40), &t3);
            aes_ni_store_rk(enc_rks, 10U, aes_ni_pack_192_lo(prev_t3, t1));
            aes_ni_store_rk(enc_rks, 11U, aes_ni_pack_192_hi(t1, t3));

            aes_ni_assist_192(&t1, _mm_aeskeygenassist_si128(t3, 0x80), &t3);
            aes_ni_store_rk(enc_rks, 12U, t1);
            break;
        }
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        case (uint32_t)NOXTLS_AES_256_BIT:
#if NOXTLS_FEATURE_AES_256
        {
            __m128i t1 = _mm_loadu_si128((const __m128i *)(const void *)key);
            __m128i t3 = _mm_loadu_si128((const __m128i *)(const void *)&key[16]);

            rounds = NOXTLS_AES_256_ROUNDS;
            aes_ni_store_rk(enc_rks, 0U, t1);
            aes_ni_store_rk(enc_rks, 1U, t3);

            t1 = aes_ni_assist_128(t1, _mm_aeskeygenassist_si128(t3, 0x01)); aes_ni_store_rk(enc_rks, 2U, t1);
            t3 = aes_ni_assist_256_2(t1, t3);                                aes_ni_store_rk(enc_rks, 3U, t3);
            t1 = aes_ni_assist_128(t1, _mm_aeskeygenassist_si128(t3, 0x02)); aes_ni_store_rk(enc_rks, 4U, t1);
            t3 = aes_ni_assist_256_2(t1, t3);                                aes_ni_store_rk(enc_rks, 5U, t3);
            t1 = aes_ni_assist_128(t1, _mm_aeskeygenassist_si128(t3, 0x04)); aes_ni_store_rk(enc_rks, 6U, t1);
            t3 = aes_ni_assist_256_2(t1, t3);                                aes_ni_store_rk(enc_rks, 7U, t3);
            t1 = aes_ni_assist_128(t1, _mm_aeskeygenassist_si128(t3, 0x08)); aes_ni_store_rk(enc_rks, 8U, t1);
            t3 = aes_ni_assist_256_2(t1, t3);                                aes_ni_store_rk(enc_rks, 9U, t3);
            t1 = aes_ni_assist_128(t1, _mm_aeskeygenassist_si128(t3, 0x10)); aes_ni_store_rk(enc_rks, 10U, t1);
            t3 = aes_ni_assist_256_2(t1, t3);                                aes_ni_store_rk(enc_rks, 11U, t3);
            t1 = aes_ni_assist_128(t1, _mm_aeskeygenassist_si128(t3, 0x20)); aes_ni_store_rk(enc_rks, 12U, t1);
            t3 = aes_ni_assist_256_2(t1, t3);                                aes_ni_store_rk(enc_rks, 13U, t3);
            t1 = aes_ni_assist_128(t1, _mm_aeskeygenassist_si128(t3, 0x40)); aes_ni_store_rk(enc_rks, 14U, t1);
            break;
        }
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        default:
            return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }

    if (dec_rks != NULL) {
        aes_ni_store_rk(dec_rks, 0U, aes_ni_load_rk(enc_rks, rounds));
        for (r = 1U; r < rounds; r += 1U) {
            aes_ni_store_rk(dec_rks, r, _mm_aesimc_si128(aes_ni_load_rk(enc_rks, rounds - r)));
        }
        aes_ni_store_rk(dec_rks, rounds, aes_ni_load_rk(enc_rks, 0U));
    }

    *rounds_out = (uint8_t)rounds;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Encrypt @p blocks consecutive AES blocks using cached AES-NI round keys (8/4/1-block pipelined).
 */
void noxtls_aes_accel_ni_encrypt_blocks_ctx(const uint64_t *enc_rks,
                                            uint8_t rounds,
                                            const uint8_t *data,
                                            uint8_t *output,
                                            uint32_t blocks)
{
    const __m128i rk0 = aes_ni_load_rk(enc_rks, 0U);
    const __m128i rk_last = aes_ni_load_rk(enc_rks, (uint32_t)rounds);
    const uint8_t *in = data;
    uint8_t *out = output;
    uint32_t left = blocks;
    uint32_t r = 0U;

    while (left >= 8U) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[0U]), rk0);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[16U]), rk0);
        __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[32U]), rk0);
        __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[48U]), rk0);
        __m128i b4 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[64U]), rk0);
        __m128i b5 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[80U]), rk0);
        __m128i b6 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[96U]), rk0);
        __m128i b7 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[112U]), rk0);

        for (r = 1U; r < (uint32_t)rounds; r += 1U) {
            const __m128i rk = aes_ni_load_rk(enc_rks, r);
            b0 = _mm_aesenc_si128(b0, rk);
            b1 = _mm_aesenc_si128(b1, rk);
            b2 = _mm_aesenc_si128(b2, rk);
            b3 = _mm_aesenc_si128(b3, rk);
            b4 = _mm_aesenc_si128(b4, rk);
            b5 = _mm_aesenc_si128(b5, rk);
            b6 = _mm_aesenc_si128(b6, rk);
            b7 = _mm_aesenc_si128(b7, rk);
        }

        _mm_storeu_si128((__m128i *)(void *)&out[0U],   _mm_aesenclast_si128(b0, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[16U],  _mm_aesenclast_si128(b1, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[32U],  _mm_aesenclast_si128(b2, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[48U],  _mm_aesenclast_si128(b3, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[64U],  _mm_aesenclast_si128(b4, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[80U],  _mm_aesenclast_si128(b5, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[96U],  _mm_aesenclast_si128(b6, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[112U], _mm_aesenclast_si128(b7, rk_last));

        in = &in[128U];
        out = &out[128U];
        left -= 8U;
    }

    while (left >= 4U) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[0U]), rk0);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[16U]), rk0);
        __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[32U]), rk0);
        __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[48U]), rk0);

        for (r = 1U; r < (uint32_t)rounds; r += 1U) {
            const __m128i rk = aes_ni_load_rk(enc_rks, r);
            b0 = _mm_aesenc_si128(b0, rk);
            b1 = _mm_aesenc_si128(b1, rk);
            b2 = _mm_aesenc_si128(b2, rk);
            b3 = _mm_aesenc_si128(b3, rk);
        }

        _mm_storeu_si128((__m128i *)(void *)&out[0U],  _mm_aesenclast_si128(b0, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[16U], _mm_aesenclast_si128(b1, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[32U], _mm_aesenclast_si128(b2, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[48U], _mm_aesenclast_si128(b3, rk_last));

        in = &in[64U];
        out = &out[64U];
        left -= 4U;
    }

    while (left > 0U) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)in), rk0);

        for (r = 1U; r < (uint32_t)rounds; r += 1U) {
            b0 = _mm_aesenc_si128(b0, aes_ni_load_rk(enc_rks, r));
        }

        _mm_storeu_si128((__m128i *)(void *)out, _mm_aesenclast_si128(b0, rk_last));
        in = &in[16U];
        out = &out[16U];
        left -= 1U;
    }
}

/**
 * @brief Decrypt @p blocks consecutive AES blocks using cached AES-NI round keys (8/4/1-block pipelined).
 */
void noxtls_aes_accel_ni_decrypt_blocks_ctx(const uint64_t *dec_rks,
                                            uint8_t rounds,
                                            const uint8_t *data,
                                            uint8_t *output,
                                            uint32_t blocks)
{
    const __m128i rk0 = aes_ni_load_rk(dec_rks, 0U);
    const __m128i rk_last = aes_ni_load_rk(dec_rks, (uint32_t)rounds);
    const uint8_t *in = data;
    uint8_t *out = output;
    uint32_t left = blocks;
    uint32_t r = 0U;

    while (left >= 8U) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[0U]), rk0);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[16U]), rk0);
        __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[32U]), rk0);
        __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[48U]), rk0);
        __m128i b4 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[64U]), rk0);
        __m128i b5 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[80U]), rk0);
        __m128i b6 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[96U]), rk0);
        __m128i b7 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[112U]), rk0);

        for (r = 1U; r < (uint32_t)rounds; r += 1U) {
            const __m128i rk = aes_ni_load_rk(dec_rks, r);
            b0 = _mm_aesdec_si128(b0, rk);
            b1 = _mm_aesdec_si128(b1, rk);
            b2 = _mm_aesdec_si128(b2, rk);
            b3 = _mm_aesdec_si128(b3, rk);
            b4 = _mm_aesdec_si128(b4, rk);
            b5 = _mm_aesdec_si128(b5, rk);
            b6 = _mm_aesdec_si128(b6, rk);
            b7 = _mm_aesdec_si128(b7, rk);
        }

        _mm_storeu_si128((__m128i *)(void *)&out[0U],   _mm_aesdeclast_si128(b0, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[16U],  _mm_aesdeclast_si128(b1, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[32U],  _mm_aesdeclast_si128(b2, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[48U],  _mm_aesdeclast_si128(b3, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[64U],  _mm_aesdeclast_si128(b4, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[80U],  _mm_aesdeclast_si128(b5, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[96U],  _mm_aesdeclast_si128(b6, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[112U], _mm_aesdeclast_si128(b7, rk_last));

        in = &in[128U];
        out = &out[128U];
        left -= 8U;
    }

    while (left >= 4U) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[0U]), rk0);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[16U]), rk0);
        __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[32U]), rk0);
        __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&in[48U]), rk0);

        for (r = 1U; r < (uint32_t)rounds; r += 1U) {
            const __m128i rk = aes_ni_load_rk(dec_rks, r);
            b0 = _mm_aesdec_si128(b0, rk);
            b1 = _mm_aesdec_si128(b1, rk);
            b2 = _mm_aesdec_si128(b2, rk);
            b3 = _mm_aesdec_si128(b3, rk);
        }

        _mm_storeu_si128((__m128i *)(void *)&out[0U],  _mm_aesdeclast_si128(b0, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[16U], _mm_aesdeclast_si128(b1, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[32U], _mm_aesdeclast_si128(b2, rk_last));
        _mm_storeu_si128((__m128i *)(void *)&out[48U], _mm_aesdeclast_si128(b3, rk_last));

        in = &in[64U];
        out = &out[64U];
        left -= 4U;
    }

    while (left > 0U) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)in), rk0);

        for (r = 1U; r < (uint32_t)rounds; r += 1U) {
            b0 = _mm_aesdec_si128(b0, aes_ni_load_rk(dec_rks, r));
        }

        _mm_storeu_si128((__m128i *)(void *)out, _mm_aesdeclast_si128(b0, rk_last));
        in = &in[16U];
        out = &out[16U];
        left -= 1U;
    }
}

/**
 * @brief Encrypt one AES block with AES-NI backend.
 */
noxtls_return_t noxtls_aes_accel_ni_encrypt_block(const uint8_t *key,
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

    rc = noxtls_aes_accel_ni_expand_ctx(key, type, enc_rks, NULL, &rounds);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_aes_accel_ni_encrypt_blocks_ctx(enc_rks, rounds, data, output, 1U);
    }

    noxtls_secure_zero(enc_rks, sizeof(enc_rks));
    return rc;
}

/**
 * @brief Decrypt one AES block with AES-NI backend.
 */
noxtls_return_t noxtls_aes_accel_ni_decrypt_block(const uint8_t *key,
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

    rc = noxtls_aes_accel_ni_expand_ctx(key, type, enc_rks, dec_rks, &rounds);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_aes_accel_ni_decrypt_blocks_ctx(dec_rks, rounds, data, output, 1U);
    }

    noxtls_secure_zero(enc_rks, sizeof(enc_rks));
    noxtls_secure_zero(dec_rks, sizeof(dec_rks));
    return rc;
}

#endif /* NOXTLS_FEATURE_AES_ACCEL_NI */

/** @} */

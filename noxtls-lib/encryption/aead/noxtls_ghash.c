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
* File:    noxtls_ghash.c
* Summary: GHASH universal hash (SP 800-38D): PCLMULQDQ, ARMv8 PMULL, and SW
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <string.h>
#include "noxtls_ghash.h"
#include "noxtls_aead_common.h"
#include "common/noxtls_ct.h"

/* Built whenever any GCM user is: the AES one-shot API or the generic core. */
#if (NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM) || NOXTLS_AEAD_HAVE_GCM || \
    (NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM_SIV)

#if !defined(NOXTLS_GCM_GHASH_SELFCHECK) && defined(__PCLMUL__) && defined(__SSE2__) && \
    (defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86))
#define NOXTLS_GHASH_HW_PCLMUL 1
#if defined(_MSC_VER)
#include <intrin.h>
#include <wmmintrin.h>
#else
#include <wmmintrin.h>
#if defined(__SSSE3__)
#include <tmmintrin.h>
#endif
#endif
#else
#define NOXTLS_GHASH_HW_PCLMUL 0
#endif

#if !defined(NOXTLS_GCM_GHASH_SELFCHECK) && !NOXTLS_GHASH_HW_PCLMUL && \
    (defined(__aarch64__) || defined(__arm64__) || defined(_M_ARM64)) && \
    defined(__ARM_FEATURE_CRYPTO)
#define NOXTLS_GHASH_HW_PMULL 1
#include <arm_neon.h>
#else
#define NOXTLS_GHASH_HW_PMULL 0
#endif

/** Bytes in a GCM/GHASH block. */
#define NOXTLS_GCM_BLOCK_BYTES          16U

#if NOXTLS_GHASH_HW_PCLMUL

static inline __m128i ghash_pclmul_bswap(__m128i v)
{
#if defined(__SSSE3__)
    const __m128i mask = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    return _mm_shuffle_epi8(v, mask);
#else
    v = _mm_shuffle_epi32(v, 0x1B);
    v = _mm_shufflelo_epi16(v, 0xB1);
    v = _mm_shufflehi_epi16(v, 0xB1);
    return _mm_or_si128(_mm_slli_epi16(v, 8), _mm_srli_epi16(v, 8));
#endif
}

static inline __m128i ghash_pclmul_mul_y(__m128i h)
{
    __m128i carry = _mm_srli_epi64(h, 63);
    __m128i shl1 = _mm_or_si128(_mm_slli_epi64(h, 1), _mm_slli_si128(carry, 8));
    __m128i mask = _mm_shuffle_epi32(_mm_srai_epi32(h, 31), 0xFF);
    __m128i poly = _mm_set_epi32((int)0xC2000000U, 0, 0, 1);
    return _mm_xor_si128(shl1, _mm_and_si128(mask, poly));
}

static inline __m128i ghash_pclmul_reduce(__m128i hi, __m128i lo)
{
    const __m128i poly = _mm_set_epi32((int)0xC2000000U, 0, 0, 0);
    __m128i m = _mm_clmulepi64_si128(lo, poly, 0x10);
    __m128i t = _mm_xor_si128(_mm_shuffle_epi32(lo, 0x4E), m);
    __m128i n = _mm_clmulepi64_si128(t, poly, 0x10);
    return _mm_xor_si128(_mm_xor_si128(hi, _mm_shuffle_epi32(t, 0x4E)), n);
}

static inline __m128i ghash_pclmul_mul_vec(__m128i a, __m128i b)
{
    __m128i lo = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i hi = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i ax = _mm_xor_si128(a, _mm_shuffle_epi32(a, 0x4E));
    __m128i bx = _mm_xor_si128(b, _mm_shuffle_epi32(b, 0x4E));
    __m128i mid = _mm_clmulepi64_si128(ax, bx, 0x00);

    mid = _mm_xor_si128(_mm_xor_si128(mid, lo), hi);
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    return ghash_pclmul_reduce(hi, lo);
}

void noxtls_ghash_key_init(noxtls_ghash_key_t *key, const uint8_t *h)
{
    __m128i h1 = ghash_pclmul_mul_y(ghash_pclmul_bswap(_mm_loadu_si128((const __m128i *)(const void *)h)));

#if NOXTLS_GCM_TABLE_BITS == 4
    __m128i h2 = ghash_pclmul_mul_vec(h1, h1);
    __m128i h3 = ghash_pclmul_mul_vec(h2, h1);
    __m128i h4 = ghash_pclmul_mul_vec(h3, h1);

    _mm_storeu_si128((__m128i *)(void *)key->table[0], h1);
    _mm_storeu_si128((__m128i *)(void *)key->table[1], h2);
    _mm_storeu_si128((__m128i *)(void *)key->table[2], h3);
    _mm_storeu_si128((__m128i *)(void *)key->table[3], h4);
    key->table[4][0] = key->table[0][0] ^ key->table[0][1];
    key->table[4][1] = key->table[1][0] ^ key->table[1][1];
    key->table[5][0] = key->table[2][0] ^ key->table[2][1];
    key->table[5][1] = key->table[3][0] ^ key->table[3][1];
#else
    _mm_storeu_si128((__m128i *)(void *)key->h, h1);
#endif
}

void noxtls_ghash_mul(uint8_t *x, const noxtls_ghash_key_t *key)
{
#if NOXTLS_GCM_TABLE_BITS == 4
    const __m128i h1 = _mm_loadu_si128((const __m128i *)(const void *)key->table[0]);
#else
    const __m128i h1 = _mm_loadu_si128((const __m128i *)(const void *)key->h);
#endif
    __m128i xv = ghash_pclmul_bswap(_mm_loadu_si128((const __m128i *)(const void *)x));

    xv = ghash_pclmul_mul_vec(xv, h1);
    _mm_storeu_si128((__m128i *)(void *)x, ghash_pclmul_bswap(xv));
}

void noxtls_ghash_update(uint8_t *x, const noxtls_ghash_key_t *key, const uint8_t *data, uint32_t blocks)
{
    const uint8_t *p = data;
    uint32_t left = blocks;
    __m128i xv;
#if NOXTLS_GCM_TABLE_BITS == 4
    const __m128i h1 = _mm_loadu_si128((const __m128i *)(const void *)key->table[0]);
#else
    const __m128i h1 = _mm_loadu_si128((const __m128i *)(const void *)key->h);
#endif

    if (left == 0U) {
        return;
    }

    xv = ghash_pclmul_bswap(_mm_loadu_si128((const __m128i *)(const void *)x));

#if NOXTLS_GCM_TABLE_BITS == 4
    if (left >= 4U) {
        const __m128i h2 = _mm_loadu_si128((const __m128i *)(const void *)key->table[1]);
        const __m128i h3 = _mm_loadu_si128((const __m128i *)(const void *)key->table[2]);
        const __m128i h4 = _mm_loadu_si128((const __m128i *)(const void *)key->table[3]);
        const __m128i hx12 = _mm_loadu_si128((const __m128i *)(const void *)key->table[4]);
        const __m128i hx34 = _mm_loadu_si128((const __m128i *)(const void *)key->table[5]);

        while (left >= 4U) {
            __m128i b0 = _mm_xor_si128(xv, ghash_pclmul_bswap(_mm_loadu_si128((const __m128i *)(const void *)&p[0U])));
            __m128i b1 = ghash_pclmul_bswap(_mm_loadu_si128((const __m128i *)(const void *)&p[16U]));
            __m128i b2 = ghash_pclmul_bswap(_mm_loadu_si128((const __m128i *)(const void *)&p[32U]));
            __m128i b3 = ghash_pclmul_bswap(_mm_loadu_si128((const __m128i *)(const void *)&p[48U]));
            __m128i lo;
            __m128i hi;
            __m128i mid;

            lo  = _mm_clmulepi64_si128(b0, h4, 0x00);
            hi  = _mm_clmulepi64_si128(b0, h4, 0x11);
            mid = _mm_clmulepi64_si128(_mm_xor_si128(b0, _mm_shuffle_epi32(b0, 0x4E)), hx34, 0x10);

            lo  = _mm_xor_si128(lo,  _mm_clmulepi64_si128(b1, h3, 0x00));
            hi  = _mm_xor_si128(hi,  _mm_clmulepi64_si128(b1, h3, 0x11));
            mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(b1, _mm_shuffle_epi32(b1, 0x4E)), hx34, 0x00));

            lo  = _mm_xor_si128(lo,  _mm_clmulepi64_si128(b2, h2, 0x00));
            hi  = _mm_xor_si128(hi,  _mm_clmulepi64_si128(b2, h2, 0x11));
            mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(b2, _mm_shuffle_epi32(b2, 0x4E)), hx12, 0x10));

            lo  = _mm_xor_si128(lo,  _mm_clmulepi64_si128(b3, h1, 0x00));
            hi  = _mm_xor_si128(hi,  _mm_clmulepi64_si128(b3, h1, 0x11));
            mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(b3, _mm_shuffle_epi32(b3, 0x4E)), hx12, 0x00));

            mid = _mm_xor_si128(_mm_xor_si128(mid, lo), hi);
            lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
            hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
            xv = ghash_pclmul_reduce(hi, lo);

            p = &p[64U];
            left -= 4U;
        }
    }
#endif

    while (left > 0U) {
        xv = _mm_xor_si128(xv, ghash_pclmul_bswap(_mm_loadu_si128((const __m128i *)(const void *)p)));
        xv = ghash_pclmul_mul_vec(xv, h1);
        p = &p[16U];
        left -= 1U;
    }

    _mm_storeu_si128((__m128i *)(void *)x, ghash_pclmul_bswap(xv));
}

#elif NOXTLS_GHASH_HW_PMULL

static inline uint64x2_t ghash_pmull_bswap(uint8x16_t v)
{
    uint8x16_t rev = vrev64q_u8(v);
    return vreinterpretq_u64_u8(vextq_u8(rev, rev, 8));
}

static inline uint8x16_t ghash_pmull_unbswap(uint64x2_t v)
{
    uint8x16_t b = vreinterpretq_u8_u64(v);
    uint8x16_t rev = vrev64q_u8(b);
    return vextq_u8(rev, rev, 8);
}

static inline uint64x2_t ghash_pmull_mul_y(uint64x2_t h)
{
    const uint64_t hi = vgetq_lane_u64(h, 1);
    const uint64_t lo = vgetq_lane_u64(h, 0);
    const uint64_t mask = (uint64_t)0U - (hi >> 63U);
    uint64_t out_hi = (hi << 1U) | (lo >> 63U);
    uint64_t out_lo = lo << 1U;

    out_hi ^= (mask & 0xC200000000000000ULL);
    out_lo ^= (mask & 1ULL);
    return vcombine_u64(vcreate_u64(out_lo), vcreate_u64(out_hi));
}

static inline uint64x2_t ghash_pmull_reduce(uint64x2_t hi, uint64x2_t lo)
{
    const poly64_t poly_hi = (poly64_t)0xC200000000000000ULL;
    uint64x2_t m = vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(lo, 0), poly_hi));
    uint64x2_t t = veorq_u64(vextq_u64(lo, lo, 1), m);
    uint64x2_t n = vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(t, 0), poly_hi));
    return veorq_u64(veorq_u64(hi, vextq_u64(t, t, 1)), n);
}

static inline uint64x2_t ghash_pmull_mul_vec(uint64x2_t a, uint64x2_t b)
{
    const uint64x2_t zero = vdupq_n_u64(0U);
    uint64x2_t lo = vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(a, 0), (poly64_t)vgetq_lane_u64(b, 0)));
    uint64x2_t hi = vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a), vreinterpretq_p64_u64(b)));
    poly64_t ax = (poly64_t)(vgetq_lane_u64(a, 0) ^ vgetq_lane_u64(a, 1));
    poly64_t bx = (poly64_t)(vgetq_lane_u64(b, 0) ^ vgetq_lane_u64(b, 1));
    uint64x2_t mid = vreinterpretq_u64_p128(vmull_p64(ax, bx));

    mid = veorq_u64(veorq_u64(mid, lo), hi);
    lo = veorq_u64(lo, vextq_u64(zero, mid, 1));
    hi = veorq_u64(hi, vextq_u64(mid, zero, 1));
    return ghash_pmull_reduce(hi, lo);
}

void noxtls_ghash_key_init(noxtls_ghash_key_t *key, const uint8_t *h)
{
    uint64x2_t h1 = ghash_pmull_mul_y(ghash_pmull_bswap(vld1q_u8(h)));

#if NOXTLS_GCM_TABLE_BITS == 4
    uint64x2_t h2 = ghash_pmull_mul_vec(h1, h1);
    uint64x2_t h3 = ghash_pmull_mul_vec(h2, h1);
    uint64x2_t h4 = ghash_pmull_mul_vec(h3, h1);

    vst1q_u64(key->table[0], h1);
    vst1q_u64(key->table[1], h2);
    vst1q_u64(key->table[2], h3);
    vst1q_u64(key->table[3], h4);
    key->table[4][0] = key->table[0][0] ^ key->table[0][1];
    key->table[4][1] = key->table[1][0] ^ key->table[1][1];
    key->table[5][0] = key->table[2][0] ^ key->table[2][1];
    key->table[5][1] = key->table[3][0] ^ key->table[3][1];
#else
    vst1q_u64(key->h, h1);
#endif
}

void noxtls_ghash_mul(uint8_t *x, const noxtls_ghash_key_t *key)
{
#if NOXTLS_GCM_TABLE_BITS == 4
    const uint64x2_t h1 = vld1q_u64(key->table[0]);
#else
    const uint64x2_t h1 = vld1q_u64(key->h);
#endif
    uint64x2_t xv = ghash_pmull_bswap(vld1q_u8(x));

    xv = ghash_pmull_mul_vec(xv, h1);
    vst1q_u8(x, ghash_pmull_unbswap(xv));
}

void noxtls_ghash_update(uint8_t *x, const noxtls_ghash_key_t *key, const uint8_t *data, uint32_t blocks)
{
    const uint8_t *p = data;
    uint32_t left = blocks;
    uint64x2_t xv;
#if NOXTLS_GCM_TABLE_BITS == 4
    const uint64x2_t h1 = vld1q_u64(key->table[0]);
#else
    const uint64x2_t h1 = vld1q_u64(key->h);
#endif

    if (left == 0U) {
        return;
    }

    xv = ghash_pmull_bswap(vld1q_u8(x));

#if NOXTLS_GCM_TABLE_BITS == 4
    if (left >= 4U) {
        const uint64x2_t zero = vdupq_n_u64(0U);
        const uint64x2_t h2 = vld1q_u64(key->table[1]);
        const uint64x2_t h3 = vld1q_u64(key->table[2]);
        const uint64x2_t h4 = vld1q_u64(key->table[3]);
        const poly64_t hx1 = (poly64_t)key->table[4][0];
        const poly64_t hx2 = (poly64_t)key->table[4][1];
        const poly64_t hx3 = (poly64_t)key->table[5][0];
        const poly64_t hx4 = (poly64_t)key->table[5][1];

        while (left >= 4U) {
            uint64x2_t b0 = veorq_u64(xv, ghash_pmull_bswap(vld1q_u8(&p[0U])));
            uint64x2_t b1 = ghash_pmull_bswap(vld1q_u8(&p[16U]));
            uint64x2_t b2 = ghash_pmull_bswap(vld1q_u8(&p[32U]));
            uint64x2_t b3 = ghash_pmull_bswap(vld1q_u8(&p[48U]));
            uint64x2_t lo;
            uint64x2_t hi;
            uint64x2_t mid;

            lo  = vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(b0, 0), (poly64_t)vgetq_lane_u64(h4, 0)));
            hi  = vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(b0), vreinterpretq_p64_u64(h4)));
            mid = vreinterpretq_u64_p128(vmull_p64((poly64_t)(vgetq_lane_u64(b0, 0) ^ vgetq_lane_u64(b0, 1)), hx4));

            lo  = veorq_u64(lo,  vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(b1, 0), (poly64_t)vgetq_lane_u64(h3, 0))));
            hi  = veorq_u64(hi,  vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(b1), vreinterpretq_p64_u64(h3))));
            mid = veorq_u64(mid, vreinterpretq_u64_p128(vmull_p64((poly64_t)(vgetq_lane_u64(b1, 0) ^ vgetq_lane_u64(b1, 1)), hx3)));

            lo  = veorq_u64(lo,  vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(b2, 0), (poly64_t)vgetq_lane_u64(h2, 0))));
            hi  = veorq_u64(hi,  vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(b2), vreinterpretq_p64_u64(h2))));
            mid = veorq_u64(mid, vreinterpretq_u64_p128(vmull_p64((poly64_t)(vgetq_lane_u64(b2, 0) ^ vgetq_lane_u64(b2, 1)), hx2)));

            lo  = veorq_u64(lo,  vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(b3, 0), (poly64_t)vgetq_lane_u64(h1, 0))));
            hi  = veorq_u64(hi,  vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(b3), vreinterpretq_p64_u64(h1))));
            mid = veorq_u64(mid, vreinterpretq_u64_p128(vmull_p64((poly64_t)(vgetq_lane_u64(b3, 0) ^ vgetq_lane_u64(b3, 1)), hx1)));

            mid = veorq_u64(veorq_u64(mid, lo), hi);
            lo = veorq_u64(lo, vextq_u64(zero, mid, 1));
            hi = veorq_u64(hi, vextq_u64(mid, zero, 1));
            xv = ghash_pmull_reduce(hi, lo);

            p = &p[64U];
            left -= 4U;
        }
    }
#endif

    while (left > 0U) {
        xv = veorq_u64(xv, ghash_pmull_bswap(vld1q_u8(p)));
        xv = ghash_pmull_mul_vec(xv, h1);
        p = &p[16U];
        left -= 1U;
    }

    vst1q_u8(x, ghash_pmull_unbswap(xv));
}

#else /* Software GHASH */

/** Index of H^1 in the Shoup H-table (binary 1000b). */
#define NOXTLS_GCM_HTABLE_H1_INDEX      (NOXTLS_GCM_HTABLE_SIZE / 2U)
/** last4[] reduction lookup size (one entry per 4-bit remainder). */
#define NOXTLS_GCM_LAST4_SIZE           16U
/** GF(2^128) reduction byte for the degree-128 term (R = x^128+x^7+x^2+x+1). */
#define NOXTLS_GCM_POLY_R_BYTE          0xE1U
/** Bit width of one GHASH nibble. */
#define NOXTLS_GCM_NIBBLE_BITS          4U
/** Mask for a low nibble. */
#define NOXTLS_GCM_NIBBLE_MASK          0x0FU
/** Shift used to place last4[rem] into the high half of u64z[0]. */
#define NOXTLS_GCM_LAST4_SHIFT          48U

#if NOXTLS_GCM_TABLE_BITS == 4
/**
 * last4[x] = x * P^128 in GF(2^128) (Shoup / MGV 4-bit method).
 * Public field arithmetic constants.
 */
static const uint16_t gcm_last4[NOXTLS_GCM_LAST4_SIZE] = {
    0x0000U, 0x1c20U, 0x3840U, 0x2460U,
    0x7080U, 0x6ca0U, 0x48c0U, 0x54e0U,
    0xe100U, 0xfd20U, 0xd940U, 0xc560U,
    0x9180U, 0x8da0U, 0xa9c0U, 0xb5e0U
};
#if NOXTLS_GCM_TABLE_BYTE_STEP
/**
 * last8[x] = x * P^128 for a whole byte: two 4-bit steps of gcm_last4 combined.
 * Public field arithmetic constants.
 */
static const uint16_t gcm_last8[256] = {
    0x0000U, 0x01c2U, 0x0384U, 0x0246U, 0x0708U, 0x06caU, 0x048cU, 0x054eU,
    0x0e10U, 0x0fd2U, 0x0d94U, 0x0c56U, 0x0918U, 0x08daU, 0x0a9cU, 0x0b5eU,
    0x1c20U, 0x1de2U, 0x1fa4U, 0x1e66U, 0x1b28U, 0x1aeaU, 0x18acU, 0x196eU,
    0x1230U, 0x13f2U, 0x11b4U, 0x1076U, 0x1538U, 0x14faU, 0x16bcU, 0x177eU,
    0x3840U, 0x3982U, 0x3bc4U, 0x3a06U, 0x3f48U, 0x3e8aU, 0x3cccU, 0x3d0eU,
    0x3650U, 0x3792U, 0x35d4U, 0x3416U, 0x3158U, 0x309aU, 0x32dcU, 0x331eU,
    0x2460U, 0x25a2U, 0x27e4U, 0x2626U, 0x2368U, 0x22aaU, 0x20ecU, 0x212eU,
    0x2a70U, 0x2bb2U, 0x29f4U, 0x2836U, 0x2d78U, 0x2cbaU, 0x2efcU, 0x2f3eU,
    0x7080U, 0x7142U, 0x7304U, 0x72c6U, 0x7788U, 0x764aU, 0x740cU, 0x75ceU,
    0x7e90U, 0x7f52U, 0x7d14U, 0x7cd6U, 0x7998U, 0x785aU, 0x7a1cU, 0x7bdeU,
    0x6ca0U, 0x6d62U, 0x6f24U, 0x6ee6U, 0x6ba8U, 0x6a6aU, 0x682cU, 0x69eeU,
    0x62b0U, 0x6372U, 0x6134U, 0x60f6U, 0x65b8U, 0x647aU, 0x663cU, 0x67feU,
    0x48c0U, 0x4902U, 0x4b44U, 0x4a86U, 0x4fc8U, 0x4e0aU, 0x4c4cU, 0x4d8eU,
    0x46d0U, 0x4712U, 0x4554U, 0x4496U, 0x41d8U, 0x401aU, 0x425cU, 0x439eU,
    0x54e0U, 0x5522U, 0x5764U, 0x56a6U, 0x53e8U, 0x522aU, 0x506cU, 0x51aeU,
    0x5af0U, 0x5b32U, 0x5974U, 0x58b6U, 0x5df8U, 0x5c3aU, 0x5e7cU, 0x5fbeU,
    0xe100U, 0xe0c2U, 0xe284U, 0xe346U, 0xe608U, 0xe7caU, 0xe58cU, 0xe44eU,
    0xef10U, 0xeed2U, 0xec94U, 0xed56U, 0xe818U, 0xe9daU, 0xeb9cU, 0xea5eU,
    0xfd20U, 0xfce2U, 0xfea4U, 0xff66U, 0xfa28U, 0xfbeaU, 0xf9acU, 0xf86eU,
    0xf330U, 0xf2f2U, 0xf0b4U, 0xf176U, 0xf438U, 0xf5faU, 0xf7bcU, 0xf67eU,
    0xd940U, 0xd882U, 0xdac4U, 0xdb06U, 0xde48U, 0xdf8aU, 0xddccU, 0xdc0eU,
    0xd750U, 0xd692U, 0xd4d4U, 0xd516U, 0xd058U, 0xd19aU, 0xd3dcU, 0xd21eU,
    0xc560U, 0xc4a2U, 0xc6e4U, 0xc726U, 0xc268U, 0xc3aaU, 0xc1ecU, 0xc02eU,
    0xcb70U, 0xcab2U, 0xc8f4U, 0xc936U, 0xcc78U, 0xcdbaU, 0xcffcU, 0xce3eU,
    0x9180U, 0x9042U, 0x9204U, 0x93c6U, 0x9688U, 0x974aU, 0x950cU, 0x94ceU,
    0x9f90U, 0x9e52U, 0x9c14U, 0x9dd6U, 0x9898U, 0x995aU, 0x9b1cU, 0x9adeU,
    0x8da0U, 0x8c62U, 0x8e24U, 0x8fe6U, 0x8aa8U, 0x8b6aU, 0x892cU, 0x88eeU,
    0x83b0U, 0x8272U, 0x8034U, 0x81f6U, 0x84b8U, 0x857aU, 0x873cU, 0x86feU,
    0xa9c0U, 0xa802U, 0xaa44U, 0xab86U, 0xaec8U, 0xaf0aU, 0xad4cU, 0xac8eU,
    0xa7d0U, 0xa612U, 0xa454U, 0xa596U, 0xa0d8U, 0xa11aU, 0xa35cU, 0xa29eU,
    0xb5e0U, 0xb422U, 0xb664U, 0xb7a6U, 0xb2e8U, 0xb32aU, 0xb16cU, 0xb0aeU,
    0xbbf0U, 0xba32U, 0xb874U, 0xb9b6U, 0xbcf8U, 0xbd3aU, 0xbf7cU, 0xbebeU
};
#endif
#endif

/**
 * @brief Load a big-endian uint64 from a byte buffer.
 * @param p Source pointer (8 bytes).
 * @return Big-endian interpreted value.
 */
static uint64_t ghash_load_be64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56U) |
           ((uint64_t)p[1] << 48U) |
           ((uint64_t)p[2] << 40U) |
           ((uint64_t)p[3] << 32U) |
           ((uint64_t)p[4] << 24U) |
           ((uint64_t)p[5] << 16U) |
           ((uint64_t)p[6] << 8U) |
           (uint64_t)p[7];
}

#if (NOXTLS_GCM_TABLE_BITS == 0) || defined(NOXTLS_GCM_GHASH_SELFCHECK) || \
    !NOXTLS_GCM_TABLE_BYTE_STEP || !(defined(UINTPTR_MAX) && (UINTPTR_MAX <= 0xFFFFFFFFU))
/**
 * @brief Store a uint64 as big-endian bytes.
 * @param p Destination pointer (8 bytes).
 * @param v Value to store.
 * @return None.
 */
static void ghash_store_be64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 56U);
    p[1] = (uint8_t)(v >> 48U);
    p[2] = (uint8_t)(v >> 40U);
    p[3] = (uint8_t)(v >> 32U);
    p[4] = (uint8_t)(v >> 24U);
    p[5] = (uint8_t)(v >> 16U);
    p[6] = (uint8_t)(v >> 8U);
    p[7] = (uint8_t)v;
}
#endif

#if (NOXTLS_GCM_TABLE_BITS == 0) || defined(NOXTLS_GCM_GHASH_SELFCHECK)
/**
 * @brief Constant-time bit-serial GF(2^128) multiply (SP 800-38D Algorithm 1).
 *
 * @param x Field element; replaced with x * H.
 * @param hkey H as two big-endian halves.
 * @return None.
 */
static void gcm_mul_bitserial(uint8_t *x, const uint64_t hkey[2])
{
    uint64_t z0 = 0U;
    uint64_t z1 = 0U;
    uint64_t v0 = hkey[0];
    uint64_t v1 = hkey[1];
    uint64_t x0 = ghash_load_be64(x);
    uint64_t x1 = ghash_load_be64(&x[8U]);
    uint32_t i;

    for (i = 0U; i < 128U; i += 1U) {
        uint64_t bit = (i < 64U) ? ((x0 >> (63U - i)) & 1U) : ((x1 >> (127U - i)) & 1U);
        uint64_t mask = (uint64_t)0U - bit;
        uint64_t lsb = v1 & 1U;

        z0 ^= (v0 & mask);
        z1 ^= (v1 & mask);
        v1 = (v1 >> 1U) | (v0 << 63U);
        v0 = (v0 >> 1U) ^ (((uint64_t)0U - lsb) & ((uint64_t)NOXTLS_GCM_POLY_R_BYTE << 56U));
    }

    ghash_store_be64(&x[0U], z0);
    ghash_store_be64(&x[8U], z1);
}
#endif

#if NOXTLS_GCM_TABLE_BITS == 4
/**
 * @brief One-bit right shift of a BE-packed GHASH element with reduction.
 *
 * @param dst Destination element.
 * @param src Source element.
 * @return None.
 */
static void gcm_gen_table_rightshift(uint64_t dst[2], const uint64_t src[2])
{
    const uint64_t hi = src[0];
    const uint64_t lo = src[1];
    const uint64_t lsb_mask = (uint64_t)0U - (lo & 1ULL);

    dst[1] = (lo >> 1U) | (hi << 63U);
    dst[0] = (hi >> 1U) ^ (lsb_mask & ((uint64_t)NOXTLS_GCM_POLY_R_BYTE << 56U));
}

#if !NOXTLS_GCM_TABLE_BYTE_STEP
/**
 * @brief GF(2^128) multiply x by H using Shoup's 4-bit small table.
 *
 * @param x Field element; replaced with x * H.
 * @param H Precomputed Shoup table.
 * @return None.
 */
static void gcm_mult_smalltable(uint8_t *x,
                               const uint64_t (*H)[2])
{
    int i;
    uint8_t lo;
    uint8_t hi;
    uint8_t rem;
    uint64_t u64z[2];
    const uint64_t *pu64z;

    lo = (uint8_t)(x[15] & NOXTLS_GCM_NIBBLE_MASK);
    hi = (uint8_t)(((uint32_t)x[15] >> NOXTLS_GCM_NIBBLE_BITS) & NOXTLS_GCM_NIBBLE_MASK);

    pu64z = H[lo];
    rem = (uint8_t)(pu64z[1] & NOXTLS_GCM_NIBBLE_MASK);
    u64z[1] = (pu64z[0] << 60U) | (pu64z[1] >> NOXTLS_GCM_NIBBLE_BITS);
    u64z[0] = (pu64z[0] >> NOXTLS_GCM_NIBBLE_BITS);
    u64z[0] ^= ((uint64_t)gcm_last4[rem] << NOXTLS_GCM_LAST4_SHIFT);
    u64z[0] ^= H[hi][0];
    u64z[1] ^= H[hi][1];

    for (i = 14; i >= 0; i--) {
        lo = (uint8_t)(x[i] & NOXTLS_GCM_NIBBLE_MASK);
        hi = (uint8_t)(((uint32_t)x[i] >> NOXTLS_GCM_NIBBLE_BITS) & NOXTLS_GCM_NIBBLE_MASK);

        rem = (uint8_t)(u64z[1] & NOXTLS_GCM_NIBBLE_MASK);
        u64z[1] = (u64z[0] << 60U) | (u64z[1] >> NOXTLS_GCM_NIBBLE_BITS);
        u64z[0] = (u64z[0] >> NOXTLS_GCM_NIBBLE_BITS);
        u64z[0] ^= ((uint64_t)gcm_last4[rem] << NOXTLS_GCM_LAST4_SHIFT);
        u64z[0] ^= H[lo][0];
        u64z[1] ^= H[lo][1];

        rem = (uint8_t)(u64z[1] & NOXTLS_GCM_NIBBLE_MASK);
        u64z[1] = (u64z[0] << 60U) | (u64z[1] >> NOXTLS_GCM_NIBBLE_BITS);
        u64z[0] = (u64z[0] >> NOXTLS_GCM_NIBBLE_BITS);
        u64z[0] ^= ((uint64_t)gcm_last4[rem] << NOXTLS_GCM_LAST4_SHIFT);
        u64z[0] ^= H[hi][0];
        u64z[1] ^= H[hi][1];
    }

    ghash_store_be64(&x[0U], u64z[0]);
    ghash_store_be64(&x[8U], u64z[1]);
    noxtls_secure_zero(u64z, sizeof(u64z));
}
#endif

#if NOXTLS_GCM_TABLE_BYTE_STEP
/**
 * @brief GF(2^128) multiply by H, one state byte per step.
 *
 * Uses 32-bit shift/XOR halves on 32-bit targets (Cortex-M4, RISC-V 32) to avoid
 * 64-bit double-word shift overhead, and skips the initial zero-accumulator shift.
 *
 * @param x In/out 16-byte block (big-endian GHASH operand).
 * @param key Tables H[i] = i * H and H4[i] = H[i] * x^4.
 * @return None.
 */
static void gcm_mult_bytestep(uint8_t *x, const noxtls_ghash_key_t *key)
{
    int i;
#if defined(UINTPTR_MAX) && (UINTPTR_MAX <= 0xFFFFFFFFU)
    uint32_t lo = (uint32_t)x[15] & NOXTLS_GCM_NIBBLE_MASK;
    uint32_t hi = ((uint32_t)x[15] >> NOXTLS_GCM_NIBBLE_BITS) & NOXTLS_GCM_NIBBLE_MASK;
    uint64_t t0 = key->table4[lo][0] ^ key->table[hi][0];
    uint64_t t1 = key->table4[lo][1] ^ key->table[hi][1];
    uint32_t z0h = (uint32_t)(t0 >> 32U);
    uint32_t z0l = (uint32_t)t0;
    uint32_t z1h = (uint32_t)(t1 >> 32U);
    uint32_t z1l = (uint32_t)t1;

    for (i = 14; i >= 0; i--) {
        const uint32_t rem = z1l & 0xFFU;
        lo = (uint32_t)x[i] & NOXTLS_GCM_NIBBLE_MASK;
        hi = ((uint32_t)x[i] >> NOXTLS_GCM_NIBBLE_BITS) & NOXTLS_GCM_NIBBLE_MASK;

        z1l = (z1l >> 8U) | (z1h << 24U);
        z1h = (z1h >> 8U) | (z0l << 24U);
        z0l = (z0l >> 8U) | (z0h << 24U);
        z0h = (z0h >> 8U) ^ ((uint32_t)gcm_last8[rem] << 16U);

        t0 = key->table4[lo][0] ^ key->table[hi][0];
        t1 = key->table4[lo][1] ^ key->table[hi][1];
        z0h ^= (uint32_t)(t0 >> 32U);
        z0l ^= (uint32_t)t0;
        z1h ^= (uint32_t)(t1 >> 32U);
        z1l ^= (uint32_t)t1;
    }

    x[0]  = (uint8_t)(z0h >> 24U);
    x[1]  = (uint8_t)(z0h >> 16U);
    x[2]  = (uint8_t)(z0h >> 8U);
    x[3]  = (uint8_t)z0h;
    x[4]  = (uint8_t)(z0l >> 24U);
    x[5]  = (uint8_t)(z0l >> 16U);
    x[6]  = (uint8_t)(z0l >> 8U);
    x[7]  = (uint8_t)z0l;
    x[8]  = (uint8_t)(z1h >> 24U);
    x[9]  = (uint8_t)(z1h >> 16U);
    x[10] = (uint8_t)(z1h >> 8U);
    x[11] = (uint8_t)z1h;
    x[12] = (uint8_t)(z1l >> 24U);
    x[13] = (uint8_t)(z1l >> 16U);
    x[14] = (uint8_t)(z1l >> 8U);
    x[15] = (uint8_t)z1l;
#else
    uint32_t lo = (uint32_t)x[15] & NOXTLS_GCM_NIBBLE_MASK;
    uint32_t hi = ((uint32_t)x[15] >> NOXTLS_GCM_NIBBLE_BITS) & NOXTLS_GCM_NIBBLE_MASK;
    uint64_t z0 = key->table4[lo][0] ^ key->table[hi][0];
    uint64_t z1 = key->table4[lo][1] ^ key->table[hi][1];

    for (i = 14; i >= 0; i--) {
        const uint32_t rem = (uint32_t)(z1 & 0xFFU);
        lo = (uint32_t)x[i] & NOXTLS_GCM_NIBBLE_MASK;
        hi = ((uint32_t)x[i] >> NOXTLS_GCM_NIBBLE_BITS) & NOXTLS_GCM_NIBBLE_MASK;

        z1 = (z0 << 56U) | (z1 >> 8U);
        z0 = (z0 >> 8U) ^ ((uint64_t)gcm_last8[rem] << NOXTLS_GCM_LAST4_SHIFT);
        z0 ^= key->table4[lo][0] ^ key->table[hi][0];
        z1 ^= key->table4[lo][1] ^ key->table[hi][1];
    }

    ghash_store_be64(&x[0U], z0);
    ghash_store_be64(&x[8U], z1);
#endif
}
#endif
#endif /* NOXTLS_GCM_TABLE_BITS == 4 */

/**
 * @brief Derive the per-operation GHASH key from the hash subkey H.
 */
void noxtls_ghash_key_init(noxtls_ghash_key_t *key, const uint8_t *h)
{
#if NOXTLS_GCM_TABLE_BITS == 4
    unsigned int i;
    unsigned int j;

    key->table[NOXTLS_GCM_HTABLE_H1_INDEX][0] = ghash_load_be64(h);
    key->table[NOXTLS_GCM_HTABLE_H1_INDEX][1] = ghash_load_be64(&h[8U]);

    key->table[0][0] = 0U;
    key->table[0][1] = 0U;

    for (i = NOXTLS_GCM_HTABLE_SIZE / 4U; i > 0U; i >>= 1U) {
        gcm_gen_table_rightshift(key->table[i], key->table[i * 2U]);
    }

    for (i = 2U; i < NOXTLS_GCM_HTABLE_SIZE; i <<= 1U) {
        for (j = 1U; j < i; j += 1U) {
            key->table[i + j][0] = key->table[i][0] ^ key->table[j][0];
            key->table[i + j][1] = key->table[i][1] ^ key->table[j][1];
        }
    }
#if NOXTLS_GCM_TABLE_BYTE_STEP
    for (i = 0U; i < NOXTLS_GCM_HTABLE_SIZE; i += 1U) {
        const uint64_t t0 = key->table[i][0];
        const uint64_t t1 = key->table[i][1];

        key->table4[i][1] = (t0 << 60U) | (t1 >> NOXTLS_GCM_NIBBLE_BITS);
        key->table4[i][0] = (t0 >> NOXTLS_GCM_NIBBLE_BITS) ^
                            ((uint64_t)gcm_last4[(uint32_t)(t1 & NOXTLS_GCM_NIBBLE_MASK)] << NOXTLS_GCM_LAST4_SHIFT);
    }
#endif
#else
    key->h[0] = ghash_load_be64(h);
    key->h[1] = ghash_load_be64(&h[8U]);
#endif
}

/**
 * @brief Multiply x by H with the configured GHASH implementation.
 */
void noxtls_ghash_mul(uint8_t *x, const noxtls_ghash_key_t *key)
{
#if NOXTLS_GCM_TABLE_BITS == 4
#if NOXTLS_GCM_TABLE_BYTE_STEP
#define GCM_MULT_TABLE(x_, key_) gcm_mult_bytestep((x_), (key_))
#else
#define GCM_MULT_TABLE(x_, key_) gcm_mult_smalltable((x_), (const uint64_t (*)[2])(key_)->table)
#endif
#if defined(NOXTLS_GCM_GHASH_SELFCHECK)
    {
        uint8_t ref[NOXTLS_GCM_BLOCK_BYTES];
        noxtls_copy_u8(ref, sizeof(ref), x, (size_t)(NOXTLS_GCM_BLOCK_BYTES));
        gcm_mul_bitserial(ref, key->table[NOXTLS_GCM_HTABLE_H1_INDEX]);
        GCM_MULT_TABLE(x, key);
        if (memcmp(ref, x, NOXTLS_GCM_BLOCK_BYTES) != 0) {
            /* Keep bitserial result if smalltable diverges (debug builds). */
            noxtls_copy_u8(x, (size_t)(NOXTLS_GCM_BLOCK_BYTES), ref, (size_t)(NOXTLS_GCM_BLOCK_BYTES));
        }
        noxtls_secure_zero(ref, sizeof(ref));
    }
#else
    GCM_MULT_TABLE(x, key);
#endif
#else
    gcm_mul_bitserial(x, key->h);
#endif
}

void noxtls_ghash_update(uint8_t *x, const noxtls_ghash_key_t *key, const uint8_t *data, uint32_t blocks)
{
    uint32_t b = 0U;

    for (b = 0U; b < blocks; b += 1U) {
        const uint8_t *blk = &data[(size_t)b * NOXTLS_GCM_BLOCK_BYTES];
        uint32_t xw[4];
        uint32_t dw[4];

        (void)memcpy((uint8_t *)xw, x, sizeof(xw));
        (void)memcpy((uint8_t *)dw, blk, sizeof(dw));
        xw[0] ^= dw[0];
        xw[1] ^= dw[1];
        xw[2] ^= dw[2];
        xw[3] ^= dw[3];
        (void)memcpy(x, (const uint8_t *)xw, sizeof(xw));
        noxtls_ghash_mul(x, key);
    }
}

#endif /* HW vs SW GHASH */

#endif /* any GCM user */

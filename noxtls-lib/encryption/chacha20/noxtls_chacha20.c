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
* File:    noxtls_chacha20.c
* Summary: ChaCha20 Stream Cipher Implementation
*
* Implementation of ChaCha20 as specified in RFC 7539
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stdint.h>
#include <string.h>
#include "common/noxtls_ct.h"
#include "common/noxtls_debug_printf.h"
#include "noxtls_chacha20.h"
#include "noxtls_chacha20_internal.h"

#if NOXTLS_FEATURE_CHACHA20_POLY1305

#if defined(__AVX2__) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86))
#define NOXTLS_CHACHA20_SIMD_AVX2 1
#else
#define NOXTLS_CHACHA20_SIMD_AVX2 0
#endif

#if defined(__SSE2__) && (defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86))
#define NOXTLS_CHACHA20_SIMD_SSE2 1
#else
#define NOXTLS_CHACHA20_SIMD_SSE2 0
#endif

#if defined(__ARM_NEON) && (defined(__aarch64__) || defined(__arm64__) || defined(_M_ARM64) || defined(__arm__)) && \
    (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__))
#define NOXTLS_CHACHA20_SIMD_NEON 1
#else
#define NOXTLS_CHACHA20_SIMD_NEON 0
#endif

/* Cortex-M3/M4/M7/M33 and ARMv7-A Thumb-2 little-endian assembly core.
 * Set -DNOXTLS_CHACHA20_ASM=0 to force the portable C fallback. */
#ifndef NOXTLS_CHACHA20_ASM
#define NOXTLS_CHACHA20_ASM 1
#endif
#if NOXTLS_CHACHA20_ASM && (NOXTLS_CHACHA20_DOUBLE_ROUNDS == 10) && \
    (defined(__GNUC__) || defined(__clang__)) && defined(__arm__) && defined(__thumb2__) && \
    (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__))
#define NOXTLS_CHACHA20_THUMB2 1
#else
#define NOXTLS_CHACHA20_THUMB2 0
#endif

#if NOXTLS_CHACHA20_SIMD_AVX2
#include <immintrin.h>
#elif NOXTLS_CHACHA20_SIMD_SSE2
#include <emmintrin.h>
#if defined(__SSSE3__)
#include <tmmintrin.h>
#endif
#elif NOXTLS_CHACHA20_SIMD_NEON
#include <arm_neon.h>
#endif

#if NOXTLS_CHACHA20_DEBUG
#define NOXTLS_CHACHA20_DEBUG_PRINT(fmt, ...) noxtls_debug_printf((const uint8_t *)"[CHACHA20_DEBUG] " fmt, ##__VA_ARGS__)
#else
/* Directive: empty debug macro expands to (void)0. */
#define NOXTLS_CHACHA20_DEBUG_PRINT(fmt, ...) ((void)0)
#endif

#if defined(__GNUC__) || defined(__clang__)
#define NOXTLS_CHACHA20_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define NOXTLS_CHACHA20_NOINLINE __declspec(noinline)
#else
#define NOXTLS_CHACHA20_NOINLINE
#endif

/* Clear the dead frame of the block functions once per API call: they keep the 16
 * working words (key-dependent keystream state) in automatic variables, part of which
 * compilers spill to the stack. C cannot clear spill slots from inside the function,
 * so the block functions run in their own frames and one larger frame is written
 * over them afterwards. Must exceed the deepest block-function frame (-fstack-usage,
 * GCC 15 / clang: 88 to 96 B at -O1 .. -O3 / -Os on Cortex-M3 / M33, 120 B on
 * Cortex-M0+, 32 to 80 B on arm64; unoptimised: 104 B on Cortex-M33, 240 B on arm64). */
#ifndef NOXTLS_CHACHA20_STACK_BURN
#define NOXTLS_CHACHA20_STACK_BURN 1
#endif
#ifndef NOXTLS_CHACHA20_STACK_BURN_BYTES
#if NOXTLS_CHACHA20_SIMD_AVX2
#if defined(__OPTIMIZE__)
#define NOXTLS_CHACHA20_STACK_BURN_BYTES 512U
#else
#define NOXTLS_CHACHA20_STACK_BURN_BYTES 1024U
#endif
#elif defined(__OPTIMIZE__)
#define NOXTLS_CHACHA20_STACK_BURN_BYTES 256U
#else
#define NOXTLS_CHACHA20_STACK_BURN_BYTES 512U
#endif
#endif

#if NOXTLS_CHACHA20_STACK_BURN && (!NOXTLS_CHACHA20_THUMB2 || NOXTLS_CHACHA20_SIMD_NEON || NOXTLS_FEATURE_XCHACHA20_POLY1305)
#define NOXTLS_CHACHA20_NEED_STACK_BURN_FN 1
#else
#define NOXTLS_CHACHA20_NEED_STACK_BURN_FN 0
#endif

#if NOXTLS_CHACHA20_NEED_STACK_BURN_FN
/**
 * @brief Overwrite the dead stack below the caller (frames of the block functions).
 * @return None.
 */
static NOXTLS_CHACHA20_NOINLINE void chacha20_stack_burn(void)
{
    volatile uint32_t burn[NOXTLS_CHACHA20_STACK_BURN_BYTES / 4U];
    uint32_t i = 0U;

    for (i = 0U; i < (uint32_t)(sizeof(burn) / sizeof(burn[0])); i += 1U) {
        burn[i] = 0U;
    }
}
#endif

/** Rotate a 32-bit word left by a constant 1..31. */
#define CHACHA20_ROTL32(x, n) ((uint32_t)(((x) << (n)) | ((x) >> (32U - (n)))))

/** ChaCha20 quarter round on four word lvalues. */
#define CHACHA20_QR(a, b, c, d) \
    do { \
        (a) += (b); (d) ^= (a); (d) = CHACHA20_ROTL32((d), 16U); \
        (c) += (d); (b) ^= (c); (b) = CHACHA20_ROTL32((b), 12U); \
        (a) += (b); (d) ^= (a); (d) = CHACHA20_ROTL32((d), 8U); \
        (c) += (d); (b) ^= (c); (b) = CHACHA20_ROTL32((b), 7U); \
    } while (0 == 1)

/** Declare the 16 working words x0..x15 and load them from a state array. */
#define CHACHA20_LOAD(st) \
    uint32_t x0 = (st)[0], x1 = (st)[1], x2 = (st)[2], x3 = (st)[3]; \
    uint32_t x4 = (st)[4], x5 = (st)[5], x6 = (st)[6], x7 = (st)[7]; \
    uint32_t x8 = (st)[8], x9 = (st)[9], x10 = (st)[10], x11 = (st)[11]; \
    uint32_t x12 = (st)[12], x13 = (st)[13], x14 = (st)[14], x15 = (st)[15]; \
    uint32_t chacha20_round = 0U

/** The 20 rounds (NOXTLS_CHACHA20_DOUBLE_ROUNDS column + diagonal rounds) on x0..x15. */
#define CHACHA20_ROUNDS() \
    for (chacha20_round = 0U; chacha20_round < (uint32_t)NOXTLS_CHACHA20_DOUBLE_ROUNDS; chacha20_round += 1U) { \
        CHACHA20_QR(x0, x4, x8, x12); \
        CHACHA20_QR(x1, x5, x9, x13); \
        CHACHA20_QR(x2, x6, x10, x14); \
        CHACHA20_QR(x3, x7, x11, x15); \
        CHACHA20_QR(x0, x5, x10, x15); \
        CHACHA20_QR(x1, x6, x11, x12); \
        CHACHA20_QR(x2, x7, x8, x13); \
        CHACHA20_QR(x3, x4, x9, x14); \
    }

/* Little-endian word access. On little-endian targets a fixed-size memcpy is one
 * (unaligned-safe) load or store; compilers do not always merge four byte stores. */
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define NOXTLS_CHACHA20_LE_NATIVE 1
#else
#define NOXTLS_CHACHA20_LE_NATIVE 0
#endif

static inline uint32_t chacha20_load_le32(const uint8_t *p)
{
#if NOXTLS_CHACHA20_LE_NATIVE
    uint32_t w = 0U;
    (void)memcpy((uint8_t *)&w, p, sizeof(w));
    return w;
#else
    return ((uint32_t)p[0]) | (((uint32_t)p[1]) << 8U) | (((uint32_t)p[2]) << 16U) | (((uint32_t)p[3]) << 24U);
#endif
}

static inline void chacha20_store_le32(uint8_t *p, uint32_t w)
{
#if NOXTLS_CHACHA20_LE_NATIVE
    (void)memcpy(p, (const uint8_t *)&w, sizeof(w));
#else
    p[0] = (uint8_t)w;
    p[1] = (uint8_t)(w >> 8U);
    p[2] = (uint8_t)(w >> 16U);
    p[3] = (uint8_t)(w >> 24U);
#endif
}

#if NOXTLS_CHACHA20_SIMD_AVX2
#define CHACHA20_AVX2_QR(a, b, c, d, r16, r8) \
    do { \
        (a) = _mm256_add_epi32((a), (b)); (d) = _mm256_xor_si256((d), (a)); (d) = _mm256_shuffle_epi8((d), (r16)); \
        (c) = _mm256_add_epi32((c), (d)); (b) = _mm256_xor_si256((b), (c)); \
        (b) = _mm256_or_si256(_mm256_slli_epi32((b), 12), _mm256_srli_epi32((b), 20)); \
        (a) = _mm256_add_epi32((a), (b)); (d) = _mm256_xor_si256((d), (a)); (d) = _mm256_shuffle_epi8((d), (r8)); \
        (c) = _mm256_add_epi32((c), (d)); (b) = _mm256_xor_si256((b), (c)); \
        (b) = _mm256_or_si256(_mm256_slli_epi32((b), 7), _mm256_srli_epi32((b), 25)); \
    } while (0 == 1)

#define CHACHA20_AVX2_XOR_ROW(a, b, c, d, in_p, out_p, row_off) \
    do { \
        __m256i t0 = _mm256_unpacklo_epi32((a), (b)); \
        __m256i t1 = _mm256_unpackhi_epi32((a), (b)); \
        __m256i t2 = _mm256_unpacklo_epi32((c), (d)); \
        __m256i t3 = _mm256_unpackhi_epi32((c), (d)); \
        __m256i m0 = _mm256_unpacklo_epi64(t0, t2); \
        __m256i m1 = _mm256_unpackhi_epi64(t0, t2); \
        __m256i m2 = _mm256_unpacklo_epi64(t1, t3); \
        __m256i m3 = _mm256_unpackhi_epi64(t1, t3); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[0U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[0U * 64U + (row_off)]), \
                                       _mm256_castsi256_si128(m0))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[1U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[1U * 64U + (row_off)]), \
                                       _mm256_castsi256_si128(m1))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[2U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[2U * 64U + (row_off)]), \
                                       _mm256_castsi256_si128(m2))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[3U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[3U * 64U + (row_off)]), \
                                       _mm256_castsi256_si128(m3))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[4U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[4U * 64U + (row_off)]), \
                                       _mm256_extracti128_si256(m0, 1))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[5U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[5U * 64U + (row_off)]), \
                                       _mm256_extracti128_si256(m1, 1))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[6U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[6U * 64U + (row_off)]), \
                                       _mm256_extracti128_si256(m2, 1))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[7U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[7U * 64U + (row_off)]), \
                                       _mm256_extracti128_si256(m3, 1))); \
    } while (0 == 1)

/**
 * @brief XOR 8 consecutive 64-byte blocks with ChaCha20 keystream using AVX2.
 */
static NOXTLS_CHACHA20_NOINLINE void chacha20_blocks8_xor_avx2(const uint32_t state[NOXTLS_CHACHA20_STATE_WORDS],
                                                               const uint8_t *input, uint8_t *output)
{
    const __m256i rot16 = _mm256_set_epi8(
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2,
        13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    const __m256i rot8 = _mm256_set_epi8(
        14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3,
        14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3);
    const __m256i init12 = _mm256_add_epi32(_mm256_set1_epi32((int)state[12]),
                                            _mm256_set_epi32(7, 6, 5, 4, 3, 2, 1, 0));
    __m256i x0 = _mm256_set1_epi32((int)state[0]);
    __m256i x1 = _mm256_set1_epi32((int)state[1]);
    __m256i x2 = _mm256_set1_epi32((int)state[2]);
    __m256i x3 = _mm256_set1_epi32((int)state[3]);
    __m256i x4 = _mm256_set1_epi32((int)state[4]);
    __m256i x5 = _mm256_set1_epi32((int)state[5]);
    __m256i x6 = _mm256_set1_epi32((int)state[6]);
    __m256i x7 = _mm256_set1_epi32((int)state[7]);
    __m256i x8 = _mm256_set1_epi32((int)state[8]);
    __m256i x9 = _mm256_set1_epi32((int)state[9]);
    __m256i x10 = _mm256_set1_epi32((int)state[10]);
    __m256i x11 = _mm256_set1_epi32((int)state[11]);
    __m256i x12 = init12;
    __m256i x13 = _mm256_set1_epi32((int)state[13]);
    __m256i x14 = _mm256_set1_epi32((int)state[14]);
    __m256i x15 = _mm256_set1_epi32((int)state[15]);
    uint32_t r = 0U;

    for (r = 0U; r < (uint32_t)NOXTLS_CHACHA20_DOUBLE_ROUNDS; r += 1U) {
        CHACHA20_AVX2_QR(x0, x4, x8, x12, rot16, rot8);
        CHACHA20_AVX2_QR(x1, x5, x9, x13, rot16, rot8);
        CHACHA20_AVX2_QR(x2, x6, x10, x14, rot16, rot8);
        CHACHA20_AVX2_QR(x3, x7, x11, x15, rot16, rot8);
        CHACHA20_AVX2_QR(x0, x5, x10, x15, rot16, rot8);
        CHACHA20_AVX2_QR(x1, x6, x11, x12, rot16, rot8);
        CHACHA20_AVX2_QR(x2, x7, x8, x13, rot16, rot8);
        CHACHA20_AVX2_QR(x3, x4, x9, x14, rot16, rot8);
    }

    x0  = _mm256_add_epi32(x0,  _mm256_set1_epi32((int)state[0]));
    x1  = _mm256_add_epi32(x1,  _mm256_set1_epi32((int)state[1]));
    x2  = _mm256_add_epi32(x2,  _mm256_set1_epi32((int)state[2]));
    x3  = _mm256_add_epi32(x3,  _mm256_set1_epi32((int)state[3]));
    x4  = _mm256_add_epi32(x4,  _mm256_set1_epi32((int)state[4]));
    x5  = _mm256_add_epi32(x5,  _mm256_set1_epi32((int)state[5]));
    x6  = _mm256_add_epi32(x6,  _mm256_set1_epi32((int)state[6]));
    x7  = _mm256_add_epi32(x7,  _mm256_set1_epi32((int)state[7]));
    x8  = _mm256_add_epi32(x8,  _mm256_set1_epi32((int)state[8]));
    x9  = _mm256_add_epi32(x9,  _mm256_set1_epi32((int)state[9]));
    x10 = _mm256_add_epi32(x10, _mm256_set1_epi32((int)state[10]));
    x11 = _mm256_add_epi32(x11, _mm256_set1_epi32((int)state[11]));
    x12 = _mm256_add_epi32(x12, init12);
    x13 = _mm256_add_epi32(x13, _mm256_set1_epi32((int)state[13]));
    x14 = _mm256_add_epi32(x14, _mm256_set1_epi32((int)state[14]));
    x15 = _mm256_add_epi32(x15, _mm256_set1_epi32((int)state[15]));

    CHACHA20_AVX2_XOR_ROW(x0, x1, x2, x3, input, output, 0U);
    CHACHA20_AVX2_XOR_ROW(x4, x5, x6, x7, input, output, 16U);
    CHACHA20_AVX2_XOR_ROW(x8, x9, x10, x11, input, output, 32U);
    CHACHA20_AVX2_XOR_ROW(x12, x13, x14, x15, input, output, 48U);
}
#endif /* NOXTLS_CHACHA20_SIMD_AVX2 */

#if NOXTLS_CHACHA20_SIMD_SSE2
static inline __m128i chacha20_sse2_rotl16(__m128i v)
{
#if defined(__SSSE3__)
    return _mm_shuffle_epi8(v, _mm_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2));
#else
    return _mm_or_si128(_mm_slli_epi32(v, 16), _mm_srli_epi32(v, 16));
#endif
}

static inline __m128i chacha20_sse2_rotl8(__m128i v)
{
#if defined(__SSSE3__)
    return _mm_shuffle_epi8(v, _mm_set_epi8(14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3));
#else
    return _mm_or_si128(_mm_slli_epi32(v, 8), _mm_srli_epi32(v, 24));
#endif
}

#define CHACHA20_SSE2_QR(a, b, c, d) \
    do { \
        (a) = _mm_add_epi32((a), (b)); (d) = _mm_xor_si128((d), (a)); (d) = chacha20_sse2_rotl16(d); \
        (c) = _mm_add_epi32((c), (d)); (b) = _mm_xor_si128((b), (c)); \
        (b) = _mm_or_si128(_mm_slli_epi32((b), 12), _mm_srli_epi32((b), 20)); \
        (a) = _mm_add_epi32((a), (b)); (d) = _mm_xor_si128((d), (a)); (d) = chacha20_sse2_rotl8(d); \
        (c) = _mm_add_epi32((c), (d)); (b) = _mm_xor_si128((b), (c)); \
        (b) = _mm_or_si128(_mm_slli_epi32((b), 7), _mm_srli_epi32((b), 25)); \
    } while (0 == 1)

#define CHACHA20_SSE2_XOR_ROW(a, b, c, d, in_p, out_p, row_off) \
    do { \
        __m128i t0 = _mm_unpacklo_epi32((a), (b)); \
        __m128i t1 = _mm_unpackhi_epi32((a), (b)); \
        __m128i t2 = _mm_unpacklo_epi32((c), (d)); \
        __m128i t3 = _mm_unpackhi_epi32((c), (d)); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[0U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[0U * 64U + (row_off)]), \
                                       _mm_unpacklo_epi64(t0, t2))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[1U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[1U * 64U + (row_off)]), \
                                       _mm_unpackhi_epi64(t0, t2))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[2U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[2U * 64U + (row_off)]), \
                                       _mm_unpacklo_epi64(t1, t3))); \
        _mm_storeu_si128((__m128i *)(void *)&(out_p)[3U * 64U + (row_off)], \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)&(in_p)[3U * 64U + (row_off)]), \
                                       _mm_unpackhi_epi64(t1, t3))); \
    } while (0 == 1)

/**
 * @brief XOR 4 consecutive 64-byte blocks with ChaCha20 keystream using SSE2.
 */
static NOXTLS_CHACHA20_NOINLINE void chacha20_blocks4_xor_sse2(const uint32_t state[NOXTLS_CHACHA20_STATE_WORDS],
                                                               const uint8_t *input, uint8_t *output)
{
    const __m128i init12 = _mm_add_epi32(_mm_set1_epi32((int)state[12]), _mm_set_epi32(3, 2, 1, 0));
    __m128i x0 = _mm_set1_epi32((int)state[0]);
    __m128i x1 = _mm_set1_epi32((int)state[1]);
    __m128i x2 = _mm_set1_epi32((int)state[2]);
    __m128i x3 = _mm_set1_epi32((int)state[3]);
    __m128i x4 = _mm_set1_epi32((int)state[4]);
    __m128i x5 = _mm_set1_epi32((int)state[5]);
    __m128i x6 = _mm_set1_epi32((int)state[6]);
    __m128i x7 = _mm_set1_epi32((int)state[7]);
    __m128i x8 = _mm_set1_epi32((int)state[8]);
    __m128i x9 = _mm_set1_epi32((int)state[9]);
    __m128i x10 = _mm_set1_epi32((int)state[10]);
    __m128i x11 = _mm_set1_epi32((int)state[11]);
    __m128i x12 = init12;
    __m128i x13 = _mm_set1_epi32((int)state[13]);
    __m128i x14 = _mm_set1_epi32((int)state[14]);
    __m128i x15 = _mm_set1_epi32((int)state[15]);
    uint32_t r = 0U;

    for (r = 0U; r < (uint32_t)NOXTLS_CHACHA20_DOUBLE_ROUNDS; r += 1U) {
        CHACHA20_SSE2_QR(x0, x4, x8, x12);
        CHACHA20_SSE2_QR(x1, x5, x9, x13);
        CHACHA20_SSE2_QR(x2, x6, x10, x14);
        CHACHA20_SSE2_QR(x3, x7, x11, x15);
        CHACHA20_SSE2_QR(x0, x5, x10, x15);
        CHACHA20_SSE2_QR(x1, x6, x11, x12);
        CHACHA20_SSE2_QR(x2, x7, x8, x13);
        CHACHA20_SSE2_QR(x3, x4, x9, x14);
    }

    x0  = _mm_add_epi32(x0,  _mm_set1_epi32((int)state[0]));
    x1  = _mm_add_epi32(x1,  _mm_set1_epi32((int)state[1]));
    x2  = _mm_add_epi32(x2,  _mm_set1_epi32((int)state[2]));
    x3  = _mm_add_epi32(x3,  _mm_set1_epi32((int)state[3]));
    x4  = _mm_add_epi32(x4,  _mm_set1_epi32((int)state[4]));
    x5  = _mm_add_epi32(x5,  _mm_set1_epi32((int)state[5]));
    x6  = _mm_add_epi32(x6,  _mm_set1_epi32((int)state[6]));
    x7  = _mm_add_epi32(x7,  _mm_set1_epi32((int)state[7]));
    x8  = _mm_add_epi32(x8,  _mm_set1_epi32((int)state[8]));
    x9  = _mm_add_epi32(x9,  _mm_set1_epi32((int)state[9]));
    x10 = _mm_add_epi32(x10, _mm_set1_epi32((int)state[10]));
    x11 = _mm_add_epi32(x11, _mm_set1_epi32((int)state[11]));
    x12 = _mm_add_epi32(x12, init12);
    x13 = _mm_add_epi32(x13, _mm_set1_epi32((int)state[13]));
    x14 = _mm_add_epi32(x14, _mm_set1_epi32((int)state[14]));
    x15 = _mm_add_epi32(x15, _mm_set1_epi32((int)state[15]));

    CHACHA20_SSE2_XOR_ROW(x0, x1, x2, x3, input, output, 0U);
    CHACHA20_SSE2_XOR_ROW(x4, x5, x6, x7, input, output, 16U);
    CHACHA20_SSE2_XOR_ROW(x8, x9, x10, x11, input, output, 32U);
    CHACHA20_SSE2_XOR_ROW(x12, x13, x14, x15, input, output, 48U);
}
#endif /* NOXTLS_CHACHA20_SIMD_SSE2 */

#if NOXTLS_CHACHA20_SIMD_NEON
#define CHACHA20_NEON_QR(a, b, c, d) \
    do { \
        (a) = vaddq_u32((a), (b)); (d) = veorq_u32((d), (a)); \
        (d) = vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(d))); \
        (c) = vaddq_u32((c), (d)); (b) = veorq_u32((b), (c)); \
        (b) = veorq_u32(vshlq_n_u32((b), 12), vshrq_n_u32((b), 20)); \
        (a) = vaddq_u32((a), (b)); (d) = veorq_u32((d), (a)); \
        (d) = veorq_u32(vshlq_n_u32((d), 8), vshrq_n_u32((d), 24)); \
        (c) = vaddq_u32((c), (d)); (b) = veorq_u32((b), (c)); \
        (b) = veorq_u32(vshlq_n_u32((b), 7), vshrq_n_u32((b), 25)); \
    } while (0 == 1)

#if defined(__aarch64__) || defined(__arm64__) || defined(_M_ARM64)
#define CHACHA20_NEON_XOR_ROW(a, b, c, d, in_p, out_p, row_off) \
    do { \
        uint32x4_t t0 = vzip1q_u32((a), (b)); \
        uint32x4_t t1 = vzip2q_u32((a), (b)); \
        uint32x4_t t2 = vzip1q_u32((c), (d)); \
        uint32x4_t t3 = vzip2q_u32((c), (d)); \
        uint8x16_t m0 = vreinterpretq_u8_u64(vzip1q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2))); \
        uint8x16_t m1 = vreinterpretq_u8_u64(vzip2q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2))); \
        uint8x16_t m2 = vreinterpretq_u8_u64(vzip1q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3))); \
        uint8x16_t m3 = vreinterpretq_u8_u64(vzip2q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3))); \
        vst1q_u8(&(out_p)[0U * 64U + (row_off)], veorq_u8(vld1q_u8(&(in_p)[0U * 64U + (row_off)]), m0)); \
        vst1q_u8(&(out_p)[1U * 64U + (row_off)], veorq_u8(vld1q_u8(&(in_p)[1U * 64U + (row_off)]), m1)); \
        vst1q_u8(&(out_p)[2U * 64U + (row_off)], veorq_u8(vld1q_u8(&(in_p)[2U * 64U + (row_off)]), m2)); \
        vst1q_u8(&(out_p)[3U * 64U + (row_off)], veorq_u8(vld1q_u8(&(in_p)[3U * 64U + (row_off)]), m3)); \
    } while (0 == 1)
#else
#define CHACHA20_NEON_XOR_ROW(a, b, c, d, in_p, out_p, row_off) \
    do { \
        uint32x4x2_t z0 = vzipq_u32((a), (b)); \
        uint32x4x2_t z1 = vzipq_u32((c), (d)); \
        uint8x16_t m0 = vreinterpretq_u8_u32(vcombine_u32(vget_low_u32(z0.val[0]), vget_low_u32(z1.val[0]))); \
        uint8x16_t m1 = vreinterpretq_u8_u32(vcombine_u32(vget_high_u32(z0.val[0]), vget_high_u32(z1.val[0]))); \
        uint8x16_t m2 = vreinterpretq_u8_u32(vcombine_u32(vget_low_u32(z0.val[1]), vget_low_u32(z1.val[1]))); \
        uint8x16_t m3 = vreinterpretq_u8_u32(vcombine_u32(vget_high_u32(z0.val[1]), vget_high_u32(z1.val[1]))); \
        vst1q_u8(&(out_p)[0U * 64U + (row_off)], veorq_u8(vld1q_u8(&(in_p)[0U * 64U + (row_off)]), m0)); \
        vst1q_u8(&(out_p)[1U * 64U + (row_off)], veorq_u8(vld1q_u8(&(in_p)[1U * 64U + (row_off)]), m1)); \
        vst1q_u8(&(out_p)[2U * 64U + (row_off)], veorq_u8(vld1q_u8(&(in_p)[2U * 64U + (row_off)]), m2)); \
        vst1q_u8(&(out_p)[3U * 64U + (row_off)], veorq_u8(vld1q_u8(&(in_p)[3U * 64U + (row_off)]), m3)); \
    } while (0 == 1)
#endif

/**
 * @brief XOR 4 consecutive 64-byte blocks with ChaCha20 keystream using ARM64 NEON.
 */
static NOXTLS_CHACHA20_NOINLINE void chacha20_blocks4_xor_neon(const uint32_t state[NOXTLS_CHACHA20_STATE_WORDS],
                                                               const uint8_t *input, uint8_t *output)
{
    static const uint32_t k_ctr_inc[4] = { 0U, 1U, 2U, 3U };
    const uint32x4_t init12 = vaddq_u32(vdupq_n_u32(state[12]), vld1q_u32(k_ctr_inc));
    uint32x4_t x0 = vdupq_n_u32(state[0]);
    uint32x4_t x1 = vdupq_n_u32(state[1]);
    uint32x4_t x2 = vdupq_n_u32(state[2]);
    uint32x4_t x3 = vdupq_n_u32(state[3]);
    uint32x4_t x4 = vdupq_n_u32(state[4]);
    uint32x4_t x5 = vdupq_n_u32(state[5]);
    uint32x4_t x6 = vdupq_n_u32(state[6]);
    uint32x4_t x7 = vdupq_n_u32(state[7]);
    uint32x4_t x8 = vdupq_n_u32(state[8]);
    uint32x4_t x9 = vdupq_n_u32(state[9]);
    uint32x4_t x10 = vdupq_n_u32(state[10]);
    uint32x4_t x11 = vdupq_n_u32(state[11]);
    uint32x4_t x12 = init12;
    uint32x4_t x13 = vdupq_n_u32(state[13]);
    uint32x4_t x14 = vdupq_n_u32(state[14]);
    uint32x4_t x15 = vdupq_n_u32(state[15]);
    uint32_t r = 0U;

    for (r = 0U; r < (uint32_t)NOXTLS_CHACHA20_DOUBLE_ROUNDS; r += 1U) {
        CHACHA20_NEON_QR(x0, x4, x8, x12);
        CHACHA20_NEON_QR(x1, x5, x9, x13);
        CHACHA20_NEON_QR(x2, x6, x10, x14);
        CHACHA20_NEON_QR(x3, x7, x11, x15);
        CHACHA20_NEON_QR(x0, x5, x10, x15);
        CHACHA20_NEON_QR(x1, x6, x11, x12);
        CHACHA20_NEON_QR(x2, x7, x8, x13);
        CHACHA20_NEON_QR(x3, x4, x9, x14);
    }

    x0  = vaddq_u32(x0,  vdupq_n_u32(state[0]));
    x1  = vaddq_u32(x1,  vdupq_n_u32(state[1]));
    x2  = vaddq_u32(x2,  vdupq_n_u32(state[2]));
    x3  = vaddq_u32(x3,  vdupq_n_u32(state[3]));
    x4  = vaddq_u32(x4,  vdupq_n_u32(state[4]));
    x5  = vaddq_u32(x5,  vdupq_n_u32(state[5]));
    x6  = vaddq_u32(x6,  vdupq_n_u32(state[6]));
    x7  = vaddq_u32(x7,  vdupq_n_u32(state[7]));
    x8  = vaddq_u32(x8,  vdupq_n_u32(state[8]));
    x9  = vaddq_u32(x9,  vdupq_n_u32(state[9]));
    x10 = vaddq_u32(x10, vdupq_n_u32(state[10]));
    x11 = vaddq_u32(x11, vdupq_n_u32(state[11]));
    x12 = vaddq_u32(x12, init12);
    x13 = vaddq_u32(x13, vdupq_n_u32(state[13]));
    x14 = vaddq_u32(x14, vdupq_n_u32(state[14]));
    x15 = vaddq_u32(x15, vdupq_n_u32(state[15]));

    CHACHA20_NEON_XOR_ROW(x0, x1, x2, x3, input, output, 0U);
    CHACHA20_NEON_XOR_ROW(x4, x5, x6, x7, input, output, 16U);
    CHACHA20_NEON_XOR_ROW(x8, x9, x10, x11, input, output, 32U);
    CHACHA20_NEON_XOR_ROW(x12, x13, x14, x15, input, output, 48U);
}
#endif /* NOXTLS_CHACHA20_SIMD_NEON */

#if NOXTLS_CHACHA20_THUMB2
/*
 * Thumb-2 ChaCha20 quarter-round with delayed row-1 (ror #25) and row-3 (ror #24)
 * rotations fused into the ARM barrel shifter of ADD and EOR: 8 single-cycle
 * instructions per quarter-round instead of 12.
 *
 * Register allocation across the 10 double-rounds (14 of 16 state words live):
 *   r0..r3         : x0..x3   (row 0, unrotated)
 *   r4..r7         : x4..x7   (row 1, held as ror(true, 7)  -> true = ror(reg, 25))
 *   r10..r11       : active pair of row 2 ({x10, x11} or {x8, x9}, unrotated)
 *   r8, r9, r12, lr: x12..x15 (row 3, held as ror(true, 8)  -> true = ror(reg, 24))
 *
 * Only 2 words of row 2 are swapped per half-round via 8-byte aligned STRD/LDRD.
 * Feed-forward absorbs the final un-rotation for free (add rd, state_word, reg, ror #25/#24).
 * Unaligned in/out buffers are accessed strictly with word LDR/STR (never LDM/STM/LDRD/STRD).
 * All stack spill slots and scratch registers are zeroed before return.
 */

/**
 * @brief Process @p num_blocks consecutive 64-byte ChaCha20 blocks in Thumb-2 assembly.
 *
 * When @p input is NULL, raw keystream blocks are written to @p output.
 * When @p input is non-NULL, @p output receives @p input XOR keystream (in-place safe).
 * Does not modify @p state; caller advances state[12] by @p num_blocks.
 */
static __attribute__((naked, noinline)) void chacha20_blocks_xor_thumb2(
    const uint32_t state[NOXTLS_CHACHA20_STATE_WORDS] __attribute__((unused)),
    const uint8_t *input __attribute__((unused)),
    uint8_t *output __attribute__((unused)),
    uint32_t num_blocks __attribute__((unused)))
{
    __asm__ volatile (
        ".syntax unified\n\t"
        "cmp r3, #0\n\t"
        "bne 0f\n\t"
        "bx lr\n\t"
        "0:\n\t"
        "push {r4-r11, lr}\n\t"
        "sub sp, sp, #44\n\t"
        /* Stack layout (80 bytes total including pushed regs, 8-byte SP aligned):
         *   [sp, #0..4]   : x8, x9 spill (8-byte aligned)
         *   [sp, #8..12]  : x10, x11 spill (8-byte aligned)
         *   [sp, #16]     : state ptr
         *   [sp, #20]     : input ptr (or NULL)
         *   [sp, #24]     : output ptr
         *   [sp, #28]     : num_blocks remaining
         *   [sp, #32]     : inner loop counter (5 pairs = 10 double-rounds)
         *   [sp, #36]     : current block counter (state[12] + block_idx)
         *   [sp, #40]     : alignment pad
         */
        "ldr r4, [r0, #48]\n\t"
        "strd r0, r1, [sp, #16]\n\t"
        "strd r2, r3, [sp, #24]\n\t"
        "str r4, [sp, #36]\n\t"

        "1:\n\t"
        /* r0 = state ptr on entry to each block */
        "add r1, r0, #32\n\t"
        "ldmia r1, {r2, r3, r10, r11}\n\t"
        "strd r2, r3, [sp, #0]\n\t"
        "add r1, r0, #52\n\t"
        "ldmia r1, {r9, r12, lr}\n\t"
        "ldr r8, [sp, #36]\n\t"
        "movs r1, #5\n\t"
        "str r1, [sp, #32]\n\t"
        "ldmia r0, {r0-r7}\n\t"
        /* Pre-rotate row 1 by ror #7 and row 3 by ror #8 for delayed-rotate QRs. */
        "ror r4, r4, #7\n\t"
        "ror r5, r5, #7\n\t"
        "ror r6, r6, #7\n\t"
        "ror r7, r7, #7\n\t"
        "ror r8, r8, #8\n\t"
        "ror r9, r9, #8\n\t"
        "ror r12, r12, #8\n\t"
        "ror lr, lr, #8\n\t"

        "2:\n\t"
        ".macro chacha20_t2_qr a, b, c, d\n\t"
        "add \\a, \\a, \\b, ror #25\n\t"
        "eor \\d, \\a, \\d, ror #24\n\t"
        "add \\c, \\c, \\d, ror #16\n\t"
        "eor \\b, \\c, \\b, ror #25\n\t"
        "add \\a, \\a, \\b, ror #20\n\t"
        "eor \\d, \\a, \\d, ror #16\n\t"
        "add \\c, \\c, \\d, ror #24\n\t"
        "eor \\b, \\c, \\b, ror #20\n\t"
        ".endm\n\t"
        /* Unrolled by 2 double-rounds (5 iterations = 10 double-rounds = 20 rounds). */
        "chacha20_t2_qr r2, r6, r10, r12\n\t"
        "chacha20_t2_qr r3, r7, r11, lr\n\t"
        "strd r10, r11, [sp, #8]\n\t"
        "ldrd r10, r11, [sp, #0]\n\t"
        "chacha20_t2_qr r0, r4, r10, r8\n\t"
        "chacha20_t2_qr r1, r5, r11, r9\n\t"
        "chacha20_t2_qr r2, r7, r10, r9\n\t"
        "chacha20_t2_qr r3, r4, r11, r12\n\t"
        "strd r10, r11, [sp, #0]\n\t"
        "ldrd r10, r11, [sp, #8]\n\t"
        "chacha20_t2_qr r0, r5, r10, lr\n\t"
        "chacha20_t2_qr r1, r6, r11, r8\n\t"
        "chacha20_t2_qr r2, r6, r10, r12\n\t"
        "chacha20_t2_qr r3, r7, r11, lr\n\t"
        "strd r10, r11, [sp, #8]\n\t"
        "ldrd r10, r11, [sp, #0]\n\t"
        "chacha20_t2_qr r0, r4, r10, r8\n\t"
        "chacha20_t2_qr r1, r5, r11, r9\n\t"
        "chacha20_t2_qr r2, r7, r10, r9\n\t"
        "chacha20_t2_qr r3, r4, r11, r12\n\t"
        "strd r10, r11, [sp, #0]\n\t"
        "ldr r10, [sp, #32]\n\t"
        "subs r10, r10, #1\n\t"
        "str r10, [sp, #32]\n\t"
        "ldrd r10, r11, [sp, #8]\n\t"
        "chacha20_t2_qr r0, r5, r10, lr\n\t"
        "chacha20_t2_qr r1, r6, r11, r8\n\t"
        ".purgem chacha20_t2_qr\n\t"
        "bne 2b\n\t"

        /* Save x10, x11 (x8, x9 are already at [sp, #0..4]); r10, r11 now free. */
        "strd r10, r11, [sp, #8]\n\t"
        "ldr r10, [sp, #16]\n\t"

        /* Feed-forward row 0, row 1 (absorbing ror #25), and row 3 (absorbing ror #24). */
        "ldr r11, [r10, #0]\n\t"
        "add r0, r0, r11\n\t"
        "ldr r11, [r10, #4]\n\t"
        "add r1, r1, r11\n\t"
        "ldr r11, [r10, #8]\n\t"
        "add r2, r2, r11\n\t"
        "ldr r11, [r10, #12]\n\t"
        "add r3, r3, r11\n\t"
        "ldr r11, [r10, #16]\n\t"
        "add r4, r11, r4, ror #25\n\t"
        "ldr r11, [r10, #20]\n\t"
        "add r5, r11, r5, ror #25\n\t"
        "ldr r11, [r10, #24]\n\t"
        "add r6, r11, r6, ror #25\n\t"
        "ldr r11, [r10, #28]\n\t"
        "add r7, r11, r7, ror #25\n\t"
        "ldr r11, [sp, #36]\n\t"
        "add r8, r11, r8, ror #24\n\t"
        "ldr r11, [r10, #52]\n\t"
        "add r9, r11, r9, ror #24\n\t"
        "ldr r11, [r10, #56]\n\t"
        "add r12, r11, r12, ror #24\n\t"
        "ldr r11, [r10, #60]\n\t"
        "add lr, r11, lr, ror #24\n\t"

        /* Branch on input == NULL (raw keystream) vs XOR mode. */
        "ldr r10, [sp, #20]\n\t"
        "cmp r10, #0\n\t"
        "beq 4f\n\t"

        /* XOR mode: unaligned-safe word LDR/STR, in-place safe (read before write). */
        "ldr r11, [r10, #0]\n\t"
        "eor r0, r0, r11\n\t"
        "ldr r11, [sp, #24]\n\t"
        "str r0, [r11, #0]\n\t"
        "ldr r0, [r10, #4]\n\t"
        "eor r1, r1, r0\n\t"
        "str r1, [r11, #4]\n\t"
        "ldr r0, [r10, #8]\n\t"
        "eor r2, r2, r0\n\t"
        "str r2, [r11, #8]\n\t"
        "ldr r0, [r10, #12]\n\t"
        "eor r3, r3, r0\n\t"
        "str r3, [r11, #12]\n\t"
        "ldr r0, [r10, #16]\n\t"
        "eor r4, r4, r0\n\t"
        "str r4, [r11, #16]\n\t"
        "ldr r0, [r10, #20]\n\t"
        "eor r5, r5, r0\n\t"
        "str r5, [r11, #20]\n\t"
        "ldr r0, [r10, #24]\n\t"
        "eor r6, r6, r0\n\t"
        "str r6, [r11, #24]\n\t"
        "ldr r0, [r10, #28]\n\t"
        "eor r7, r7, r0\n\t"
        "str r7, [r11, #28]\n\t"
        "ldr r0, [r10, #48]\n\t"
        "eor r8, r8, r0\n\t"
        "str r8, [r11, #48]\n\t"
        "ldr r0, [r10, #52]\n\t"
        "eor r9, r9, r0\n\t"
        "str r9, [r11, #52]\n\t"
        "ldr r0, [r10, #56]\n\t"
        "eor r12, r12, r0\n\t"
        "str r12, [r11, #56]\n\t"
        "ldr r0, [r10, #60]\n\t"
        "eor lr, lr, r0\n\t"
        "str lr, [r11, #60]\n\t"
        /* Row 2 (x8..x11): feed-forward + XOR + store. */
        "ldr r8, [sp, #16]\n\t"
        "ldmia sp, {r0, r1, r2, r3}\n\t"
        "add r8, r8, #32\n\t"
        "ldmia r8, {r4, r5, r6, r7}\n\t"
        "add r0, r0, r4\n\t"
        "add r1, r1, r5\n\t"
        "add r2, r2, r6\n\t"
        "add r3, r3, r7\n\t"
        "ldr r4, [r10, #32]\n\t"
        "ldr r5, [r10, #36]\n\t"
        "ldr r6, [r10, #40]\n\t"
        "ldr r7, [r10, #44]\n\t"
        "eor r0, r0, r4\n\t"
        "eor r1, r1, r5\n\t"
        "eor r2, r2, r6\n\t"
        "eor r3, r3, r7\n\t"
        "str r0, [r11, #32]\n\t"
        "str r1, [r11, #36]\n\t"
        "str r2, [r11, #40]\n\t"
        "str r3, [r11, #44]\n\t"
        "add r10, r10, #64\n\t"
        "str r10, [sp, #20]\n\t"

        "5:\n\t"
        "add r11, r11, #64\n\t"
        "str r11, [sp, #24]\n\t"
        "ldr r1, [sp, #36]\n\t"
        "add r1, r1, #1\n\t"
        "str r1, [sp, #36]\n\t"
        "ldr r3, [sp, #28]\n\t"
        "subs r3, r3, #1\n\t"
        "str r3, [sp, #28]\n\t"
        "ldr r0, [sp, #16]\n\t"
        "bne 1b\n\t"

        /* Wipe all stack spill slots and caller-saved scratch registers. */
        "movs r0, #0\n\t"
        "movs r1, #0\n\t"
        "strd r0, r1, [sp, #0]\n\t"
        "strd r0, r1, [sp, #8]\n\t"
        "strd r0, r1, [sp, #16]\n\t"
        "strd r0, r1, [sp, #24]\n\t"
        "strd r0, r1, [sp, #32]\n\t"
        "movs r2, #0\n\t"
        "movs r3, #0\n\t"
        "mov r12, r0\n\t"
        "add sp, sp, #44\n\t"
        "pop {r4-r11, pc}\n\t"

        "4:\n\t"
        /* Raw keystream mode (input == NULL): unaligned-safe word STR. */
        "ldr r11, [sp, #24]\n\t"
        "str r0, [r11, #0]\n\t"
        "str r1, [r11, #4]\n\t"
        "str r2, [r11, #8]\n\t"
        "str r3, [r11, #12]\n\t"
        "str r4, [r11, #16]\n\t"
        "str r5, [r11, #20]\n\t"
        "str r6, [r11, #24]\n\t"
        "str r7, [r11, #28]\n\t"
        "str r8, [r11, #48]\n\t"
        "str r9, [r11, #52]\n\t"
        "str r12, [r11, #56]\n\t"
        "str lr, [r11, #60]\n\t"
        "ldr r8, [sp, #16]\n\t"
        "ldmia sp, {r0, r1, r2, r3}\n\t"
        "add r8, r8, #32\n\t"
        "ldmia r8, {r4, r5, r6, r7}\n\t"
        "add r0, r0, r4\n\t"
        "add r1, r1, r5\n\t"
        "add r2, r2, r6\n\t"
        "add r3, r3, r7\n\t"
        "str r0, [r11, #32]\n\t"
        "str r1, [r11, #36]\n\t"
        "str r2, [r11, #40]\n\t"
        "str r3, [r11, #44]\n\t"
        "b 5b\n\t"
    );
}

/**
 * @brief Generate one ChaCha20 block (64 bytes) using the Thumb-2 assembly core.
 */
static void chacha20_block(const uint32_t state[NOXTLS_CHACHA20_STATE_WORDS],
                           uint8_t output[NOXTLS_CHACHA20_BLOCK_SIZE])
{
    __asm__ volatile ("" ::: "memory");
    chacha20_blocks_xor_thumb2(state, NULL, output, 1U);
    __asm__ volatile ("" ::: "memory");
}
#else
/**
 * @brief Generate one ChaCha20 block (64 bytes)
 *
 * @param state Input state (`NOXTLS_CHACHA20_STATE_WORDS` x 32-bit words)
 * @param output Output keystream block (`NOXTLS_CHACHA20_BLOCK_SIZE` bytes)
 */
static NOXTLS_CHACHA20_NOINLINE void chacha20_block(const uint32_t state[NOXTLS_CHACHA20_STATE_WORDS],
                                                    uint8_t output[NOXTLS_CHACHA20_BLOCK_SIZE])
{
    CHACHA20_LOAD(state);

    CHACHA20_ROUNDS()
    chacha20_store_le32(&output[0], x0 + state[0]);
    chacha20_store_le32(&output[4], x1 + state[1]);
    chacha20_store_le32(&output[8], x2 + state[2]);
    chacha20_store_le32(&output[12], x3 + state[3]);
    chacha20_store_le32(&output[16], x4 + state[4]);
    chacha20_store_le32(&output[20], x5 + state[5]);
    chacha20_store_le32(&output[24], x6 + state[6]);
    chacha20_store_le32(&output[28], x7 + state[7]);
    chacha20_store_le32(&output[32], x8 + state[8]);
    chacha20_store_le32(&output[36], x9 + state[9]);
    chacha20_store_le32(&output[40], x10 + state[10]);
    chacha20_store_le32(&output[44], x11 + state[11]);
    chacha20_store_le32(&output[48], x12 + state[12]);
    chacha20_store_le32(&output[52], x13 + state[13]);
    chacha20_store_le32(&output[56], x14 + state[14]);
    chacha20_store_le32(&output[60], x15 + state[15]);
}

/**
 * @brief XOR one whole 64-byte block of input with the keystream block of @p state.
 *
 * The keystream words go from the working variables straight into the output: no
 * keystream buffer is involved.
 *
 * @param state Input state (`NOXTLS_CHACHA20_STATE_WORDS` x 32-bit words)
 * @param input 64 input bytes
 * @param output 64 output bytes (may be the same buffer as @p input)
 */
static NOXTLS_CHACHA20_NOINLINE void chacha20_block_xor(const uint32_t state[NOXTLS_CHACHA20_STATE_WORDS],
                                                        const uint8_t *input, uint8_t *output)
{
    CHACHA20_LOAD(state);

    CHACHA20_ROUNDS()
    chacha20_store_le32(&output[0], chacha20_load_le32(&input[0]) ^ (x0 + state[0]));
    chacha20_store_le32(&output[4], chacha20_load_le32(&input[4]) ^ (x1 + state[1]));
    chacha20_store_le32(&output[8], chacha20_load_le32(&input[8]) ^ (x2 + state[2]));
    chacha20_store_le32(&output[12], chacha20_load_le32(&input[12]) ^ (x3 + state[3]));
    chacha20_store_le32(&output[16], chacha20_load_le32(&input[16]) ^ (x4 + state[4]));
    chacha20_store_le32(&output[20], chacha20_load_le32(&input[20]) ^ (x5 + state[5]));
    chacha20_store_le32(&output[24], chacha20_load_le32(&input[24]) ^ (x6 + state[6]));
    chacha20_store_le32(&output[28], chacha20_load_le32(&input[28]) ^ (x7 + state[7]));
    chacha20_store_le32(&output[32], chacha20_load_le32(&input[32]) ^ (x8 + state[8]));
    chacha20_store_le32(&output[36], chacha20_load_le32(&input[36]) ^ (x9 + state[9]));
    chacha20_store_le32(&output[40], chacha20_load_le32(&input[40]) ^ (x10 + state[10]));
    chacha20_store_le32(&output[44], chacha20_load_le32(&input[44]) ^ (x11 + state[11]));
    chacha20_store_le32(&output[48], chacha20_load_le32(&input[48]) ^ (x12 + state[12]));
    chacha20_store_le32(&output[52], chacha20_load_le32(&input[52]) ^ (x13 + state[13]));
    chacha20_store_le32(&output[56], chacha20_load_le32(&input[56]) ^ (x14 + state[14]));
    chacha20_store_le32(&output[60], chacha20_load_le32(&input[60]) ^ (x15 + state[15]));
}
#endif /* NOXTLS_CHACHA20_THUMB2 */

#if NOXTLS_FEATURE_XCHACHA20_POLY1305
/**
 * @brief HChaCha20 core: the 20 rounds on @p state, words 0..3 and 12..15 out, no feed-forward.
 *
 * @param state Input state (constants, key, 16-byte nonce).
 * @param subkey Output, 32 bytes.
 * @return None.
 */
static NOXTLS_CHACHA20_NOINLINE void chacha20_hblock(const uint32_t state[NOXTLS_CHACHA20_STATE_WORDS], uint8_t *subkey)
{
    CHACHA20_LOAD(state);

    CHACHA20_ROUNDS()
    chacha20_store_le32(&subkey[0], x0);
    chacha20_store_le32(&subkey[4], x1);
    chacha20_store_le32(&subkey[8], x2);
    chacha20_store_le32(&subkey[12], x3);
    chacha20_store_le32(&subkey[16], x12);
    chacha20_store_le32(&subkey[20], x13);
    chacha20_store_le32(&subkey[24], x14);
    chacha20_store_le32(&subkey[28], x15);
    (void)x4; (void)x5; (void)x6; (void)x7; (void)x8; (void)x9; (void)x10; (void)x11;
}

noxtls_return_t noxtls_hchacha20(const uint8_t *key, const uint8_t *nonce, uint8_t *subkey)
{
    uint32_t state[NOXTLS_CHACHA20_STATE_WORDS];
    uint32_t i;

    if ((key == NULL) || (nonce == NULL) || (subkey == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    state[0] = 0x61707865U;
    state[1] = 0x3320646eU;
    state[2] = 0x79622d32U;
    state[3] = 0x6b206574U;
    for (i = 0U; i < 8U; i += 1U) {
        state[4U + i] = ((uint32_t)key[4U * i]) | (((uint32_t)key[(4U * i) + 1U]) << 8U) |
                        (((uint32_t)key[(4U * i) + 2U]) << 16U) | (((uint32_t)key[(4U * i) + 3U]) << 24U);
    }
    for (i = 0U; i < 4U; i += 1U) {
        state[12U + i] = ((uint32_t)nonce[4U * i]) | (((uint32_t)nonce[(4U * i) + 1U]) << 8U) |
                         (((uint32_t)nonce[(4U * i) + 2U]) << 16U) | (((uint32_t)nonce[(4U * i) + 3U]) << 24U);
    }

    chacha20_hblock(state, subkey);
    noxtls_secure_zero(state, sizeof(state));
#if NOXTLS_CHACHA20_STACK_BURN
    chacha20_stack_burn();
#endif
    return NOXTLS_RETURN_SUCCESS;
}
#endif

/**
 * @brief Initialize ChaCha20 context
 */
noxtls_return_t noxtls_chacha20_init(noxtls_chacha20_context_t *ctx,
                  const uint8_t *key,
                  const uint8_t *nonce,
                  uint64_t counter)
{
    /* ChaCha20 constants (Rule 8.9). */
    /* ChaCha20 Constants */
    static const uint32_t NOXTLS_CHACHA20_CONSTANTS[4] = {
        0x61707865U,  /* "expa" */
        0x3320646eU,  /* "nd 3" */
        0x79622d32U,  /* "2-by" */
        0x6b206574U   /* "te k" */
    };


/* High bit of keystream_pos marks 32-bit block counter exhaustion (RFC 8439, NX-B50). */
#define NOXTLS_CHACHA20_EXHAUSTED_FLAG (0x80000000U)

    if ((ctx == NULL) || (key == NULL) || (nonce == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (counter > (uint64_t)UINT32_MAX) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    /* Initialize state according to RFC 7539 / RFC 8439 */
    /* State layout: constants(4) + key(8) + block_counter(1) + nonce(3) = NOXTLS_CHACHA20_STATE_WORDS words */

    /* Constants (4 words) */
    ctx->state[0] = NOXTLS_CHACHA20_CONSTANTS[0];
    ctx->state[1] = NOXTLS_CHACHA20_CONSTANTS[1];
    ctx->state[2] = NOXTLS_CHACHA20_CONSTANTS[2];
    ctx->state[3] = NOXTLS_CHACHA20_CONSTANTS[3];

    /* Key (8 words = 32 bytes, little-endian) */
    ctx->state[4] = ((uint32_t)key[0]) | (((uint32_t)key[1]) << 8U) | (((uint32_t)key[2]) << 16U) | (((uint32_t)key[3]) << 24U);
    ctx->state[5] = ((uint32_t)key[4]) | (((uint32_t)key[5]) << 8U) | (((uint32_t)key[6]) << 16U) | (((uint32_t)key[7]) << 24U);
    ctx->state[6] = ((uint32_t)key[8]) | (((uint32_t)key[9]) << 8U) | (((uint32_t)key[10]) << 16U) | (((uint32_t)key[11]) << 24U);
    ctx->state[7] = ((uint32_t)key[12]) | (((uint32_t)key[13]) << 8U) | (((uint32_t)key[14]) << 16U) | (((uint32_t)key[15]) << 24U);
    ctx->state[8] = ((uint32_t)key[16]) | (((uint32_t)key[17]) << 8U) | (((uint32_t)key[18]) << 16U) | (((uint32_t)key[19]) << 24U);
    ctx->state[9] = ((uint32_t)key[20]) | (((uint32_t)key[21]) << 8U) | (((uint32_t)key[22]) << 16U) | (((uint32_t)key[23]) << 24U);
    ctx->state[10] = ((uint32_t)key[24]) | (((uint32_t)key[25]) << 8U) | (((uint32_t)key[26]) << 16U) | (((uint32_t)key[27]) << 24U);
    ctx->state[11] = ((uint32_t)key[28]) | (((uint32_t)key[29]) << 8U) | (((uint32_t)key[30]) << 16U) | (((uint32_t)key[31]) << 24U);

    /* Block counter (1 word = 32-bit, validated <= UINT32_MAX above) */
    ctx->state[12] = (uint32_t)counter;

    /* Nonce (3 words = 12 bytes, little-endian) */
    ctx->state[13] = ((uint32_t)nonce[0]) | (((uint32_t)nonce[1]) << 8U) | (((uint32_t)nonce[2]) << 16U) | (((uint32_t)nonce[3]) << 24U);
    ctx->state[14] = ((uint32_t)nonce[4]) | (((uint32_t)nonce[5]) << 8U) | (((uint32_t)nonce[6]) << 16U) | (((uint32_t)nonce[7]) << 24U);
    ctx->state[15] = ((uint32_t)nonce[8]) | (((uint32_t)nonce[9]) << 8U) | (((uint32_t)nonce[10]) << 16U) | (((uint32_t)nonce[11]) << 24U);

    /* Key, counter and nonce live only in state[]; no separate copies are kept. */
    ctx->keystream_pos = NOXTLS_CHACHA20_BLOCK_SIZE; /* Force generation of first block */

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Generate next keystream block
 */
static noxtls_return_t chacha20_generate_keystream(noxtls_chacha20_context_t *ctx)
{
    if ((ctx->keystream_pos & NOXTLS_CHACHA20_EXHAUSTED_FLAG) != 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    chacha20_block(ctx->state, ctx->keystream);

    /* Increment 32-bit block counter; flag exhaustion if it wraps to 0. */
    ctx->state[12] += 1U;
    if (ctx->state[12] == 0U) {
        ctx->keystream_pos = NOXTLS_CHACHA20_EXHAUSTED_FLAG;
    } else {
        ctx->keystream_pos = 0U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Generate block 0 into poly_key (first 32 bytes) and advance counter to 1 without stack burn.
 */
noxtls_return_t noxtls_chacha20_poly1305_key_noburn_internal(noxtls_chacha20_context_t *ctx,
                                                             uint8_t poly_key[32])
{
    uint8_t block0[NOXTLS_CHACHA20_BLOCK_SIZE];

    if ((ctx == NULL) || (poly_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    chacha20_block(ctx->state, block0);
    noxtls_copy_u8(poly_key, 32U, block0, 32U);
    noxtls_secure_zero(block0, sizeof(block0));
    ctx->state[12] += 1U;
    ctx->keystream_pos = (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Wipe the dead stack of the ChaCha20 block functions.
 */
void noxtls_chacha20_wipe_stack_internal(void)
{
#if NOXTLS_CHACHA20_STACK_BURN && (!NOXTLS_CHACHA20_THUMB2 || NOXTLS_CHACHA20_SIMD_NEON)
    chacha20_stack_burn();
#endif
}

/**
 * @brief Encrypt/Decrypt data using ChaCha20
 */
noxtls_return_t noxtls_chacha20_process(noxtls_chacha20_context_t *ctx,
                     const uint8_t *input,
                     uint8_t *output,
                     uint32_t input_len)
{
    uint32_t i = 0U;
    uint32_t pos = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((ctx == NULL) || (input == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    /* Bytes left in the current keystream block. */
    pos = ctx->keystream_pos & (~NOXTLS_CHACHA20_EXHAUSTED_FLAG);
    while ((i < input_len) && (pos < (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE)) {
        output[i] = (uint8_t)(input[i] ^ ctx->keystream[pos]);
        i += 1U;
        pos += 1U;
    }
    ctx->keystream_pos = (ctx->keystream_pos & NOXTLS_CHACHA20_EXHAUSTED_FLAG) | pos;

#if NOXTLS_CHACHA20_SIMD_AVX2
    while ((rc == NOXTLS_RETURN_SUCCESS) &&
           ((input_len - i) >= (8U * (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE)) &&
           ((ctx->keystream_pos & NOXTLS_CHACHA20_EXHAUSTED_FLAG) == 0U) &&
           (ctx->state[12] <= (UINT32_MAX - 7U))) {
        chacha20_blocks8_xor_avx2(ctx->state, &input[i], &output[i]);
        ctx->state[12] += 8U;
        ctx->keystream_pos = (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE |
                             ((ctx->state[12] == 0U) ? NOXTLS_CHACHA20_EXHAUSTED_FLAG : 0U);
        i += 8U * (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE;
    }
#endif

#if NOXTLS_CHACHA20_SIMD_SSE2
    while ((rc == NOXTLS_RETURN_SUCCESS) &&
           ((input_len - i) >= (4U * (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE)) &&
           ((ctx->keystream_pos & NOXTLS_CHACHA20_EXHAUSTED_FLAG) == 0U) &&
           (ctx->state[12] <= (UINT32_MAX - 3U))) {
        chacha20_blocks4_xor_sse2(ctx->state, &input[i], &output[i]);
        ctx->state[12] += 4U;
        ctx->keystream_pos = (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE |
                             ((ctx->state[12] == 0U) ? NOXTLS_CHACHA20_EXHAUSTED_FLAG : 0U);
        i += 4U * (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE;
    }
#elif NOXTLS_CHACHA20_SIMD_NEON
    while ((rc == NOXTLS_RETURN_SUCCESS) &&
           ((input_len - i) >= (4U * (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE)) &&
           ((ctx->keystream_pos & NOXTLS_CHACHA20_EXHAUSTED_FLAG) == 0U) &&
           (ctx->state[12] <= (UINT32_MAX - 3U))) {
        chacha20_blocks4_xor_neon(ctx->state, &input[i], &output[i]);
        ctx->state[12] += 4U;
        ctx->keystream_pos = (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE |
                             ((ctx->state[12] == 0U) ? NOXTLS_CHACHA20_EXHAUSTED_FLAG : 0U);
        i += 4U * (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE;
    }
#endif

    /* Whole blocks: keystream words are XORed straight into the output. The counter
     * steps exactly as in chacha20_generate_keystream(); the exhausted state leaves
     * keystream_pos at "block used up" plus the flag. */
#if NOXTLS_CHACHA20_THUMB2
    if ((rc == NOXTLS_RETURN_SUCCESS) && ((input_len - i) >= (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE)) {
        if ((ctx->keystream_pos & NOXTLS_CHACHA20_EXHAUSTED_FLAG) != 0U) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        } else {
            uint32_t blocks = (input_len - i) / (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE;
            uint32_t avail_minus_1 = UINT32_MAX - ctx->state[12];
            if ((blocks - 1U) > avail_minus_1) {
                blocks = avail_minus_1 + 1U;
            }
            __asm__ volatile ("" ::: "memory");
            chacha20_blocks_xor_thumb2(ctx->state, &input[i], &output[i], blocks);
            __asm__ volatile ("" ::: "memory");
            ctx->state[12] += blocks;
            ctx->keystream_pos = (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE |
                                 ((ctx->state[12] == 0U) ? NOXTLS_CHACHA20_EXHAUSTED_FLAG : 0U);
            i += blocks * (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE;
            if ((input_len - i) >= (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE) {
                rc = NOXTLS_RETURN_INVALID_PARAM;
            }
        }
    }
#else
    while ((rc == NOXTLS_RETURN_SUCCESS) && ((input_len - i) >= (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE)) {
        if ((ctx->keystream_pos & NOXTLS_CHACHA20_EXHAUSTED_FLAG) != 0U) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        } else {
            chacha20_block_xor(ctx->state, &input[i], &output[i]);
            ctx->state[12] += 1U;
            ctx->keystream_pos = (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE |
                                 ((ctx->state[12] == 0U) ? NOXTLS_CHACHA20_EXHAUSTED_FLAG : 0U);
            i += (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE;
        }
    }
#endif

    /* Tail: one more keystream block, kept in the context for the next call. */
    if ((rc == NOXTLS_RETURN_SUCCESS) && (i < input_len)) {
        rc = chacha20_generate_keystream(ctx);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            pos = 0U;
            while ((input_len - i) >= 4U) {
                chacha20_store_le32(&output[i], chacha20_load_le32(&input[i]) ^ chacha20_load_le32(&ctx->keystream[pos]));
                i += 4U;
                pos += 4U;
            }
            while (i < input_len) {
                output[i] = (uint8_t)(input[i] ^ ctx->keystream[pos]);
                i += 1U;
                pos += 1U;
            }
            ctx->keystream_pos = (ctx->keystream_pos & NOXTLS_CHACHA20_EXHAUSTED_FLAG) | pos;
        }
    }
#if NOXTLS_CHACHA20_STACK_BURN && (!NOXTLS_CHACHA20_THUMB2 || NOXTLS_CHACHA20_SIMD_NEON)
    chacha20_stack_burn();
#endif
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(output, (size_t)input_len);
        return rc;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Encrypt data using ChaCha20 (convenience function)
 */
noxtls_return_t noxtls_chacha20_encrypt(const uint8_t *key,
                     const uint8_t *nonce,
                     uint64_t counter,
                     const uint8_t *input,
                     uint32_t input_len,
                     uint8_t *output)
{
    noxtls_chacha20_context_t ctx;
    noxtls_return_t r = NOXTLS_RETURN_FAILED;

    (void)memset(&ctx, 0, sizeof(ctx));

    if ((key == NULL) || (nonce == NULL) || (input == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    r = noxtls_chacha20_init(&ctx, key, nonce, counter);
    if (r == NOXTLS_RETURN_SUCCESS) {
        r = noxtls_chacha20_process(&ctx, input, output, input_len);
    }
    /* The state holds the key and the keystream block: never leave them behind. */
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return r;
}

/**
 * @brief Decrypt data using ChaCha20 (convenience function)
 */
noxtls_return_t noxtls_chacha20_decrypt(const uint8_t *key,
                     const uint8_t *nonce,
                     uint64_t counter,
                     const uint8_t *input,
                     uint32_t input_len,
                     uint8_t *output)
{
    /* ChaCha20 encryption and decryption are identical */
    return noxtls_chacha20_encrypt(key, nonce, counter, input, input_len, output);
}

/**
 * @brief Self-test function
 * 
 * Tests against known test vectors from RFC 7539
 */
noxtls_return_t noxtls_chacha20_self_test(void)
{
    /* Test Vector from RFC 7539 Section 2.3.2 */
    const uint8_t test_key[32] = {
        0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0aU, 0x0bU, 0x0cU, 0x0dU, 0x0eU, 0x0fU,
        0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U,
        0x18U, 0x19U, 0x1aU, 0x1bU, 0x1cU, 0x1dU, 0x1eU, 0x1fU
    };

    /* RFC 7539/8439 Section 2.3.2: Nonce = 00:00:00:09:00:00:00:4a:00:00:00:00 */
    const uint8_t test_nonce[12] = {
        0x00U, 0x00U, 0x00U, 0x09U, 0x00U, 0x00U, 0x00U, 0x4aU,
        0x00U, 0x00U, 0x00U, 0x00U
    };

    const uint64_t test_counter = 1U;

    const uint8_t expected_keystream[NOXTLS_CHACHA20_BLOCK_SIZE] = {
        0x10U, 0xf1U, 0xe7U, 0xe4U, 0xd1U, 0x3bU, 0x59U, 0x15U,
        0x50U, 0x0fU, 0xddU, 0x1fU, 0xa3U, 0x20U, 0x71U, 0xc4U,
        0xc7U, 0xd1U, 0xf4U, 0xc7U, 0x33U, 0xc0U, 0x68U, 0x03U,
        0x04U, 0x22U, 0xaaU, 0x9aU, 0xc3U, 0xd4U, 0x6cU, 0x4eU,
        0xd2U, 0x82U, 0x64U, 0x46U, 0x07U, 0x9fU, 0xaaU, 0x09U,
        0x14U, 0xc2U, 0xd7U, 0x05U, 0xd9U, 0x8bU, 0x02U, 0xa2U,
        0xb5U, 0x12U, 0x9cU, 0xd1U, 0xdeU, 0x16U, 0x4eU, 0xb9U,
        0xcbU, 0xd0U, 0x83U, 0xe8U, 0xa2U, 0x50U, 0x3cU, 0x4eU
    };

    uint8_t keystream[NOXTLS_CHACHA20_BLOCK_SIZE];
    noxtls_chacha20_context_t ctx;
    uint32_t i = 0U;

    NOXTLS_CHACHA20_DEBUG_PRINT("Running ChaCha20 self-test...\n");

    /* Initialize context */
    if (noxtls_chacha20_init(&ctx, test_key, test_nonce, test_counter) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_debug_printf((const uint8_t *)"ChaCha20 self-test FAILED: Initialization failed\n");
        return NOXTLS_RETURN_FAILED;
    }

    /* Generate first keystream block */
    if (chacha20_generate_keystream(&ctx) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_debug_printf((const uint8_t *)"ChaCha20 self-test FAILED: Keystream generation failed\n");
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(keystream, sizeof(keystream), ctx.keystream, (size_t)NOXTLS_CHACHA20_BLOCK_SIZE);

    /* Compare with expected output */
    for (i = 0U; i < (uint32_t)NOXTLS_CHACHA20_BLOCK_SIZE; i += 1U) {
        if (keystream[i] != expected_keystream[i]) {
            (void)noxtls_debug_printf((const uint8_t *)"ChaCha20 self-test FAILED: Mismatch at byte %u\n", i);
            (void)noxtls_debug_printf((const uint8_t *)"  Expected: 0x%02x, Got: 0x%02x\n", expected_keystream[i], keystream[i]);
            return NOXTLS_RETURN_FAILED;
        }
    }

    NOXTLS_CHACHA20_DEBUG_PRINT("ChaCha20 self-test PASSED\n");
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_CHACHA20_POLY1305 */

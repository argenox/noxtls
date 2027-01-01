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
* File:    noxtls_chacha20_poly1305.c
* Summary: ChaCha20-Poly1305 Authenticated Encryption Implementation
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stdint.h>
#include <string.h>
#include "common/noxtls_accel_port.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_debug_printf.h"
#include "noxtls_chacha20_poly1305.h"
#include "noxtls_chacha20_internal.h"

#if NOXTLS_FEATURE_CHACHA20_POLY1305

#if NOXTLS_CHACHA20_POLY1305_DEBUG
#define NOXTLS_CHACHA20_POLY1305_DEBUG_PRINT(fmt, ...) (void)noxtls_debug_printf((const uint8_t *)"[CHACHA20_POLY1305_DEBUG] " fmt, ##__VA_ARGS__)
#else
#define NOXTLS_CHACHA20_POLY1305_DEBUG_PRINT(fmt, ...) ((void)0)
#endif

/* Poly1305 modulus: 2^130 - 5 */
#define POLY1305_P ((uint64_t)0x3FFFFFFFFFFFFFFFULL)

/* 32x32->64 limb products. Cortex-M3 (ARMv7-M) UMULL/UMLAL terminate early
 * for small operands (Cortex-M3 TRM: 3-5 / 4-7 cycles depending on operand
 * magnitude), so there the product is built from four 16x16->32 MULs, which
 * take a fixed single cycle. Cortex-M4/M7/M33 long multiplies are fixed-time. */
#ifndef NOXTLS_POLY1305_SPLIT_MUL
#if defined(__ARM_ARCH_7M__)
#define NOXTLS_POLY1305_SPLIT_MUL 1
#else
#define NOXTLS_POLY1305_SPLIT_MUL 0
#endif
#endif

#if NOXTLS_POLY1305_SPLIT_MUL
/**
 * @brief Fixed-time 32x32->64 multiply from 16-bit halves.
 *
 * @param a First factor.
 * @param b Second factor.
 * @return a * b.
 */
static uint64_t poly1305_mul(uint32_t a, uint32_t b)
{
    uint32_t al = a & 0xFFFFU;
    uint32_t ah = a >> 16U;
    uint32_t bl = b & 0xFFFFU;
    uint32_t bh = b >> 16U;
    uint32_t ll = 0U;
    uint32_t lh = 0U;
    uint32_t hl = 0U;
    uint32_t hh = 0U;
    uint64_t mid = 0U;

#if defined(__GNUC__) || defined(__clang__)
    /* Hide the 16-bit operand ranges: otherwise GCC proves each product fits
     * in 32 bits and folds the pieces back into UMULL/UMLAL. */
    __asm__ ("" : "+r"(al), "+r"(ah), "+r"(bl), "+r"(bh));
#endif
    ll = al * bl;
    lh = al * bh;
    hl = ah * bl;
    hh = ah * bh;
    mid = (uint64_t)lh + (uint64_t)hl;
    return ((uint64_t)hh << 32U) + (mid << 16U) + (uint64_t)ll;
}
#define POLY1305_MUL(a, b) poly1305_mul((a), (b))
#else
#define POLY1305_MUL(a, b) ((uint64_t)(a) * (uint64_t)(b))
#endif

/* Clear the dead frame of poly1305_blocks()/final after use: r0..r4 and
 * s1..s4 are spilled there on Cortex-M (all of r on M0+), and r with one
 * public tag gives s, i.e. the one-time key. The work runs in a non-inlined
 * frame and a larger frame is written over it from the same caller. */
/* Must exceed the deepest frame of poly1305_blocks_impl() / poly1305_final_impl()
 * (measured values below). */
#ifndef NOXTLS_POLY1305_STACK_BURN_BYTES
#if !defined(__OPTIMIZE__)
/* Unoptimised: 880 B on Cortex-M33, 176 B on arm64. */
#define NOXTLS_POLY1305_STACK_BURN_BYTES 1280U
#elif (defined(__SIZEOF_POINTER__) && (__SIZEOF_POINTER__ >= 8)) || \
      ((defined(__ARM_ARCH_7EM__) || defined(__ARM_ARCH_8M_MAIN__) || defined(__ARM_ARCH_8_1M_MAIN__)) && \
       !NOXTLS_POLY1305_SPLIT_MUL)
/* Optimised, 64-bit targets and Arm M-profile cores with a single-instruction 32x32->64
 * multiply (-fstack-usage, GCC 15 / clang, -O1 .. -O3 / -Os): poly1305_blocks_impl()
 * 88 to 96 B on Cortex-M33, 32 B on arm64; poly1305_final_impl() 32 to 48 B. */
#define NOXTLS_POLY1305_STACK_BURN_BYTES 256U
#else
/* Optimised, other 32-bit targets: 320 B on Cortex-M0+ (plus the 64-bit multiply helper),
 * 104 to 200 B plus poly1305_mul() on Cortex-M3. */
#define NOXTLS_POLY1305_STACK_BURN_BYTES 512U
#endif
#endif
#if defined(__GNUC__) || defined(__clang__)
#define NOXTLS_POLY1305_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define NOXTLS_POLY1305_NOINLINE __declspec(noinline)
#else
#define NOXTLS_POLY1305_NOINLINE
#endif

/**
 * @brief Overwrite the dead stack below the caller (see above).
 *
 * @return None.
 */
static NOXTLS_POLY1305_NOINLINE void poly1305_stack_burn(void)
{
    volatile uint32_t burn[NOXTLS_POLY1305_STACK_BURN_BYTES / 4U];
    uint32_t i = 0U;

    for (i = 0U; i < (uint32_t)(sizeof(burn) / sizeof(burn[0])); i += 1U) {
        burn[i] = 0U;
    }
}

#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define NOXTLS_POLY1305_LE_NATIVE 1
#else
#define NOXTLS_POLY1305_LE_NATIVE 0
#endif

#if defined(__SIZEOF_INT128__) && !NOXTLS_POLY1305_SPLIT_MUL
#define NOXTLS_POLY1305_RADIX64 1
#else
#define NOXTLS_POLY1305_RADIX64 0
#endif

/* Cortex-M4/M7/M33 and ARMv7-A Thumb-2 DSP (UMAAL) Poly1305 block core.
 * Set -DNOXTLS_POLY1305_ASM=0 to force the portable C fallback. */
#ifndef NOXTLS_POLY1305_ASM
#define NOXTLS_POLY1305_ASM 1
#endif
#if NOXTLS_POLY1305_ASM && (defined(__GNUC__) || defined(__clang__)) && \
    defined(__arm__) && defined(__thumb2__) && defined(__ARM_FEATURE_DSP) && \
    !NOXTLS_POLY1305_SPLIT_MUL && \
    (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__))
#define NOXTLS_POLY1305_THUMB2_UMAAL 1
#else
#define NOXTLS_POLY1305_THUMB2_UMAAL 0
#endif

/**
 * @brief Load the 32-bit little-endian value
 * 
 * @param[in] p The pointer to the value to load.
 * @return The loaded value.
 */
static inline uint32_t poly1305_load_le32(const uint8_t *p)
{
#if NOXTLS_POLY1305_LE_NATIVE
    uint32_t w = 0U;
    (void)memcpy((uint8_t *)&w, p, sizeof(w));
    return w;
#else
    return ((uint32_t)p[0])
         | (((uint32_t)p[1]) << 8U)
         | (((uint32_t)p[2]) << 16U)
         | (((uint32_t)p[3]) << 24U);
#endif
}

#if NOXTLS_POLY1305_RADIX64
static inline uint64_t poly1305_load_le64(const uint8_t *p)
{
#if NOXTLS_POLY1305_LE_NATIVE
    uint64_t w = 0U;
    (void)memcpy((uint8_t *)&w, p, sizeof(w));
    return w;
#else
    return ((uint64_t)p[0])         | (((uint64_t)p[1]) << 8U)  |
           (((uint64_t)p[2]) << 16U) | (((uint64_t)p[3]) << 24U) |
           (((uint64_t)p[4]) << 32U) | (((uint64_t)p[5]) << 40U) |
           (((uint64_t)p[6]) << 48U) | (((uint64_t)p[7]) << 56U);
#endif
}
#endif

/**
 * @brief Initialize Poly1305 context from a 32-byte one-time key (RFC 8439: r || pad).
 * @param[out] ctx Poly1305 state to reset and fill; must not be NULL.
 * @param[in]  key 32-byte secret (`r` in little-endian clamped form in first 16 bytes, `s` pad in last 16).
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx or @p key is NULL.
 */
noxtls_return_t noxtls_poly1305_init(noxtls_poly1305_context_t *ctx, const uint8_t *key)
{
    if ((ctx == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    /* Keep field prime symbol referenced (the limb form uses equivalent reductions). */
    (void)POLY1305_P;

    /* r as four 32-bit limbs, clamped (RFC 8439, 2.5.1): r < 2^124, the top four bits of
     * every limb and the low two bits of limbs 1..3 are zero. */
    ctx->r[0] = poly1305_load_le32(&key[0]) & 0x0fffffffU;
    ctx->r[1] = poly1305_load_le32(&key[4]) & 0x0ffffffcU;
    ctx->r[2] = poly1305_load_le32(&key[8]) & 0x0ffffffcU;
    ctx->r[3] = poly1305_load_le32(&key[12]) & 0x0ffffffcU;
    ctx->r[4] = 0U;

    /* Extract s (pad) from second half of key (RFC 8439: r || s) */
    ctx->pad[0] = poly1305_load_le32(&key[POLY1305_TAG_SIZE]);
    ctx->pad[1] = poly1305_load_le32(&key[POLY1305_TAG_SIZE + 4U]);
    ctx->pad[2] = poly1305_load_le32(&key[POLY1305_TAG_SIZE + 8U]);
    ctx->pad[3] = poly1305_load_le32(&key[POLY1305_TAG_SIZE + 12U]);

    noxtls_secure_zero((ctx->h), sizeof(ctx->h));
    ctx->buffer_len = 0U;
    ctx->finished = 0U;
    noxtls_secure_zero((ctx->buffer), sizeof(ctx->buffer));

    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_POLY1305_THUMB2_UMAAL
/**
 * @brief Absorb whole 16-byte Poly1305 blocks using Thumb-2 DSP UMAAL.
 *
 * Keeps r[0..3] in r4..r7 and s[1..3] = 5*r[1..3]/4 in r8..r10 for the entire
 * loop (never spilled to stack), and h[0..4] in r0..r3, r11. Computes all 16
 * limb products with one UMULL + fifteen UMAALs (fixed-time on M4/M7/M33/A9)
 * and partial mod (2^130 - 5) folding. Wipes all stack scratch slots and
 * caller-saved registers before return.
 *
 * @param[in,out] h     5-limb accumulator h[0..4] (radix 2^32, h[4] <= 4).
 * @param[in]     r     Clamped key limbs r[0..3].
 * @param[in]     block Input bytes (may be unaligned).
 * @param[in]     ctrl  (num_blocks << 1U) | hibit (hibit in {0, 1}).
 */
static __attribute__((naked, noinline)) void poly1305_blocks_umaal_thumb2(
    uint32_t h[5] __attribute__((unused)),
    const uint32_t r[4] __attribute__((unused)),
    const uint8_t *block __attribute__((unused)),
    uint32_t ctrl __attribute__((unused)))
{
    __asm__ volatile (
        ".syntax unified\n\t"
        "lsrs r12, r3, #1\n\t"
        "bne 0f\n\t"
        "bx lr\n\t"
        "0:\n\t"
        "push {r4-r11, lr}\n\t"
        "sub sp, sp, #28\n\t"
        /* Stack layout (64 bytes total including pushed regs, 8-byte SP aligned):
         *   [sp, #0..4]  : h1, h2 saved during multiply (8-byte aligned)
         *   [sp, #8]     : h3 saved during multiply
         *   [sp, #12]    : hibit (0 or 1)
         *   [sp, #16]    : block ptr (8-byte aligned for LDRD with block_end)
         *   [sp, #20]    : block_end ptr (block + num_blocks * 16)
         *   [sp, #24]    : h ptr
         */
        "and r3, r3, #1\n\t"
        "add r12, r2, r12, lsl #4\n\t"
        "str r3, [sp, #12]\n\t"
        "str r12, [sp, #20]\n\t"
        "str r0, [sp, #24]\n\t"
        "mov lr, r2\n\t"
        /* Load clamped r[0..3] into r4..r7 and compute s[1..3] = r[i] + (r[i] >> 2). */
        "ldmia r1, {r4, r5, r6, r7}\n\t"
        "add r8, r5, r5, lsr #2\n\t"
        "add r9, r6, r6, lsr #2\n\t"
        "add r10, r7, r7, lsr #2\n\t"
        /* Load accumulator h[0..4] into r0..r3, r11. */
        "ldr r11, [r0, #16]\n\t"
        "ldmia r0, {r0, r1, r2, r3}\n\t"

        "1:\n\t"
        /* h += block (+ hibit * 2^128); unaligned-safe word LDRs. */
        "ldr r12, [lr, #0]\n\t"
        "adds r0, r0, r12\n\t"
        "ldr r12, [lr, #4]\n\t"
        "adcs r1, r1, r12\n\t"
        "ldr r12, [lr, #8]\n\t"
        "adcs r2, r2, r12\n\t"
        "ldr r12, [lr, #12]\n\t"
        "adcs r3, r3, r12\n\t"
        "ldr r12, [sp, #12]\n\t"
        "adc r11, r11, r12\n\t"
        "add lr, lr, #16\n\t"
        "str lr, [sp, #16]\n\t"

        /* Save h1..h3; initialize (t1..t4) = h4 * (s1, s2, s3, r0). */
        "strd r1, r2, [sp, #0]\n\t"
        "str r3, [sp, #8]\n\t"
        "mov lr, r0\n\t"
        "mul r1, r11, r8\n\t"
        "mul r2, r11, r9\n\t"
        "mul r3, r11, r10\n\t"
        "mul r11, r11, r4\n\t"

        /* Pass 0: h0 * (r0, r1, r2, r3). */
        "umull r0, r12, lr, r4\n\t"
        "umaal r1, r12, lr, r5\n\t"
        "umaal r2, r12, lr, r6\n\t"
        "umaal r3, r12, lr, r7\n\t"
        "add r11, r11, r12\n\t"

        /* Pass 1: h1 * (s3, r0, r1, r2). */
        "ldr lr, [sp, #0]\n\t"
        "movs r12, #0\n\t"
        "umaal r0, r12, lr, r10\n\t"
        "umaal r1, r12, lr, r4\n\t"
        "umaal r2, r12, lr, r5\n\t"
        "umaal r3, r12, lr, r6\n\t"
        "add r11, r11, r12\n\t"

        /* Pass 2: h2 * (s2, s3, r0, r1). */
        "ldr lr, [sp, #4]\n\t"
        "movs r12, #0\n\t"
        "umaal r0, r12, lr, r9\n\t"
        "umaal r1, r12, lr, r10\n\t"
        "umaal r2, r12, lr, r4\n\t"
        "umaal r3, r12, lr, r5\n\t"
        "add r11, r11, r12\n\t"

        /* Pass 3: h3 * (s1, s2, s3, r0). */
        "ldr lr, [sp, #8]\n\t"
        "movs r12, #0\n\t"
        "umaal r0, r12, lr, r8\n\t"
        "umaal r1, r12, lr, r9\n\t"
        "umaal r2, r12, lr, r10\n\t"
        "umaal r3, r12, lr, r4\n\t"
        "add r11, r11, r12\n\t"

        /* Fold bits above 2^130: c = (t4 & ~3) + (t4 >> 2) = 5 * (t4 >> 2). */
        "bic r12, r11, #3\n\t"
        "add r12, r12, r11, lsr #2\n\t"
        "and r11, r11, #3\n\t"
        "adds r0, r0, r12\n\t"
        "adcs r1, r1, #0\n\t"
        "adcs r2, r2, #0\n\t"
        "adcs r3, r3, #0\n\t"
        "adc r11, r11, #0\n\t"

        /* Loop while block < block_end. */
        "ldrd lr, r12, [sp, #16]\n\t"
        "cmp lr, r12\n\t"
        "bne 1b\n\t"

        /* Store updated h[0..4]. */
        "ldr r12, [sp, #24]\n\t"
        "stmia r12!, {r0, r1, r2, r3}\n\t"
        "str r11, [r12]\n\t"

        /* Wipe all stack scratch slots and caller-saved scratch registers. */
        "movs r0, #0\n\t"
        "movs r1, #0\n\t"
        "strd r0, r1, [sp, #0]\n\t"
        "strd r0, r1, [sp, #8]\n\t"
        "strd r0, r1, [sp, #16]\n\t"
        "str r0, [sp, #24]\n\t"
        "movs r2, #0\n\t"
        "movs r3, #0\n\t"
        "mov r12, r0\n\t"
        "add sp, sp, #28\n\t"
        "pop {r4-r11, pc}\n\t"
    );
}
#endif /* NOXTLS_POLY1305_THUMB2_UMAAL */

/**
 * @brief Absorb whole 16-byte blocks: h = (h + block + 2^128) * r mod 2^130 - 5.
 *
 * h and r are held in 32-bit limbs (h: four full limbs and a small fifth). Because r is
 * clamped, r[i] / 4 is exact for i >= 1 and 2^130 = 5 (mod p), so the high partial products
 * fold down with s[i] = r[i] + (r[i] >> 2) = 5 * r[i] / 4: 16 limb products and three small
 * ones per block. Every 64-bit column sum stays below 2^63 (r[i] < 2^28, s[i] < 2^29,
 * h[i] < 2^32, h4 <= 7). Straight-line code: no branch or index depends on the data.
 *
 * @param ctx Poly1305 context.
 * @param block Input, @p bytes long.
 * @param bytes Number of bytes; only whole blocks are processed.
 * @return None.
 */
static NOXTLS_POLY1305_NOINLINE void poly1305_blocks_impl(noxtls_poly1305_context_t *ctx, const uint8_t *block, uint32_t bytes)
{
#if NOXTLS_POLY1305_THUMB2_UMAAL
    const uint32_t num_blocks = bytes >> 4U;
    if (num_blocks != 0U) {
        const uint32_t hibit = (uint32_t)((ctx->finished != 0U) ? 0U : 1U);
        const uint32_t ctrl = (num_blocks << 1U) | hibit;
        __asm__ volatile ("" ::: "memory");
        poly1305_blocks_umaal_thumb2(ctx->h, ctx->r, block, ctrl);
        __asm__ volatile ("" ::: "memory");
    }
#elif NOXTLS_POLY1305_RADIX64
    typedef unsigned __int128 poly1305_u128_t;
    const uint64_t hibit = (ctx->finished != 0U) ? 0ULL : 1ULL;
    const uint64_t r0 = (uint64_t)ctx->r[0U] | ((uint64_t)ctx->r[1U] << 32U);
    const uint64_t r1 = (uint64_t)ctx->r[2U] | ((uint64_t)ctx->r[3U] << 32U);
    const uint64_t s1 = r1 + (r1 >> 2U);
    uint64_t h0 = (uint64_t)ctx->h[0U] | ((uint64_t)ctx->h[1U] << 32U);
    uint64_t h1 = (uint64_t)ctx->h[2U] | ((uint64_t)ctx->h[3U] << 32U);
    uint64_t h2 = (uint64_t)ctx->h[4U];
    uint32_t offset = 0U;
    uint32_t remaining = bytes;

    while (remaining >= (uint32_t)POLY1305_BLOCK_SIZE) {
        poly1305_u128_t d0;
        poly1305_u128_t d1;
        poly1305_u128_t t0;
        poly1305_u128_t t1;
        uint64_t c;

        /* h += block (+ 2^128) */
        t0 = (poly1305_u128_t)h0 + (poly1305_u128_t)poly1305_load_le64(&block[offset]);
        h0 = (uint64_t)t0;
        t1 = (poly1305_u128_t)h1 + (poly1305_u128_t)poly1305_load_le64(&block[offset + 8U]) + (uint64_t)(t0 >> 64U);
        h1 = (uint64_t)t1;
        h2 += (uint64_t)(t1 >> 64U) + hibit;

        /* h *= r mod (2^130 - 5): four 64x64->128 multiplies + two 64-bit multiplies */
        d0 = ((poly1305_u128_t)h0 * (poly1305_u128_t)r0) + ((poly1305_u128_t)h1 * (poly1305_u128_t)s1);
        d1 = ((poly1305_u128_t)h0 * (poly1305_u128_t)r1) + ((poly1305_u128_t)h1 * (poly1305_u128_t)r0) +
             (poly1305_u128_t)(h2 * s1);
        h2 = h2 * r0;

        /* Carry propagation */
        h0 = (uint64_t)d0;
        d1 += (d0 >> 64U);
        h1 = (uint64_t)d1;
        h2 += (uint64_t)(d1 >> 64U);

        /* Fold bits above 2^130: c = 5 * (h2 >> 2) */
        c = (h2 >> 2U) + (h2 & ~(uint64_t)3U);
        h2 &= 3U;
        t0 = (poly1305_u128_t)h0 + (poly1305_u128_t)c;
        h0 = (uint64_t)t0;
        t1 = (poly1305_u128_t)h1 + (uint64_t)(t0 >> 64U);
        h1 = (uint64_t)t1;
        h2 += (uint64_t)(t1 >> 64U);

        offset += (uint32_t)POLY1305_BLOCK_SIZE;
        remaining -= (uint32_t)POLY1305_BLOCK_SIZE;
    }

    ctx->h[0U] = (uint32_t)h0;
    ctx->h[1U] = (uint32_t)(h0 >> 32U);
    ctx->h[2U] = (uint32_t)h1;
    ctx->h[3U] = (uint32_t)(h1 >> 32U);
    ctx->h[4U] = (uint32_t)h2;
#else
    /* 2^128 is added to every block except a final one that carries its own 0x01 marker. */
    const uint32_t hibit = (uint32_t)((ctx->finished != 0U) ? 0U : 1U);
    const uint32_t r0 = ctx->r[0U];
    const uint32_t r1 = ctx->r[1U];
    const uint32_t r2 = ctx->r[2U];
    const uint32_t r3 = ctx->r[3U];
    const uint32_t s1 = r1 + (r1 >> 2U);
    const uint32_t s2 = r2 + (r2 >> 2U);
    const uint32_t s3 = r3 + (r3 >> 2U);
    uint32_t h0 = ctx->h[0U];
    uint32_t h1 = ctx->h[1U];
    uint32_t h2 = ctx->h[2U];
    uint32_t h3 = ctx->h[3U];
    uint32_t h4 = ctx->h[4U];
    uint32_t offset = 0U;
    uint32_t remaining = bytes;

    while (remaining >= (uint32_t)POLY1305_BLOCK_SIZE) {
        uint64_t d0;
        uint64_t d1;
        uint64_t d2;
        uint64_t d3;
        uint32_t c;
        uint32_t h4s1;
        uint32_t h4s2;
        uint32_t h4s3;

        /* h += block (+ 2^128) */
        d0 = (uint64_t)h0 + (uint64_t)poly1305_load_le32(&block[offset + 0U]);
        d1 = (uint64_t)h1 + (uint64_t)poly1305_load_le32(&block[offset + 4U]) + (d0 >> 32U);
        d2 = (uint64_t)h2 + (uint64_t)poly1305_load_le32(&block[offset + 8U]) + (d1 >> 32U);
        d3 = (uint64_t)h3 + (uint64_t)poly1305_load_le32(&block[offset + 12U]) + (d2 >> 32U);
        h0 = (uint32_t)d0;
        h1 = (uint32_t)d1;
        h2 = (uint32_t)d2;
        h3 = (uint32_t)d3;
        h4 += (uint32_t)(d3 >> 32U) + hibit;

        /* h *= r, high limbs folded with 2^130 = 5 (mod p); the h4 products are 32-bit, as before */
        h4s1 = h4 * s1;
        h4s2 = h4 * s2;
        h4s3 = h4 * s3;
        d0 = POLY1305_MUL(h0, r0) + POLY1305_MUL(h1, s3) + POLY1305_MUL(h2, s2) + POLY1305_MUL(h3, s1);
        d1 = POLY1305_MUL(h0, r1) + POLY1305_MUL(h1, r0) + POLY1305_MUL(h2, s3) + POLY1305_MUL(h3, s2) +
             (uint64_t)h4s1;
        d2 = POLY1305_MUL(h0, r2) + POLY1305_MUL(h1, r1) + POLY1305_MUL(h2, r0) + POLY1305_MUL(h3, s3) +
             (uint64_t)h4s2;
        d3 = POLY1305_MUL(h0, r3) + POLY1305_MUL(h1, r2) + POLY1305_MUL(h2, r1) + POLY1305_MUL(h3, r0) +
             (uint64_t)h4s3;
        h4 = h4 * r0;

        /* carry into 32-bit limbs */
        h0 = (uint32_t)d0;
        d1 += d0 >> 32U;
        h1 = (uint32_t)d1;
        d2 += d1 >> 32U;
        h2 = (uint32_t)d2;
        d3 += d2 >> 32U;
        h3 = (uint32_t)d3;
        h4 += (uint32_t)(d3 >> 32U);

        /* fold the bits above 2^130: c = 5 * (h4 >> 2) */
        c = (h4 >> 2U) + (h4 & ~(uint32_t)3U);
        h4 &= 3U;
        d0 = (uint64_t)h0 + (uint64_t)c;
        h0 = (uint32_t)d0;
        d0 = (uint64_t)h1 + (d0 >> 32U);
        h1 = (uint32_t)d0;
        d0 = (uint64_t)h2 + (d0 >> 32U);
        h2 = (uint32_t)d0;
        d0 = (uint64_t)h3 + (d0 >> 32U);
        h3 = (uint32_t)d0;
        h4 += (uint32_t)(d0 >> 32U);

        offset += (uint32_t)POLY1305_BLOCK_SIZE;
        remaining -= (uint32_t)POLY1305_BLOCK_SIZE;
    }

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
#endif
}

/**
 * @brief Process whole blocks and clear the frame that held r and s1..s4.
 *
 * @param ctx Poly1305 context.
 * @param block Block data.
 * @param bytes Number of bytes (whole blocks are processed).
 * @return None.
 */
static void poly1305_blocks(noxtls_poly1305_context_t *ctx, const uint8_t *block, uint32_t bytes)
{
    /* No stack wipe here: every public entry point wipes once before it returns. */
    poly1305_blocks_impl(ctx, block, bytes);
}

/**
 * @brief Absorb more noxtls_message bytes into the running Poly1305 MAC (after @ref noxtls_poly1305_init).
 * @param[in,out] ctx Initialized Poly1305 context; must not be NULL.
 * @param[in]     data Next fragment of the noxtls_message; may be NULL only when @p data_len is 0.
 * @param[in]     data_len Number of bytes at @p data to include in the MAC.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx is NULL or @p data is NULL with non-zero @p data_len.
 */
static noxtls_return_t poly1305_update_noburn(noxtls_poly1305_context_t *ctx, const uint8_t *data, uint32_t data_len)
{
    uint32_t data_off = 0U;
    uint32_t in_left = data_len;

    if ((ctx == NULL) || ((data == NULL) && (in_left > 0U))){
        return NOXTLS_RETURN_NULL;
    }

    if (in_left == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Process any buffered data first */
    if (ctx->buffer_len > 0U) {
        uint32_t bytes_to_process = (uint32_t)POLY1305_BLOCK_SIZE - ctx->buffer_len;
        if (bytes_to_process > in_left) {
            bytes_to_process = in_left;
        }

        noxtls_copy_u8(&ctx->buffer[ctx->buffer_len], (size_t)((uint32_t)POLY1305_BLOCK_SIZE - ctx->buffer_len), &data[data_off], (size_t)bytes_to_process);
        ctx->buffer_len += bytes_to_process;
        data_off += bytes_to_process;
        in_left -= bytes_to_process;

        if (ctx->buffer_len < (uint32_t)POLY1305_BLOCK_SIZE) {
            return NOXTLS_RETURN_SUCCESS;
        }

        poly1305_blocks(ctx, ctx->buffer, (uint32_t)POLY1305_BLOCK_SIZE);
        ctx->buffer_len = 0U;
    }

    /* Process full blocks */
    if (in_left >= (uint32_t)POLY1305_BLOCK_SIZE) {
        uint32_t block_bytes = (uint32_t)(in_left & (uint32_t)~((uint32_t)POLY1305_BLOCK_SIZE - 1U));
        poly1305_blocks(ctx, &data[data_off], block_bytes);
        data_off += block_bytes;
        in_left -= block_bytes;
    }

    /* Buffer remaining bytes */
    if (in_left > 0U) {
        noxtls_copy_u8(ctx->buffer, (size_t)POLY1305_BLOCK_SIZE, &data[data_off], (size_t)in_left);
        ctx->buffer_len = in_left;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Absorb data into a Poly1305 computation (public entry: wipes the block frame once).
 *
 * @param ctx Poly1305 context
 * @param data Input bytes (may be NULL when @p data_len is 0)
 * @param data_len Number of input bytes
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for a NULL argument
 */
noxtls_return_t noxtls_poly1305_update(noxtls_poly1305_context_t *ctx, const uint8_t *data, uint32_t data_len)
{
    noxtls_return_t rc = poly1305_update_noburn(ctx, data, data_len);

    poly1305_stack_burn();
    return rc;
}

/**
 * @brief Absorb @p len bytes followed by zero bytes up to the next 16-byte boundary
 *        (the AEAD construction of RFC 8439, section 2.8). No stack wipe.
 *
 * Whole blocks are read in place; only the last partial block is copied.
 *
 * @param ctx Poly1305 context with no buffered bytes
 * @param data Input bytes (may be NULL when @p len is 0)
 * @param len Number of input bytes
 * @return None.
 */
static void poly1305_absorb_padded(noxtls_poly1305_context_t *ctx, const uint8_t *data, uint32_t len)
{
    const uint32_t whole = len & ~((uint32_t)POLY1305_BLOCK_SIZE - 1U);
    const uint32_t tail = len - whole;

    if (whole != 0U) {
        poly1305_blocks_impl(ctx, data, whole);
    }
    if (tail != 0U) {
        uint32_t i = 0U;

        for (i = 0U; i < (uint32_t)POLY1305_BLOCK_SIZE; i += 1U) {
            ctx->buffer[i] = (i < tail) ? data[whole + i] : 0U;
        }
        poly1305_blocks_impl(ctx, ctx->buffer, (uint32_t)POLY1305_BLOCK_SIZE);
    }
}

/**
 * @brief Absorb the AEAD length block: AAD length and text length as 64-bit little-endian.
 *
 * @param ctx Poly1305 context with no buffered bytes
 * @param aad_len AAD length in bytes
 * @param text_len Ciphertext length in bytes
 * @return None.
 */
static void poly1305_absorb_lengths(noxtls_poly1305_context_t *ctx, uint32_t aad_len, uint32_t text_len)
{
    uint32_t i = 0U;

    for (i = 0U; i < (uint32_t)POLY1305_BLOCK_SIZE; i += 1U) {
        ctx->buffer[i] = 0U;
    }
    ctx->buffer[0] = (uint8_t)aad_len;
    ctx->buffer[1] = (uint8_t)(aad_len >> 8U);
    ctx->buffer[2] = (uint8_t)(aad_len >> 16U);
    ctx->buffer[3] = (uint8_t)(aad_len >> 24U);
    ctx->buffer[8] = (uint8_t)text_len;
    ctx->buffer[9] = (uint8_t)(text_len >> 8U);
    ctx->buffer[10] = (uint8_t)(text_len >> 16U);
    ctx->buffer[11] = (uint8_t)(text_len >> 24U);
    poly1305_blocks_impl(ctx, ctx->buffer, (uint32_t)POLY1305_BLOCK_SIZE);
}

/**
 * @brief Finalize Poly1305 after @ref noxtls_poly1305_update: processes any buffered bytes, reduces mod p, and writes the 128-bit tag.
 * @param[in,out] ctx Initialized and updated context; internal buffer and state are used and modified.
 * @param[out]    tag Output buffer for `POLY1305_TAG_SIZE` MAC bytes; must not be NULL.
 * @return `NOXTLS_RETURN_SUCCESS` when @p tag is written; `NOXTLS_RETURN_NULL` if @p ctx or @p tag is NULL.
 */
static NOXTLS_POLY1305_NOINLINE noxtls_return_t poly1305_final_impl(noxtls_poly1305_context_t *ctx, uint8_t *tag)
{
    uint32_t h0 = 0U;
    uint32_t h1 = 0U;
    uint32_t h2 = 0U;
    uint32_t h3 = 0U;
    uint32_t h4 = 0U;
    uint32_t g0 = 0U;
    uint32_t g1 = 0U;
    uint32_t g2 = 0U;
    uint32_t g3 = 0U;
    uint32_t g4 = 0U;
    
    if ((ctx == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    
    /* Process final partial block if any */
    if (ctx->buffer_len > 0U) {
        ctx->buffer[ctx->buffer_len] = 1U;
        noxtls_secure_zero((&ctx->buffer[ctx->buffer_len + 1U]), (size_t)((uint32_t)POLY1305_BLOCK_SIZE - ctx->buffer_len - 1U));
        ctx->finished = 1U;
        poly1305_blocks(ctx, ctx->buffer, (uint32_t)POLY1305_BLOCK_SIZE);
    }

    h0 = ctx->h[0];
    h1 = ctx->h[1];
    h2 = ctx->h[2];
    h3 = ctx->h[3];
    h4 = ctx->h[4];

    /* h < 2^130 + 2^128 here. g = h + 5 - 2^130 is the reduced value when h >= p;
     * bit 2 of g4 (the 2^130 bit of h + 5) says which, and a mask selects. */
    {
        uint64_t t = (uint64_t)h0 + 5U;
        uint32_t mask;

        g0 = (uint32_t)t;
        t = (uint64_t)h1 + (t >> 32U);
        g1 = (uint32_t)t;
        t = (uint64_t)h2 + (t >> 32U);
        g2 = (uint32_t)t;
        t = (uint64_t)h3 + (t >> 32U);
        g3 = (uint32_t)t;
        g4 = h4 + (uint32_t)(t >> 32U);
        mask = (uint32_t)(0U - (g4 >> 2U));
        h0 = (h0 & ~mask) | (g0 & mask);
        h1 = (h1 & ~mask) | (g1 & mask);
        h2 = (h2 & ~mask) | (g2 & mask);
        h3 = (h3 & ~mask) | (g3 & mask);
        /* only the low 128 bits are used from here on */
    }

    /* mac = (h + pad) % (2^128) */
    {
        uint64_t f = 0U;
        f = (uint64_t)h0 + (uint64_t)ctx->pad[0];
        h0 = (uint32_t)f;
        f = (uint64_t)h1 + (uint64_t)ctx->pad[1] + (f >> 32U);
        h1 = (uint32_t)f;
        f = (uint64_t)h2 + (uint64_t)ctx->pad[2] + (f >> 32U);
        h2 = (uint32_t)f;
        f = (uint64_t)h3 + (uint64_t)ctx->pad[3] + (f >> 32U);
        h3 = (uint32_t)f;
    }

    tag[0] = (uint8_t)h0; tag[1] = (uint8_t)(h0 >> 8U); tag[2] = (uint8_t)(h0 >> 16U); tag[3] = (uint8_t)(h0 >> 24U);
    tag[4] = (uint8_t)h1; tag[5] = (uint8_t)(h1 >> 8U); tag[6] = (uint8_t)(h1 >> 16U); tag[7] = (uint8_t)(h1 >> 24U);
    tag[8] = (uint8_t)h2; tag[9] = (uint8_t)(h2 >> 8U); tag[10] = (uint8_t)(h2 >> 16U); tag[11] = (uint8_t)(h2 >> 24U);
    tag[12] = (uint8_t)h3; tag[13] = (uint8_t)(h3 >> 8U); tag[14] = (uint8_t)(h3 >> 16U); tag[15] = (uint8_t)(h3 >> 24U);

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Finalize Poly1305 after @ref noxtls_poly1305_update: processes any buffered bytes, reduces mod p, and writes the 128-bit tag.
 * @param[in,out] ctx Initialized and updated context; internal buffer and state are used and modified.
 * @param[out]    tag Output buffer for `POLY1305_TAG_SIZE` MAC bytes; must not be NULL.
 * @return `NOXTLS_RETURN_SUCCESS` when @p tag is written; `NOXTLS_RETURN_NULL` if @p ctx or @p tag is NULL.
 */
noxtls_return_t noxtls_poly1305_final(noxtls_poly1305_context_t *ctx, uint8_t *tag)
{
    /* The final frame holds h + s (s is half of the one-time key). */
    noxtls_return_t rc = poly1305_final_impl(ctx, tag);
    /* The context holds r, s and the accumulator: a finished context is never reused. */
    if(ctx != NULL) {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
    poly1305_stack_burn();
    return rc;
}

/**
 * @brief One-shot Poly1305 MAC: @ref noxtls_poly1305_init, @ref noxtls_poly1305_update, @ref noxtls_poly1305_final on a stack context.
 * @param[in]  key 32-byte one-time Poly1305 key (`r || s`, same layout as @ref noxtls_poly1305_init).
 * @param[in]  data Message bytes to authenticate; may be NULL only if @p data_len is 0.
 * @param[in]  data_len Length of @p data in bytes.
 * @param[out] tag 16-byte MAC output; must not be NULL.
 * @return `NOXTLS_RETURN_SUCCESS` when @p tag is written; `NOXTLS_RETURN_NULL` for invalid arguments; `NOXTLS_RETURN_FAILED` if an internal step fails.
 */
noxtls_return_t noxtls_poly1305_mac(const uint8_t *key, const uint8_t *data, uint32_t data_len, uint8_t *tag)
{
    noxtls_poly1305_context_t ctx;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((key == NULL) || ((data == NULL) && (data_len > 0U)) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    noxtls_return_t step_rc = noxtls_poly1305_init(&ctx, key);
    if (step_rc == NOXTLS_RETURN_SUCCESS) {
        step_rc = poly1305_update_noburn(&ctx, data, data_len);
    }
    if (step_rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_poly1305_final(&ctx, tag);   /* wipes the block frames */
    }
    /* ctx holds r and s (the one-time key) on every path. */
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/**
 * @brief Start the AEAD keystream: derive the one-time Poly1305 key and leave the
 *        ChaCha20 context at block counter 1 (RFC 8439, sections 2.6 and 2.8).
 *
 * The Poly1305 key is the first 32 bytes of block 0; the rest of that block is
 * discarded, so the data is encrypted from block 1. One context serves both steps
 * (the key is loaded once).
 *
 * @param chacha ChaCha20 context to initialise.
 * @param key 32-byte key.
 * @param nonce 12-byte nonce.
 * @param poly_key Receives the 32-byte one-time key.
 * @return NOXTLS_RETURN_SUCCESS, or the ChaCha20 error.
 */
static noxtls_return_t chacha20_poly1305_begin(noxtls_chacha20_context_t *chacha, const uint8_t *key,
                                               const uint8_t *nonce, uint8_t *poly_key)
{
    noxtls_return_t rc = noxtls_chacha20_init(chacha, key, nonce, 0U);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* Generates block 0 -> poly_key[0..31] and advances counter to 1 without burning stack;
         * caller burns once via noxtls_chacha20_process() or noxtls_chacha20_wipe_stack_internal(). */
        rc = noxtls_chacha20_poly1305_key_noburn_internal(chacha, poly_key);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(poly_key, (size_t)POLY1305_KEY_SIZE);
    }
    return rc;
}

/**
 * @brief RFC 8439 ChaCha20-Poly1305 AEAD: encrypts plaintext and writes a 128-bit authentication tag.
 * @param[in]  key 256-bit (32-byte) ChaCha20 key.
 * @param[in]  nonce 96-bit (12-byte) nonce.
 * @param[in]  aad Optional additional authenticated data; may be NULL if @p aad_len is 0.
 * @param[in]  aad_len Length of @p aad in bytes.
 * @param[in]  plaintext Cleartext to encrypt; may be NULL if @p plaintext_len is 0.
 * @param[in]  plaintext_len Length of @p plaintext in bytes.
 * @param[out] ciphertext Encrypted output; must hold at least @p plaintext_len bytes when @p plaintext_len is non-zero.
 * @param[out] tag Authentication tag (`POLY1305_TAG_SIZE` bytes).
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` on invalid arguments or internal failure.
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static noxtls_return_t noxtls_chacha20_poly1305_encrypt_impl(const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_len,
                               const uint8_t *plaintext,
                               uint32_t plaintext_len,
                               uint8_t *ciphertext,
                               uint8_t *tag,
                               uint8_t poly_key[POLY1305_KEY_SIZE],
                               noxtls_poly1305_context_t *poly_ctx,
                               noxtls_chacha20_context_t *chacha)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    
    if ((key == NULL) || (nonce == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    /* A non-zero AAD length with no AAD buffer must not be silently
     * authenticated as an empty/zero-padded AAD. */
    if ((aad == NULL) && (aad_len > 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if ((plaintext == NULL) && (plaintext_len > 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((ciphertext == NULL) && (plaintext_len > 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if (chacha20_poly1305_begin(chacha, key, nonce, poly_key) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_NULL;
    }

    /* Encrypt plaintext using ChaCha20 (block counter 1 onwards); burns stack once. */
    if (plaintext_len > 0U) {
        if (noxtls_chacha20_process(chacha, plaintext, ciphertext, plaintext_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_NULL;
        }
    } else {
        noxtls_chacha20_wipe_stack_internal();
    }

    if (noxtls_poly1305_init(poly_ctx, poly_key) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_NULL;
    }
    /* MAC over AAD || pad16 || ciphertext || pad16 || len(AAD) || len(ciphertext) */
    poly1305_absorb_padded(poly_ctx, aad, aad_len);
    poly1305_absorb_padded(poly_ctx, ciphertext, plaintext_len);
    poly1305_absorb_lengths(poly_ctx, aad_len, plaintext_len);

    /* Generate tag (wipes the Poly1305 block frames once) */
    if (noxtls_poly1305_final(poly_ctx, tag) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_NULL;
    }

    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_chacha20_poly1305_encrypt(const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_len,
                               const uint8_t *plaintext,
                               uint32_t plaintext_len,
                               uint8_t *ciphertext,
                               uint8_t *tag)
{
#if NOXTLS_PORT_CHACHA20_POLY1305_ACCEL
    if ((key == NULL) || (nonce == NULL) || (tag == NULL) ||
        ((aad == NULL) && (aad_len > 0U)) ||
        (((plaintext == NULL) || (ciphertext == NULL)) && (plaintext_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    {
        noxtls_return_t port_rc = noxtls_chacha20_poly1305_encrypt_accel_port(key, nonce, aad, aad_len,
                                                                               plaintext, plaintext_len,
                                                                               ciphertext, tag);
        if (port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            return port_rc;
        }
    }
#endif
    uint8_t poly_key[POLY1305_KEY_SIZE];
    noxtls_poly1305_context_t poly_ctx;
    noxtls_chacha20_context_t chacha;
    noxtls_return_t rc = noxtls_chacha20_poly1305_encrypt_impl(key, nonce, aad, aad_len, plaintext, plaintext_len, ciphertext, tag, poly_key, &poly_ctx, &chacha);

    /* One-time Poly1305 key, MAC state and cipher state (key, keystream) never outlive the call. */
    noxtls_secure_zero(poly_key, sizeof(poly_key));
    noxtls_secure_zero(&poly_ctx, sizeof(poly_ctx));
    noxtls_secure_zero(&chacha, sizeof(chacha));
    return rc;
}

/**
 * @brief RFC 8439 ChaCha20-Poly1305 AEAD: verifies the tag over AAD and ciphertext, then decrypts if valid.
 * @param[in]  key 256-bit (32-byte) ChaCha20 key (same as used for encryption).
 * @param[in]  nonce 96-bit (12-byte) nonce.
 * @param[in]  aad Additional authenticated data; may be NULL if @p aad_len is 0 (must match encryption).
 * @param[in]  aad_len Length of @p aad in bytes.
 * @param[in]  ciphertext Encrypted payload; may be NULL if @p ciphertext_len is 0.
 * @param[in]  ciphertext_len Length of @p ciphertext in bytes.
 * @param[in]  tag Authentication tag to verify (`POLY1305_TAG_SIZE` bytes).
 * @param[out] plaintext Cleartext output; must hold at least @p ciphertext_len bytes when @p ciphertext_len is non-zero.
 * @return `NOXTLS_RETURN_SUCCESS` if the tag verifies and decryption succeeds; `NOXTLS_RETURN_BAD_DATA` if authentication fails; `NOXTLS_RETURN_NULL` on invalid arguments or internal failure.
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static noxtls_return_t noxtls_chacha20_poly1305_decrypt_impl(const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_len,
                               const uint8_t *ciphertext,
                               uint32_t ciphertext_len,
                               const uint8_t *tag,
                               uint8_t *plaintext,
                               uint8_t poly_key[POLY1305_KEY_SIZE],
                               noxtls_poly1305_context_t *poly_ctx,
                               uint8_t *computed_tag,
                               noxtls_chacha20_context_t *chacha)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    int tag_match = 0;
    
    if ((key == NULL) || (nonce == NULL) || (tag == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    /* A non-zero AAD length with no AAD buffer must not be silently
     * authenticated as an empty/zero-padded AAD. */
    if ((aad == NULL) && (aad_len > 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if (((ciphertext == NULL) && (ciphertext_len > 0U)) || ((plaintext == NULL) && (ciphertext_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    
    if (chacha20_poly1305_begin(chacha, key, nonce, poly_key) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_NULL;
    }

    if (noxtls_poly1305_init(poly_ctx, poly_key) != NOXTLS_RETURN_SUCCESS) {
        noxtls_chacha20_wipe_stack_internal();
        return NOXTLS_RETURN_NULL;
    }
    /* MAC over AAD || pad16 || ciphertext || pad16 || len(AAD) || len(ciphertext) */
    poly1305_absorb_padded(poly_ctx, aad, aad_len);
    poly1305_absorb_padded(poly_ctx, ciphertext, ciphertext_len);
    poly1305_absorb_lengths(poly_ctx, aad_len, ciphertext_len);

    /* Generate tag (wipes the Poly1305 block frames once) */
    if (noxtls_poly1305_final(poly_ctx, computed_tag) != NOXTLS_RETURN_SUCCESS) {
        noxtls_chacha20_wipe_stack_internal();
        return NOXTLS_RETURN_NULL;
    }

    /* Verify tag (constant-time comparison) */
    tag_match = (noxtls_ct_memcmp(computed_tag, tag, (size_t)POLY1305_TAG_SIZE) == 0) ? 1 : 0;
    noxtls_secure_zero(computed_tag, (size_t)POLY1305_TAG_SIZE);
    
    if (tag_match == 0) {
        /* Authentication failed - don't decrypt; still wipe ChaCha20 block 0 frame. */
        noxtls_chacha20_wipe_stack_internal();
        return NOXTLS_RETURN_BAD_DATA;
    }
    
    /* Decrypt ciphertext using ChaCha20 (block counter 1 onwards); burns stack once. */
    if (ciphertext_len > 0U) {
        if (noxtls_chacha20_process(chacha, ciphertext, plaintext, ciphertext_len) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_NULL;
        }
    } else {
        noxtls_chacha20_wipe_stack_internal();
    }
    
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_chacha20_poly1305_decrypt(const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_len,
                               const uint8_t *ciphertext,
                               uint32_t ciphertext_len,
                               const uint8_t *tag,
                               uint8_t *plaintext)
{
#if NOXTLS_PORT_CHACHA20_POLY1305_ACCEL
    if ((key == NULL) || (nonce == NULL) || (tag == NULL) ||
        ((aad == NULL) && (aad_len > 0U)) ||
        (((ciphertext == NULL) || (plaintext == NULL)) && (ciphertext_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    {
        noxtls_return_t port_rc = noxtls_chacha20_poly1305_decrypt_accel_port(key, nonce, aad, aad_len,
                                                                               ciphertext, ciphertext_len,
                                                                               tag, plaintext);
        if (port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            return port_rc;
        }
    }
#endif
    uint8_t poly_key[POLY1305_KEY_SIZE];
    noxtls_poly1305_context_t poly_ctx;
    uint8_t computed_tag[POLY1305_TAG_SIZE];
    noxtls_chacha20_context_t chacha;
    noxtls_return_t rc = noxtls_chacha20_poly1305_decrypt_impl(key, nonce, aad, aad_len, ciphertext, ciphertext_len, tag, plaintext, poly_key, &poly_ctx, computed_tag, &chacha);

    /* One-time Poly1305 key, MAC state and cipher state (key, keystream) never outlive the call. */
    noxtls_secure_zero(poly_key, sizeof(poly_key));
    noxtls_secure_zero(&poly_ctx, sizeof(poly_ctx));
    noxtls_secure_zero(&chacha, sizeof(chacha));
    noxtls_secure_zero(computed_tag, sizeof(computed_tag));
    return rc;
}

/**
 * @brief Self-test function
 * 
 * Tests against known test vectors from RFC 8439
 */
noxtls_return_t noxtls_chacha20_poly1305_self_test(void)
{
    /* Test vectors from RFC 8439 Section 2.8.2 */
    const uint8_t test_key[POLY1305_KEY_SIZE] = {
        0x80U, 0x81U, 0x82U, 0x83U, 0x84U, 0x85U, 0x86U, 0x87U,
        0x88U, 0x89U, 0x8aU, 0x8bU, 0x8cU, 0x8dU, 0x8eU, 0x8fU,
        0x90U, 0x91U, 0x92U, 0x93U, 0x94U, 0x95U, 0x96U, 0x97U,
        0x98U, 0x99U, 0x9aU, 0x9bU, 0x9cU, 0x9dU, 0x9eU, 0x9fU
    };
    
    const uint8_t test_nonce[12] = {
        0x07U, 0x00U, 0x00U, 0x00U, 0x40U, 0x41U, 0x42U, 0x43U,
        0x44U, 0x45U, 0x46U, 0x47U
    };
    
    const uint8_t test_aad[12] = {
        0x50U, 0x51U, 0x52U, 0x53U, 0xc0U, 0xc1U, 0xc2U, 0xc3U,
        0xc4U, 0xc5U, 0xc6U, 0xc7U
    };
    
    const uint8_t test_plaintext[114] = {
        0x4cU, 0x61U, 0x64U, 0x69U, 0x65U, 0x73U, 0x20U, 0x61U,
        0x6eU, 0x64U, 0x20U, 0x47U, 0x65U, 0x6eU, 0x74U, 0x6cU,
        0x65U, 0x6dU, 0x65U, 0x6eU, 0x20U, 0x6fU, 0x66U, 0x20U,
        0x74U, 0x68U, 0x65U, 0x20U, 0x63U, 0x6cU, 0x61U, 0x73U,
        0x73U, 0x20U, 0x6fU, 0x66U, 0x20U, 0x27U, 0x39U, 0x39U,
        0x3aU, 0x20U, 0x49U, 0x66U, 0x20U, 0x49U, 0x20U, 0x63U,
        0x6fU, 0x75U, 0x6cU, 0x64U, 0x20U, 0x6fU, 0x66U, 0x66U,
        0x65U, 0x72U, 0x20U, 0x79U, 0x6fU, 0x75U, 0x20U, 0x6fU,
        0x6eU, 0x6cU, 0x79U, 0x20U, 0x6fU, 0x6eU, 0x65U, 0x20U,
        0x74U, 0x69U, 0x70U, 0x20U, 0x66U, 0x6fU, 0x72U, 0x20U,
        0x74U, 0x68U, 0x65U, 0x20U, 0x66U, 0x75U, 0x74U, 0x75U,
        0x72U, 0x65U, 0x2cU, 0x20U, 0x73U, 0x75U, 0x6eU, 0x73U,
        0x63U, 0x72U, 0x65U, 0x65U, 0x6eU, 0x20U, 0x77U, 0x6fU,
        0x75U, 0x6cU, 0x64U, 0x20U, 0x62U, 0x65U, 0x20U, 0x69U,
        0x74U, 0x2eU
    };
    
    const uint8_t expected_ciphertext[114] = {
        0xd3U, 0x1aU, 0x8dU, 0x34U, 0x64U, 0x8eU, 0x60U, 0xdbU,
        0x7bU, 0x86U, 0xafU, 0xbcU, 0x53U, 0xefU, 0x7eU, 0xc2U,
        0xa4U, 0xadU, 0xedU, 0x51U, 0x29U, 0x6eU, 0x08U, 0xfeU,
        0xa9U, 0xe2U, 0xb5U, 0xa7U, 0x36U, 0xeeU, 0x62U, 0xd6U,
        0x3dU, 0xbeU, 0xa4U, 0x5eU, 0x8cU, 0xa9U, 0x67U, 0x12U,
        0x82U, 0xfaU, 0xfbU, 0x69U, 0xdaU, 0x92U, 0x72U, 0x8bU,
        0x1aU, 0x71U, 0xdeU, 0x0aU, 0x9eU, 0x06U, 0x0bU, 0x29U,
        0x05U, 0xd6U, 0xa5U, 0xb6U, 0x7eU, 0xcdU, 0x3bU, 0x36U,
        0x92U, 0xddU, 0xbdU, 0x7fU, 0x2dU, 0x77U, 0x8bU, 0x8cU,
        0x98U, 0x03U, 0xaeU, 0xe3U, 0x28U, 0x09U, 0x1bU, 0x58U,
        0xfaU, 0xb3U, 0x24U, 0xe4U, 0xfaU, 0xd6U, 0x75U, 0x94U,
        0x55U, 0x85U, 0x80U, 0x8bU, 0x48U, 0x31U, 0xd7U, 0xbcU,
        0x3fU, 0xf4U, 0xdeU, 0xf0U, 0x8eU, 0x4bU, 0x7aU, 0x9dU,
        0xe5U, 0x76U, 0xd2U, 0x65U, 0x86U, 0xceU, 0xc6U, 0x4bU,
        0x61U, 0x16U
    };
    
    const uint8_t expected_tag[POLY1305_TAG_SIZE] = {
        0x1aU, 0xe1U, 0x0bU, 0x59U, 0x4fU, 0x09U, 0xe2U, 0x6aU,
        0x7eU, 0x90U, 0x2eU, 0xcbU, 0xd0U, 0x60U, 0x06U, 0x91U
    };
    
    uint8_t ciphertext[114];
    uint8_t tag[POLY1305_TAG_SIZE];
    uint8_t decrypted[114];
    uint32_t i = 0U;
    
    NOXTLS_CHACHA20_POLY1305_DEBUG_PRINT("Running ChaCha20-Poly1305 self-test...\n");
    
    /* Test encryption */
    if (noxtls_chacha20_poly1305_encrypt(test_key, test_nonce, test_aad, 12,
                                  test_plaintext, 114, ciphertext, tag) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_debug_printf((const uint8_t *)"ChaCha20-Poly1305 self-test FAILED: Encryption failed\n");
        return NOXTLS_RETURN_NULL;
    }
    
    /* Verify ciphertext */
    for (i = 0U; i < 114U; i += 1U) {
        if (ciphertext[i] != expected_ciphertext[i]) {
            (void)noxtls_debug_printf((const uint8_t *)"ChaCha20-Poly1305 self-test FAILED: Ciphertext mismatch at byte %u\n", i);
            (void)noxtls_debug_printf((const uint8_t *)"  Expected: 0x%02x, Got: 0x%02x\n", expected_ciphertext[i], ciphertext[i]);
            return NOXTLS_RETURN_NULL;
        }
    }
    
    /* Verify tag */
    for (i = 0U; i < POLY1305_TAG_SIZE; i += 1U) {
        if (tag[i] != expected_tag[i]) {
            (void)noxtls_debug_printf((const uint8_t *)"ChaCha20-Poly1305 self-test FAILED: Tag mismatch at byte %u\n", i);
            (void)noxtls_debug_printf((const uint8_t *)"  Expected: 0x%02x, Got: 0x%02x\n", expected_tag[i], tag[i]);
            return NOXTLS_RETURN_NULL;
        }
    }
    
    /* Test decryption */
    if (noxtls_chacha20_poly1305_decrypt(test_key, test_nonce, test_aad, 12,
                                  ciphertext, 114, tag, decrypted) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_debug_printf((const uint8_t *)"ChaCha20-Poly1305 self-test FAILED: Decryption failed\n");
        return NOXTLS_RETURN_NULL;
    }
    
    /* Verify plaintext */
    for (i = 0U; i < 114U; i += 1U) {
        if (decrypted[i] != test_plaintext[i]) {
            (void)noxtls_debug_printf((const uint8_t *)"ChaCha20-Poly1305 self-test FAILED: Plaintext mismatch at byte %u\n", i);
            return NOXTLS_RETURN_NULL;
        }
    }
    
    NOXTLS_CHACHA20_POLY1305_DEBUG_PRINT("ChaCha20-Poly1305 self-test PASSED\n");
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_CHACHA20_POLY1305 */

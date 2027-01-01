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
* File:    noxtls_x25519.c
* Summary: X25519 key agreement (Curve25519, RFC 7748)
*
*
*****************************************************************************/

#include <stdint.h>
#include <string.h>

#include "common/noxtls_accel_port.h"
#include "common/noxtls_memory.h"
#include "noxtls_common.h"
#include "noxtls_x25519.h"
#include "pkc/noxtls_pkc_rng.h"
#include "noxtls_ct.h"
#if NOXTLS_FEATURE_CC13XX_X25519_ACCEL
#include "common/noxtls_cc13xx_crypto.h"
#endif

#if NOXTLS_FEATURE_X25519

/* Keep the inversion and ladder out of line so frames stay compact and wiped. */
#ifndef X25519_NOINLINE
#if defined(__GNUC__) || defined(__clang__)
#define X25519_NOINLINE __attribute__((noinline))
#else
#define X25519_NOINLINE
#endif
#endif

/*
 * X25519 field arithmetic backend selection:
 *   1. ARMv7E-M / ARMv8-M Mainline with DSP (Cortex-M4/M7/M33, GCC):
 *      native packed uint32_t[8] using UMAAL assembly (fe25519_mul_asm /
 *      fe25519_square_asm) throughout the entire Montgomery ladder.
 *   2. 64-bit targets with 128-bit integer support (__SIZEOF_INT128__):
 *      5x51-bit unsigned limbs (NOXTLS_X25519_USE_FE51=1).
 *   3. Portable 32-bit fallback (RV32, Cortex-M0+, MSVC, or explicit override
 *      -DNOXTLS_X25519_USE_FE51=0): 10-limb signed radix 2^25.5 with
 *      dedicated fe25519_sq and branchless arithmetic shifts.
 */
#ifndef NOXTLS_X25519_USE_ARMV7EM
#if (defined(__ARM_ARCH_7EM__) || defined(__ARM_ARCH_8M_MAIN__)) && \
    defined(__ARM_FEATURE_DSP) && defined(__arm__) && defined(__thumb2__) && \
    !defined(__clang__)
#define NOXTLS_X25519_USE_ARMV7EM 1
#else
#define NOXTLS_X25519_USE_ARMV7EM 0
#endif
#endif

#ifndef NOXTLS_X25519_USE_FE51
#if !NOXTLS_X25519_USE_ARMV7EM && defined(__SIZEOF_INT128__)
#define NOXTLS_X25519_USE_FE51 1
#else
#define NOXTLS_X25519_USE_FE51 0
#endif
#endif

#if NOXTLS_X25519_USE_ARMV7EM

#include "pkc/ed25519/noxtls_fe25519_asm.h"

#define X25519_FE_LIMBS 8U

typedef struct {
    uint32_t v[X25519_FE_LIMBS];
} fe25519_t;

/**
 * @internal
 * @brief GF(2^255-19) field element copy.
 * @param dst Dst output buffer.
 * @param src Src input.
 */
static void fe25519_copy(fe25519_t *dst, const fe25519_t *src)
{
    *(dst) = *(src);
}

/**
 * @internal
 * @brief GF(2^255-19) field element zero.
 * @param a A parameter.
 */
static void fe25519_zero(fe25519_t *a)
{
    noxtls_secure_zero((a), sizeof(*(a)));
}

/**
 * @internal
 * @brief GF(2^255-19) field element one.
 * @param a A parameter.
 */
static void fe25519_one(fe25519_t *a)
{
    uint32_t i;

    a->v[0U] = 1U;
    for(i = 1U; i < X25519_FE_LIMBS; i += 1U) {
        a->v[i] = 0U;
    }
}

/**
 * @internal
 * @brief GF(2^255-19) field element from little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
static void fe25519_from_le(fe25519_t *out, const uint8_t *in)
{
    uint32_t i;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        const uint32_t o = 4U * i;
        out->v[i] = ((uint32_t)in[o]) |
                    ((uint32_t)in[o + 1U] << 8U) |
                    ((uint32_t)in[o + 2U] << 16U) |
                    ((uint32_t)in[o + 3U] << 24U);
    }
    out->v[7U] &= 0x7FFFFFFFU;
}

/**
 * @internal
 * @brief GF(2^255-19) field element to little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
static void fe25519_to_le(uint8_t *out, const fe25519_t *in)
{
    uint32_t t[X25519_FE_LIMBS];
    uint32_t tmp[X25519_FE_LIMBS];
    uint32_t pass;
    uint32_t i;
    uint64_t c;
    uint32_t q;
    uint32_t mask;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        t[i] = in->v[i];
    }
    /* Two branchless folds guarantee 0 <= t < 2^255. */
    for(pass = 0U; pass < 2U; pass += 1U) {
        uint32_t top = t[7U] >> 31U;
        c = (uint64_t)top * 19ULL;
        t[7U] &= 0x7FFFFFFFU;
        for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
            c += (uint64_t)t[i];
            t[i] = (uint32_t)c;
            c >>= 32U;
        }
    }
    /* Canonical reduction mod p = 2^255 - 19: compute tmp = t + 19; bit 255 is set iff t >= p. */
    c = 19ULL;
    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        c += (uint64_t)t[i];
        tmp[i] = (uint32_t)c;
        c >>= 32U;
    }
    q = tmp[7U] >> 31U;
    mask = 0U - q;
    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        t[i] = (t[i] & ~mask) | (tmp[i] & mask);
    }
    t[7U] &= 0x7FFFFFFFU;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        const uint32_t o = 4U * i;
        out[o]      = (uint8_t)(t[i] & 0xFFU);
        out[o + 1U] = (uint8_t)((t[i] >> 8U) & 0xFFU);
        out[o + 2U] = (uint8_t)((t[i] >> 16U) & 0xFFU);
        out[o + 3U] = (uint8_t)((t[i] >> 24U) & 0xFFU);
    }
    out[31U] &= (uint8_t)NOXTLS_X25519_RESULT_HIGH_CLEAR;
    noxtls_secure_zero(t, sizeof(t));
    noxtls_secure_zero(tmp, sizeof(tmp));
}

/**
 * @internal
 * @brief GF(2^255-19) field element cswap2 arm.
 * @param mask Mask parameter.
 * @param a0 A0 parameter.
 * @param b0 B0 parameter.
 * @param a1 A1 parameter.
 * @param b1 B1 parameter.
 */
static __attribute__((naked, noinline)) void fe25519_cswap2_arm(
    uint32_t mask __attribute__((unused)),
    uint32_t *a0 __attribute__((unused)),
    uint32_t *b0 __attribute__((unused)),
    uint32_t *a1 __attribute__((unused)),
    uint32_t *b1 __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldr   r12, [sp, #36]\n\t"
        /* Swap (a0, b0) words 0..3 */
        "ldmia r1, {r4-r7}\n\t"
        "ldmia r2, {r8-r11}\n\t"
        "eor   lr, r4, r8\n\t"  "and lr, lr, r0\n\t" "eor r4, r4, lr\n\t" "eor r8, r8, lr\n\t"
        "eor   lr, r5, r9\n\t"  "and lr, lr, r0\n\t" "eor r5, r5, lr\n\t" "eor r9, r9, lr\n\t"
        "eor   lr, r6, r10\n\t" "and lr, lr, r0\n\t" "eor r6, r6, lr\n\t" "eor r10, r10, lr\n\t"
        "eor   lr, r7, r11\n\t" "and lr, lr, r0\n\t" "eor r7, r7, lr\n\t" "eor r11, r11, lr\n\t"
        "stmia r1!, {r4-r7}\n\t"
        "stmia r2!, {r8-r11}\n\t"
        /* Swap (a0, b0) words 4..7 */
        "ldmia r1, {r4-r7}\n\t"
        "ldmia r2, {r8-r11}\n\t"
        "eor   lr, r4, r8\n\t"  "and lr, lr, r0\n\t" "eor r4, r4, lr\n\t" "eor r8, r8, lr\n\t"
        "eor   lr, r5, r9\n\t"  "and lr, lr, r0\n\t" "eor r5, r5, lr\n\t" "eor r9, r9, lr\n\t"
        "eor   lr, r6, r10\n\t" "and lr, lr, r0\n\t" "eor r6, r6, lr\n\t" "eor r10, r10, lr\n\t"
        "eor   lr, r7, r11\n\t" "and lr, lr, r0\n\t" "eor r7, r7, lr\n\t" "eor r11, r11, lr\n\t"
        "stmia r1, {r4-r7}\n\t"
        "stmia r2, {r8-r11}\n\t"
        /* Swap (a1, b1) words 0..3 (r3 = a1, r12 = b1) */
        "ldmia r3, {r4-r7}\n\t"
        "ldmia r12, {r8-r11}\n\t"
        "eor   lr, r4, r8\n\t"  "and lr, lr, r0\n\t" "eor r4, r4, lr\n\t" "eor r8, r8, lr\n\t"
        "eor   lr, r5, r9\n\t"  "and lr, lr, r0\n\t" "eor r5, r5, lr\n\t" "eor r9, r9, lr\n\t"
        "eor   lr, r6, r10\n\t" "and lr, lr, r0\n\t" "eor r6, r6, lr\n\t" "eor r10, r10, lr\n\t"
        "eor   lr, r7, r11\n\t" "and lr, lr, r0\n\t" "eor r7, r7, lr\n\t" "eor r11, r11, lr\n\t"
        "stmia r3!, {r4-r7}\n\t"
        "stmia r12!, {r8-r11}\n\t"
        /* Swap (a1, b1) words 4..7 */
        "ldmia r3, {r4-r7}\n\t"
        "ldmia r12, {r8-r11}\n\t"
        "eor   lr, r4, r8\n\t"  "and lr, lr, r0\n\t" "eor r4, r4, lr\n\t" "eor r8, r8, lr\n\t"
        "eor   lr, r5, r9\n\t"  "and lr, lr, r0\n\t" "eor r5, r5, lr\n\t" "eor r9, r9, lr\n\t"
        "eor   lr, r6, r10\n\t" "and lr, lr, r0\n\t" "eor r6, r6, lr\n\t" "eor r10, r10, lr\n\t"
        "eor   lr, r7, r11\n\t" "and lr, lr, r0\n\t" "eor r7, r7, lr\n\t" "eor r11, r11, lr\n\t"
        "stmia r3, {r4-r7}\n\t"
        "stmia r12, {r8-r11}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief GF(2^255-19) field element add arm.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static __attribute__((naked, noinline)) void fe25519_add_arm(
    uint32_t *out __attribute__((unused)),
    const uint32_t *a __attribute__((unused)),
    const uint32_t *b __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1!, {r3-r6}\n\t"
        "ldmia r2!, {r7-r10}\n\t"
        "adds  r3, r3, r7\n\t"
        "adcs  r4, r4, r8\n\t"
        "adcs  r5, r5, r9\n\t"
        "adcs  r6, r6, r10\n\t"
        "ldmia r1, {r7-r10}\n\t"
        "ldmia r2, {r11, r12, lr}\n\t"
        "ldr   r1, [r2, #12]\n\t"
        "adcs  r7, r7, r11\n\t"
        "adcs  r8, r8, r12\n\t"
        "adcs  r9, r9, lr\n\t"
        "adcs  r10, r10, r1\n\t"
        "mov.w r1, #0\n\t"
        "adc   r1, r1, #0\n\t"
        "mov.w r2, #38\n\t"
        "mul   r1, r1, r2\n\t"
        "adds  r3, r3, r1\n\t"
        "adcs  r4, r4, #0\n\t"
        "adcs  r5, r5, #0\n\t"
        "adcs  r6, r6, #0\n\t"
        "adcs  r7, r7, #0\n\t"
        "adcs  r8, r8, #0\n\t"
        "adcs  r9, r9, #0\n\t"
        "adcs  r10, r10, #0\n\t"
        "mov.w r1, #0\n\t"
        "adc   r1, r1, #0\n\t"
        "mul   r1, r1, r2\n\t"
        "add   r3, r3, r1\n\t"
        "stmia r0, {r3-r10}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief GF(2^255-19) field element sub arm.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static __attribute__((naked, noinline)) void fe25519_sub_arm(
    uint32_t *out __attribute__((unused)),
    const uint32_t *a __attribute__((unused)),
    const uint32_t *b __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1!, {r3-r6}\n\t"
        "ldmia r2!, {r7-r10}\n\t"
        "subs  r3, r3, r7\n\t"
        "sbcs  r4, r4, r8\n\t"
        "sbcs  r5, r5, r9\n\t"
        "sbcs  r6, r6, r10\n\t"
        "ldmia r1, {r7-r10}\n\t"
        "ldmia r2, {r11, r12, lr}\n\t"
        "ldr   r1, [r2, #12]\n\t"
        "sbcs  r7, r7, r11\n\t"
        "sbcs  r8, r8, r12\n\t"
        "sbcs  r9, r9, lr\n\t"
        "sbcs  r10, r10, r1\n\t"
        "sbc   r1, r1, r1\n\t"
        "and   r1, r1, #38\n\t"
        "subs  r3, r3, r1\n\t"
        "sbcs  r4, r4, #0\n\t"
        "sbcs  r5, r5, #0\n\t"
        "sbcs  r6, r6, #0\n\t"
        "sbcs  r7, r7, #0\n\t"
        "sbcs  r8, r8, #0\n\t"
        "sbcs  r9, r9, #0\n\t"
        "sbcs  r10, r10, #0\n\t"
        "sbc   r1, r1, r1\n\t"
        "and   r1, r1, #38\n\t"
        "sub   r3, r3, r1\n\t"
        "stmia r0, {r3-r10}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief GF(2^255-19) field element mul small arm.
 * @param out Output buffer or value.
 * @param a A input.
 * @param c C parameter.
 */
static __attribute__((naked, noinline)) void fe25519_mul_small_arm(
    uint32_t *out __attribute__((unused)),
    const uint32_t *a __attribute__((unused)),
    uint32_t c __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1, {r3-r10}\n\t"
        "mov   r1, r3\n\t"  "umull r3, r11, r1, r2\n\t"
        "mov   r1, r4\n\t"  "mov.w r4, #0\n\t"  "umaal r4, r11, r1, r2\n\t"
        "mov   r1, r5\n\t"  "mov.w r5, #0\n\t"  "umaal r5, r11, r1, r2\n\t"
        "mov   r1, r6\n\t"  "mov.w r6, #0\n\t"  "umaal r6, r11, r1, r2\n\t"
        "mov   r1, r7\n\t"  "mov.w r7, #0\n\t"  "umaal r7, r11, r1, r2\n\t"
        "mov   r1, r8\n\t"  "mov.w r8, #0\n\t"  "umaal r8, r11, r1, r2\n\t"
        "mov   r1, r9\n\t"  "mov.w r9, #0\n\t"  "umaal r9, r11, r1, r2\n\t"
        "mov   r1, r10\n\t" "mov.w r10, #0\n\t" "umaal r10, r11, r1, r2\n\t"
        "mov.w r2, #38\n\t"
        "mul   r1, r11, r2\n\t"
        "adds  r3, r3, r1\n\t"
        "adcs  r4, r4, #0\n\t"
        "adcs  r5, r5, #0\n\t"
        "adcs  r6, r6, #0\n\t"
        "adcs  r7, r7, #0\n\t"
        "adcs  r8, r8, #0\n\t"
        "adcs  r9, r9, #0\n\t"
        "adcs  r10, r10, #0\n\t"
        "mov.w r1, #0\n\t"
        "adc   r1, r1, #0\n\t"
        "mul   r1, r1, r2\n\t"
        "add   r3, r3, r1\n\t"
        "stmia r0, {r3-r10}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief GF(2^255-19) field element cswap2.
 * @param swap Swap parameter.
 * @param a0 A0 parameter.
 * @param b0 B0 parameter.
 * @param a1 A1 parameter.
 * @param b1 B1 parameter.
 */
static void fe25519_cswap2(uint8_t swap, fe25519_t *a0, fe25519_t *b0, fe25519_t *a1, fe25519_t *b1)
{
    uint32_t swap_bit = (uint32_t)swap & 1U;
    uint32_t mask = 0U - swap_bit;

    fe25519_cswap2_arm(mask, a0->v, b0->v, a1->v, b1->v);
}

/**
 * @internal
 * @brief GF(2^255-19) field element add.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_add(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    fe25519_add_arm(out->v, a->v, b->v);
}

/**
 * @internal
 * @brief GF(2^255-19) field element sub.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_sub(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    fe25519_sub_arm(out->v, a->v, b->v);
}

/**
 * @internal
 * @brief GF(2^255-19) field element mul.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_mul(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    fe25519_mul_asm(out->v, a->v, b->v);
}

/**
 * @internal
 * @brief GF(2^255-19) field element sq.
 * @param out Output buffer or value.
 * @param a A input.
 */
static void fe25519_sq(fe25519_t *out, const fe25519_t *a)
{
    fe25519_square_asm(out->v, a->v);
}

/**
 * @internal
 * @brief GF(2^255-19) field element mul small.
 * @param out Output buffer or value.
 * @param a A input.
 * @param c C parameter.
 */
static void fe25519_mul_small(fe25519_t *out, const fe25519_t *a, uint32_t c)
{
    fe25519_mul_small_arm(out->v, a->v, c);
}

#elif NOXTLS_X25519_USE_FE51

#define X25519_FE_LIMBS 5U
#define X25519_FE51_MASK UINT64_C(0x7FFFFFFFFFFFF)

typedef struct {
    uint64_t v[X25519_FE_LIMBS];
} fe25519_t;

typedef unsigned __int128 fe25519_u128_t;

static const uint64_t x25519_p_limbs[X25519_FE_LIMBS] = {
    X25519_FE51_MASK - 18U,
    X25519_FE51_MASK,
    X25519_FE51_MASK,
    X25519_FE51_MASK,
    X25519_FE51_MASK
};

/**
 * @internal
 * @brief Load64 little-endian.
 * @param src Src input.
 * @return Computed result or status value.
 */
static uint64_t load64_le(const uint8_t *src)
{
    uint64_t value = 0U;
    uint32_t i = 0U;

    for(i = 0U; i < 8U; i += 1U) {
        value |= ((uint64_t)src[i]) << (8U * i);
    }
    return value;
}

/**
 * @internal
 * @brief Store64 little-endian.
 * @param dst Dst output buffer.
 * @param value Value parameter.
 */
static void store64_le(uint8_t *dst, uint64_t value)
{
    uint32_t i = 0U;

    for(i = 0U; i < 8U; i += 1U) {
        dst[i] = (uint8_t)(value >> (8U * i));
    }
}

/**
 * @internal
 * @brief GF(2^255-19) field element carry.
 * @param a A parameter.
 */
static void fe25519_carry(fe25519_t *a)
{
    uint64_t carry = 0U;

    carry = a->v[0U] >> 51U;
    a->v[0U] &= X25519_FE51_MASK;
    a->v[1U] += carry;
    carry = a->v[1U] >> 51U;
    a->v[1U] &= X25519_FE51_MASK;
    a->v[2U] += carry;
    carry = a->v[2U] >> 51U;
    a->v[2U] &= X25519_FE51_MASK;
    a->v[3U] += carry;
    carry = a->v[3U] >> 51U;
    a->v[3U] &= X25519_FE51_MASK;
    a->v[4U] += carry;
    carry = a->v[4U] >> 51U;
    a->v[4U] &= X25519_FE51_MASK;
    a->v[0U] += carry * 19U;
    carry = a->v[0U] >> 51U;
    a->v[0U] &= X25519_FE51_MASK;
    a->v[1U] += carry;
}

/**
 * @internal
 * @brief Branchless constant-time canonical normalization to [0, 2^255 - 19).
 * @param a A parameter.
 */
static void fe25519_normalize(fe25519_t *a)
{
    uint64_t q;
    uint64_t c;

    fe25519_carry(a);
    fe25519_carry(a);
    /* After two carries, 0 <= a < 2^255. q = 1 iff a >= 2^255 - 19, else 0. */
    q = (a->v[0U] + 19U) >> 51U;
    q = (a->v[1U] + q) >> 51U;
    q = (a->v[2U] + q) >> 51U;
    q = (a->v[3U] + q) >> 51U;
    q = (a->v[4U] + q) >> 51U;
    a->v[0U] += 19U * q;
    c = a->v[0U] >> 51U; a->v[0U] &= X25519_FE51_MASK;
    a->v[1U] += c; c = a->v[1U] >> 51U; a->v[1U] &= X25519_FE51_MASK;
    a->v[2U] += c; c = a->v[2U] >> 51U; a->v[2U] &= X25519_FE51_MASK;
    a->v[3U] += c; c = a->v[3U] >> 51U; a->v[3U] &= X25519_FE51_MASK;
    a->v[4U] = (a->v[4U] + c) & X25519_FE51_MASK;
}

/**
 * @internal
 * @brief GF(2^255-19) field element copy.
 * @param dst Dst output buffer.
 * @param src Src input.
 */
static void fe25519_copy(fe25519_t *dst, const fe25519_t *src)
{
    *(dst) = *(src);
}

/**
 * @internal
 * @brief GF(2^255-19) field element zero.
 * @param a A parameter.
 */
static void fe25519_zero(fe25519_t *a)
{
    noxtls_secure_zero((a), sizeof(*(a)));
}

/**
 * @internal
 * @brief GF(2^255-19) field element one.
 * @param a A parameter.
 */
static void fe25519_one(fe25519_t *a)
{
    a->v[0U] = 1U;
    a->v[1U] = 0U;
    a->v[2U] = 0U;
    a->v[3U] = 0U;
    a->v[4U] = 0U;
}

/**
 * @internal
 * @brief GF(2^255-19) field element from little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
static void fe25519_from_le(fe25519_t *out, const uint8_t *in)
{
    uint64_t x0 = load64_le(in);
    uint64_t x1 = load64_le(&in[8U]);
    uint64_t x2 = load64_le(&in[16U]);
    uint64_t x3 = load64_le(&in[24U]);

    out->v[0U] = x0 & X25519_FE51_MASK;
    out->v[1U] = ((x0 >> 51U) | (x1 << 13U)) & X25519_FE51_MASK;
    out->v[2U] = ((x1 >> 38U) | (x2 << 26U)) & X25519_FE51_MASK;
    out->v[3U] = ((x2 >> 25U) | (x3 << 39U)) & X25519_FE51_MASK;
    out->v[4U] = (x3 >> 12U) & X25519_FE51_MASK;
}

/**
 * @internal
 * @brief GF(2^255-19) field element to little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
static void fe25519_to_le(uint8_t *out, const fe25519_t *in)
{
    fe25519_t t;
    uint64_t x0 = 0U;
    uint64_t x1 = 0U;
    uint64_t x2 = 0U;
    uint64_t x3 = 0U;

    fe25519_copy(&t, in);
    fe25519_normalize(&t);

    x0 = t.v[0U] | (t.v[1U] << 51U);
    x1 = (t.v[1U] >> 13U) | (t.v[2U] << 38U);
    x2 = (t.v[2U] >> 26U) | (t.v[3U] << 25U);
    x3 = (t.v[3U] >> 39U) | (t.v[4U] << 12U);

    store64_le(out, x0);
    store64_le(&out[8U], x1);
    store64_le(&out[16U], x2);
    store64_le(&out[24U], x3);
    out[31U] &= (uint8_t)NOXTLS_X25519_RESULT_HIGH_CLEAR;
    noxtls_secure_zero(&t, sizeof(t));
}

/**
 * @internal
 * @brief GF(2^255-19) field element cswap.
 * @param swap Swap parameter.
 * @param a A parameter.
 * @param b B parameter.
 */
static void fe25519_cswap(uint8_t swap, fe25519_t *a, fe25519_t *b)
{
    uint64_t swap_bit = (uint64_t)swap & 1U;
    uint64_t mask = (uint64_t)0U - swap_bit;
    uint32_t i = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        uint64_t d = mask & (a->v[i] ^ b->v[i]);
        a->v[i] ^= d;
        b->v[i] ^= d;
    }
}

/**
 * @internal
 * @brief GF(2^255-19) field element add.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_add(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    out->v[0U] = a->v[0U] + b->v[0U];
    out->v[1U] = a->v[1U] + b->v[1U];
    out->v[2U] = a->v[2U] + b->v[2U];
    out->v[3U] = a->v[3U] + b->v[3U];
    out->v[4U] = a->v[4U] + b->v[4U];
    fe25519_carry(out);
}

/**
 * @internal
 * @brief GF(2^255-19) field element sub.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_sub(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    out->v[0U] = (a->v[0U] + (x25519_p_limbs[0U] << 2U)) - b->v[0U];
    out->v[1U] = (a->v[1U] + (x25519_p_limbs[1U] << 2U)) - b->v[1U];
    out->v[2U] = (a->v[2U] + (x25519_p_limbs[2U] << 2U)) - b->v[2U];
    out->v[3U] = (a->v[3U] + (x25519_p_limbs[3U] << 2U)) - b->v[3U];
    out->v[4U] = (a->v[4U] + (x25519_p_limbs[4U] << 2U)) - b->v[4U];
    fe25519_carry(out);
}

/**
 * @internal
 * @brief GF(2^255-19) field element mul.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_mul(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    const uint64_t f0 = a->v[0U];
    const uint64_t f1 = a->v[1U];
    const uint64_t f2 = a->v[2U];
    const uint64_t f3 = a->v[3U];
    const uint64_t f4 = a->v[4U];
    const uint64_t g0 = b->v[0U];
    const uint64_t g1 = b->v[1U];
    const uint64_t g2 = b->v[2U];
    const uint64_t g3 = b->v[3U];
    const uint64_t g4 = b->v[4U];
    const uint64_t g1_19 = g1 * 19U;
    const uint64_t g2_19 = g2 * 19U;
    const uint64_t g3_19 = g3 * 19U;
    const uint64_t g4_19 = g4 * 19U;
    fe25519_u128_t h0 = ((fe25519_u128_t)f0 * g0) + ((fe25519_u128_t)f1 * g4_19) + ((fe25519_u128_t)f2 * g3_19) + ((fe25519_u128_t)f3 * g2_19) + ((fe25519_u128_t)f4 * g1_19);
    fe25519_u128_t h1 = ((fe25519_u128_t)f0 * g1) + ((fe25519_u128_t)f1 * g0) + ((fe25519_u128_t)f2 * g4_19) + ((fe25519_u128_t)f3 * g3_19) + ((fe25519_u128_t)f4 * g2_19);
    fe25519_u128_t h2 = ((fe25519_u128_t)f0 * g2) + ((fe25519_u128_t)f1 * g1) + ((fe25519_u128_t)f2 * g0) + ((fe25519_u128_t)f3 * g4_19) + ((fe25519_u128_t)f4 * g3_19);
    fe25519_u128_t h3 = ((fe25519_u128_t)f0 * g3) + ((fe25519_u128_t)f1 * g2) + ((fe25519_u128_t)f2 * g1) + ((fe25519_u128_t)f3 * g0) + ((fe25519_u128_t)f4 * g4_19);
    fe25519_u128_t h4 = ((fe25519_u128_t)f0 * g4) + ((fe25519_u128_t)f1 * g3) + ((fe25519_u128_t)f2 * g2) + ((fe25519_u128_t)f3 * g1) + ((fe25519_u128_t)f4 * g0);
    uint64_t carry = 0U;

    carry = (uint64_t)(h0 >> 51U);
    h1 += carry;
    out->v[0U] = (uint64_t)h0 & X25519_FE51_MASK;
    carry = (uint64_t)(h1 >> 51U);
    h2 += carry;
    out->v[1U] = (uint64_t)h1 & X25519_FE51_MASK;
    carry = (uint64_t)(h2 >> 51U);
    h3 += carry;
    out->v[2U] = (uint64_t)h2 & X25519_FE51_MASK;
    carry = (uint64_t)(h3 >> 51U);
    h4 += carry;
    out->v[3U] = (uint64_t)h3 & X25519_FE51_MASK;
    carry = (uint64_t)(h4 >> 51U);
    out->v[4U] = (uint64_t)h4 & X25519_FE51_MASK;
    out->v[0U] += carry * 19U;
    carry = out->v[0U] >> 51U;
    out->v[0U] &= X25519_FE51_MASK;
    out->v[1U] += carry;
}

/**
 * @internal
 * @brief GF(2^255-19) field element sq.
 * @param out Output buffer or value.
 * @param a A input.
 */
static void fe25519_sq(fe25519_t *out, const fe25519_t *a)
{
    const uint64_t f0 = a->v[0U];
    const uint64_t f1 = a->v[1U];
    const uint64_t f2 = a->v[2U];
    const uint64_t f3 = a->v[3U];
    const uint64_t f4 = a->v[4U];
    const uint64_t f0_2 = f0 * 2U;
    const uint64_t f1_2 = f1 * 2U;
    const uint64_t f1_38 = f1 * 38U;
    const uint64_t f2_38 = f2 * 38U;
    const uint64_t f3_19 = f3 * 19U;
    const uint64_t f3_38 = f3 * 38U;
    const uint64_t f4_19 = f4 * 19U;
    fe25519_u128_t h0 = ((fe25519_u128_t)f0 * f0) + ((fe25519_u128_t)f1_38 * f4) + ((fe25519_u128_t)f2_38 * f3);
    fe25519_u128_t h1 = ((fe25519_u128_t)f0_2 * f1) + ((fe25519_u128_t)f2_38 * f4) + ((fe25519_u128_t)f3 * f3_19);
    fe25519_u128_t h2 = ((fe25519_u128_t)f0_2 * f2) + ((fe25519_u128_t)f1 * f1) + ((fe25519_u128_t)f3_38 * f4);
    fe25519_u128_t h3 = ((fe25519_u128_t)f0_2 * f3) + ((fe25519_u128_t)f1_2 * f2) + ((fe25519_u128_t)f4_19 * f4);
    fe25519_u128_t h4 = ((fe25519_u128_t)f0_2 * f4) + ((fe25519_u128_t)f1_2 * f3) + ((fe25519_u128_t)f2 * f2);
    uint64_t carry = 0U;

    carry = (uint64_t)(h0 >> 51U);
    h1 += carry;
    out->v[0U] = (uint64_t)h0 & X25519_FE51_MASK;
    carry = (uint64_t)(h1 >> 51U);
    h2 += carry;
    out->v[1U] = (uint64_t)h1 & X25519_FE51_MASK;
    carry = (uint64_t)(h2 >> 51U);
    h3 += carry;
    out->v[2U] = (uint64_t)h2 & X25519_FE51_MASK;
    carry = (uint64_t)(h3 >> 51U);
    h4 += carry;
    out->v[3U] = (uint64_t)h3 & X25519_FE51_MASK;
    carry = (uint64_t)(h4 >> 51U);
    out->v[4U] = (uint64_t)h4 & X25519_FE51_MASK;
    out->v[0U] += carry * 19U;
    carry = out->v[0U] >> 51U;
    out->v[0U] &= X25519_FE51_MASK;
    out->v[1U] += carry;
}

/**
 * @internal
 * @brief GF(2^255-19) field element mul small.
 * @param out Output buffer or value.
 * @param a A input.
 * @param c C parameter.
 */
static void fe25519_mul_small(fe25519_t *out, const fe25519_t *a, uint32_t c)
{
    fe25519_u128_t h0 = (fe25519_u128_t)a->v[0U] * c;
    fe25519_u128_t h1 = (fe25519_u128_t)a->v[1U] * c;
    fe25519_u128_t h2 = (fe25519_u128_t)a->v[2U] * c;
    fe25519_u128_t h3 = (fe25519_u128_t)a->v[3U] * c;
    fe25519_u128_t h4 = (fe25519_u128_t)a->v[4U] * c;
    uint64_t carry = 0U;

    carry = (uint64_t)(h0 >> 51U);
    h1 += carry;
    out->v[0U] = (uint64_t)h0 & X25519_FE51_MASK;
    carry = (uint64_t)(h1 >> 51U);
    h2 += carry;
    out->v[1U] = (uint64_t)h1 & X25519_FE51_MASK;
    carry = (uint64_t)(h2 >> 51U);
    h3 += carry;
    out->v[2U] = (uint64_t)h2 & X25519_FE51_MASK;
    carry = (uint64_t)(h3 >> 51U);
    h4 += carry;
    out->v[3U] = (uint64_t)h3 & X25519_FE51_MASK;
    carry = (uint64_t)(h4 >> 51U);
    out->v[4U] = (uint64_t)h4 & X25519_FE51_MASK;
    out->v[0U] += carry * 19U;
    carry = out->v[0U] >> 51U;
    out->v[0U] &= X25519_FE51_MASK;
    out->v[1U] += carry;
}

#else

#define X25519_FE_LIMBS 10U

typedef struct {
    int32_t v[X25519_FE_LIMBS];
} fe25519_t;

/**
 * @internal
 * @brief Load32 little-endian.
 * @param src Src input.
 * @return Computed result or status value.
 */
static uint32_t load32_le(const uint8_t *src)
{
    return ((uint32_t)src[0U]) |
           ((uint32_t)src[1U] << 8U) |
           ((uint32_t)src[2U] << 16U) |
           ((uint32_t)src[3U] << 24U);
}

/**
 * @internal
 * @brief Load24 little-endian.
 * @param src Src input.
 * @return Computed result or status value.
 */
static uint32_t load24_le(const uint8_t *src)
{
    return ((uint32_t)src[0U]) |
           ((uint32_t)src[1U] << 8U) |
           ((uint32_t)src[2U] << 16U);
}

/* Branchless portable arithmetic floor shifts for radix 2^25/2^26 carry reduction. */
/**
 * @internal
 * @brief GF(2^255-19) field element asr25.
 * @param value Value parameter.
 * @return Computed result or status value.
 */
static inline int64_t fe25519_asr25(int64_t value)
{
    uint64_t bits = (uint64_t)value;
    uint64_t magnitude = bits >> 25U;
    uint64_t correction = (bits >> 63U) << 39U;
    return (int64_t)magnitude - (int64_t)correction;
}

/**
 * @internal
 * @brief GF(2^255-19) field element asr26.
 * @param value Value parameter.
 * @return Computed result or status value.
 */
static inline int64_t fe25519_asr26(int64_t value)
{
    uint64_t bits = (uint64_t)value;
    uint64_t magnitude = bits >> 26U;
    uint64_t correction = (bits >> 63U) << 38U;
    return (int64_t)magnitude - (int64_t)correction;
}

/**
 * @internal
 * @brief GF(2^255-19) field element copy.
 * @param dst Dst output buffer.
 * @param src Src input.
 */
static void fe25519_copy(fe25519_t *dst, const fe25519_t *src)
{
    *(dst) = *(src);
}

/**
 * @internal
 * @brief GF(2^255-19) field element zero.
 * @param a A parameter.
 */
static void fe25519_zero(fe25519_t *a)
{
    noxtls_secure_zero((a), sizeof(*(a)));
}

/**
 * @internal
 * @brief GF(2^255-19) field element one.
 * @param a A parameter.
 */
static void fe25519_one(fe25519_t *a)
{
    fe25519_zero(a);
    a->v[0U] = 1;
}

/**
 * @internal
 * @brief GF(2^255-19) field element from little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
static void fe25519_from_le(fe25519_t *out, const uint8_t *in)
{
    int64_t h0 = (int64_t)load32_le(in);
    uint64_t h1_u = (uint64_t)(load24_le(&in[4U]));
    h1_u <<= 6U;
    int64_t h1 = (int64_t)h1_u;
    uint64_t h2_u = (uint64_t)(load24_le(&in[7U]));
    h2_u <<= 5U;
    int64_t h2 = (int64_t)h2_u;
    uint64_t h3_u = (uint64_t)(load24_le(&in[10U]));
    h3_u <<= 3U;
    int64_t h3 = (int64_t)h3_u;
    uint64_t h4_u = (uint64_t)(load24_le(&in[13U]));
    h4_u <<= 2U;
    int64_t h4 = (int64_t)h4_u;
    int64_t h5 = (int64_t)load32_le(&in[16U]);
    uint64_t h6_u = (uint64_t)(load24_le(&in[20U]));
    h6_u <<= 7U;
    int64_t h6 = (int64_t)h6_u;
    uint64_t h7_u = (uint64_t)(load24_le(&in[23U]));
    h7_u <<= 5U;
    int64_t h7 = (int64_t)h7_u;
    uint64_t h8_u = (uint64_t)(load24_le(&in[26U]));
    h8_u <<= 4U;
    int64_t h8 = (int64_t)h8_u;
    uint32_t h9_raw = load24_le(&in[29U]) & 0x7FFFFFU;
    uint64_t h9_u = (uint64_t)h9_raw;
    h9_u <<= 2U;
    int64_t h9 = (int64_t)h9_u;
    int64_t carry = 0;

    carry = fe25519_asr25(h9 + INT64_C(16777216));
    h0 += carry * (int64_t)19;
    h9 -= carry * INT64_C(33554432);
    carry = fe25519_asr25(h1 + INT64_C(16777216));
    h2 += carry;
    h1 -= carry * INT64_C(33554432);
    carry = fe25519_asr25(h3 + INT64_C(16777216));
    h4 += carry;
    h3 -= carry * INT64_C(33554432);
    carry = fe25519_asr25(h5 + INT64_C(16777216));
    h6 += carry;
    h5 -= carry * INT64_C(33554432);
    carry = fe25519_asr25(h7 + INT64_C(16777216));
    h8 += carry;
    h7 -= carry * INT64_C(33554432);

    carry = fe25519_asr26(h0 + INT64_C(33554432));
    h1 += carry;
    h0 -= carry * INT64_C(67108864);
    carry = fe25519_asr26(h2 + INT64_C(33554432));
    h3 += carry;
    h2 -= carry * INT64_C(67108864);
    carry = fe25519_asr26(h4 + INT64_C(33554432));
    h5 += carry;
    h4 -= carry * INT64_C(67108864);
    carry = fe25519_asr26(h6 + INT64_C(33554432));
    h7 += carry;
    h6 -= carry * INT64_C(67108864);
    carry = fe25519_asr26(h8 + INT64_C(33554432));
    h9 += carry;
    h8 -= carry * INT64_C(67108864);

    out->v[0U] = (int32_t)h0;
    out->v[1U] = (int32_t)h1;
    out->v[2U] = (int32_t)h2;
    out->v[3U] = (int32_t)h3;
    out->v[4U] = (int32_t)h4;
    out->v[5U] = (int32_t)h5;
    out->v[6U] = (int32_t)h6;
    out->v[7U] = (int32_t)h7;
    out->v[8U] = (int32_t)h8;
    out->v[9U] = (int32_t)h9;
}

/**
 * @internal
 * @brief GF(2^255-19) field element to little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
static void fe25519_to_le(uint8_t *out, const fe25519_t *in)
{
    int64_t h0 = in->v[0U];
    int64_t h1 = in->v[1U];
    int64_t h2 = in->v[2U];
    int64_t h3 = in->v[3U];
    int64_t h4 = in->v[4U];
    int64_t h5 = in->v[5U];
    int64_t h6 = in->v[6U];
    int64_t h7 = in->v[7U];
    int64_t h8 = in->v[8U];
    int64_t h9 = in->v[9U];
    int64_t q = 0;
    int64_t carry = 0;

    q = fe25519_asr25(((int64_t)19 * h9) + INT64_C(16777216));
    q = fe25519_asr26(h0 + q);
    q = fe25519_asr25(h1 + q);
    q = fe25519_asr26(h2 + q);
    q = fe25519_asr25(h3 + q);
    q = fe25519_asr26(h4 + q);
    q = fe25519_asr25(h5 + q);
    q = fe25519_asr26(h6 + q);
    q = fe25519_asr25(h7 + q);
    q = fe25519_asr26(h8 + q);
    q = fe25519_asr25(h9 + q);

    h0 += (int64_t)19 * q;

    carry = fe25519_asr26(h0); h1 += carry; h0 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h1); h2 += carry; h1 -= carry * INT64_C(33554432);
    carry = fe25519_asr26(h2); h3 += carry; h2 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h3); h4 += carry; h3 -= carry * INT64_C(33554432);
    carry = fe25519_asr26(h4); h5 += carry; h4 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h5); h6 += carry; h5 -= carry * INT64_C(33554432);
    carry = fe25519_asr26(h6); h7 += carry; h6 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h7); h8 += carry; h7 -= carry * INT64_C(33554432);
    carry = fe25519_asr26(h8); h9 += carry; h8 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h9); h9 -= carry * INT64_C(33554432);

    out[0U] = (uint8_t)h0;
    out[1U] = (uint8_t)(((uint64_t)h0) >> 8U);
    out[2U] = (uint8_t)(((uint64_t)h0) >> 16U);
    out[3U] = (uint8_t)((((uint64_t)h0) >> 24U) | (((uint64_t)h1) << 2U));
    out[4U] = (uint8_t)(((uint64_t)h1) >> 6U);
    out[5U] = (uint8_t)(((uint64_t)h1) >> 14U);
    out[6U] = (uint8_t)((((uint64_t)h1) >> 22U) | (((uint64_t)h2) << 3U));
    out[7U] = (uint8_t)(((uint64_t)h2) >> 5U);
    out[8U] = (uint8_t)(((uint64_t)h2) >> 13U);
    out[9U] = (uint8_t)((((uint64_t)h2) >> 21U) | (((uint64_t)h3) << 5U));
    out[10U] = (uint8_t)(((uint64_t)h3) >> 3U);
    out[11U] = (uint8_t)(((uint64_t)h3) >> 11U);
    out[12U] = (uint8_t)((((uint64_t)h3) >> 19U) | (((uint64_t)h4) << 6U));
    out[13U] = (uint8_t)(((uint64_t)h4) >> 2U);
    out[14U] = (uint8_t)(((uint64_t)h4) >> 10U);
    out[15U] = (uint8_t)(((uint64_t)h4) >> 18U);
    out[16U] = (uint8_t)h5;
    out[17U] = (uint8_t)(((uint64_t)h5) >> 8U);
    out[18U] = (uint8_t)(((uint64_t)h5) >> 16U);
    out[19U] = (uint8_t)((((uint64_t)h5) >> 24U) | (((uint64_t)h6) << 1U));
    out[20U] = (uint8_t)(((uint64_t)h6) >> 7U);
    out[21U] = (uint8_t)(((uint64_t)h6) >> 15U);
    out[22U] = (uint8_t)((((uint64_t)h6) >> 23U) | (((uint64_t)h7) << 3U));
    out[23U] = (uint8_t)(((uint64_t)h7) >> 5U);
    out[24U] = (uint8_t)(((uint64_t)h7) >> 13U);
    out[25U] = (uint8_t)((((uint64_t)h7) >> 21U) | (((uint64_t)h8) << 4U));
    out[26U] = (uint8_t)(((uint64_t)h8) >> 4U);
    out[27U] = (uint8_t)(((uint64_t)h8) >> 12U);
    out[28U] = (uint8_t)((((uint64_t)h8) >> 20U) | (((uint64_t)h9) << 6U));
    out[29U] = (uint8_t)(((uint64_t)h9) >> 2U);
    out[30U] = (uint8_t)(((uint64_t)h9) >> 10U);
    out[31U] = (uint8_t)(((uint64_t)h9) >> 18U);
    out[31U] &= (uint8_t)NOXTLS_X25519_RESULT_HIGH_CLEAR;
}

/**
 * @internal
 * @brief GF(2^255-19) field element cswap.
 * @param swap Swap parameter.
 * @param a A parameter.
 * @param b B parameter.
 */
static void fe25519_cswap(uint8_t swap, fe25519_t *a, fe25519_t *b)
{
    uint32_t swap_bit = (uint32_t)swap & 1U;
    uint32_t mask = 0U - swap_bit;
    uint32_t i = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        uint32_t ai = (uint32_t)a->v[i];
        uint32_t bi = (uint32_t)b->v[i];
        uint32_t d = mask & (ai ^ bi);
        a->v[i] = (int32_t)(ai ^ d);
        b->v[i] = (int32_t)(bi ^ d);
    }
}

/**
 * @internal
 * @brief GF(2^255-19) field element add.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_add(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    uint32_t i = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        out->v[i] = a->v[i] + b->v[i];
    }
}

/**
 * @internal
 * @brief GF(2^255-19) field element sub.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_sub(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    uint32_t i = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        out->v[i] = a->v[i] - b->v[i];
    }
}

#define X25519_TO_26(a0, a1, c) \
    do { \
        (c) = fe25519_asr26((a0) + INT64_C(33554432)); \
        (a1) += (c); \
        (a0) -= (c) * INT64_C(67108864); \
    } while(0 == 1)

#define X25519_TO_25(a0, a1, c) \
    do { \
        (c) = fe25519_asr25((a0) + INT64_C(16777216)); \
        (a1) += (c); \
        (a0) -= (c) * INT64_C(33554432); \
    } while(0 == 1)

#define X25519_TO_25_RED(a0, a1, c) \
    do { \
        (c) = fe25519_asr25((a0) + INT64_C(16777216)); \
        (a1) += (c) * (int64_t)19; \
        (a0) -= (c) * INT64_C(33554432); \
    } while(0 == 1)

/**
 * @internal
 * @brief GF(2^255-19) field element mul.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static void fe25519_mul(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    const int32_t f0 = a->v[0U];
    const int32_t f1 = a->v[1U];
    const int32_t f2 = a->v[2U];
    const int32_t f3 = a->v[3U];
    const int32_t f4 = a->v[4U];
    const int32_t f5 = a->v[5U];
    const int32_t f6 = a->v[6U];
    const int32_t f7 = a->v[7U];
    const int32_t f8 = a->v[8U];
    const int32_t f9 = a->v[9U];
    const int32_t g0 = b->v[0U];
    const int32_t g1 = b->v[1U];
    const int32_t g2 = b->v[2U];
    const int32_t g3 = b->v[3U];
    const int32_t g4 = b->v[4U];
    const int32_t g5 = b->v[5U];
    const int32_t g6 = b->v[6U];
    const int32_t g7 = b->v[7U];
    const int32_t g8 = b->v[8U];
    const int32_t g9 = b->v[9U];
    const int32_t g1_19 = 19 * g1;
    const int32_t g2_19 = 19 * g2;
    const int32_t g3_19 = 19 * g3;
    const int32_t g4_19 = 19 * g4;
    const int32_t g5_19 = 19 * g5;
    const int32_t g6_19 = 19 * g6;
    const int32_t g7_19 = 19 * g7;
    const int32_t g8_19 = 19 * g8;
    const int32_t g9_19 = 19 * g9;
    const int32_t f1_2 = 2 * f1;
    const int32_t f3_2 = 2 * f3;
    const int32_t f5_2 = 2 * f5;
    const int32_t f7_2 = 2 * f7;
    const int32_t f9_2 = 2 * f9;
    int64_t h0 = (f0 * (int64_t)g0) + (f1_2 * (int64_t)g9_19) + (f2 * (int64_t)g8_19) + (f3_2 * (int64_t)g7_19) + (f4 * (int64_t)g6_19) + (f5_2 * (int64_t)g5_19) + (f6 * (int64_t)g4_19) + (f7_2 * (int64_t)g3_19) + (f8 * (int64_t)g2_19) + (f9_2 * (int64_t)g1_19);
    int64_t h1 = (f0 * (int64_t)g1) + (f1 * (int64_t)g0) + (f2 * (int64_t)g9_19) + (f3 * (int64_t)g8_19) + (f4 * (int64_t)g7_19) + (f5 * (int64_t)g6_19) + (f6 * (int64_t)g5_19) + (f7 * (int64_t)g4_19) + (f8 * (int64_t)g3_19) + (f9 * (int64_t)g2_19);
    int64_t h2 = (f0 * (int64_t)g2) + (f1_2 * (int64_t)g1) + (f2 * (int64_t)g0) + (f3_2 * (int64_t)g9_19) + (f4 * (int64_t)g8_19) + (f5_2 * (int64_t)g7_19) + (f6 * (int64_t)g6_19) + (f7_2 * (int64_t)g5_19) + (f8 * (int64_t)g4_19) + (f9_2 * (int64_t)g3_19);
    int64_t h3 = (f0 * (int64_t)g3) + (f1 * (int64_t)g2) + (f2 * (int64_t)g1) + (f3 * (int64_t)g0) + (f4 * (int64_t)g9_19) + (f5 * (int64_t)g8_19) + (f6 * (int64_t)g7_19) + (f7 * (int64_t)g6_19) + (f8 * (int64_t)g5_19) + (f9 * (int64_t)g4_19);
    int64_t h4 = (f0 * (int64_t)g4) + (f1_2 * (int64_t)g3) + (f2 * (int64_t)g2) + (f3_2 * (int64_t)g1) + (f4 * (int64_t)g0) + (f5_2 * (int64_t)g9_19) + (f6 * (int64_t)g8_19) + (f7_2 * (int64_t)g7_19) + (f8 * (int64_t)g6_19) + (f9_2 * (int64_t)g5_19);
    int64_t h5 = (f0 * (int64_t)g5) + (f1 * (int64_t)g4) + (f2 * (int64_t)g3) + (f3 * (int64_t)g2) + (f4 * (int64_t)g1) + (f5 * (int64_t)g0) + (f6 * (int64_t)g9_19) + (f7 * (int64_t)g8_19) + (f8 * (int64_t)g7_19) + (f9 * (int64_t)g6_19);
    int64_t h6 = (f0 * (int64_t)g6) + (f1_2 * (int64_t)g5) + (f2 * (int64_t)g4) + (f3_2 * (int64_t)g3) + (f4 * (int64_t)g2) + (f5_2 * (int64_t)g1) + (f6 * (int64_t)g0) + (f7_2 * (int64_t)g9_19) + (f8 * (int64_t)g8_19) + (f9_2 * (int64_t)g7_19);
    int64_t h7 = (f0 * (int64_t)g7) + (f1 * (int64_t)g6) + (f2 * (int64_t)g5) + (f3 * (int64_t)g4) + (f4 * (int64_t)g3) + (f5 * (int64_t)g2) + (f6 * (int64_t)g1) + (f7 * (int64_t)g0) + (f8 * (int64_t)g9_19) + (f9 * (int64_t)g8_19);
    int64_t h8 = (f0 * (int64_t)g8) + (f1_2 * (int64_t)g7) + (f2 * (int64_t)g6) + (f3_2 * (int64_t)g5) + (f4 * (int64_t)g4) + (f5_2 * (int64_t)g3) + (f6 * (int64_t)g2) + (f7_2 * (int64_t)g1) + (f8 * (int64_t)g0) + (f9_2 * (int64_t)g9_19);
    int64_t h9 = (f0 * (int64_t)g9) + (f1 * (int64_t)g8) + (f2 * (int64_t)g7) + (f3 * (int64_t)g6) + (f4 * (int64_t)g5) + (f5 * (int64_t)g4) + (f6 * (int64_t)g3) + (f7 * (int64_t)g2) + (f8 * (int64_t)g1) + (f9 * (int64_t)g0);
    int64_t carry = 0;

    X25519_TO_26(h0, h1, carry);
    X25519_TO_26(h4, h5, carry);
    X25519_TO_25(h1, h2, carry);
    X25519_TO_25(h5, h6, carry);
    X25519_TO_26(h2, h3, carry);
    X25519_TO_26(h6, h7, carry);
    X25519_TO_25(h3, h4, carry);
    X25519_TO_25(h7, h8, carry);
    X25519_TO_26(h4, h5, carry);
    X25519_TO_26(h8, h9, carry);
    X25519_TO_25_RED(h9, h0, carry);
    X25519_TO_26(h0, h1, carry);

    out->v[0U] = (int32_t)h0;
    out->v[1U] = (int32_t)h1;
    out->v[2U] = (int32_t)h2;
    out->v[3U] = (int32_t)h3;
    out->v[4U] = (int32_t)h4;
    out->v[5U] = (int32_t)h5;
    out->v[6U] = (int32_t)h6;
    out->v[7U] = (int32_t)h7;
    out->v[8U] = (int32_t)h8;
    out->v[9U] = (int32_t)h9;
}

/**
 * @internal
 * @brief GF(2^255-19) field element sq.
 * @param out Output buffer or value.
 * @param a A input.
 */
static void fe25519_sq(fe25519_t *out, const fe25519_t *a)
{
    /* Dedicated ref10 squaring (55 products instead of 100 in fe25519_mul). */
    const int32_t f0 = a->v[0U];
    const int32_t f1 = a->v[1U];
    const int32_t f2 = a->v[2U];
    const int32_t f3 = a->v[3U];
    const int32_t f4 = a->v[4U];
    const int32_t f5 = a->v[5U];
    const int32_t f6 = a->v[6U];
    const int32_t f7 = a->v[7U];
    const int32_t f8 = a->v[8U];
    const int32_t f9 = a->v[9U];
    const int32_t f0_2 = 2 * f0;
    const int32_t f1_2 = 2 * f1;
    const int32_t f2_2 = 2 * f2;
    const int32_t f3_2 = 2 * f3;
    const int32_t f4_2 = 2 * f4;
    const int32_t f5_2 = 2 * f5;
    const int32_t f6_2 = 2 * f6;
    const int32_t f7_2 = 2 * f7;
    const int32_t f5_38 = 38 * f5;
    const int32_t f6_19 = 19 * f6;
    const int32_t f7_38 = 38 * f7;
    const int32_t f8_19 = 19 * f8;
    const int32_t f9_38 = 38 * f9;
    int64_t h0 = (f0 * (int64_t)f0) + (f1_2 * (int64_t)f9_38) + (f2_2 * (int64_t)f8_19) + (f3_2 * (int64_t)f7_38) + (f4_2 * (int64_t)f6_19) + (f5 * (int64_t)f5_38);
    int64_t h1 = (f0_2 * (int64_t)f1) + (f2 * (int64_t)f9_38) + (f3_2 * (int64_t)f8_19) + (f4 * (int64_t)f7_38) + (f5_2 * (int64_t)f6_19);
    int64_t h2 = (f0_2 * (int64_t)f2) + (f1_2 * (int64_t)f1) + (f3_2 * (int64_t)f9_38) + (f4_2 * (int64_t)f8_19) + (f5_2 * (int64_t)f7_38) + (f6 * (int64_t)f6_19);
    int64_t h3 = (f0_2 * (int64_t)f3) + (f1_2 * (int64_t)f2) + (f4 * (int64_t)f9_38) + (f5_2 * (int64_t)f8_19) + (f6 * (int64_t)f7_38);
    int64_t h4 = (f0_2 * (int64_t)f4) + (f1_2 * (int64_t)f3_2) + (f2 * (int64_t)f2) + (f5_2 * (int64_t)f9_38) + (f6_2 * (int64_t)f8_19) + (f7 * (int64_t)f7_38);
    int64_t h5 = (f0_2 * (int64_t)f5) + (f1_2 * (int64_t)f4) + (f2_2 * (int64_t)f3) + (f6 * (int64_t)f9_38) + (f7_2 * (int64_t)f8_19);
    int64_t h6 = (f0_2 * (int64_t)f6) + (f1_2 * (int64_t)f5_2) + (f2_2 * (int64_t)f4) + (f3_2 * (int64_t)f3) + (f7_2 * (int64_t)f9_38) + (f8 * (int64_t)f8_19);
    int64_t h7 = (f0_2 * (int64_t)f7) + (f1_2 * (int64_t)f6) + (f2_2 * (int64_t)f5) + (f3_2 * (int64_t)f4) + (f8 * (int64_t)f9_38);
    int64_t h8 = (f0_2 * (int64_t)f8) + (f1_2 * (int64_t)f7_2) + (f2_2 * (int64_t)f6) + (f3_2 * (int64_t)f5_2) + (f4 * (int64_t)f4) + (f9 * (int64_t)f9_38);
    int64_t h9 = (f0_2 * (int64_t)f9) + (f1_2 * (int64_t)f8) + (f2_2 * (int64_t)f7) + (f3_2 * (int64_t)f6) + (f4_2 * (int64_t)f5);
    int64_t carry = 0;

    X25519_TO_26(h0, h1, carry);
    X25519_TO_26(h4, h5, carry);
    X25519_TO_25(h1, h2, carry);
    X25519_TO_25(h5, h6, carry);
    X25519_TO_26(h2, h3, carry);
    X25519_TO_26(h6, h7, carry);
    X25519_TO_25(h3, h4, carry);
    X25519_TO_25(h7, h8, carry);
    X25519_TO_26(h4, h5, carry);
    X25519_TO_26(h8, h9, carry);
    X25519_TO_25_RED(h9, h0, carry);
    X25519_TO_26(h0, h1, carry);

    out->v[0U] = (int32_t)h0;
    out->v[1U] = (int32_t)h1;
    out->v[2U] = (int32_t)h2;
    out->v[3U] = (int32_t)h3;
    out->v[4U] = (int32_t)h4;
    out->v[5U] = (int32_t)h5;
    out->v[6U] = (int32_t)h6;
    out->v[7U] = (int32_t)h7;
    out->v[8U] = (int32_t)h8;
    out->v[9U] = (int32_t)h9;
}

/**
 * @internal
 * @brief GF(2^255-19) field element mul small.
 * @param out Output buffer or value.
 * @param a A input.
 * @param c C parameter.
 */
static void fe25519_mul_small(fe25519_t *out, const fe25519_t *a, uint32_t c)
{
    int64_t h0 = (int64_t)a->v[0U] * (int64_t)c;
    int64_t h1 = (int64_t)a->v[1U] * (int64_t)c;
    int64_t h2 = (int64_t)a->v[2U] * (int64_t)c;
    int64_t h3 = (int64_t)a->v[3U] * (int64_t)c;
    int64_t h4 = (int64_t)a->v[4U] * (int64_t)c;
    int64_t h5 = (int64_t)a->v[5U] * (int64_t)c;
    int64_t h6 = (int64_t)a->v[6U] * (int64_t)c;
    int64_t h7 = (int64_t)a->v[7U] * (int64_t)c;
    int64_t h8 = (int64_t)a->v[8U] * (int64_t)c;
    int64_t h9 = (int64_t)a->v[9U] * (int64_t)c;
    int64_t carry = 0;

    X25519_TO_26(h0, h1, carry);
    X25519_TO_26(h4, h5, carry);
    X25519_TO_25(h1, h2, carry);
    X25519_TO_25(h5, h6, carry);
    X25519_TO_26(h2, h3, carry);
    X25519_TO_26(h6, h7, carry);
    X25519_TO_25(h3, h4, carry);
    X25519_TO_25(h7, h8, carry);
    X25519_TO_26(h4, h5, carry);
    X25519_TO_26(h8, h9, carry);
    X25519_TO_25_RED(h9, h0, carry);
    X25519_TO_26(h0, h1, carry);

    out->v[0U] = (int32_t)h0;
    out->v[1U] = (int32_t)h1;
    out->v[2U] = (int32_t)h2;
    out->v[3U] = (int32_t)h3;
    out->v[4U] = (int32_t)h4;
    out->v[5U] = (int32_t)h5;
    out->v[6U] = (int32_t)h6;
    out->v[7U] = (int32_t)h7;
    out->v[8U] = (int32_t)h8;
    out->v[9U] = (int32_t)h9;
}

#endif /* X25519 field backend */

/**
 * @internal
 * @brief Square the fe25519_t times.
 *
 * @param[out] out The output value.
 * @param[in] z The z value.
 * @param[in] count The count value.
 */
static void fe25519_sq_times(fe25519_t *out, const fe25519_t *z, uint32_t count)
{
    uint32_t i = 0U;

    fe25519_copy(out, z);
    for(i = 0U; i < count; i += 1U) {
        fe25519_sq(out, out);
    }
}

/**
 * @internal
 * @brief Inverse the fe25519_t: out = z^(p-2) (ref10 fe_invert chain).
 *
 * Same square/multiply sequence as before with four temporaries instead of
 * ten (t0 = z^11 is kept to the end); out of line so its temporaries are not
 * part of the ladder frame. The temporaries are wiped (they derive from the
 * secret ladder state).
 *
 * @param[out] out The output value.
 * @param[in] z The z value.
 */
static X25519_NOINLINE void fe25519_inv(fe25519_t *out, const fe25519_t *z)
{
    fe25519_t t0;
    fe25519_t t1;
    fe25519_t t2;
    fe25519_t t3;

    fe25519_sq(&t0, z);                 /* z^2 */
    fe25519_sq(&t1, &t0);
    fe25519_sq(&t1, &t1);               /* z^8 */
    fe25519_mul(&t1, &t1, z);           /* z^9 */
    fe25519_mul(&t0, &t1, &t0);         /* z^11 */
    fe25519_sq(&t2, &t0);               /* z^22 */
    fe25519_mul(&t1, &t2, &t1);         /* z^(2^5 - 1) */

    fe25519_sq_times(&t2, &t1, 5U);
    fe25519_mul(&t1, &t2, &t1);         /* z^(2^10 - 1) */

    fe25519_sq_times(&t2, &t1, 10U);
    fe25519_mul(&t2, &t2, &t1);         /* z^(2^20 - 1) */

    fe25519_sq_times(&t3, &t2, 20U);
    fe25519_mul(&t3, &t3, &t2);         /* z^(2^40 - 1) */

    fe25519_sq_times(&t3, &t3, 10U);
    fe25519_mul(&t1, &t3, &t1);         /* z^(2^50 - 1) */

    fe25519_sq_times(&t2, &t1, 50U);
    fe25519_mul(&t2, &t2, &t1);         /* z^(2^100 - 1) */

    fe25519_sq_times(&t3, &t2, 100U);
    fe25519_mul(&t3, &t3, &t2);         /* z^(2^200 - 1) */

    fe25519_sq_times(&t3, &t3, 50U);
    fe25519_mul(&t3, &t3, &t1);         /* z^(2^250 - 1) */

    fe25519_sq_times(&t3, &t3, 5U);
    fe25519_mul(out, &t3, &t0);         /* z^(2^255 - 21) */

    noxtls_secure_zero(&t0, sizeof(t0));
    noxtls_secure_zero(&t1, sizeof(t1));
    noxtls_secure_zero(&t2, sizeof(t2));
    noxtls_secure_zero(&t3, sizeof(t3));
}

/**
 * @internal
 * @brief Scalar multiplication for X25519
 *
 * @param k The k value
 * @param u The u value
 * @param result The result value
 * @return The return value
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static X25519_NOINLINE noxtls_return_t x25519_scalar_mult(const uint8_t *k,
                                          const uint8_t *u,
                                          uint8_t *result)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    uint8_t k_clamped[NOXTLS_X25519_KEY_SIZE];
    uint8_t u_masked[NOXTLS_X25519_KEY_SIZE];
    fe25519_t x1;
    fe25519_t x2;
    fe25519_t z2;
    fe25519_t x3;
    fe25519_t z3;
    fe25519_t ta;
    fe25519_t tb;
    fe25519_t tc;
    fe25519_t td;
    uint8_t swap = 0U;
    int t = 0;

    noxtls_copy_u8(k_clamped, sizeof(k_clamped), k, (size_t)NOXTLS_X25519_KEY_SIZE);
    noxtls_copy_u8(u_masked, sizeof(u_masked), u, (size_t)NOXTLS_X25519_KEY_SIZE);
    k_clamped[0U] &= (uint8_t)NOXTLS_X25519_CLAMP_BYTE0_MASK;
    k_clamped[31U] &= (uint8_t)NOXTLS_X25519_CLAMP_BYTE31_AND;
    k_clamped[31U] |= (uint8_t)NOXTLS_X25519_CLAMP_BYTE31_OR;
    u_masked[31U] &= (uint8_t)NOXTLS_X25519_U_COORD_HIGH_CLEAR;

    fe25519_from_le(&x1, u_masked);
    fe25519_one(&x2);
    fe25519_zero(&z2);
    fe25519_copy(&x3, &x1);
    fe25519_one(&z3);

    for(t = (int)NOXTLS_X25519_SCALAR_LOOP_TOP; t >= 0; t -= 1) {
        uint32_t ti = (uint32_t)t;
        uint8_t k_t = (uint8_t)((k_clamped[ti >> 3U] >> (ti & 7U)) & 1U);
        swap ^= k_t;
#if NOXTLS_X25519_USE_ARMV7EM
        fe25519_cswap2(swap, &x2, &x3, &z2, &z3);
#else
        fe25519_cswap(swap, &x2, &x3);
        fe25519_cswap(swap, &z2, &z3);
#endif
        swap = k_t;

        /*
         * RFC 7748 ladder step on four temporaries (ta..td):
         * A = x2+z2, B = x2-z2, C = x3+z3, D = x3-z3, DA = D*A, CB = C*B,
         * AA = A^2 (x2), BB = B^2 (z2), x3 = (DA+CB)^2, z3 = x1*(DA-CB)^2,
         * E = AA-BB, x2 = AA*BB, z2 = E*(AA + a24*E).
         */
        fe25519_add(&ta, &x2, &z2);       /* A */
        fe25519_sub(&tb, &x2, &z2);       /* B */
        fe25519_add(&tc, &x3, &z3);       /* C */
        fe25519_sub(&td, &x3, &z3);       /* D */
        fe25519_sq(&x2, &ta);             /* AA */
        fe25519_sq(&z2, &tb);             /* BB */
        fe25519_mul(&td, &td, &ta);       /* DA */
        fe25519_mul(&tc, &tc, &tb);       /* CB */
        fe25519_add(&ta, &td, &tc);       /* DA + CB */
        fe25519_sub(&tb, &td, &tc);       /* DA - CB */
        fe25519_sq(&x3, &ta);
        fe25519_sq(&ta, &tb);
        fe25519_mul(&z3, &x1, &ta);
        fe25519_sub(&tc, &x2, &z2);       /* E = AA - BB */
        fe25519_mul_small(&ta, &tc, 121665U);
        fe25519_add(&ta, &x2, &ta);       /* AA + a24*E */
        fe25519_mul(&x2, &x2, &z2);       /* AA * BB */
        fe25519_mul(&z2, &tc, &ta);
    }

#if NOXTLS_X25519_USE_ARMV7EM
    fe25519_cswap2(swap, &x2, &x3, &z2, &z3);
#else
    fe25519_cswap(swap, &x2, &x3);
    fe25519_cswap(swap, &z2, &z3);
#endif

    fe25519_inv(&ta, &z2);
    fe25519_mul(&x2, &x2, &ta);
    fe25519_to_le(result, &x2);

    /* Wipe the scalar and the secret-dependent ladder state. */
    noxtls_secure_zero(k_clamped, sizeof(k_clamped));
    noxtls_secure_zero(&x2, sizeof(x2));
    noxtls_secure_zero(&z2, sizeof(z2));
    noxtls_secure_zero(&x3, sizeof(x3));
    noxtls_secure_zero(&z3, sizeof(z3));
    noxtls_secure_zero(&ta, sizeof(ta));
    noxtls_secure_zero(&tb, sizeof(tb));
    noxtls_secure_zero(&tc, sizeof(tc));
    noxtls_secure_zero(&td, sizeof(td));
    return NOXTLS_RETURN_SUCCESS;
}

#ifndef X25519_NOINLINE
#if defined(__GNUC__) || defined(__clang__)
#define X25519_NOINLINE __attribute__((noinline))
#else
#define X25519_NOINLINE
#endif
#endif

/**
 * Bytes of stack overwritten after each ladder. It must cover the peak stack
 * of x25519_scalar_mult and its callees, whose spilled field-multiply locals
 * (limbs of X, Z^-1 and the shared secret) no named wipe can reach. Measured
 * peaks with GCC for Cortex-M0+/M4/M33: about 1.7 KiB optimized and 3.5 KiB
 * at -O0. Override if a toolchain uses larger frames.
 */
#ifndef NOXTLS_X25519_STACK_BURN_BYTES
#if defined(__OPTIMIZE__)
#define NOXTLS_X25519_STACK_BURN_BYTES 2048U
#else
#define NOXTLS_X25519_STACK_BURN_BYTES 4096U
#endif
#endif

/**
 * @internal
 * @brief Overwrite the stack region the ladder just used.
 *
 * Out of line and called from the same frame as the ladder, so its local
 * buffer overlays the ladder's (dead) callee frames.
 */
static X25519_NOINLINE void x25519_stack_burn(void)
{
    uint32_t burn[NOXTLS_X25519_STACK_BURN_BYTES / 4U];

    noxtls_secure_zero(burn, sizeof(burn));
}

/**
 * @internal
 * @brief Run the ladder out of line, then burn the stack it used.
 *
 * @param[in] k Little-endian scalar.
 * @param[in] u Little-endian u-coordinate.
 * @param[out] result Little-endian u-coordinate of k*P.
 * @return Result of x25519_scalar_mult().
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static X25519_NOINLINE noxtls_return_t x25519_scalar_mult_wiped(const uint8_t *k,
                                                                const uint8_t *u,
                                                                uint8_t *result)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    noxtls_return_t rc = x25519_scalar_mult(k, u, result);
    x25519_stack_burn();
    return rc;
}

/**
 * @brief Applies RFC 7748 clamping to a 32-byte X25519 scalar in place.
 * @param[in,out] k Little-endian scalar (`NOXTLS_X25519_KEY_SIZE` bytes); no-op if NULL.
 */
void noxtls_x25519_clamp_scalar(uint8_t *k)
{
    if(k == NULL) {
        return;
    }
    k[0U] &= (uint8_t)NOXTLS_X25519_CLAMP_BYTE0_MASK;
    k[NOXTLS_X25519_FE_BYTES - 1U] &= (uint8_t)NOXTLS_X25519_CLAMP_BYTE31_AND;
    k[NOXTLS_X25519_FE_BYTES - 1U] |= (uint8_t)NOXTLS_X25519_CLAMP_BYTE31_OR;
}

/**
 * @brief Derives the X25519 public key from a private key (RFC 7748, base u = 9).
 * @param[in]  private_key 32-byte little-endian private key.
 * @param[out] public_key 32-byte little-endian public u-coordinate.
 * @return `NOXTLS_RETURN_SUCCESS` on success, or another `noxtls_return_t` on failure.
 */
noxtls_return_t noxtls_x25519_public_key(const uint8_t *private_key,
                                         uint8_t *public_key)
{
    static const uint8_t base_point[NOXTLS_X25519_KEY_SIZE] = {
        9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    if((private_key == NULL) || (public_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_CC13XX_X25519_ACCEL
    const noxtls_return_t native = noxtls_cc13xx_x25519(private_key, base_point, public_key);
    if (native != NOXTLS_RETURN_NOT_SUPPORTED) {
        return native;
    }
#endif
#if NOXTLS_PORT_X25519_ACCEL
    if (noxtls_x25519_accel_port(private_key, base_point, public_key) == NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
    return x25519_scalar_mult_wiped(private_key, base_point, public_key);
}

/**
 * @brief Computes X25519 shared secret from own private key and peer public key (RFC 7748).
 * @param[in]  private_key 32-byte little-endian private key.
 * @param[in]  peer_public_key 32-byte little-endian peer public u-coordinate.
 * @param[out] shared_secret 32-byte little-endian shared secret output.
 * @return `NOXTLS_RETURN_SUCCESS` on success, or another `noxtls_return_t` on failure.
 */
noxtls_return_t noxtls_x25519_shared_secret(const uint8_t *private_key,
                                            const uint8_t *peer_public_key,
                                            uint8_t *shared_secret)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t acc = 0U;
    uint32_t i = 0U;

    if((private_key == NULL) || (peer_public_key == NULL) || (shared_secret == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_CC13XX_X25519_ACCEL
    rc = noxtls_cc13xx_x25519(private_key, peer_public_key, shared_secret);
#else
    rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
#if NOXTLS_PORT_X25519_ACCEL
    if (rc == NOXTLS_RETURN_NOT_SUPPORTED) {
        rc = noxtls_x25519_accel_port(private_key, peer_public_key, shared_secret);
    }
#endif
    if (rc == NOXTLS_RETURN_NOT_SUPPORTED) {
        rc = x25519_scalar_mult_wiped(private_key, peer_public_key, shared_secret);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* RFC 7748 Section 6.1: reject all-zero shared secret in constant time (NX-B50). */
    for(i = 0U; i < (uint32_t)NOXTLS_X25519_KEY_SIZE; i += 1U) {
        acc |= (uint32_t)shared_secret[i];
    }
    if(acc == 0U) {
        noxtls_secure_zero(shared_secret, (size_t)NOXTLS_X25519_KEY_SIZE);
        return NOXTLS_RETURN_BAD_DATA;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Generates a random X25519 key pair using the library DRBG (RFC 7748).
 * @param[out] private_key 32-byte little-endian private key (clamped internally).
 * @param[out] public_key 32-byte little-endian public key.
 * @return `NOXTLS_RETURN_SUCCESS` on success, or another `noxtls_return_t` on failure.
 */
noxtls_return_t noxtls_x25519_generate_key(uint8_t *private_key,
                                           uint8_t *public_key)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((private_key == NULL) || (public_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    /* Shared PKC CTR-DRBG (instantiated from noxtls_drbg_get_entropy() on first
     * use; a failed generate fails this call closed, wipes the output and drops
     * the instance so the next call re-instantiates from fresh entropy). */
    rc = noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_X25519, private_key, NOXTLS_X25519_DRBG_SEED_BITS);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    noxtls_x25519_clamp_scalar(private_key);
    rc = noxtls_x25519_public_key(private_key, public_key);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(private_key, (size_t)NOXTLS_X25519_KEY_SIZE);
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_X25519 */

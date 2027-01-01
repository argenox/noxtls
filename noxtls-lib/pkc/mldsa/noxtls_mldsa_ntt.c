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
* File:    noxtls_mldsa_ntt.c
* Summary: ML-DSA modular reduction and negacyclic NTT (FIPS 204 Alg. 41-42,
*          Montgomery domain as in the reference implementation).
*
*
*****************************************************************************/

#include <stdint.h>
#include <stddef.h>

#include "noxtls_mldsa_internal.h"

#if NOXTLS_FEATURE_ML_DSA

/** zetas[i] = 2^32 * 1753^brv8(i) mod q, centred (index 0 unused). */
static const int32_t g_mldsa_zetas[NOXTLS_MLDSA_N] = {
    0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468,
    1826347, 2353451, -359251, -2091905, 3119733, -2884855, 3111497, 2680103,
    2725464, 1024112, -1079900, 3585928, -549488, -1119584, 2619752, -2108549,
    -2118186, -3859737, -1399561, -3277672, 1757237, -19422, 4010497, 280005,
    2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516, 3915439,
    -3861115, -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299,
    -1699267, -1643818, 3505694, -3821735, 3507263, -2140649, -1600420, 3699596,
    811944, 531354, 954230, 3881043, 3900724, -2556880, 2071892, -2797779,
    -3930395, -1528703, -3677745, -3041255, -1452451, 3475950, 2176455, -1585221,
    -1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928, 126922,
    3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047,
    -671102, -1228525, -22981, -1308169, -381987, 1349076, 1852771, -1430430,
    -3343383, 264944, 508951, 3097992, 44288, -1100098, 904516, 3958618,
    -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969, -1316856,
    189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589, 1341330,
    1285669, -1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961,
    2091667, 3407706, 2316500, 3817976, -3342478, 2244091, -2446433, -3562462,
    266997, 2434439, -1235728, 3513181, -3520352, -3759364, -1197226, -3193378,
    900702, 1859098, 909542, 819034, 495491, -1613174, -43260, -522500,
    -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838,
    342297, 286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044,
    2842341, 2691481, -2590150, 1265009, 4055324, 1247620, 2486353, 1595974,
    -3767016, 1250494, 2635921, -3548272, -2994039, 1869119, 1903435, -1050970,
    -1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115, -1962642,
    -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031,
    -542412, -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993,
    -2013608, 2432395, 2454455, -164721, 1957272, 3369112, 185531, -1207385,
    -3183426, 162844, 1616392, 3014001, 810149, 1652634, -3694233, -1799107,
    -3038916, 3523897, 3866901, 269760, 2213111, -975884, 1717735, 472078,
    -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893,
    -2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687,
    -554416, 3919660, -48306, -1362209, 3937738, 1400424, -846154, 1976782,
};

/**
 * @internal
 * @brief Interpret the low 32 bits of a value as a two's complement int32 without
 *        implementation-defined conversions.
 * @param[in] u Unsigned 32-bit pattern.
 * @return Signed value with the same bit pattern.
 */
static int64_t mldsa_u32_to_signed(uint32_t u)
{
    uint32_t sign_bit = u >> 31U;
    uint64_t sign_ext = (uint64_t)sign_bit << 32U;

    return (int64_t)u - (int64_t)sign_ext;
}

/**
 * @internal
 * @brief The int32 with the bit pattern of @p u, without an implementation-defined conversion.
 *
 * (u XOR 2^31) - 2^31 is in the int32 range; compilers reduce it to a register move.
 *
 * @param[in] u Unsigned 32-bit pattern.
 * @return Signed value with the same bit pattern.
 */
static inline int32_t mldsa_u32_as_i32(uint32_t u)
{
    const uint32_t flipped = u ^ 0x80000000U;

    return (int32_t)((int64_t)flipped - INT64_C(0x80000000));
}

/**
 * @internal
 * @brief Return @p v through a register the optimiser cannot see through.
 *
 * The modulus and its inverse are small constants; GCC for Arm otherwise expands every
 * multiplication by them into a chain of 64-bit shifts and additions (about 20 instructions
 * per reduction on a Cortex-M33, where a multiply-accumulate takes one). With the value held
 * in a register the reduction is three multiply instructions.
 *
 * @param[in] v Value.
 * @return v.
 */
static inline uint32_t mldsa_opaque_u32(uint32_t v)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
#endif
    return v;
}

#if defined(__GNUC__)
#define MLDSA_NTT_INLINE static inline __attribute__((always_inline))
#else
#define MLDSA_NTT_INLINE static inline
#endif

/**
 * @internal
 * @brief a * b * 2^-32 mod q (Montgomery), |result| < q for |a * b| < 2^31 * q.
 *
 * Same value as noxtls_mldsa_montgomery_reduce((int64_t)a * b); @p nq and @p qinv are -q and
 * q^-1 mod 2^32 from mldsa_opaque_u32() so that the compiler multiplies.
 *
 * @param[in] a First factor.
 * @param[in] b Second factor.
 * @param[in] nq -q.
 * @param[in] qinv q^-1 mod 2^32.
 * @return Reduced product.
 */
MLDSA_NTT_INLINE int32_t mldsa_mont_mul(int32_t a, int32_t b, int32_t nq, uint32_t qinv)
{
    int64_t prod = (int64_t)a * (int64_t)b;
    uint32_t t = (uint32_t)((uint64_t)prod & 0xFFFFFFFFU) * qinv;

    /* The low words cancel: prod + t * (-q) is a multiple of 2^32. */
    prod += (int64_t)mldsa_u32_as_i32(t) * (int64_t)nq;
    /* High word through an unsigned shift (no shift of a signed value). */
    return mldsa_u32_as_i32((uint32_t)((uint64_t)prod >> 32U));
}

/** 2^32 - q (q = 8380417), the bit pattern of -q. */
#define MLDSA_NEG_Q_U32     0xFF801FFFU
/** -q as a signed value from an opaque register (see mldsa_opaque_u32). */
#define MLDSA_OPAQUE_NQ()   (mldsa_u32_as_i32(mldsa_opaque_u32(MLDSA_NEG_Q_U32)))
/** q^-1 mod 2^32 from an opaque register. */
#define MLDSA_OPAQUE_QINV() (mldsa_opaque_u32(NOXTLS_MLDSA_QINV))

/* Enable merged-layer Thumb-2 assembly NTT/invNTT/pointwise on little-endian ARMv7-M / ARMv8-M Mainline. */
#ifndef NOXTLS_MLDSA_THUMB2_ASM
#if (defined(__GNUC__) || defined(__clang__)) && defined(__arm__) && defined(__thumb2__) && \
    defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define NOXTLS_MLDSA_THUMB2_ASM 1
#else
#define NOXTLS_MLDSA_THUMB2_ASM 0
#endif
#endif

#if NOXTLS_MLDSA_THUMB2_ASM

/**
 * @internal
 * @brief Thumb-2 merged-layer (3+3+2) forward NTT in place.
 *
 * Register allocation:
 *   r12 = QINV (0x03802001), lr = -Q (0xFF801FFF)
 *   r4..r11 = 8 coefficients (Pass 1 & 2), r4..r7 = 4 coefficients (Pass 3)
 *   r0 = zeta, r1 = prod_lo, r2 = prod_hi, r3 = t = prod_lo * QINV
 * @param c C parameter.
 * @param zetas Zetas input.
 */
__attribute__((naked, noinline)) static void mldsa_poly_ntt_thumb2_asm(
    int32_t *c __attribute__((unused)),
    const int32_t *zetas __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        ".macro mldsa_ct ra, rb\n"
        "smull r1, r2, \\rb, r0\n"
        "mul   r3, r1, r12\n"
        "smlal r1, r2, r3, lr\n"
        "sub   \\rb, \\ra, r2\n"
        "add   \\ra, \\ra, r2\n"
        ".endm\n"

        "push  {r4-r11, lr}\n"
        "sub   sp, sp, #48\n"
        /* [sp, #0]  = base c pointer (saved)
         * [sp, #4]  = zetas pointer
         * [sp, #8]  = current c pointer
         * [sp, #12] = inner counter
         * [sp, #16..40] = 7 zetas for current 3-layer block
         * [sp, #44] = outer block index */
        "str   r0, [sp, #0]\n"
        "str   r1, [sp, #4]\n"
        "str   r0, [sp, #8]\n"
        "movw  r12, #0x2001\n"
        "movt  r12, #0x0380\n"          /* QINV = 58728449 */
        "movw  lr,  #0x1FFF\n"
        "movt  lr,  #0xFF80\n"          /* -Q = -8380417 */

        /* ---- Pass 1: Layers 1, 2, 3 (len = 128, 64, 32), 32 iterations ---- */
        "add   r2, r1, #4\n"
        "ldmia r2, {r4-r10}\n"          /* zetas[1..7] */
        "add   r2, sp, #16\n"
        "stmia r2, {r4-r10}\n"
        "movs  r2, #32\n"
        "str   r2, [sp, #12]\n"

        "1:\n"
        "ldr   r0, [sp, #8]\n"
        "ldr   r4,  [r0, #0]\n"
        "ldr   r5,  [r0, #128]\n"
        "ldr   r6,  [r0, #256]\n"
        "ldr   r7,  [r0, #384]\n"
        "ldr   r8,  [r0, #512]\n"
        "ldr   r9,  [r0, #640]\n"
        "ldr   r10, [r0, #768]\n"
        "ldr   r11, [r0, #896]\n"

        /* Layer 1 (len = 128) */
        "ldr   r0, [sp, #16]\n"
        "mldsa_ct r4,  r8\n"
        "mldsa_ct r5,  r9\n"
        "mldsa_ct r6,  r10\n"
        "mldsa_ct r7,  r11\n"

        /* Layer 2 (len = 64) */
        "ldr   r0, [sp, #20]\n"
        "mldsa_ct r4,  r6\n"
        "mldsa_ct r5,  r7\n"
        "ldr   r0, [sp, #24]\n"
        "mldsa_ct r8,  r10\n"
        "mldsa_ct r9,  r11\n"

        /* Layer 3 (len = 32) */
        "ldr   r0, [sp, #28]\n"
        "mldsa_ct r4,  r5\n"
        "ldr   r0, [sp, #32]\n"
        "mldsa_ct r6,  r7\n"
        "ldr   r0, [sp, #36]\n"
        "mldsa_ct r8,  r9\n"
        "ldr   r0, [sp, #40]\n"
        "mldsa_ct r10, r11\n"

        "ldr   r0, [sp, #8]\n"
        "str   r4,  [r0, #0]\n"
        "str   r5,  [r0, #128]\n"
        "str   r6,  [r0, #256]\n"
        "str   r7,  [r0, #384]\n"
        "str   r8,  [r0, #512]\n"
        "str   r9,  [r0, #640]\n"
        "str   r10, [r0, #768]\n"
        "str   r11, [r0, #896]\n"

        "add   r0, r0, #4\n"
        "str   r0, [sp, #8]\n"
        "ldr   r2, [sp, #12]\n"
        "subs  r2, r2, #1\n"
        "str   r2, [sp, #12]\n"
        "bne   1b\n"

        /* ---- Pass 2: Layers 4, 5, 6 (len = 16, 8, 4), 8 blocks x 4 iters ---- */
        "ldr   r0, [sp, #0]\n"
        "str   r0, [sp, #8]\n"
        "movs  r2, #0\n"
        "str   r2, [sp, #44]\n"         /* b = 0..7 */

        "2:\n"
        "ldr   r1, [sp, #4]\n"          /* zetas base */
        "ldr   r2, [sp, #44]\n"         /* b */
        "add   r3, r1, r2, lsl #2\n"
        "ldr   r4, [r3, #32]\n"         /* zetas[8 + b] */
        "add   r3, r1, r2, lsl #3\n"
        "ldr   r5, [r3, #64]\n"         /* zetas[16 + 2b] */
        "ldr   r6, [r3, #68]\n"         /* zetas[17 + 2b] */
        "add   r3, r1, r2, lsl #4\n"
        "add   r3, r3, #128\n"          /* &zetas[32 + 4b] */
        "ldmia r3, {r7, r8, r9, r10}\n" /* zetas[32 + 4b + 0..3] */
        "add   r3, sp, #16\n"
        "stmia r3, {r4-r10}\n"
        "movs  r2, #4\n"
        "str   r2, [sp, #12]\n"

        "3:\n"
        "ldr   r0, [sp, #8]\n"
        "ldr   r4,  [r0, #0]\n"
        "ldr   r5,  [r0, #16]\n"
        "ldr   r6,  [r0, #32]\n"
        "ldr   r7,  [r0, #48]\n"
        "ldr   r8,  [r0, #64]\n"
        "ldr   r9,  [r0, #80]\n"
        "ldr   r10, [r0, #96]\n"
        "ldr   r11, [r0, #112]\n"

        /* Layer 4 (len = 16) */
        "ldr   r0, [sp, #16]\n"
        "mldsa_ct r4,  r8\n"
        "mldsa_ct r5,  r9\n"
        "mldsa_ct r6,  r10\n"
        "mldsa_ct r7,  r11\n"

        /* Layer 5 (len = 8) */
        "ldr   r0, [sp, #20]\n"
        "mldsa_ct r4,  r6\n"
        "mldsa_ct r5,  r7\n"
        "ldr   r0, [sp, #24]\n"
        "mldsa_ct r8,  r10\n"
        "mldsa_ct r9,  r11\n"

        /* Layer 6 (len = 4) */
        "ldr   r0, [sp, #28]\n"
        "mldsa_ct r4,  r5\n"
        "ldr   r0, [sp, #32]\n"
        "mldsa_ct r6,  r7\n"
        "ldr   r0, [sp, #36]\n"
        "mldsa_ct r8,  r9\n"
        "ldr   r0, [sp, #40]\n"
        "mldsa_ct r10, r11\n"

        "ldr   r0, [sp, #8]\n"
        "str   r4,  [r0, #0]\n"
        "str   r5,  [r0, #16]\n"
        "str   r6,  [r0, #32]\n"
        "str   r7,  [r0, #48]\n"
        "str   r8,  [r0, #64]\n"
        "str   r9,  [r0, #80]\n"
        "str   r10, [r0, #96]\n"
        "str   r11, [r0, #112]\n"

        "add   r0, r0, #4\n"
        "str   r0, [sp, #8]\n"
        "ldr   r2, [sp, #12]\n"
        "subs  r2, r2, #1\n"
        "str   r2, [sp, #12]\n"
        "bne   3b\n"

        "ldr   r0, [sp, #8]\n"
        "add   r0, r0, #112\n"          /* advance to next 32-coeff (128-byte) block */
        "str   r0, [sp, #8]\n"
        "ldr   r2, [sp, #44]\n"
        "add   r2, r2, #1\n"
        "str   r2, [sp, #44]\n"
        "cmp   r2, #8\n"
        "bne   2b\n"

        /* ---- Pass 3: Layers 7, 8 (len = 2, 1), 64 blocks of 4 coeffs ---- */
        "ldr   r8,  [sp, #0]\n"
        "ldr   r1,  [sp, #4]\n"
        "add   r9,  r1, #256\n"         /* &zetas[64] */
        "add   r10, r1, #512\n"         /* &zetas[128] */
        "movs  r11, #64\n"

        "4:\n"
        "ldmia r8, {r4, r5, r6, r7}\n"
        "ldr   r0, [r9], #4\n"
        "mldsa_ct r4, r6\n"
        "mldsa_ct r5, r7\n"
        "ldr   r0, [r10], #4\n"
        "mldsa_ct r4, r5\n"
        "ldr   r0, [r10], #4\n"
        "mldsa_ct r6, r7\n"
        "stmia r8!, {r4, r5, r6, r7}\n"
        "subs  r11, r11, #1\n"
        "bne   4b\n"

        "add   sp, sp, #48\n"
        "movs  r0, #0\n"
        "movs  r1, #0\n"
        "movs  r2, #0\n"
        "movs  r3, #0\n"
        "movs  r12, #0\n"
        "pop   {r4-r11, pc}\n"
        ".purgem mldsa_ct\n"
    );
}

/**
 * @internal
 * @brief Thumb-2 merged-layer (2+3+3 + fused Layer-8 scale) inverse NTT in place.
 *
 * Uses (rb - ra) * (+zeta) to eliminate all 255 zeta negations, and fuses the
 * final scale factor f into Layer 8 for the upper half via fz1 = mont(-zetas[1] * f).
 * @param c C parameter.
 * @param zetas Zetas input.
 * @param f F parameter.
 * @param fz1 Fz1 parameter.
 */
__attribute__((naked, noinline)) static void mldsa_poly_invntt_scale_thumb2_asm(
    int32_t *c __attribute__((unused)),
    const int32_t *zetas __attribute__((unused)),
    int32_t f __attribute__((unused)),
    int32_t fz1 __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        /* GS butterfly with positive zeta: ra' = ra + rb, rb' = mont((rb - ra) * zeta). */
        ".macro mldsa_gs_pos ra, rb\n"
        "sub   r3, \\rb, \\ra\n"
        "add   \\ra, \\ra, \\rb\n"
        "smull r1, \\rb, r3, r0\n"
        "mul   r3, r1, r12\n"
        "smlal r1, \\rb, r3, lr\n"
        ".endm\n"

        /* Layer-8 GS butterfly fused with final scale: ra' = ra + rb, rb' = mont((ra - rb) * fz1). */
        ".macro mldsa_gs_l8 ra, rb\n"
        "sub   r3, \\ra, \\rb\n"
        "add   \\ra, \\ra, \\rb\n"
        "smull r1, \\rb, r3, r0\n"
        "mul   r3, r1, r12\n"
        "smlal r1, \\rb, r3, lr\n"
        ".endm\n"

        ".macro mldsa_scale rx\n"
        "smull r1, \\rx, \\rx, r0\n"
        "mul   r3, r1, r12\n"
        "smlal r1, \\rx, r3, lr\n"
        ".endm\n"

        "push  {r4-r11, lr}\n"
        "sub   sp, sp, #56\n"
        /* [sp, #0]  = base c pointer
         * [sp, #4]  = zetas pointer
         * [sp, #8]  = current c pointer
         * [sp, #12] = inner counter
         * [sp, #16..40] = 7 zetas
         * [sp, #44] = outer block index
         * [sp, #48] = f
         * [sp, #52] = fz1 = mont(-zetas[1] * f) */
        "str   r0, [sp, #0]\n"
        "str   r1, [sp, #4]\n"
        "str   r2, [sp, #48]\n"
        "str   r3, [sp, #52]\n"
        "movw  r12, #0x2001\n"
        "movt  r12, #0x0380\n"          /* QINV = 58728449 */
        "movw  lr,  #0x1FFF\n"
        "movt  lr,  #0xFF80\n"          /* -Q = -8380417 */

        /* ---- Pass 1: Layers 1, 2 (len = 1, 2), 64 blocks of 4 coeffs ---- */
        "mov   r8,  r0\n"
        "add   r9,  r1, #1020\n"        /* &zetas[255] */
        "add   r10, r1, #508\n"         /* &zetas[127] */
        "movs  r11, #64\n"

        "1:\n"
        "ldmia r8, {r4, r5, r6, r7}\n"
        "ldr   r0, [r9], #-4\n"
        "mldsa_gs_pos r4, r5\n"
        "ldr   r0, [r9], #-4\n"
        "mldsa_gs_pos r6, r7\n"
        "ldr   r0, [r10], #-4\n"
        "mldsa_gs_pos r4, r6\n"
        "mldsa_gs_pos r5, r7\n"
        "stmia r8!, {r4, r5, r6, r7}\n"
        "subs  r11, r11, #1\n"
        "bne   1b\n"

        /* ---- Pass 2: Layers 3, 4, 5 (len = 4, 8, 16), 8 blocks x 4 iters ---- */
        "ldr   r0, [sp, #0]\n"
        "str   r0, [sp, #8]\n"
        "movs  r2, #0\n"
        "str   r2, [sp, #44]\n"         /* b = 0..7 */

        "2:\n"
        "ldr   r1, [sp, #4]\n"
        "ldr   r2, [sp, #44]\n"
        "rsb   r3, r2, #7\n"            /* nb = 7 - b */
        "add   r0, r1, r3, lsl #4\n"
        "add   r0, r0, #128\n"          /* &zetas[32 + 4*nb] = &zetas[60 - 4*b] */
        "ldr   r4, [r0, #12]\n"         /* z[63 - 4b] */
        "ldr   r5, [r0, #8]\n"          /* z[62 - 4b] */
        "ldr   r6, [r0, #4]\n"          /* z[61 - 4b] */
        "ldr   r7, [r0, #0]\n"          /* z[60 - 4b] */
        "add   r0, r1, r3, lsl #3\n"
        "ldr   r9, [r0, #64]\n"         /* z[30 - 2b] */
        "ldr   r8, [r0, #68]\n"         /* z[31 - 2b] */
        "add   r0, r1, r3, lsl #2\n"
        "ldr   r10, [r0, #32]\n"        /* z[15 - b] */
        "add   r0, sp, #16\n"
        "stmia r0, {r4-r10}\n"
        "movs  r2, #4\n"
        "str   r2, [sp, #12]\n"

        "3:\n"
        "ldr   r0, [sp, #8]\n"
        "ldr   r4,  [r0, #0]\n"
        "ldr   r5,  [r0, #16]\n"
        "ldr   r6,  [r0, #32]\n"
        "ldr   r7,  [r0, #48]\n"
        "ldr   r8,  [r0, #64]\n"
        "ldr   r9,  [r0, #80]\n"
        "ldr   r10, [r0, #96]\n"
        "ldr   r11, [r0, #112]\n"

        /* Layer 3 (len = 4) */
        "ldr   r0, [sp, #16]\n"
        "mldsa_gs_pos r4,  r5\n"
        "ldr   r0, [sp, #20]\n"
        "mldsa_gs_pos r6,  r7\n"
        "ldr   r0, [sp, #24]\n"
        "mldsa_gs_pos r8,  r9\n"
        "ldr   r0, [sp, #28]\n"
        "mldsa_gs_pos r10, r11\n"

        /* Layer 4 (len = 8) */
        "ldr   r0, [sp, #32]\n"
        "mldsa_gs_pos r4,  r6\n"
        "mldsa_gs_pos r5,  r7\n"
        "ldr   r0, [sp, #36]\n"
        "mldsa_gs_pos r8,  r10\n"
        "mldsa_gs_pos r9,  r11\n"

        /* Layer 5 (len = 16) */
        "ldr   r0, [sp, #40]\n"
        "mldsa_gs_pos r4,  r8\n"
        "mldsa_gs_pos r5,  r9\n"
        "mldsa_gs_pos r6,  r10\n"
        "mldsa_gs_pos r7,  r11\n"

        "ldr   r0, [sp, #8]\n"
        "str   r4,  [r0, #0]\n"
        "str   r5,  [r0, #16]\n"
        "str   r6,  [r0, #32]\n"
        "str   r7,  [r0, #48]\n"
        "str   r8,  [r0, #64]\n"
        "str   r9,  [r0, #80]\n"
        "str   r10, [r0, #96]\n"
        "str   r11, [r0, #112]\n"

        "add   r0, r0, #4\n"
        "str   r0, [sp, #8]\n"
        "ldr   r2, [sp, #12]\n"
        "subs  r2, r2, #1\n"
        "str   r2, [sp, #12]\n"
        "bne   3b\n"

        "ldr   r0, [sp, #8]\n"
        "add   r0, r0, #112\n"
        "str   r0, [sp, #8]\n"
        "ldr   r2, [sp, #44]\n"
        "add   r2, r2, #1\n"
        "str   r2, [sp, #44]\n"
        "cmp   r2, #8\n"
        "bne   2b\n"

        /* ---- Pass 3: Layers 6, 7, 8 (len = 32, 64, 128) + fused *f scale, 32 iters ---- */
        "ldr   r0, [sp, #0]\n"
        "str   r0, [sp, #8]\n"
        "ldr   r1, [sp, #4]\n"
        "ldr   r4,  [r1, #28]\n"        /* zetas[7] */
        "ldr   r5,  [r1, #24]\n"        /* zetas[6] */
        "ldr   r6,  [r1, #20]\n"        /* zetas[5] */
        "ldr   r7,  [r1, #16]\n"        /* zetas[4] */
        "ldr   r8,  [r1, #12]\n"        /* zetas[3] */
        "ldr   r9,  [r1, #8]\n"         /* zetas[2] */
        "add   r0, sp, #16\n"
        "stmia r0, {r4-r9}\n"
        "movs  r2, #32\n"
        "str   r2, [sp, #12]\n"

        "4:\n"
        "ldr   r0, [sp, #8]\n"
        "ldr   r4,  [r0, #0]\n"
        "ldr   r5,  [r0, #128]\n"
        "ldr   r6,  [r0, #256]\n"
        "ldr   r7,  [r0, #384]\n"
        "ldr   r8,  [r0, #512]\n"
        "ldr   r9,  [r0, #640]\n"
        "ldr   r10, [r0, #768]\n"
        "ldr   r11, [r0, #896]\n"

        /* Layer 6 (len = 32) */
        "ldr   r0, [sp, #16]\n"
        "mldsa_gs_pos r4,  r5\n"
        "ldr   r0, [sp, #20]\n"
        "mldsa_gs_pos r6,  r7\n"
        "ldr   r0, [sp, #24]\n"
        "mldsa_gs_pos r8,  r9\n"
        "ldr   r0, [sp, #28]\n"
        "mldsa_gs_pos r10, r11\n"

        /* Layer 7 (len = 64) */
        "ldr   r0, [sp, #32]\n"
        "mldsa_gs_pos r4,  r6\n"
        "mldsa_gs_pos r5,  r7\n"
        "ldr   r0, [sp, #36]\n"
        "mldsa_gs_pos r8,  r10\n"
        "mldsa_gs_pos r9,  r11\n"

        /* Layer 8 (len = 128): r8..r11 directly scaled by fz1 = mont(-zetas[1] * f). */
        "ldr   r0, [sp, #52]\n"
        "mldsa_gs_l8 r4,  r8\n"
        "mldsa_gs_l8 r5,  r9\n"
        "mldsa_gs_l8 r6,  r10\n"
        "mldsa_gs_l8 r7,  r11\n"

        /* Scale only r4..r7 by f (r8..r11 are already scaled). */
        "ldr   r0, [sp, #48]\n"
        "mldsa_scale r4\n"
        "mldsa_scale r5\n"
        "mldsa_scale r6\n"
        "mldsa_scale r7\n"

        "ldr   r0, [sp, #8]\n"
        "str   r4,  [r0, #0]\n"
        "str   r5,  [r0, #128]\n"
        "str   r6,  [r0, #256]\n"
        "str   r7,  [r0, #384]\n"
        "str   r8,  [r0, #512]\n"
        "str   r9,  [r0, #640]\n"
        "str   r10, [r0, #768]\n"
        "str   r11, [r0, #896]\n"

        "add   r0, r0, #4\n"
        "str   r0, [sp, #8]\n"
        "ldr   r2, [sp, #12]\n"
        "subs  r2, r2, #1\n"
        "str   r2, [sp, #12]\n"
        "bne   4b\n"

        "add   sp, sp, #56\n"
        "movs  r0, #0\n"
        "movs  r1, #0\n"
        "movs  r2, #0\n"
        "movs  r3, #0\n"
        "movs  r12, #0\n"
        "pop   {r4-r11, pc}\n"
        ".purgem mldsa_gs_pos\n"
        ".purgem mldsa_gs_l8\n"
        ".purgem mldsa_scale\n"
    );
}

/**
 * @internal
 * @brief Thumb-2 4x-unrolled pointwise Montgomery multiply: r = a * b * 2^-32 mod q.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
__attribute__((naked, noinline)) static void mldsa_poly_pw_thumb2_asm(
    int32_t *r __attribute__((unused)),
    const int32_t *a __attribute__((unused)),
    const int32_t *b __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        ".macro mldsa_pw_one dst, va, vb\n"
        "smull r3, \\dst, \\va, \\vb\n"
        "mul   r11, r3, r12\n"
        "smlal r3, \\dst, r11, lr\n"
        ".endm\n"

        "push  {r4-r11, lr}\n"
        "movw  r12, #0x2001\n"
        "movt  r12, #0x0380\n"
        "movw  lr,  #0x1FFF\n"
        "movt  lr,  #0xFF80\n"
        "movs  r10, #64\n"

        "1:\n"
        "ldmia r1!, {r4, r5}\n"
        "ldmia r2!, {r6, r7}\n"
        "mldsa_pw_one r8, r4, r6\n"
        "mldsa_pw_one r9, r5, r7\n"
        "stmia r0!, {r8, r9}\n"
        "ldmia r1!, {r4, r5}\n"
        "ldmia r2!, {r6, r7}\n"
        "mldsa_pw_one r8, r4, r6\n"
        "mldsa_pw_one r9, r5, r7\n"
        "stmia r0!, {r8, r9}\n"
        "subs  r10, r10, #1\n"
        "bne   1b\n"

        "movs  r3, #0\n"
        "movs  r12, #0\n"
        "pop   {r4-r11, pc}\n"
        ".purgem mldsa_pw_one\n"
    );
}

/**
 * @internal
 * @brief Thumb-2 2x-unrolled pointwise Montgomery multiply-accumulate: r += a * b * 2^-32 mod q.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
__attribute__((naked, noinline)) static void mldsa_poly_pw_acc_thumb2_asm(
    int32_t *r __attribute__((unused)),
    const int32_t *a __attribute__((unused)),
    const int32_t *b __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push  {r4-r11, lr}\n"
        "movw  r12, #0x2001\n"
        "movt  r12, #0x0380\n"
        "movw  lr,  #0x1FFF\n"
        "movt  lr,  #0xFF80\n"
        "movs  r10, #128\n"

        "1:\n"
        "ldmia r1!, {r4, r5}\n"
        "ldmia r2!, {r6, r7}\n"
        "ldmia r0,  {r8, r9}\n"
        "smull r3, r11, r4, r6\n"
        "mul   r4, r3, r12\n"
        "smlal r3, r11, r4, lr\n"
        "add   r8, r8, r11\n"
        "smull r3, r11, r5, r7\n"
        "mul   r5, r3, r12\n"
        "smlal r3, r11, r5, lr\n"
        "add   r9, r9, r11\n"
        "stmia r0!, {r8, r9}\n"
        "subs  r10, r10, #1\n"
        "bne   1b\n"

        "movs  r3, #0\n"
        "movs  r12, #0\n"
        "pop   {r4-r11, pc}\n"
    );
}

/**
 * @internal
 * @brief Thumb-2 64-bit SMLAL dot product for l = 5 (ML-DSA-65):
 *        r[c] = mont(sum_{j=0..4} a_row[j][c] * v[j][c]), single reduction per coeff.
 * @param r R parameter.
 * @param a_row A row input.
 * @param v V input.
 */
__attribute__((naked, noinline)) static void mldsa_polyvec_acc_l5_thumb2_asm(
    int32_t *r __attribute__((unused)),
    const int32_t *a_row __attribute__((unused)),
    const int32_t *v __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push  {r4-r10, lr}\n"
        "movw  r12, #0x2001\n"
        "movt  r12, #0x0380\n"          /* QINV = 58728449 */
        "movw  lr,  #0x1FFF\n"
        "movt  lr,  #0xFF80\n"          /* -Q = -8380417 */
        "add   r8,  r1, #4096\n"        /* &a_row[4][0] */
        "add   r9,  r2, #4096\n"        /* &v[4][0] */
        "movs  r10, #256\n"

        "1:\n"
        "ldr   r4, [r1], #4\n"          /* a[0][c], r1 += 4 */
        "ldr   r5, [r2], #4\n"          /* v[0][c], r2 += 4 */
        "smull r6, r7, r4, r5\n"
        "ldr   r4, [r1, #1020]\n"       /* a[1][c] */
        "ldr   r5, [r2, #1020]\n"       /* v[1][c] */
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r1, #2044]\n"       /* a[2][c] */
        "ldr   r5, [r2, #2044]\n"       /* v[2][c] */
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r1, #3068]\n"       /* a[3][c] */
        "ldr   r5, [r2, #3068]\n"       /* v[3][c] */
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r8], #4\n"          /* a[4][c] */
        "ldr   r5, [r9], #4\n"          /* v[4][c] */
        "smlal r6, r7, r4, r5\n"
        "mul   r3, r6, r12\n"
        "smlal r6, r7, r3, lr\n"
        "str   r7, [r0], #4\n"
        "subs  r10, r10, #1\n"
        "bne   1b\n"

        "movs  r3, #0\n"
        "movs  r12, #0\n"
        "pop   {r4-r10, pc}\n"
    );
}

/**
 * @internal
 * @brief Thumb-2 64-bit SMLAL dot product for l = 4 (ML-DSA-44).
 * @param r R parameter.
 * @param a_row A row input.
 * @param v V input.
 */
__attribute__((naked, noinline)) static void mldsa_polyvec_acc_l4_thumb2_asm(
    int32_t *r __attribute__((unused)),
    const int32_t *a_row __attribute__((unused)),
    const int32_t *v __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push  {r4-r8, lr}\n"
        "movw  r12, #0x2001\n"
        "movt  r12, #0x0380\n"
        "movw  lr,  #0x1FFF\n"
        "movt  lr,  #0xFF80\n"
        "movs  r8,  #256\n"

        "1:\n"
        "ldr   r4, [r1], #4\n"
        "ldr   r5, [r2], #4\n"
        "smull r6, r7, r4, r5\n"
        "ldr   r4, [r1, #1020]\n"
        "ldr   r5, [r2, #1020]\n"
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r1, #2044]\n"
        "ldr   r5, [r2, #2044]\n"
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r1, #3068]\n"
        "ldr   r5, [r2, #3068]\n"
        "smlal r6, r7, r4, r5\n"
        "mul   r3, r6, r12\n"
        "smlal r6, r7, r3, lr\n"
        "str   r7, [r0], #4\n"
        "subs  r8, r8, #1\n"
        "bne   1b\n"

        "movs  r3, #0\n"
        "movs  r12, #0\n"
        "pop   {r4-r8, pc}\n"
    );
}

/**
 * @internal
 * @brief Thumb-2 64-bit SMLAL dot product for l = 7 (ML-DSA-87).
 * @param r R parameter.
 * @param a_row A row input.
 * @param v V input.
 */
__attribute__((naked, noinline)) static void mldsa_polyvec_acc_l7_thumb2_asm(
    int32_t *r __attribute__((unused)),
    const int32_t *a_row __attribute__((unused)),
    const int32_t *v __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push  {r4-r10, lr}\n"
        "movw  r12, #0x2001\n"
        "movt  r12, #0x0380\n"
        "movw  lr,  #0x1FFF\n"
        "movt  lr,  #0xFF80\n"
        "add   r8,  r1, #4096\n"        /* &a_row[4][0] */
        "add   r9,  r2, #4096\n"        /* &v[4][0] */
        "movs  r10, #256\n"

        "1:\n"
        "ldr   r4, [r1], #4\n"
        "ldr   r5, [r2], #4\n"
        "smull r6, r7, r4, r5\n"
        "ldr   r4, [r1, #1020]\n"
        "ldr   r5, [r2, #1020]\n"
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r1, #2044]\n"
        "ldr   r5, [r2, #2044]\n"
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r1, #3068]\n"
        "ldr   r5, [r2, #3068]\n"
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r8], #4\n"
        "ldr   r5, [r9], #4\n"
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r8, #1020]\n"
        "ldr   r5, [r9, #1020]\n"
        "smlal r6, r7, r4, r5\n"
        "ldr   r4, [r8, #2044]\n"
        "ldr   r5, [r9, #2044]\n"
        "smlal r6, r7, r4, r5\n"
        "mul   r3, r6, r12\n"
        "smlal r6, r7, r3, lr\n"
        "str   r7, [r0], #4\n"
        "subs  r10, r10, #1\n"
        "bne   1b\n"

        "movs  r3, #0\n"
        "movs  r12, #0\n"
        "pop   {r4-r10, pc}\n"
    );
}

/**
 * @internal
 * @brief Thumb-2 2x-unrolled multiply by R = 2^32 mod q via mont(a * R^2).
 * @param r R parameter.
 * @param a A input.
 */
__attribute__((naked, noinline)) static void mldsa_poly_tomont_thumb2_asm(
    int32_t *r __attribute__((unused)),
    const int32_t *a __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push  {r4-r8, lr}\n"
        "movw  r12, #0x2001\n"
        "movt  r12, #0x0380\n"          /* QINV = 58728449 */
        "movw  lr,  #0x1FFF\n"
        "movt  lr,  #0xFF80\n"          /* -Q = -8380417 */
        "movw  r8,  #0x19FF\n"
        "movt  r8,  #0x0024\n"          /* R^2 mod q = 2365951 = 0x002419FF */
        "movs  r2,  #128\n"

        "1:\n"
        "ldmia r1!, {r4, r5}\n"
        "smull r3, r6, r4, r8\n"
        "mul   r4, r3, r12\n"
        "smlal r3, r6, r4, lr\n"
        "smull r3, r7, r5, r8\n"
        "mul   r5, r3, r12\n"
        "smlal r3, r7, r5, lr\n"
        "stmia r0!, {r6, r7}\n"
        "subs  r2, r2, #1\n"
        "bne   1b\n"

        "movs  r3, #0\n"
        "movs  r12, #0\n"
        "pop   {r4-r8, pc}\n"
    );
}

#endif /* NOXTLS_MLDSA_THUMB2_ASM */

/**
 * @brief Montgomery reduction: returns r = a * 2^-32 mod q with |r| < q
 *        for |a| < 2^31 * q.
 * @param[in] a Input value.
 * @return Reduced value.
 */
int32_t noxtls_mldsa_montgomery_reduce(int64_t a)
{
    uint32_t lo = (uint32_t)((uint64_t)a & 0xFFFFFFFFU);
    int64_t t = mldsa_u32_to_signed(lo * NOXTLS_MLDSA_QINV);
    int64_t diff = a - (t * (int64_t)NOXTLS_MLDSA_Q);
    uint64_t udiff = (uint64_t)diff;

    return mldsa_u32_as_i32((uint32_t)(udiff >> 32U));
}

/**
 * @brief Reduce to a representative in [-6283008, 6283008] (a <= 2^31 - 2^22 - 1).
 * @param[in] a Input value.
 * @return Value congruent to a modulo q.
 */
int32_t noxtls_mldsa_reduce32(int32_t a)
{
    int32_t s = a + 4194304;
    uint32_t us = (uint32_t)s;
    uint32_t shifted = (us ^ 0x80000000U) >> 23U;
    int32_t t = (int32_t)shifted - 256;

    return a - (t * NOXTLS_MLDSA_Q);
}

/**
 * @brief Add q if the input is negative (constant time).
 * @param[in] a Input value.
 * @return a or a + q.
 */
int32_t noxtls_mldsa_caddq(int32_t a)
{
    uint32_t ua = (uint32_t)a;
    uint32_t mask = 0U - (ua >> 31U);
    uint32_t add = mask & (uint32_t)NOXTLS_MLDSA_Q;

    return a + (int32_t)add;
}

/**
 * @brief Forward NTT in place (bit-reversed output, no reduction).
 * @param[in,out] p Polynomial; output coefficients bounded by 9q in magnitude.
 */
void noxtls_mldsa_poly_ntt(noxtls_mldsa_poly_t *p)
{
#if NOXTLS_MLDSA_THUMB2_ASM
    mldsa_poly_ntt_thumb2_asm(p->coeff, g_mldsa_zetas);
#else
    const int32_t nq = MLDSA_OPAQUE_NQ();
    const uint32_t qinv = MLDSA_OPAQUE_QINV();
    uint32_t len = 0U;
    uint32_t start = 0U;
    uint32_t j = 0U;
    uint32_t k = 0U;

    for(len = 128U; len > 0U; len >>= 1U) {
        for(start = 0U; start < NOXTLS_MLDSA_N; start = j + len) {
            int32_t zeta = 0;

            k += 1U;
            zeta = g_mldsa_zetas[k];
            for(j = start; j < (start + len); j += 1U) {
                const int32_t lo = p->coeff[j];
                const int32_t t = mldsa_mont_mul(zeta, p->coeff[j + len], nq, qinv);

                p->coeff[j + len] = lo - t;
                p->coeff[j] = lo + t;
            }
        }
    }
#endif
}

#if !NOXTLS_MLDSA_THUMB2_ASM
/**
 * @internal
 * @brief ML-DSA poly invntt c.
 * @param p P parameter.
 * @param f F parameter.
 */
static void mldsa_poly_invntt_c(noxtls_mldsa_poly_t *p, int32_t f)
{
    const int32_t nq = MLDSA_OPAQUE_NQ();
    const uint32_t qinv = MLDSA_OPAQUE_QINV();
    uint32_t len = 0U;
    uint32_t start = 0U;
    uint32_t j = 0U;
    uint32_t k = NOXTLS_MLDSA_N;

    for(len = 1U; len < NOXTLS_MLDSA_N; len <<= 1U) {
        for(start = 0U; start < NOXTLS_MLDSA_N; start = j + len) {
            int32_t zeta = 0;

            k -= 1U;
            zeta = -g_mldsa_zetas[k];
            for(j = start; j < (start + len); j += 1U) {
                const int32_t lo = p->coeff[j];
                const int32_t hi = p->coeff[j + len];

                p->coeff[j] = lo + hi;
                p->coeff[j + len] = mldsa_mont_mul(zeta, lo - hi, nq, qinv);
            }
        }
    }
    for(j = 0U; j < NOXTLS_MLDSA_N; j += 1U) {
        p->coeff[j] = mldsa_mont_mul(f, p->coeff[j], nq, qinv);
    }
}
#endif

/**
 * @brief Inverse NTT, multiplying by the Montgomery factor 2^32.
 * @param[in,out] p Polynomial with |coeff| < q; output |coeff| < q.
 */
void noxtls_mldsa_poly_invntt_tomont(noxtls_mldsa_poly_t *p)
{
#if NOXTLS_MLDSA_THUMB2_ASM
    /* f = 41978 (R^2 / 256 mod q), fz1 = mont(-zetas[1] * 41978) = 3975713. */
    mldsa_poly_invntt_scale_thumb2_asm(p->coeff, g_mldsa_zetas, 41978, 3975713);
#else
    mldsa_poly_invntt_c(p, 41978);
#endif
}

/**
 * @brief Inverse NTT without Montgomery factor (divides by 256 mod q).
 * @param[in,out] p Polynomial with |coeff| < q; output |coeff| < q.
 */
void noxtls_mldsa_poly_invntt_norm(noxtls_mldsa_poly_t *p)
{
#if NOXTLS_MLDSA_THUMB2_ASM
    /* f = 16382 (R / 256 = 2^24 mod q), fz1 = mont(-zetas[1] * 16382) = -294725. */
    mldsa_poly_invntt_scale_thumb2_asm(p->coeff, g_mldsa_zetas, 16382, -294725);
#else
    mldsa_poly_invntt_c(p, 16382);
#endif
}

/**
 * @brief r = a * 2^32 mod q (converts NTT polynomial to Montgomery domain).
 * @param[out] r Output polynomial (may alias a).
 * @param[in] a Input polynomial.
 */
void noxtls_mldsa_poly_tomont(noxtls_mldsa_poly_t *r, const noxtls_mldsa_poly_t *a)
{
#if NOXTLS_MLDSA_THUMB2_ASM
    mldsa_poly_tomont_thumb2_asm(r->coeff, a->coeff);
#else
    const int32_t nq = MLDSA_OPAQUE_NQ();
    const uint32_t qinv = MLDSA_OPAQUE_QINV();
    const int32_t r2 = 2365951; /* 2^64 mod q */
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 1U) {
        r->coeff[i] = mldsa_mont_mul(a->coeff[i], r2, nq, qinv);
    }
#endif
}

/**
 * @brief r = mont(sum_{j=0..l-1} a_row[j] o v[j]) with single Montgomery reduction per coeff.
 * @param[out] r Output polynomial with |coeff| < q.
 * @param[in] a_row Row of l NTT-domain polynomials.
 * @param[in] v Vector of l NTT-domain polynomials.
 * @param[in] l Vector length (4, 5, or 7).
 */
void noxtls_mldsa_polyvec_acc_montgomery(noxtls_mldsa_poly_t *r,
                                         const noxtls_mldsa_poly_t *a_row,
                                         const noxtls_mldsa_poly_t *v,
                                         uint32_t l)
{
#if NOXTLS_MLDSA_THUMB2_ASM
    if(l == 5U) {
        mldsa_polyvec_acc_l5_thumb2_asm(r->coeff, a_row[0].coeff, v[0].coeff);
        return;
    }
    if(l == 4U) {
        mldsa_polyvec_acc_l4_thumb2_asm(r->coeff, a_row[0].coeff, v[0].coeff);
        return;
    }
    if(l == 7U) {
        mldsa_polyvec_acc_l7_thumb2_asm(r->coeff, a_row[0].coeff, v[0].coeff);
        return;
    }
#endif
    {
        const int32_t nq = MLDSA_OPAQUE_NQ();
        const uint32_t qinv = MLDSA_OPAQUE_QINV();
        uint32_t i = 0U;
        uint32_t j = 0U;

        for(i = 0U; i < NOXTLS_MLDSA_N; i += 1U) {
            int64_t acc = 0;
            uint32_t t = 0U;

            for(j = 0U; j < l; j += 1U) {
                acc += (int64_t)a_row[j].coeff[i] * (int64_t)v[j].coeff[i];
            }
            t = (uint32_t)((uint64_t)acc & 0xFFFFFFFFU) * qinv;
            acc += (int64_t)mldsa_u32_as_i32(t) * (int64_t)nq;
            r->coeff[i] = mldsa_u32_as_i32((uint32_t)((uint64_t)acc >> 32U));
        }
    }
}

/**
 * @brief r = a * b * 2^-32 (pointwise, NTT domain).
 * @param[out] r Output polynomial (may alias a or b).
 * @param[in] a First operand.
 * @param[in] b Second operand.
 */
void noxtls_mldsa_poly_pointwise_montgomery(noxtls_mldsa_poly_t *r,
                                            const noxtls_mldsa_poly_t *a,
                                            const noxtls_mldsa_poly_t *b)
{
#if NOXTLS_MLDSA_THUMB2_ASM
    mldsa_poly_pw_thumb2_asm(r->coeff, a->coeff, b->coeff);
#else
    const int32_t nq = MLDSA_OPAQUE_NQ();
    const uint32_t qinv = MLDSA_OPAQUE_QINV();
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 1U) {
        r->coeff[i] = mldsa_mont_mul(a->coeff[i], b->coeff[i], nq, qinv);
    }
#endif
}

/**
 * @brief r += a * b * 2^-32 (pointwise, NTT domain).
 * @param[in,out] r Accumulator.
 * @param[in] a First operand.
 * @param[in] b Second operand.
 */
void noxtls_mldsa_poly_pointwise_acc_montgomery(noxtls_mldsa_poly_t *r,
                                                const noxtls_mldsa_poly_t *a,
                                                const noxtls_mldsa_poly_t *b)
{
#if NOXTLS_MLDSA_THUMB2_ASM
    mldsa_poly_pw_acc_thumb2_asm(r->coeff, a->coeff, b->coeff);
#else
    const int32_t nq = MLDSA_OPAQUE_NQ();
    const uint32_t qinv = MLDSA_OPAQUE_QINV();
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 1U) {
        r->coeff[i] += mldsa_mont_mul(a->coeff[i], b->coeff[i], nq, qinv);
    }
#endif
}

#endif /* NOXTLS_FEATURE_ML_DSA */

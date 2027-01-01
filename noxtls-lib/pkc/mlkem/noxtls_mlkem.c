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
* File:    noxtls_mlkem.c
* Summary: ML-KEM (NIST FIPS 203) key encapsulation, low-RAM streaming core.
*
* Design notes:
*  - Matrix entries A[i][j] are generated on demand (never stored).
*  - NTT-domain vectors (s^, t^, r^) are kept 12-bit packed and decoded two
*    coefficients at a time inside the base multiplication, so at most two
*    full polynomials are live at once; every entry point runs in a few KB of
*    stack and uses no heap.
*  - Decapsulation re-encrypts and compares the ciphertext on the fly and
*    selects between K' and the implicit-rejection key J(z||c) in constant
*    time.  Compression uses multiply/shift instead of division (no
*    secret-dependent UDIV timing, cf. KyberSlash).
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "noxtls_mlkem.h"
#include "pkc/noxtls_pkc_rng.h"
#include "mdigest/sha3/noxtls_sha3.h"
#include "noxtls_ct.h"
#if NOXTLS_FEATURE_KEYGEN_PCT
#include "selftest/noxtls_pct.h"
#endif

#if NOXTLS_FEATURE_ML_KEM

#define MLKEM_SYM_BYTES 32U
#define MLKEM_POLY_BYTES MLKEM_POLY12_BYTES
/* SampleNTT squeezes full SHAKE128 rate blocks (168 bytes = 56 candidate pairs). */
#define MLKEM_SAMPLE_CHUNK 168U
/* ceil(2^35 / q): floor(x / q) == (x * MLKEM_DIV_Q_MUL) >> 35 for 0 <= x < 2^23. */
#define MLKEM_DIV_Q_MUL 10321340U
#define MLKEM_HALF_Q_FLOOR 1664U
#define MLKEM_MONT_R2 1353
#define MLKEM_INV_N_MONT 1441
/* fqmul(mlkem_zetas[1], MLKEM_INV_N_MONT) = mont(-758 * 1441) = 1397. */
#define MLKEM_INV_N_ZETA1_MONT 1397

/* Enable packed 2x16-bit Thumb-2 DSP assembly on little-endian ARMv7E-M / ARMv8-M Mainline. */
#ifndef NOXTLS_MLKEM_ARM_DSP_ASM
#if (defined(__GNUC__) || defined(__clang__)) && defined(__arm__) && defined(__thumb2__) && \
    defined(__ARM_FEATURE_DSP) && defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define NOXTLS_MLKEM_ARM_DSP_ASM 1
#else
#define NOXTLS_MLKEM_ARM_DSP_ASM 0
#endif
#endif

#ifndef NOXTLS_ENABLE_TEST_HOOKS
#define NOXTLS_ENABLE_TEST_HOOKS 0
#endif

#if NOXTLS_ENABLE_TEST_HOOKS
static const uint8_t *g_mlkem_test_random_seq = NULL;
static uint32_t g_mlkem_test_random_seq_len = 0U;
static uint32_t g_mlkem_test_random_seq_off = 0U;
#endif

/** Zetas in Montgomery form, bit-reversed order (FIPS 203 Appendix A). */
/**
 * Optimisation barrier for secret-derived masks. Always zero; the volatile
 * read stops the compiler from proving a mask is 0 or all-ones and lowering
 * the masked select into a secret-dependent branch (seen with clang on x86).
 */
static volatile uint32_t g_mlkem_opt_blocker = 0U;

#if defined(__GNUC__) || defined(__clang__)
static const int16_t mlkem_zetas[128] __attribute__((aligned(4))) = {
#else
static const int16_t mlkem_zetas[128] = {
#endif
    -1044, -758, -359, -1517, 1493, 1422, 287, 202,
    -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130,
    -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544,
    516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951,
    -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105,
    422, 587, 177, -235, -291, -460, 1574, 1653,
    -246, 778, 1159, -147, -777, 1483, -602, 1119,
    -1590, 644, -872, 349, 418, 329, -156, -75,
    817, 1097, 603, 610, 1322, -1285, -1465, 384,
    -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
    -1185, -1530, -1278, 794, -1510, -854, -870, 478,
    -108, -308, 996, 991, 958, -1460, 1522, 1628
};

/**
 * @internal
 * @brief Resolve the FIPS 203 parameter set.
 *
 * @param[in] param ML-KEM parameter selector.
 * @param[out] p Parameter structure.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_INVALID_PARAM.
 */
static noxtls_return_t mlkem_get_params(noxtls_mlkem_param_t param, mlkem_params_t *p)
{
    if(p == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero((p), sizeof(*(p)));
    switch(param) {
        case NOXTLS_MLKEM_512:
            p->k = 2U; p->eta1 = 3U; p->eta2 = 2U; p->du = 10U; p->dv = 4U;
            p->public_key_len = 800U; p->secret_key_len = 1632U; p->ciphertext_len = 768U;
            return NOXTLS_RETURN_SUCCESS;
        case NOXTLS_MLKEM_768:
            p->k = 3U; p->eta1 = 2U; p->eta2 = 2U; p->du = 10U; p->dv = 4U;
            p->public_key_len = 1184U; p->secret_key_len = 2400U; p->ciphertext_len = 1088U;
            return NOXTLS_RETURN_SUCCESS;
        case NOXTLS_MLKEM_1024:
            p->k = 4U; p->eta1 = 2U; p->eta2 = 2U; p->du = 11U; p->dv = 5U;
            p->public_key_len = 1568U; p->secret_key_len = 3168U; p->ciphertext_len = 1568U;
            return NOXTLS_RETURN_SUCCESS;
        default:
            return NOXTLS_RETURN_INVALID_PARAM;
    }
}

/* ------------------------------------------------------------------------ */
/* Modular arithmetic (constant time)                                        */
/* ------------------------------------------------------------------------ */

/**
 * @internal
 * @brief Return @p v through a register the optimiser cannot see through on Arm Thumb-2.
 *
 * MLKEM_Q (3329), MLKEM_QINV (-3327) and the Barrett multiplier are small constants;
 * GCC for Arm otherwise expands multiplications by them into chains of shifts and adds
 * instead of single-cycle MUL / MLS instructions on Cortex-M4/M7/M33.
 *
 * @param[in] v Constant value.
 * @return v.
 */
static inline uint32_t mlkem_opaque_u32(uint32_t v)
{
#if (defined(__GNUC__) || defined(__clang__)) && defined(__arm__) && defined(__thumb2__)
    __asm__("" : "+r"(v));
#endif
    return v;
}

/* floor((2^26 + MLKEM_Q / 2) / MLKEM_Q) = floor(67110528 / 3329) = 20159. */
#define MLKEM_BARRETT_V 20159

/**
 * @internal
 * @brief Montgomery reduction with pre-loaded modulus constants: a * 2^-16 mod q in (-q, q).
 * @param[in] a Input with |a| < q * 2^15.
 * @param[in] q Modulus (from mlkem_opaque_u32).
 * @param[in] qinv q^-1 mod 2^16 (from mlkem_opaque_u32).
 * @return Reduced value.
 */
static inline int16_t mlkem_montgomery_reduce_q(int32_t a, int32_t q, uint32_t qinv)
{
    /* Multiply modulo 2^32 in unsigned arithmetic: the signed product overflows int32. */
    int16_t t = (int16_t)(uint16_t)((uint32_t)a * qinv);
    int32_t diff = a - ((int32_t)t * q);
    uint32_t udiff = (uint32_t)diff;
    uint32_t hi = (udiff ^ 0x80000000U) >> 16U;
    int32_t res = (int32_t)hi - 32768;

    return (int16_t)res;
}

/**
 * @internal
 * @brief Barrett reduction with pre-loaded modulus constants to [-(q-1)/2, (q-1)/2].
 * @param[in] a Input value.
 * @param[in] q Modulus (from mlkem_opaque_u32).
 * @param[in] v Barrett multiplier (from mlkem_opaque_u32).
 * @return Reduced value congruent to a mod q.
 */
static inline int16_t mlkem_barrett_reduce_q(int16_t a, int32_t q, int32_t v)
{
    int32_t s = (v * (int32_t)a) + 33554432;
    uint32_t us = (uint32_t)s;
    uint32_t shifted = (us ^ 0x80000000U) >> 26U;
    int32_t t = (int32_t)shifted - 32;

    t *= q;
    return (int16_t)((int32_t)a - t);
}

/**
 * @internal
 * @brief Montgomery multiplication with pre-loaded modulus constants: a * b * 2^-16 mod q.
 * @param[in] a First factor.
 * @param[in] b Second factor.
 * @param[in] q Modulus (from mlkem_opaque_u32).
 * @param[in] qinv q^-1 mod 2^16 (from mlkem_opaque_u32).
 * @return Product in (-q, q).
 */
static inline int16_t mlkem_fqmul_q(int16_t a, int16_t b, int32_t q, uint32_t qinv)
{
    return mlkem_montgomery_reduce_q((int32_t)a * (int32_t)b, q, qinv);
}

/**
 * @internal
 * @brief Map a value in (-q, q) to the canonical range [0, q) without branching.
 * @param[in] a Input value.
 * @return Canonical representative.
 */
static inline uint16_t mlkem_canonical(int16_t a)
{
    int32_t x = (int32_t)a;
    uint32_t ux = (uint32_t)x;
    uint32_t neg_mask = 0U - (ux >> 31U);
    uint32_t add = neg_mask & (uint32_t)MLKEM_Q;
    x += (int32_t)add;
    return (uint16_t)x;
}

/**
 * @internal
 * @brief Fully reduce any int16 value to [0, q) using pre-loaded Barrett constants.
 * @param a A parameter.
 * @param q Q parameter.
 * @param v V parameter.
 * @return Computed result or status value.
 */
static inline uint16_t mlkem_freeze_q(int16_t a, int32_t q, int32_t v)
{
    return mlkem_canonical(mlkem_barrett_reduce_q(a, q, v));
}

/* ------------------------------------------------------------------------ */
/* Polynomial operations                                                     */
/* ------------------------------------------------------------------------ */

#if NOXTLS_MLKEM_ARM_DSP_ASM

/*
 * Packed 2x16-bit Thumb-2 DSP assembly macros for ML-KEM (q = 3329, qinv = -3327).
 *
 * Register conventions inside the naked helpers:
 *   - Rq = 0xF2FFF301 = ((-3329 & 0xFFFF) << 16) | (-3327 & 0xFFFF)
 *     Montgomery reduction of signed 32-bit x:
 *       smulbb s, x, Rq         ; s_lo16 = (int16_t)(x * qinv)
 *       smlabt x, s, Rq, x      ; x = x + s_lo16 * (-q); top16(x) = mont(x)
 *   - Pairs of int16_t coefficients are loaded/stored as little-endian 32-bit words
 *     with even coefficient in [15:0] and odd coefficient in [31:16].
 */

/**
 * @internal
 * @brief Cortex-M4 DSP packed forward NTT (3+3+1 merged layers + fused Barrett).
 * @param c C parameter.
 * @param zetas Zetas input.
 */
__attribute__((naked, noinline)) static void mlkem_poly_ntt_dsp_asm(
    int16_t *c __attribute__((unused)),
    const int16_t *zetas __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        /* Helper macro: double Cooley-Tukey butterfly on packed pairs (ra, rb) using
         * bottom (sel=b) or top (sel=t) halfword of rz. Clobbers r2, r3, r12.
         * rq = lr = 0xF2FFF301. */
        ".macro mlkem_ct_pair ra, rb, rz, sel\n"
        "smulb\\sel r2, \\rb, \\rz\n"
        "smult\\sel r3, \\rb, \\rz\n"
        "smulbb     r12, r2, lr\n"
        "smlabt     r2, r12, lr, r2\n"
        "smulbb     r12, r3, lr\n"
        "smlabt     r3, r12, lr, r3\n"
        "pkhtb      r2, r3, r2, asr #16\n"
        "ssub16     \\rb, \\ra, r2\n"
        "sadd16     \\ra, \\ra, r2\n"
        ".endm\n"

        /* Helper macro: packed Barrett reduction of pair ra (in-place).
         * rv = r12 = (3329 << 16) | 20159, clobbers r2, r3. */
        ".macro mlkem_barrett_pair ra\n"
        "smulbb r2, \\ra, r12\n"
        "smultb r3, \\ra, r12\n"
        "add    r2, r2, #0x02000000\n"
        "add    r3, r3, #0x02000000\n"
        "asr    r2, r2, #26\n"
        "asr    r3, r3, #26\n"
        "smulbt r2, r2, r12\n"
        "smulbt r3, r3, r12\n"
        "pkhbt  r2, r2, r3, lsl #16\n"
        "ssub16 \\ra, \\ra, r2\n"
        ".endm\n"

        "push   {r4-r11, lr}\n"
        "sub    sp, sp, #32\n"
        /* [sp, #0]  = base c pointer
         * [sp, #4]  = zetas pointer
         * [sp, #8]  = loop counter / inner counter
         * [sp, #12] = block counter
         * [sp, #16..28] = cached zeta words for current 3-layer pass */
        "str    r0, [sp, #0]\n"
        "str    r1, [sp, #4]\n"

        /* Load lr = 0xF2FFF301 ((-3329 << 16) | (-3327 & 0xFFFF)). */
        "movw   lr, #0xF301\n"
        "movt   lr, #0xF2FF\n"

        /* ---- Pass 1: Layers 1, 2, 3 (len = 128, 64, 32), 16 iterations ---- */
        "ldr    r2, [r1, #0]\n"         /* top = zetas[1] */
        "ldr    r3, [r1, #4]\n"         /* bot = zetas[2], top = zetas[3] */
        "ldr    r4, [r1, #8]\n"         /* bot = zetas[4], top = zetas[5] */
        "ldr    r5, [r1, #12]\n"        /* bot = zetas[6], top = zetas[7] */
        "str    r2, [sp, #16]\n"
        "str    r3, [sp, #20]\n"
        "str    r4, [sp, #24]\n"
        "str    r5, [sp, #28]\n"
        "movs   r2, #16\n"
        "str    r2, [sp, #8]\n"

        "1:\n"
        "ldr    r4,  [r0, #0]\n"
        "ldr    r5,  [r0, #64]\n"
        "ldr    r6,  [r0, #128]\n"
        "ldr    r7,  [r0, #192]\n"
        "ldr    r8,  [r0, #256]\n"
        "ldr    r9,  [r0, #320]\n"
        "ldr    r10, [r0, #384]\n"
        "ldr    r11, [r0, #448]\n"

        /* Layer 1 (len = 128): zetas[1] in top of [sp, #16] */
        "ldr    r1, [sp, #16]\n"
        "mlkem_ct_pair r4,  r8,  r1, t\n"
        "mlkem_ct_pair r5,  r9,  r1, t\n"
        "mlkem_ct_pair r6,  r10, r1, t\n"
        "mlkem_ct_pair r7,  r11, r1, t\n"

        /* Layer 2 (len = 64): zetas[2] (bot), zetas[3] (top) */
        "ldr    r1, [sp, #20]\n"
        "mlkem_ct_pair r4,  r6,  r1, b\n"
        "mlkem_ct_pair r5,  r7,  r1, b\n"
        "mlkem_ct_pair r8,  r10, r1, t\n"
        "mlkem_ct_pair r9,  r11, r1, t\n"

        /* Layer 3 (len = 32): zetas[4..7] */
        "ldr    r1, [sp, #24]\n"
        "mlkem_ct_pair r4,  r5,  r1, b\n"
        "mlkem_ct_pair r6,  r7,  r1, t\n"
        "ldr    r1, [sp, #28]\n"
        "mlkem_ct_pair r8,  r9,  r1, b\n"
        "mlkem_ct_pair r10, r11, r1, t\n"

        "str    r4,  [r0, #0]\n"
        "str    r5,  [r0, #64]\n"
        "str    r6,  [r0, #128]\n"
        "str    r7,  [r0, #192]\n"
        "str    r8,  [r0, #256]\n"
        "str    r9,  [r0, #320]\n"
        "str    r10, [r0, #384]\n"
        "str    r11, [r0, #448]\n"

        "add    r0, r0, #4\n"
        "ldr    r2, [sp, #8]\n"
        "subs   r2, r2, #1\n"
        "str    r2, [sp, #8]\n"
        "bne    1b\n"

        /* ---- Pass 2: Layers 4, 5, 6 (len = 16, 8, 4), 8 blocks x 2 iters ---- */
        "ldr    r0, [sp, #0]\n"
        "movs   r2, #0\n"
        "str    r2, [sp, #12]\n"        /* block index b = 0..7 */

        "2:\n"
        "ldr    r1, [sp, #4]\n"         /* zetas base */
        "ldr    r2, [sp, #12]\n"        /* b */
        "add    r3, r1, r2, lsl #1\n"
        "ldrsh  r4, [r3, #16]\n"        /* zetas[8 + b] */
        "add    r3, r1, r2, lsl #2\n"
        "ldr    r5, [r3, #32]\n"        /* zetas[16 + 2b], zetas[17 + 2b] */
        "add    r3, r1, r2, lsl #3\n"
        "ldr    r6, [r3, #64]\n"        /* zetas[32 + 4b], zetas[33 + 4b] */
        "ldr    r7, [r3, #68]\n"        /* zetas[34 + 4b], zetas[35 + 4b] */
        "str    r4, [sp, #16]\n"
        "str    r5, [sp, #20]\n"
        "str    r6, [sp, #24]\n"
        "str    r7, [sp, #28]\n"
        "movs   r2, #2\n"
        "str    r2, [sp, #8]\n"

        "3:\n"
        "ldr    r4,  [r0, #0]\n"
        "ldr    r5,  [r0, #8]\n"
        "ldr    r6,  [r0, #16]\n"
        "ldr    r7,  [r0, #24]\n"
        "ldr    r8,  [r0, #32]\n"
        "ldr    r9,  [r0, #40]\n"
        "ldr    r10, [r0, #48]\n"
        "ldr    r11, [r0, #56]\n"

        /* Layer 4 (len = 16): zetas[8 + b] in bot of [sp, #16] */
        "ldr    r1, [sp, #16]\n"
        "mlkem_ct_pair r4,  r8,  r1, b\n"
        "mlkem_ct_pair r5,  r9,  r1, b\n"
        "mlkem_ct_pair r6,  r10, r1, b\n"
        "mlkem_ct_pair r7,  r11, r1, b\n"

        /* Layer 5 (len = 8) */
        "ldr    r1, [sp, #20]\n"
        "mlkem_ct_pair r4,  r6,  r1, b\n"
        "mlkem_ct_pair r5,  r7,  r1, b\n"
        "mlkem_ct_pair r8,  r10, r1, t\n"
        "mlkem_ct_pair r9,  r11, r1, t\n"

        /* Layer 6 (len = 4) */
        "ldr    r1, [sp, #24]\n"
        "mlkem_ct_pair r4,  r5,  r1, b\n"
        "mlkem_ct_pair r6,  r7,  r1, t\n"
        "ldr    r1, [sp, #28]\n"
        "mlkem_ct_pair r8,  r9,  r1, b\n"
        "mlkem_ct_pair r10, r11, r1, t\n"

        "str    r4,  [r0, #0]\n"
        "str    r5,  [r0, #8]\n"
        "str    r6,  [r0, #16]\n"
        "str    r7,  [r0, #24]\n"
        "str    r8,  [r0, #32]\n"
        "str    r9,  [r0, #40]\n"
        "str    r10, [r0, #48]\n"
        "str    r11, [r0, #56]\n"

        "add    r0, r0, #4\n"
        "ldr    r2, [sp, #8]\n"
        "subs   r2, r2, #1\n"
        "str    r2, [sp, #8]\n"
        "bne    3b\n"

        "add    r0, r0, #56\n"          /* advance to next 32-coeff (64-byte) block */
        "ldr    r2, [sp, #12]\n"
        "add    r2, r2, #1\n"
        "str    r2, [sp, #12]\n"
        "cmp    r2, #8\n"
        "bne    2b\n"

        /* ---- Pass 3: Layer 7 (len = 2) + fused Barrett reduction, 32 x 8 coeffs ---- */
        "ldr    r0, [sp, #0]\n"
        "ldr    r8, [sp, #4]\n"
        "add    r8, r8, #128\n"         /* &zetas[64] */
        "movw   r9, #0x4EBF\n"          /* MLKEM_BARRETT_V = 20159 */
        "movt   r9, #0x0D01\n"          /* MLKEM_Q = 3329 */
        "movs   r10, #32\n"

        "4:\n"
        "ldmia  r0, {r4, r5, r6, r7}\n"
        "ldr    r1, [r8], #4\n"
        "mlkem_ct_pair r4, r5, r1, b\n"
        "mlkem_ct_pair r6, r7, r1, t\n"
        "mov    r12, r9\n"
        "mlkem_barrett_pair r4\n"
        "mlkem_barrett_pair r5\n"
        "mlkem_barrett_pair r6\n"
        "mlkem_barrett_pair r7\n"
        "stmia  r0!, {r4, r5, r6, r7}\n"
        "subs   r10, r10, #1\n"
        "bne    4b\n"

        "add    sp, sp, #32\n"
        "movs   r1, #0\n"
        "movs   r2, #0\n"
        "movs   r3, #0\n"
        "movs   r12, #0\n"
        "pop    {r4-r11, pc}\n"
        ".purgem mlkem_ct_pair\n"
        ".purgem mlkem_barrett_pair\n"
    );
}

/**
 * @internal
 * @brief Cortex-M4 DSP packed inverse NTT + montgomery scale (3+3+1 merged layers).
 * @param c C parameter.
 * @param zetas Zetas input.
 */
__attribute__((naked, noinline)) static void mlkem_poly_invntt_dsp_asm(
    int16_t *c __attribute__((unused)),
    const int16_t *zetas __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        /* Double Gentleman-Sande butterfly on packed pairs (ra, rb):
         *   ra' = ra + rb
         *   rb' = mont((rb - ra) * zeta)
         * Clobbers r2, r3, r12. lr = 0xF2FFF301. */
        ".macro mlkem_gs_pair ra, rb, rz, sel\n"
        "ssub16     r3, \\rb, \\ra\n"
        "sadd16     \\ra, \\ra, \\rb\n"
        "smulb\\sel r2, r3, \\rz\n"
        "smult\\sel r3, r3, \\rz\n"
        "smulbb     r12, r2, lr\n"
        "smlabt     r2, r12, lr, r2\n"
        "smulbb     r12, r3, lr\n"
        "smlabt     r3, r12, lr, r3\n"
        "pkhtb      \\rb, r3, r2, asr #16\n"
        ".endm\n"

        /* Double Montgomery multiply of packed pair ra by bot/top of rz. Clobbers r2, r3, r12. */
        ".macro mlkem_fq_pair ra, rz, sel\n"
        "smulb\\sel r2, \\ra, \\rz\n"
        "smult\\sel r3, \\ra, \\rz\n"
        "smulbb     r12, r2, lr\n"
        "smlabt     r2, r12, lr, r2\n"
        "smulbb     r12, r3, lr\n"
        "smlabt     r3, r12, lr, r3\n"
        "pkhtb      \\ra, r3, r2, asr #16\n"
        ".endm\n"

        /* Packed Barrett reduction of pair ra using r1 = (3329 << 16) | 20159. Clobbers r2, r3. */
        ".macro mlkem_inv_barrett ra\n"
        "smulbb r2, \\ra, r1\n"
        "smultb r3, \\ra, r1\n"
        "add    r2, r2, #0x02000000\n"
        "add    r3, r3, #0x02000000\n"
        "asr    r2, r2, #26\n"
        "asr    r3, r3, #26\n"
        "smulbt r2, r2, r1\n"
        "smulbt r3, r3, r1\n"
        "pkhbt  r2, r2, r3, lsl #16\n"
        "ssub16 \\ra, \\ra, r2\n"
        ".endm\n"

        "push   {r4-r11, lr}\n"
        "sub    sp, sp, #36\n"
        /* [sp, #0]  = base c pointer
         * [sp, #4]  = zetas pointer
         * [sp, #8]  = inner counter
         * [sp, #12] = block counter
         * [sp, #16..28] = cached zeta words
         * [sp, #32] = barrett constant (3329 << 16) | 20159 */
        "str    r0, [sp, #0]\n"
        "str    r1, [sp, #4]\n"
        "movw   r2, #0x4EBF\n"
        "movt   r2, #0x0D01\n"
        "str    r2, [sp, #32]\n"
        "movw   lr, #0xF301\n"
        "movt   lr, #0xF2FF\n"

        /* ---- Pass 1: Layers 1, 2, 3 (len = 2, 4, 8), 16 blocks of 16 coeffs ---- */
        "movs   r2, #0\n"
        "str    r2, [sp, #12]\n"

        "1:\n"
        "ldr    r1, [sp, #4]\n"
        "ldr    r2, [sp, #12]\n"        /* b = 0..15 */
        "rsb    r3, r2, #15\n"          /* 15 - b */
        "add    r4, r1, r3, lsl #3\n"
        "ldr    r5, [r4, #132]\n"       /* top = zetas[127 - 4b], bot = zetas[126 - 4b] */
        "ldr    r6, [r4, #128]\n"       /* top = zetas[125 - 4b], bot = zetas[124 - 4b] */
        "add    r4, r1, r3, lsl #2\n"
        "ldr    r7, [r4, #64]\n"        /* top = zetas[63 - 2b],  bot = zetas[62 - 2b] */
        "add    r4, r1, r3, lsl #1\n"
        "ldrsh  r8, [r4, #32]\n"        /* zetas[31 - b] */
        "str    r5, [sp, #16]\n"
        "str    r6, [sp, #20]\n"
        "str    r7, [sp, #24]\n"
        "str    r8, [sp, #28]\n"

        "ldmia  r0, {r4-r11}\n"

        /* Layer 1 (len = 2) */
        "ldr    r1, [sp, #16]\n"
        "mlkem_gs_pair r4,  r5,  r1, t\n"
        "mlkem_gs_pair r6,  r7,  r1, b\n"
        "ldr    r1, [sp, #20]\n"
        "mlkem_gs_pair r8,  r9,  r1, t\n"
        "mlkem_gs_pair r10, r11, r1, b\n"

        /* Layer 2 (len = 4) */
        "ldr    r1, [sp, #24]\n"
        "mlkem_gs_pair r4,  r6,  r1, t\n"
        "mlkem_gs_pair r5,  r7,  r1, t\n"
        "mlkem_gs_pair r8,  r10, r1, b\n"
        "mlkem_gs_pair r9,  r11, r1, b\n"

        /* Layer 3 (len = 8) */
        "ldr    r1, [sp, #28]\n"
        "mlkem_gs_pair r4,  r8,  r1, b\n"
        "mlkem_gs_pair r5,  r9,  r1, b\n"
        "mlkem_gs_pair r6,  r10, r1, b\n"
        "mlkem_gs_pair r7,  r11, r1, b\n"

        /* Keep |coeff| < q before Pass 2 (r8..r11 already < q from Montgomery mul). */
        "ldr    r1, [sp, #32]\n"
        "mlkem_inv_barrett r4\n"
        "mlkem_inv_barrett r5\n"
        "mlkem_inv_barrett r6\n"
        "mlkem_inv_barrett r7\n"

        "stmia  r0!, {r4-r11}\n"

        "ldr    r2, [sp, #12]\n"
        "add    r2, r2, #1\n"
        "str    r2, [sp, #12]\n"
        "cmp    r2, #16\n"
        "bne    1b\n"

        /* ---- Pass 2: Layers 4, 5, 6 (len = 16, 32, 64), 2 blocks x 8 iters ---- */
        "ldr    r0, [sp, #0]\n"
        "movs   r2, #0\n"
        "str    r2, [sp, #12]\n"

        "2:\n"
        "ldr    r1, [sp, #4]\n"
        "ldr    r2, [sp, #12]\n"        /* b = 0, 1 */
        "rsb    r3, r2, #1\n"           /* 1 - b */
        "add    r4, r1, r3, lsl #3\n"
        "ldr    r5, [r4, #20]\n"        /* top = zetas[15 - 4b], bot = zetas[14 - 4b] */
        "ldr    r6, [r4, #16]\n"        /* top = zetas[13 - 4b], bot = zetas[12 - 4b] */
        "add    r4, r1, r3, lsl #2\n"
        "ldr    r7, [r4, #8]\n"         /* top = zetas[7 - 2b],  bot = zetas[6 - 2b] */
        "add    r4, r1, r3, lsl #1\n"
        "ldrsh  r8, [r4, #4]\n"         /* zetas[3 - b] */
        "str    r5, [sp, #16]\n"
        "str    r6, [sp, #20]\n"
        "str    r7, [sp, #24]\n"
        "str    r8, [sp, #28]\n"
        "movs   r2, #8\n"
        "str    r2, [sp, #8]\n"

        "3:\n"
        "ldr    r4,  [r0, #0]\n"
        "ldr    r5,  [r0, #32]\n"
        "ldr    r6,  [r0, #64]\n"
        "ldr    r7,  [r0, #96]\n"
        "ldr    r8,  [r0, #128]\n"
        "ldr    r9,  [r0, #160]\n"
        "ldr    r10, [r0, #192]\n"
        "ldr    r11, [r0, #224]\n"

        /* Layer 4 (len = 16) */
        "ldr    r1, [sp, #16]\n"
        "mlkem_gs_pair r4,  r5,  r1, t\n"
        "mlkem_gs_pair r6,  r7,  r1, b\n"
        "ldr    r1, [sp, #20]\n"
        "mlkem_gs_pair r8,  r9,  r1, t\n"
        "mlkem_gs_pair r10, r11, r1, b\n"

        /* Layer 5 (len = 32) */
        "ldr    r1, [sp, #24]\n"
        "mlkem_gs_pair r4,  r6,  r1, t\n"
        "mlkem_gs_pair r5,  r7,  r1, t\n"
        "mlkem_gs_pair r8,  r10, r1, b\n"
        "mlkem_gs_pair r9,  r11, r1, b\n"

        /* Layer 6 (len = 64) */
        "ldr    r1, [sp, #28]\n"
        "mlkem_gs_pair r4,  r8,  r1, b\n"
        "mlkem_gs_pair r5,  r9,  r1, b\n"
        "mlkem_gs_pair r6,  r10, r1, b\n"
        "mlkem_gs_pair r7,  r11, r1, b\n"

        /* Keep |coeff| < q before Pass 3. */
        "ldr    r1, [sp, #32]\n"
        "mlkem_inv_barrett r4\n"
        "mlkem_inv_barrett r5\n"
        "mlkem_inv_barrett r6\n"
        "mlkem_inv_barrett r7\n"

        "str    r4,  [r0, #0]\n"
        "str    r5,  [r0, #32]\n"
        "str    r6,  [r0, #64]\n"
        "str    r7,  [r0, #96]\n"
        "str    r8,  [r0, #128]\n"
        "str    r9,  [r0, #160]\n"
        "str    r10, [r0, #192]\n"
        "str    r11, [r0, #224]\n"

        "add    r0, r0, #4\n"
        "ldr    r2, [sp, #8]\n"
        "subs   r2, r2, #1\n"
        "str    r2, [sp, #8]\n"
        "bne    3b\n"

        "add    r0, r0, #224\n"         /* advance to second 128-coeff (256-byte) half */
        "ldr    r2, [sp, #12]\n"
        "add    r2, r2, #1\n"
        "str    r2, [sp, #12]\n"
        "cmp    r2, #2\n"
        "bne    2b\n"

        /* ---- Pass 3: Layer 7 (len = 128) + fused final *1441 scale ---- */
        "ldr    r0, [sp, #0]\n"
        "add    r8, r0, #256\n"         /* &c[128] */
        "movw   r1, #1441\n"            /* bot = MLKEM_INV_N_MONT (1441) */
        "movt   r1, #1397\n"            /* top = mont(zetas[1], 1441) = 1397 */
        "movs   r9, #32\n"

        "4:\n"
        "ldmia  r0, {r4, r5}\n"
        "ldmia  r8, {r6, r7}\n"
        "ssub16 r10, r6, r4\n"
        "sadd16 r4,  r4, r6\n"
        "ssub16 r11, r7, r5\n"
        "sadd16 r5,  r5, r7\n"
        "mlkem_fq_pair r4,  r1, b\n"
        "mlkem_fq_pair r5,  r1, b\n"
        "mlkem_fq_pair r10, r1, t\n"
        "mlkem_fq_pair r11, r1, t\n"
        "stmia  r0!, {r4, r5}\n"
        "stmia  r8!, {r10, r11}\n"
        "subs   r9, r9, #1\n"
        "bne    4b\n"

        "add    sp, sp, #36\n"
        "movs   r1, #0\n"
        "movs   r2, #0\n"
        "movs   r3, #0\n"
        "movs   r12, #0\n"
        "pop    {r4-r11, pc}\n"
        ".purgem mlkem_gs_pair\n"
        ".purgem mlkem_fq_pair\n"
        ".purgem mlkem_inv_barrett\n"
    );
}

/**
 * @internal
 * @brief Cortex-M4 DSP packed basemul-accumulate: r += a o b (unpacked int16_t b).
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @param zetas64 Zetas64 input.
 */
__attribute__((naked, noinline)) static void mlkem_poly_basemul_acc_dsp_asm(
    int16_t *r __attribute__((unused)),
    const int16_t *a __attribute__((unused)),
    const int16_t *b __attribute__((unused)),
    const int16_t *zetas64 __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push   {r4-r9, r11, lr}\n"
        "movw   lr, #0xF301\n"
        "movt   lr, #0xF2FF\n"          /* (-3329 << 16) | (-3327 & 0xFFFF) */
        "movs   r11, #64\n"

        "1:\n"
        "ldrsh  r4, [r3], #2\n"         /* zeta = zetas[64 + k] */

        /* Even pair (+zeta): */
        "ldr    r5, [r1], #4\n"         /* a01 */
        "ldr    r6, [r2], #4\n"         /* b01 */
        "ldr    r9, [r0]\n"             /* acc01 */
        "smuadx r7, r5, r6\n"           /* a0*b1 + a1*b0 */
        "smulbb r12, r7, lr\n"
        "smlabt r7, r12, lr, r7\n"      /* top16(r7) = r1 */
        "smultt r8, r5, r6\n"           /* a1*b1 */
        "smulbb r12, r8, lr\n"
        "smlabt r8, r12, lr, r8\n"      /* top16(r8) = mont(a1*b1) */
        "smultb r8, r8, r4\n"           /* mont(a1*b1) * zeta */
        "smlabb r8, r5, r6, r8\n"       /* a0*b0 + mont(a1*b1) * zeta */
        "smulbb r12, r8, lr\n"
        "smlabt r8, r12, lr, r8\n"      /* top16(r8) = r0 */
        "pkhtb  r8, r7, r8, asr #16\n"
        "sadd16 r9, r9, r8\n"
        "str    r9, [r0], #4\n"

        /* Odd pair (-zeta): */
        "ldr    r5, [r1], #4\n"         /* a23 */
        "ldr    r6, [r2], #4\n"         /* b23 */
        "ldr    r9, [r0]\n"             /* acc23 */
        "smuadx r7, r5, r6\n"
        "smulbb r12, r7, lr\n"
        "smlabt r7, r12, lr, r7\n"
        "smultt r8, r5, r6\n"
        "smulbb r12, r8, lr\n"
        "smlabt r8, r12, lr, r8\n"
        "smultb r8, r8, r4\n"
        "rsb    r8, r8, #0\n"           /* -mont(a3*b3) * zeta */
        "smlabb r8, r5, r6, r8\n"
        "smulbb r12, r8, lr\n"
        "smlabt r8, r12, lr, r8\n"
        "pkhtb  r8, r7, r8, asr #16\n"
        "sadd16 r9, r9, r8\n"
        "str    r9, [r0], #4\n"

        "subs   r11, r11, #1\n"
        "bne    1b\n"

        "movs   r12, #0\n"
        "pop    {r4-r9, r11, pc}\n"
    );
}

/**
 * @internal
 * @brief Cortex-M4 DSP packed basemul-accumulate: r += a o unpack12(b_packed).
 * @param r R parameter.
 * @param a A input.
 * @param b_packed B packed input.
 * @param zetas64 Zetas64 input.
 */
__attribute__((naked, noinline)) static void mlkem_poly_basemul_acc_packed_dsp_asm(
    int16_t *r __attribute__((unused)),
    const int16_t *a __attribute__((unused)),
    const uint8_t *b_packed __attribute__((unused)),
    const int16_t *zetas64 __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push   {r4-r11, lr}\n"
        "movw   lr, #0xF301\n"
        "movt   lr, #0xF2FF\n"          /* (-3329 << 16) | (-3327 & 0xFFFF) */
        "movs   r11, #64\n"

        "1:\n"
        "ldrsh  r4, [r3], #2\n"         /* zeta = zetas[64 + k] */

        /* Even pair (+zeta): unpack 3 bytes -> r6 = (b1 << 16) | b0 */
        "ldrb   r6,  [r2], #1\n"
        "ldrb   r10, [r2], #1\n"
        "ldrb   r12, [r2], #1\n"
        "bfi    r6,  r10, #8, #4\n"
        "lsr    r10, r10, #4\n"
        "orr    r10, r10, r12, lsl #4\n"
        "pkhbt  r6,  r6, r10, lsl #16\n"

        "ldr    r5, [r1], #4\n"         /* a01 */
        "ldr    r9, [r0]\n"             /* acc01 */
        "smuadx r7, r5, r6\n"
        "smulbb r12, r7, lr\n"
        "smlabt r7, r12, lr, r7\n"
        "smultt r8, r5, r6\n"
        "smulbb r12, r8, lr\n"
        "smlabt r8, r12, lr, r8\n"
        "smultb r8, r8, r4\n"
        "smlabb r8, r5, r6, r8\n"
        "smulbb r12, r8, lr\n"
        "smlabt r8, r12, lr, r8\n"
        "pkhtb  r8, r7, r8, asr #16\n"
        "sadd16 r9, r9, r8\n"
        "str    r9, [r0], #4\n"

        /* Odd pair (-zeta): unpack 3 bytes -> r6 = (b3 << 16) | b2 */
        "ldrb   r6,  [r2], #1\n"
        "ldrb   r10, [r2], #1\n"
        "ldrb   r12, [r2], #1\n"
        "bfi    r6,  r10, #8, #4\n"
        "lsr    r10, r10, #4\n"
        "orr    r10, r10, r12, lsl #4\n"
        "pkhbt  r6,  r6, r10, lsl #16\n"

        "ldr    r5, [r1], #4\n"         /* a23 */
        "ldr    r9, [r0]\n"             /* acc23 */
        "smuadx r7, r5, r6\n"
        "smulbb r12, r7, lr\n"
        "smlabt r7, r12, lr, r7\n"
        "smultt r8, r5, r6\n"
        "smulbb r12, r8, lr\n"
        "smlabt r8, r12, lr, r8\n"
        "smultb r8, r8, r4\n"
        "rsb    r8, r8, #0\n"
        "smlabb r8, r5, r6, r8\n"
        "smulbb r12, r8, lr\n"
        "smlabt r8, r12, lr, r8\n"
        "pkhtb  r8, r7, r8, asr #16\n"
        "sadd16 r9, r9, r8\n"
        "str    r9, [r0], #4\n"

        "subs   r11, r11, #1\n"
        "bne    1b\n"

        "movs   r12, #0\n"
        "pop    {r4-r11, pc}\n"
    );
}

/**
 * @internal
 * @brief Cortex-M4 DSP packed Barrett reduction of all 256 coefficients.
 * @param c C parameter.
 */
__attribute__((naked, noinline)) static void mlkem_poly_reduce_dsp_asm(
    int16_t *c __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push   {r4-r5, lr}\n"
        "movw   r12, #0x4EBF\n"         /* MLKEM_BARRETT_V = 20159 */
        "movt   r12, #0x0D01\n"         /* MLKEM_Q = 3329 */
        "movs   r1, #64\n"
        "1:\n"
        "ldmia  r0, {r4, r5}\n"
        "smulbb r2, r4, r12\n"
        "smultb r3, r4, r12\n"
        "add    r2, r2, #0x02000000\n"
        "add    r3, r3, #0x02000000\n"
        "asr    r2, r2, #26\n"
        "asr    r3, r3, #26\n"
        "smulbt r2, r2, r12\n"
        "smulbt r3, r3, r12\n"
        "pkhbt  r2, r2, r3, lsl #16\n"
        "ssub16 r4, r4, r2\n"
        "smulbb r2, r5, r12\n"
        "smultb r3, r5, r12\n"
        "add    r2, r2, #0x02000000\n"
        "add    r3, r3, #0x02000000\n"
        "asr    r2, r2, #26\n"
        "asr    r3, r3, #26\n"
        "smulbt r2, r2, r12\n"
        "smulbt r3, r3, r12\n"
        "pkhbt  r2, r2, r3, lsl #16\n"
        "ssub16 r5, r5, r2\n"
        "stmia  r0!, {r4, r5}\n"
        "subs   r1, r1, #1\n"
        "bne    1b\n"
        "pop    {r4-r5, pc}\n"
    );
}

/**
 * @internal
 * @brief Cortex-M4 DSP packed tomont (multiply every coefficient by 2^16 mod q).
 * @param c C parameter.
 */
__attribute__((naked, noinline)) static void mlkem_poly_tomont_dsp_asm(
    int16_t *c __attribute__((unused)))
{
    __asm__ volatile(
        ".syntax unified\n"
        "push   {r4-r6, lr}\n"
        "movw   lr, #0xF301\n"
        "movt   lr, #0xF2FF\n"          /* (-3329 << 16) | (-3327 & 0xFFFF) */
        "movw   r6, #1353\n"            /* MLKEM_MONT_R2 */
        "movs   r1, #64\n"
        "1:\n"
        "ldmia  r0, {r4, r5}\n"
        "smulbb r2, r4, r6\n"
        "smultb r3, r4, r6\n"
        "smulbb r12, r2, lr\n"
        "smlabt r2, r12, lr, r2\n"
        "smulbb r12, r3, lr\n"
        "smlabt r3, r12, lr, r3\n"
        "pkhtb  r4, r3, r2, asr #16\n"
        "smulbb r2, r5, r6\n"
        "smultb r3, r5, r6\n"
        "smulbb r12, r2, lr\n"
        "smlabt r2, r12, lr, r2\n"
        "smulbb r12, r3, lr\n"
        "smlabt r3, r12, lr, r3\n"
        "pkhtb  r5, r3, r2, asr #16\n"
        "stmia  r0!, {r4, r5}\n"
        "subs   r1, r1, #1\n"
        "bne    1b\n"
        "pop    {r4-r6, pc}\n"
    );
}

#endif /* NOXTLS_MLKEM_ARM_DSP_ASM */

/**
 * @internal
 * @brief Barrett-reduce every coefficient.
 * @param[in,out] r Polynomial.
 */
static void mlkem_poly_reduce(mlkem_poly_t *r)
{
#if NOXTLS_MLKEM_ARM_DSP_ASM
    mlkem_poly_reduce_dsp_asm(r->c);
#else
    const int32_t q = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_Q);
    const int32_t v = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_BARRETT_V);
    uint32_t i = 0U;
    for(i = 0U; i < (uint32_t)MLKEM_N; i += 1U) {
        r->c[i] = mlkem_barrett_reduce_q(r->c[i], q, v);
    }
#endif
}

/**
 * @internal
 * @brief Forward NTT (FIPS 203 Alg. 9), output Barrett-reduced, normal order.
 * @param[in,out] r Polynomial.
 */
static void mlkem_poly_ntt(mlkem_poly_t *r)
{
#if NOXTLS_MLKEM_ARM_DSP_ASM
    mlkem_poly_ntt_dsp_asm(r->c, mlkem_zetas);
#else
    const int32_t q = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_Q);
    const uint32_t qinv = mlkem_opaque_u32((uint32_t)(int32_t)MLKEM_QINV);
    uint32_t k = 1U;
    uint32_t len = 0U;
    uint32_t start = 0U;
    uint32_t j = 0U;

    for(len = 128U; len >= 2U; len >>= 1U) {
        for(start = 0U; start < (uint32_t)MLKEM_N; start = j + len) {
            int16_t zeta = mlkem_zetas[k];
            k += 1U;
            for(j = start; j < (start + len); j += 1U) {
                int16_t t = mlkem_fqmul_q(zeta, r->c[j + len], q, qinv);
                r->c[j + len] = (int16_t)((int32_t)r->c[j] - (int32_t)t);
                r->c[j] = (int16_t)((int32_t)r->c[j] + (int32_t)t);
            }
        }
    }
    mlkem_poly_reduce(r);
#endif
}

/**
 * @internal
 * @brief Inverse NTT (FIPS 203 Alg. 10) with multiplication by the Montgomery factor.
 * @param[in,out] r Polynomial.
 */
static void mlkem_poly_invntt_tomont(mlkem_poly_t *r)
{
#if NOXTLS_MLKEM_ARM_DSP_ASM
    mlkem_poly_invntt_dsp_asm(r->c, mlkem_zetas);
#else
    const int32_t q = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_Q);
    const uint32_t qinv = mlkem_opaque_u32((uint32_t)(int32_t)MLKEM_QINV);
    const int32_t v = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_BARRETT_V);
    uint32_t k = 127U;
    uint32_t len = 0U;
    uint32_t start = 0U;
    uint32_t j = 0U;

    for(len = 2U; len <= 128U; len <<= 1U) {
        for(start = 0U; start < (uint32_t)MLKEM_N; start = j + len) {
            int16_t zeta = mlkem_zetas[k];
            k -= 1U;
            for(j = start; j < (start + len); j += 1U) {
                int16_t t = r->c[j];
                r->c[j] = mlkem_barrett_reduce_q((int16_t)((int32_t)t + (int32_t)r->c[j + len]), q, v);
                r->c[j + len] = (int16_t)((int32_t)r->c[j + len] - (int32_t)t);
                r->c[j + len] = mlkem_fqmul_q(zeta, r->c[j + len], q, qinv);
            }
        }
    }
    for(j = 0U; j < (uint32_t)MLKEM_N; j += 1U) {
        r->c[j] = mlkem_fqmul_q(r->c[j], (int16_t)MLKEM_INV_N_MONT, q, qinv);
    }
#endif
}

/**
 * @internal
 * @brief Multiply by the Montgomery factor 2^16 mod q.
 * @param[in,out] r Polynomial.
 */
static void mlkem_poly_tomont(mlkem_poly_t *r)
{
#if NOXTLS_MLKEM_ARM_DSP_ASM
    mlkem_poly_tomont_dsp_asm(r->c);
#else
    const int32_t q = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_Q);
    const uint32_t qinv = mlkem_opaque_u32((uint32_t)(int32_t)MLKEM_QINV);
    uint32_t i = 0U;
    for(i = 0U; i < (uint32_t)MLKEM_N; i += 1U) {
        r->c[i] = mlkem_fqmul_q(r->c[i], (int16_t)MLKEM_MONT_R2, q, qinv);
    }
#endif
}

/**
 * @internal
 * @brief r += a (no reduction; callers keep |coefficients| bounded).
 * @param[in,out] r Accumulator.
 * @param[in] a Addend.
 */
static void mlkem_poly_add(mlkem_poly_t *r, const mlkem_poly_t *a)
{
    uint32_t i = 0U;
    for(i = 0U; i < (uint32_t)MLKEM_N; i += 4U) {
        r->c[i]      = (int16_t)((int32_t)r->c[i]      + (int32_t)a->c[i]);
        r->c[i + 1U] = (int16_t)((int32_t)r->c[i + 1U] + (int32_t)a->c[i + 1U]);
        r->c[i + 2U] = (int16_t)((int32_t)r->c[i + 2U] + (int32_t)a->c[i + 2U]);
        r->c[i + 3U] = (int16_t)((int32_t)r->c[i + 3U] + (int32_t)a->c[i + 3U]);
    }
}

/**
 * @internal
 * @brief r = a - r (no reduction).
 * @param[in,out] r Subtrahend on input, difference on output.
 * @param[in] a Minuend.
 */
static void mlkem_poly_rsub(mlkem_poly_t *r, const mlkem_poly_t *a)
{
    uint32_t i = 0U;
    for(i = 0U; i < (uint32_t)MLKEM_N; i += 4U) {
        r->c[i]      = (int16_t)((int32_t)a->c[i]      - (int32_t)r->c[i]);
        r->c[i + 1U] = (int16_t)((int32_t)a->c[i + 1U] - (int32_t)r->c[i + 1U]);
        r->c[i + 2U] = (int16_t)((int32_t)a->c[i + 2U] - (int32_t)r->c[i + 2U]);
        r->c[i + 3U] = (int16_t)((int32_t)a->c[i + 3U] - (int32_t)r->c[i + 3U]);
    }
}

#if !NOXTLS_MLKEM_ARM_DSP_ASM
/**
 * @internal
 * @brief Decode coefficients 2i and 2i+1 from a 12-bit packed polynomial.
 * @param[in] in Packed polynomial (384 bytes).
 * @param[in] i Pair index (0..127).
 * @param[out] c Two decoded coefficients (12-bit values, not reduced).
 */
static void mlkem_unpack12_pair(const uint8_t *in, uint32_t i, int16_t c[2])
{
    uint32_t b0 = (uint32_t)in[3U * i];
    uint32_t b1 = (uint32_t)in[(3U * i) + 1U];
    uint32_t b2 = (uint32_t)in[(3U * i) + 2U];
    uint32_t v0 = b0 | ((b1 & 0x0FU) << 8U);
    uint32_t v1 = (b1 >> 4U) | (b2 << 4U);
    c[0] = (int16_t)v0;
    c[1] = (int16_t)v1;
}
#endif

/**
 * @internal
 * @brief Accumulate the NTT-domain product r += a o b (unpacked b).
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static void mlkem_poly_basemul_acc(mlkem_poly_t *r, const mlkem_poly_t *a, const mlkem_poly_t *b)
{
#if NOXTLS_MLKEM_ARM_DSP_ASM
    mlkem_poly_basemul_acc_dsp_asm(r->c, a->c, b->c, &mlkem_zetas[64]);
#else
    const int32_t q = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_Q);
    const uint32_t qinv = mlkem_opaque_u32((uint32_t)(int32_t)MLKEM_QINV);
    uint32_t i = 0U;

    for(i = 0U; i < ((uint32_t)MLKEM_N / 2U); i += 1U) {
        int16_t zeta = mlkem_zetas[64U + (i >> 1U)];
        const int16_t *ap = &a->c[2U * i];
        const int16_t *bp = &b->c[2U * i];
        int32_t p0 = 0;
        int32_t p1 = 0;

        if((i & 1U) != 0U) {
            zeta = (int16_t)(-zeta);
        }
        p0 = ((int32_t)ap[0] * (int32_t)bp[0]) +
             ((int32_t)mlkem_fqmul_q(ap[1], bp[1], q, qinv) * (int32_t)zeta);
        p1 = ((int32_t)ap[0] * (int32_t)bp[1]) + ((int32_t)ap[1] * (int32_t)bp[0]);
        r->c[2U * i] = (int16_t)((int32_t)r->c[2U * i] + (int32_t)mlkem_montgomery_reduce_q(p0, q, qinv));
        r->c[(2U * i) + 1U] = (int16_t)((int32_t)r->c[(2U * i) + 1U] + (int32_t)mlkem_montgomery_reduce_q(p1, q, qinv));
    }
#endif
}

/**
 * @internal
 * @brief Accumulate the NTT-domain product r += a o b, with b given 12-bit packed.
 *
 * Products carry the Montgomery factor 2^-16 like the reference
 * basemul_montgomery; the accumulated value stays below k*q in magnitude.
 *
 * @param[in,out] r Accumulator.
 * @param[in] a NTT-domain polynomial (|coefficients| < q).
 * @param[in] b_packed NTT-domain polynomial, ByteEncode12 form.
 */
static void mlkem_poly_basemul_acc_packed(mlkem_poly_t *r, const mlkem_poly_t *a, const uint8_t *b_packed)
{
#if NOXTLS_MLKEM_ARM_DSP_ASM
    mlkem_poly_basemul_acc_packed_dsp_asm(r->c, a->c, b_packed, &mlkem_zetas[64]);
#else
    const int32_t q = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_Q);
    const uint32_t qinv = mlkem_opaque_u32((uint32_t)(int32_t)MLKEM_QINV);
    int16_t b[2] = { 0, 0 };
    uint32_t i = 0U;

    for(i = 0U; i < ((uint32_t)MLKEM_N / 2U); i += 1U) {
        int16_t zeta = mlkem_zetas[64U + (i >> 1U)];
        const int16_t *ap = &a->c[2U * i];
        int32_t p0 = 0;
        int32_t p1 = 0;

        if((i & 1U) != 0U) {
            zeta = (int16_t)(-zeta);
        }
        mlkem_unpack12_pair(b_packed, i, b);
        p0 = ((int32_t)ap[0] * (int32_t)b[0]) +
             ((int32_t)mlkem_fqmul_q(ap[1], b[1], q, qinv) * (int32_t)zeta);
        p1 = ((int32_t)ap[0] * (int32_t)b[1]) + ((int32_t)ap[1] * (int32_t)b[0]);
        r->c[2U * i] = (int16_t)((int32_t)r->c[2U * i] + (int32_t)mlkem_montgomery_reduce_q(p0, q, qinv));
        r->c[(2U * i) + 1U] = (int16_t)((int32_t)r->c[(2U * i) + 1U] + (int32_t)mlkem_montgomery_reduce_q(p1, q, qinv));
    }
    noxtls_secure_zero(b, sizeof(b));
#endif
}

/**
 * @internal
 * @brief ByteEncode12 of the canonical representatives.
 * @param[out] out 384-byte output.
 * @param[in] p Polynomial.
 */
static void mlkem_poly_tobytes(uint8_t *out, const mlkem_poly_t *p)
{
    const int32_t q = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_Q);
    const int32_t v = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_BARRETT_V);
    uint32_t i = 0U;
    for(i = 0U; i < ((uint32_t)MLKEM_N / 2U); i += 1U) {
        uint32_t t0 = (uint32_t)mlkem_freeze_q(p->c[2U * i], q, v);
        uint32_t t1 = (uint32_t)mlkem_freeze_q(p->c[(2U * i) + 1U], q, v);
        out[3U * i] = (uint8_t)(t0 & 0xFFU);
        out[(3U * i) + 1U] = (uint8_t)((t0 >> 8U) | ((t1 & 0x0FU) << 4U));
        out[(3U * i) + 2U] = (uint8_t)(t1 >> 4U);
    }
}

/**
 * @brief Streaming byte packer used for compressed output and on-the-fly comparison.
 */
typedef struct
{
    uint8_t *out;        /**< Output bytes, or NULL. */
    const uint8_t *cmp;  /**< Expected bytes to compare against, or NULL. */
    uint32_t pos;        /**< Bytes emitted so far. */
    uint8_t diff;        /**< OR of all byte differences against cmp. */
} mlkem_packer_t;

/**
 * @internal
 * @brief Compress one coefficient to @p d bits using 32x32->64 multiply-shift (constant time).
 * @param c C parameter.
 * @param d D parameter.
 * @param mask Mask parameter.
 * @param q Q parameter.
 * @param v V parameter.
 * @param div_mul Div mul parameter.
 * @return Computed result or status value.
 */
static inline uint32_t mlkem_compress_coeff(int16_t c, uint32_t d, uint32_t mask,
                                            int32_t q, int32_t v, uint32_t div_mul)
{
    uint32_t u = (uint32_t)mlkem_freeze_q(c, q, v);
    uint32_t n = (u << d) + MLKEM_HALF_Q_FLOOR;
    return (uint32_t)(((uint64_t)n * (uint64_t)div_mul) >> 35U) & mask;
}

/**
 * @internal
 * @brief Compress_d each coefficient and stream it into the packer (constant time).
 * @param out Output buffer or value.
 * @param cmp Cmp input.
 * @param pos Pos parameter.
 * @param diff Diff parameter.
 * @param bval Bval parameter.
 */
static inline void mlkem_emit_byte(uint8_t *out, const uint8_t *cmp, uint32_t *pos, uint32_t *diff, uint32_t bval)
{
    uint32_t idx = *pos;
    uint8_t eb = (uint8_t)bval;
    if(out != NULL) {
        out[idx] = eb;
    }
    if(cmp != NULL) {
        *diff |= ((uint32_t)eb ^ (uint32_t)cmp[idx]);
    }
    *pos = idx + 1U;
}

/**
 * @internal
 * @brief ML-KEM poly compress.
 * @param pk Pk parameter.
 * @param p P input.
 * @param d D parameter.
 */
static void mlkem_poly_compress(mlkem_packer_t *pk, const mlkem_poly_t *p, uint32_t d)
{
    const int32_t q = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_Q);
    const int32_t v = (int32_t)mlkem_opaque_u32((uint32_t)MLKEM_BARRETT_V);
    const uint32_t div_mul = mlkem_opaque_u32((uint32_t)MLKEM_DIV_Q_MUL);
    uint8_t *out = (pk->out != NULL) ? &pk->out[pk->pos] : NULL;
    const uint8_t *cmp = (pk->cmp != NULL) ? &pk->cmp[pk->pos] : NULL;
    uint32_t diff = (uint32_t)pk->diff;
    uint32_t nbytes = 32U * d;
    uint32_t i = 0U;
    uint32_t o = 0U;

    if(d == 10U) {
        if((out != NULL) && (cmp == NULL)) {
            for(i = 0U; i < (uint32_t)MLKEM_N; i += 4U) {
                uint32_t t0 = mlkem_compress_coeff(p->c[i], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t1 = mlkem_compress_coeff(p->c[i + 1U], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t2 = mlkem_compress_coeff(p->c[i + 2U], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t3 = mlkem_compress_coeff(p->c[i + 3U], 10U, 0x3FFU, q, v, div_mul);
                out[o]      = (uint8_t)(t0 & 0xFFU);
                out[o + 1U] = (uint8_t)((t0 >> 8U) | ((t1 & 0x3FU) << 2U));
                out[o + 2U] = (uint8_t)((t1 >> 6U) | ((t2 & 0x0FU) << 4U));
                out[o + 3U] = (uint8_t)((t2 >> 4U) | ((t3 & 0x03U) << 6U));
                out[o + 4U] = (uint8_t)(t3 >> 2U);
                o += 5U;
            }
        } else if((out == NULL) && (cmp != NULL)) {
            for(i = 0U; i < (uint32_t)MLKEM_N; i += 4U) {
                uint32_t t0 = mlkem_compress_coeff(p->c[i], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t1 = mlkem_compress_coeff(p->c[i + 1U], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t2 = mlkem_compress_coeff(p->c[i + 2U], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t3 = mlkem_compress_coeff(p->c[i + 3U], 10U, 0x3FFU, q, v, div_mul);
                uint32_t b0 = (t0 & 0xFFU);
                uint32_t b1 = ((t0 >> 8U) | ((t1 & 0x3FU) << 2U)) & 0xFFU;
                uint32_t b2 = ((t1 >> 6U) | ((t2 & 0x0FU) << 4U)) & 0xFFU;
                uint32_t b3 = ((t2 >> 4U) | ((t3 & 0x03U) << 6U)) & 0xFFU;
                uint32_t b4 = (t3 >> 2U) & 0xFFU;
                diff |= b0 ^ (uint32_t)cmp[o];
                diff |= b1 ^ (uint32_t)cmp[o + 1U];
                diff |= b2 ^ (uint32_t)cmp[o + 2U];
                diff |= b3 ^ (uint32_t)cmp[o + 3U];
                diff |= b4 ^ (uint32_t)cmp[o + 4U];
                o += 5U;
            }
        } else {
            for(i = 0U; i < (uint32_t)MLKEM_N; i += 4U) {
                uint32_t t0 = mlkem_compress_coeff(p->c[i], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t1 = mlkem_compress_coeff(p->c[i + 1U], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t2 = mlkem_compress_coeff(p->c[i + 2U], 10U, 0x3FFU, q, v, div_mul);
                uint32_t t3 = mlkem_compress_coeff(p->c[i + 3U], 10U, 0x3FFU, q, v, div_mul);
                mlkem_emit_byte(out, cmp, &o, &diff, t0 & 0xFFU);
                mlkem_emit_byte(out, cmp, &o, &diff, (t0 >> 8U) | ((t1 & 0x3FU) << 2U));
                mlkem_emit_byte(out, cmp, &o, &diff, (t1 >> 6U) | ((t2 & 0x0FU) << 4U));
                mlkem_emit_byte(out, cmp, &o, &diff, (t2 >> 4U) | ((t3 & 0x03U) << 6U));
                mlkem_emit_byte(out, cmp, &o, &diff, t3 >> 2U);
            }
        }
    } else if(d == 4U) {
        if((out != NULL) && (cmp == NULL)) {
            for(i = 0U; i < (uint32_t)MLKEM_N; i += 2U) {
                uint32_t t0 = mlkem_compress_coeff(p->c[i], 4U, 0x0FU, q, v, div_mul);
                uint32_t t1 = mlkem_compress_coeff(p->c[i + 1U], 4U, 0x0FU, q, v, div_mul);
                out[o] = (uint8_t)(t0 | (t1 << 4U));
                o += 1U;
            }
        } else if((out == NULL) && (cmp != NULL)) {
            for(i = 0U; i < (uint32_t)MLKEM_N; i += 2U) {
                uint32_t t0 = mlkem_compress_coeff(p->c[i], 4U, 0x0FU, q, v, div_mul);
                uint32_t t1 = mlkem_compress_coeff(p->c[i + 1U], 4U, 0x0FU, q, v, div_mul);
                uint32_t b0 = (t0 | (t1 << 4U)) & 0xFFU;
                diff |= b0 ^ (uint32_t)cmp[o];
                o += 1U;
            }
        } else {
            for(i = 0U; i < (uint32_t)MLKEM_N; i += 2U) {
                uint32_t t0 = mlkem_compress_coeff(p->c[i], 4U, 0x0FU, q, v, div_mul);
                uint32_t t1 = mlkem_compress_coeff(p->c[i + 1U], 4U, 0x0FU, q, v, div_mul);
                mlkem_emit_byte(out, cmp, &o, &diff, t0 | (t1 << 4U));
            }
        }
    } else if(d == 1U) {
        for(i = 0U; i < (uint32_t)MLKEM_N; i += 8U) {
            uint32_t byte = 0U;
            uint32_t b = 0U;
            for(b = 0U; b < 8U; b += 1U) {
                byte |= mlkem_compress_coeff(p->c[i + b], 1U, 1U, q, v, div_mul) << b;
            }
            mlkem_emit_byte(out, cmp, &o, &diff, byte);
        }
    } else if(d == 11U) {
        for(i = 0U; i < (uint32_t)MLKEM_N; i += 8U) {
            uint32_t t[8];
            uint32_t b = 0U;
            for(b = 0U; b < 8U; b += 1U) {
                t[b] = mlkem_compress_coeff(p->c[i + b], 11U, 0x7FFU, q, v, div_mul);
            }
            mlkem_emit_byte(out, cmp, &o, &diff, t[0] & 0xFFU);
            mlkem_emit_byte(out, cmp, &o, &diff, (t[0] >> 8U) | ((t[1] & 0x1FU) << 3U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[1] >> 5U) | ((t[2] & 0x03U) << 6U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[2] >> 2U) & 0xFFU);
            mlkem_emit_byte(out, cmp, &o, &diff, (t[2] >> 10U) | ((t[3] & 0x7FU) << 1U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[3] >> 7U) | ((t[4] & 0x0FU) << 4U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[4] >> 4U) | ((t[5] & 0x01U) << 7U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[5] >> 1U) & 0xFFU);
            mlkem_emit_byte(out, cmp, &o, &diff, (t[5] >> 9U) | ((t[6] & 0x3FU) << 2U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[6] >> 6U) | ((t[7] & 0x07U) << 5U));
            mlkem_emit_byte(out, cmp, &o, &diff, t[7] >> 3U);
        }
    } else {
        /* d == 5 */
        for(i = 0U; i < (uint32_t)MLKEM_N; i += 8U) {
            uint32_t t[8];
            uint32_t b = 0U;
            for(b = 0U; b < 8U; b += 1U) {
                t[b] = mlkem_compress_coeff(p->c[i + b], 5U, 0x1FU, q, v, div_mul);
            }
            mlkem_emit_byte(out, cmp, &o, &diff, t[0] | ((t[1] & 0x07U) << 5U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[1] >> 3U) | (t[2] << 2U) | ((t[3] & 0x01U) << 7U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[3] >> 1U) | ((t[4] & 0x0FU) << 4U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[4] >> 4U) | (t[5] << 1U) | ((t[6] & 0x03U) << 6U));
            mlkem_emit_byte(out, cmp, &o, &diff, (t[6] >> 2U) | (t[7] << 3U));
        }
    }

    pk->pos += nbytes;
    pk->diff = (uint8_t)diff;
}

/**
 * @internal
 * @brief ByteDecode_d followed by Decompress_d.
 * @param[out] p Output polynomial (coefficients in [0, q]).
 * @param[in] in Packed input (32*d bytes).
 * @param[in] d Bit width.
 */
static void mlkem_poly_decompress(mlkem_poly_t *p, const uint8_t *in, uint32_t d)
{
    const uint32_t q = mlkem_opaque_u32((uint32_t)MLKEM_Q);
    uint32_t i = 0U;

    if(d == 10U) {
        const uint8_t *s = in;
        for(i = 0U; i < (uint32_t)MLKEM_N; i += 4U) {
            uint32_t t0 = (uint32_t)s[0] | (((uint32_t)s[1] & 0x03U) << 8U);
            uint32_t t1 = ((uint32_t)s[1] >> 2U) | (((uint32_t)s[2] & 0x0FU) << 6U);
            uint32_t t2 = ((uint32_t)s[2] >> 4U) | (((uint32_t)s[3] & 0x3FU) << 4U);
            uint32_t t3 = ((uint32_t)s[3] >> 6U) | ((uint32_t)s[4] << 2U);
            uint32_t u0 = ((t0 * q) + 512U) >> 10U;
            uint32_t u1 = ((t1 * q) + 512U) >> 10U;
            uint32_t u2 = ((t2 * q) + 512U) >> 10U;
            uint32_t u3 = ((t3 * q) + 512U) >> 10U;
            s = &s[5];
            p->c[i] = (int16_t)u0;
            p->c[i + 1U] = (int16_t)u1;
            p->c[i + 2U] = (int16_t)u2;
            p->c[i + 3U] = (int16_t)u3;
        }
    } else if(d == 4U) {
        for(i = 0U; i < ((uint32_t)MLKEM_N / 2U); i += 1U) {
            uint32_t byte = (uint32_t)in[i];
            uint32_t u0 = (((byte & 0x0FU) * q) + 8U) >> 4U;
            uint32_t u1 = (((byte >> 4U) * q) + 8U) >> 4U;
            p->c[2U * i] = (int16_t)u0;
            p->c[(2U * i) + 1U] = (int16_t)u1;
        }
    } else {
        uint32_t acc = 0U;
        uint32_t nbits = 0U;
        uint32_t pos = 0U;
        uint32_t mask = (1UL << d) - 1U;
        uint32_t half = 1UL << (d - 1U);

        for(i = 0U; i < (uint32_t)MLKEM_N; i += 1U) {
            uint32_t t = 0U;
            uint32_t u = 0U;
            while(nbits < d) {
                acc |= ((uint32_t)in[pos]) << nbits;
                pos += 1U;
                nbits += 8U;
            }
            t = acc & mask;
            acc >>= d;
            nbits -= d;
            u = ((t * q) + half) >> d;
            p->c[i] = (int16_t)u;
        }
    }
}

/**
 * @internal
 * @brief Decompress_1(ByteDecode_1(msg)) in constant time.
 * @param[out] p Output polynomial.
 * @param[in] msg 32-byte message.
 */
static void mlkem_poly_frommsg(mlkem_poly_t *p, const uint8_t *msg)
{
    const uint32_t blocker = g_mlkem_opt_blocker;
    const uint32_t half_q = ((uint32_t)MLKEM_Q + 1U) / 2U;
    uint32_t i = 0U;
    for(i = 0U; i < MLKEM_SYM_BYTES; i += 1U) {
        uint32_t b = (uint32_t)msg[i];
        uint32_t base = i << 3U;
        uint32_t v0 = (0U - ((b & 1U) ^ blocker)) & half_q;
        uint32_t v1 = (0U - (((b >> 1U) & 1U) ^ blocker)) & half_q;
        uint32_t v2 = (0U - (((b >> 2U) & 1U) ^ blocker)) & half_q;
        uint32_t v3 = (0U - (((b >> 3U) & 1U) ^ blocker)) & half_q;
        uint32_t v4 = (0U - (((b >> 4U) & 1U) ^ blocker)) & half_q;
        uint32_t v5 = (0U - (((b >> 5U) & 1U) ^ blocker)) & half_q;
        uint32_t v6 = (0U - (((b >> 6U) & 1U) ^ blocker)) & half_q;
        uint32_t v7 = (0U - (((b >> 7U) & 1U) ^ blocker)) & half_q;

        p->c[base]      = (int16_t)v0;
        p->c[base + 1U] = (int16_t)v1;
        p->c[base + 2U] = (int16_t)v2;
        p->c[base + 3U] = (int16_t)v3;
        p->c[base + 4U] = (int16_t)v4;
        p->c[base + 5U] = (int16_t)v5;
        p->c[base + 6U] = (int16_t)v6;
        p->c[base + 7U] = (int16_t)v7;
    }
}

/**
 * @internal
 * @brief ByteEncode_1(Compress_1(p)) in constant time.
 * @param[out] msg 32-byte output.
 * @param[in] p Polynomial.
 */
static void mlkem_poly_tomsg(uint8_t *msg, const mlkem_poly_t *p)
{
    mlkem_packer_t pk;

    noxtls_secure_zero(&pk, sizeof(pk));
    pk.out = msg;
    mlkem_poly_compress(&pk, p, 1U);
    noxtls_secure_zero(&pk, sizeof(pk));
}

/**
 * @internal
 * @brief SamplePolyCBD_eta for eta in {2, 3} (FIPS 203 Alg. 8).
 * @param a A parameter.
 * @param b B parameter.
 * @return Computed result or status value.
 */
static inline int16_t mlkem_cbd_diff(uint32_t a, uint32_t b)
{
    int32_t diff = (int32_t)a - (int32_t)b;
    return (int16_t)diff;
}

/**
 * @internal
 * @brief ML-KEM sample cbd.
 * @param p P parameter.
 * @param buf Buf input.
 * @param eta Eta parameter.
 */
static void mlkem_sample_cbd(mlkem_poly_t *p, const uint8_t *buf, uint32_t eta)
{
    uint32_t i = 0U;

    if(eta == 2U) {
        for(i = 0U; i < ((uint32_t)MLKEM_N / 8U); i += 1U) {
            uint32_t t = ((uint32_t)buf[4U * i]) |
                         ((uint32_t)buf[(4U * i) + 1U] << 8U) |
                         ((uint32_t)buf[(4U * i) + 2U] << 16U) |
                         ((uint32_t)buf[(4U * i) + 3U] << 24U);
            uint32_t d = (t & 0x55555555U) + ((t >> 1U) & 0x55555555U);
            int16_t *dst = &p->c[8U * i];

            dst[0] = mlkem_cbd_diff(d & 0x3U, (d >> 2U) & 0x3U);
            d >>= 4U;
            dst[1] = mlkem_cbd_diff(d & 0x3U, (d >> 2U) & 0x3U);
            d >>= 4U;
            dst[2] = mlkem_cbd_diff(d & 0x3U, (d >> 2U) & 0x3U);
            d >>= 4U;
            dst[3] = mlkem_cbd_diff(d & 0x3U, (d >> 2U) & 0x3U);
            d >>= 4U;
            dst[4] = mlkem_cbd_diff(d & 0x3U, (d >> 2U) & 0x3U);
            d >>= 4U;
            dst[5] = mlkem_cbd_diff(d & 0x3U, (d >> 2U) & 0x3U);
            d >>= 4U;
            dst[6] = mlkem_cbd_diff(d & 0x3U, (d >> 2U) & 0x3U);
            d >>= 4U;
            dst[7] = mlkem_cbd_diff(d & 0x3U, (d >> 2U) & 0x3U);
        }
    } else {
        for(i = 0U; i < ((uint32_t)MLKEM_N / 4U); i += 1U) {
            uint32_t t = ((uint32_t)buf[3U * i]) |
                         ((uint32_t)buf[(3U * i) + 1U] << 8U) |
                         ((uint32_t)buf[(3U * i) + 2U] << 16U);
            uint32_t d = (t & 0x00249249U) + ((t >> 1U) & 0x00249249U) + ((t >> 2U) & 0x00249249U);
            int16_t *dst = &p->c[4U * i];

            dst[0] = mlkem_cbd_diff(d & 0x7U, (d >> 3U) & 0x7U);
            d >>= 6U;
            dst[1] = mlkem_cbd_diff(d & 0x7U, (d >> 3U) & 0x7U);
            d >>= 6U;
            dst[2] = mlkem_cbd_diff(d & 0x7U, (d >> 3U) & 0x7U);
            d >>= 6U;
            dst[3] = mlkem_cbd_diff(d & 0x7U, (d >> 3U) & 0x7U);
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Symmetric primitives (FIPS 203 §4.1)                                     */
/* ------------------------------------------------------------------------ */

/**
 * @internal
 * @brief SHA3-256 (function H).
 * @param[in] in Input.
 * @param[in] in_len Input length.
 * @param[out] out 32-byte digest.
 * @return Hash status.
 */
static noxtls_return_t mlkem_hash_h(const uint8_t *in, uint32_t in_len, uint8_t *out)
{
    noxtls_sha3_ctx_t ctx;
    noxtls_return_t rc = noxtls_sha3_256_init(&ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha3_update(&ctx, in, in_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha3_finish(&ctx, out);
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/**
 * @internal
 * @brief SHA3-512 of a || b (function G).
 * @param[in] a First input.
 * @param[in] a_len First input length.
 * @param[in] b Second input (may be NULL when b_len is 0).
 * @param[in] b_len Second input length.
 * @param[out] out 64-byte digest.
 * @return Hash status.
 */
static noxtls_return_t mlkem_hash_g(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len, uint8_t *out)
{
    noxtls_sha3_ctx_t ctx;
    noxtls_return_t rc = noxtls_sha3_512_init(&ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha3_update(&ctx, a, a_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (b_len != 0U)) {
        rc = noxtls_sha3_update(&ctx, b, b_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha3_finish(&ctx, out);
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/**
 * @internal
 * @brief SHAKE256(a || b, out_len) (functions J and PRF).
 * @param[in] a First input.
 * @param[in] a_len First input length.
 * @param[in] b Second input.
 * @param[in] b_len Second input length.
 * @param[out] out Output.
 * @param[in] out_len Output length.
 * @return Hash status.
 */
static noxtls_return_t mlkem_shake256(const uint8_t *a, uint32_t a_len,
                                      const uint8_t *b, uint32_t b_len,
                                      uint8_t *out, uint32_t out_len)
{
    noxtls_sha3_ctx_t ctx;
    noxtls_return_t rc = noxtls_shake256_init(&ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_update(&ctx, a, a_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (b_len != 0U)) {
        rc = noxtls_shake256_update(&ctx, b, b_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_final(&ctx);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_squeeze(&ctx, out, out_len);
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/**
 * @internal
 * @brief Sample a CBD noise polynomial: SamplePolyCBD_eta(PRF_eta(seed, nonce)).
 * @param[out] p Output polynomial.
 * @param[in] seed 32-byte seed (sigma or r).
 * @param[in] nonce PRF counter byte.
 * @param[in] eta Noise parameter (2 or 3).
 * @return Hash status.
 */
static noxtls_return_t mlkem_sample_noise(mlkem_poly_t *p, const uint8_t *seed, uint8_t nonce, uint32_t eta)
{
    uint8_t buf[3U * 64U];
    noxtls_return_t rc = mlkem_shake256(seed, MLKEM_SYM_BYTES, &nonce, 1U, buf, 64U * eta);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        mlkem_sample_cbd(p, buf, eta);
    }
    noxtls_secure_zero(buf, sizeof(buf));
    return rc;
}

/**
 * @internal
 * @brief SampleNTT(rho || b0 || b1) (FIPS 203 Alg. 7), streaming SHAKE128.
 * @param[out] p Output NTT-domain polynomial.
 * @param[in] rho 32-byte public seed.
 * @param[in] b0 First index byte.
 * @param[in] b1 Second index byte.
 * @return Hash status.
 */
static noxtls_return_t mlkem_sample_ntt(mlkem_poly_t *p, const uint8_t *rho, uint8_t b0, uint8_t b1)
{
    noxtls_sha3_ctx_t ctx;
    uint8_t seed[MLKEM_SYM_BYTES + 2U];
    uint32_t buf_w[MLKEM_SAMPLE_CHUNK / 4U];
    uint8_t *buf = (uint8_t *)(void *)buf_w;
    uint32_t ctr = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    buf_w[0] = 0U;

    noxtls_copy_u8(seed, sizeof(seed), rho, MLKEM_SYM_BYTES);
    seed[MLKEM_SYM_BYTES] = b0;
    seed[MLKEM_SYM_BYTES + 1U] = b1;
    rc = noxtls_shake128_init(&ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake128_update(&ctx, seed, (uint32_t)sizeof(seed));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake128_final(&ctx);
    }
    while((rc == NOXTLS_RETURN_SUCCESS) && (ctr < (uint32_t)MLKEM_N)) {
        uint32_t pos = 0U;
        rc = noxtls_shake128_squeeze(&ctx, buf, MLKEM_SAMPLE_CHUNK);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        /* First two 168-byte blocks yield at most 224 < 256 coefficients; only check ctr when close. */
        if(ctr <= ((uint32_t)MLKEM_N - ((MLKEM_SAMPLE_CHUNK / 3U) * 2U))) {
            int16_t *dst = &p->c[ctr];
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
            /* 168 bytes = 42 aligned uint32_t words = 14 groups of 3 words (8 x 12-bit candidates each). */
            for(pos = 0U; pos < (MLKEM_SAMPLE_CHUNK / 4U); pos += 3U) {
                uint32_t w0 = buf_w[pos];
                uint32_t w1 = buf_w[pos + 1U];
                uint32_t w2 = buf_w[pos + 2U];
                uint32_t d0 = w0 & 0x0FFFU;
                uint32_t d1 = (w0 >> 12U) & 0x0FFFU;
                uint32_t d2 = (w0 >> 24U) | ((w1 & 0x000FU) << 8U);
                uint32_t d3 = (w1 >> 4U) & 0x0FFFU;
                uint32_t d4 = (w1 >> 16U) & 0x0FFFU;
                uint32_t d5 = (w1 >> 28U) | ((w2 & 0x00FFU) << 4U);
                uint32_t d6 = (w2 >> 8U) & 0x0FFFU;
                uint32_t d7 = w2 >> 20U;

                if(d0 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d0;
                    dst = &dst[1];
                }
                if(d1 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d1;
                    dst = &dst[1];
                }
                if(d2 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d2;
                    dst = &dst[1];
                }
                if(d3 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d3;
                    dst = &dst[1];
                }
                if(d4 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d4;
                    dst = &dst[1];
                }
                if(d5 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d5;
                    dst = &dst[1];
                }
                if(d6 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d6;
                    dst = &dst[1];
                }
                if(d7 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d7;
                    dst = &dst[1];
                }
            }
#else
            for(pos = 0U; (pos + 2U) < MLKEM_SAMPLE_CHUNK; pos += 3U) {
                uint32_t b_1 = (uint32_t)buf[pos + 1U];
                uint32_t d1 = (uint32_t)buf[pos] | ((b_1 & 0x0FU) << 8U);
                uint32_t d2 = (b_1 >> 4U) | ((uint32_t)buf[pos + 2U] << 4U);
                if(d1 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d1;
                    dst = &dst[1];
                }
                if(d2 < (uint32_t)MLKEM_Q) {
                    *dst = (int16_t)d2;
                    dst = &dst[1];
                }
            }
#endif
            {
                ptrdiff_t produced = dst - p->c;
                ctr = (uint32_t)produced;
            }
        } else {
            while(((pos + 2U) < MLKEM_SAMPLE_CHUNK) && (ctr < (uint32_t)MLKEM_N)) {
                uint32_t b_1 = (uint32_t)buf[pos + 1U];
                uint32_t d1 = (uint32_t)buf[pos] | ((b_1 & 0x0FU) << 8U);
                uint32_t d2 = (b_1 >> 4U) | ((uint32_t)buf[pos + 2U] << 4U);
                pos += 3U;
                if(d1 < (uint32_t)MLKEM_Q) {
                    p->c[ctr] = (int16_t)d1;
                    ctr += 1U;
                }
                if((d2 < (uint32_t)MLKEM_Q) && (ctr < (uint32_t)MLKEM_N)) {
                    p->c[ctr] = (int16_t)d2;
                    ctr += 1U;
                }
            }
        }
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/* ------------------------------------------------------------------------ */
/* K-PKE (FIPS 203 §5)                                                       */
/* ------------------------------------------------------------------------ */

/**
 * @brief Working storage shared by the K-PKE routines.  It lives in the frame
 *        of the public entry point so that nested helpers do not each add
 *        their own polynomial buffers to the worst-case stack depth.
 */
#if defined(__GNUC__) || defined(__clang__)
#define MLKEM_ALIGN4 __attribute__((aligned(4)))
#else
#define MLKEM_ALIGN4
#endif

typedef struct MLKEM_ALIGN4
{
    mlkem_poly_t acc;                                  /**< Accumulator. */
    mlkem_poly_t a;                                    /**< Scratch polynomial. */
} mlkem_work_t;

/** Unpacked NTT(r) used by K-PKE.Encrypt (avoids encode + 4x decode per poly). */
typedef struct MLKEM_ALIGN4
{
    mlkem_poly_t p[MLKEM_MAX_K];
} mlkem_rhat_t;

/**
 * @internal
 * @brief K-PKE.KeyGen(d) writing ek_pke into ek and dk_pke into dk.
 * @param[in] p Parameters.
 * @param[in] d 32-byte seed.
 * @param[out] ek Encryption key (384k + 32 bytes).
 * @param[out] dk Decryption key (384k bytes).
 * @param[in,out] w Working storage (wiped on return).
 * @param sh Sh parameter.
 * @return Status.
 */
static noxtls_return_t mlkem_pke_keygen(const mlkem_params_t *p, const uint8_t *d, uint8_t *ek, uint8_t *dk, mlkem_work_t *w, mlkem_rhat_t *sh)
{
    uint8_t g_in[MLKEM_SYM_BYTES + 1U];
    uint8_t g_out[2U * MLKEM_SYM_BYTES];
    const uint8_t *rho = g_out;
    const uint8_t *sigma = &g_out[MLKEM_SYM_BYTES];
    uint32_t i = 0U;
    uint32_t j = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    noxtls_copy_u8(g_in, sizeof(g_in), d, MLKEM_SYM_BYTES);
    g_in[MLKEM_SYM_BYTES] = p->k;
    rc = mlkem_hash_g(g_in, (uint32_t)sizeof(g_in), NULL, 0U, g_out);
    /* s^ = NTT(s), kept unpacked in sh->p for direct basemul and encoded into dk. */
    for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < (uint32_t)p->k); i += 1U) {
        rc = mlkem_sample_noise(&sh->p[i], sigma, (uint8_t)i, (uint32_t)p->eta1);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            mlkem_poly_ntt(&sh->p[i]);
            mlkem_poly_tobytes(&dk[i * MLKEM_POLY_BYTES], &sh->p[i]);
        }
    }
    /* t^_i = sum_j A[i][j] o s^_j + e^_i. */
    for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < (uint32_t)p->k); i += 1U) {
        noxtls_secure_zero(&w->acc, sizeof(w->acc));
        for(j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < (uint32_t)p->k); j += 1U) {
            rc = mlkem_sample_ntt(&w->a, rho, (uint8_t)j, (uint8_t)i);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                mlkem_poly_basemul_acc(&w->acc, &w->a, &sh->p[j]);
            }
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            mlkem_poly_tomont(&w->acc);
            rc = mlkem_sample_noise(&w->a, sigma, (uint8_t)((uint32_t)p->k + i), (uint32_t)p->eta1);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            mlkem_poly_ntt(&w->a);
            mlkem_poly_add(&w->acc, &w->a);
            mlkem_poly_tobytes(&ek[i * MLKEM_POLY_BYTES], &w->acc);
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(&ek[(uint32_t)p->k * MLKEM_POLY_BYTES], MLKEM_SYM_BYTES, rho, MLKEM_SYM_BYTES);
    }
    noxtls_secure_zero(&w->acc, sizeof(w->acc));
    noxtls_secure_zero(&w->a, sizeof(w->a));
    noxtls_secure_zero(sh, sizeof(*sh));
    noxtls_secure_zero(g_in, sizeof(g_in));
    noxtls_secure_zero(g_out, sizeof(g_out));
    return rc;
}

/**
 * @internal
 * @brief K-PKE.Encrypt(ek, m, r), writing and/or comparing the ciphertext.
 *
 * When @p ct_cmp is non-NULL the produced ciphertext is compared with it in
 * constant time and *diff receives a non-zero value on mismatch.
 *
 * @param[in] p Parameters.
 * @param[in] ek Encryption key (assumed modulus-checked or produced by keygen).
 * @param[in] m 32-byte message.
 * @param[in] r 32-byte randomness.
 * @param[out] ct_out Ciphertext output, or NULL.
 * @param[in] ct_cmp Ciphertext to compare against, or NULL.
 * @param[out] diff Comparison result (0 when equal), may be NULL when ct_cmp is NULL.
 * @param[in,out] w Working storage (wiped on return).
 * @param[in,out] rh Packed NTT(r) storage (wiped on return).
 * @return Status.
 */
static noxtls_return_t mlkem_pke_encrypt(const mlkem_params_t *p,
                                         const uint8_t *ek,
                                         const uint8_t *m,
                                         const uint8_t *r,
                                         uint8_t *ct_out,
                                         const uint8_t *ct_cmp,
                                         uint8_t *diff,
                                         mlkem_work_t *w,
                                         mlkem_rhat_t *rh)
{
    mlkem_packer_t pk;
    const uint8_t *rho = &ek[(uint32_t)p->k * MLKEM_POLY_BYTES];
    uint32_t i = 0U;
    uint32_t j = 0U;
    uint8_t nonce = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_secure_zero(&pk, sizeof(pk));
    pk.out = ct_out;
    pk.cmp = ct_cmp;
    /* r^ = NTT(r), kept unpacked in rh->p for direct basemul. */
    for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < (uint32_t)p->k); i += 1U) {
        rc = mlkem_sample_noise(&rh->p[i], r, nonce, (uint32_t)p->eta1);
        nonce = (uint8_t)(nonce + 1U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            mlkem_poly_ntt(&rh->p[i]);
        }
    }
    /* u_i = NTT^-1(sum_j A[j][i] o r^_j) + e1_i. */
    for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < (uint32_t)p->k); i += 1U) {
        noxtls_secure_zero(&w->acc, sizeof(w->acc));
        for(j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < (uint32_t)p->k); j += 1U) {
            rc = mlkem_sample_ntt(&w->a, rho, (uint8_t)i, (uint8_t)j);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                mlkem_poly_basemul_acc(&w->acc, &w->a, &rh->p[j]);
            }
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            mlkem_poly_reduce(&w->acc);
            mlkem_poly_invntt_tomont(&w->acc);
            rc = mlkem_sample_noise(&w->a, r, (uint8_t)((uint32_t)p->k + i), (uint32_t)p->eta2);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            mlkem_poly_add(&w->acc, &w->a);
            mlkem_poly_compress(&pk, &w->acc, (uint32_t)p->du);
        }
    }
    /* v = NTT^-1(t^ o r^) + e2 + Decompress_1(m). */
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(&w->acc, sizeof(w->acc));
        for(j = 0U; j < (uint32_t)p->k; j += 1U) {
            /* Multiply unpacked r^_j directly with packed public t^_j. */
            mlkem_poly_basemul_acc_packed(&w->acc, &rh->p[j], &ek[j * MLKEM_POLY_BYTES]);
        }
        mlkem_poly_reduce(&w->acc);
        mlkem_poly_invntt_tomont(&w->acc);
        rc = mlkem_sample_noise(&w->a, r, (uint8_t)(2U * (uint32_t)p->k), (uint32_t)p->eta2);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        mlkem_poly_add(&w->acc, &w->a);
        mlkem_poly_frommsg(&w->a, m);
        mlkem_poly_add(&w->acc, &w->a);
        mlkem_poly_compress(&pk, &w->acc, (uint32_t)p->dv);
        if(diff != NULL) {
            *diff = pk.diff;
        }
    }
    noxtls_secure_zero(&w->acc, sizeof(w->acc));
    noxtls_secure_zero(&w->a, sizeof(w->a));
    noxtls_secure_zero(rh, sizeof(*rh));
    noxtls_secure_zero(&pk, sizeof(pk));
    return rc;
}

/**
 * @internal
 * @brief K-PKE.Decrypt(dk, c).
 * @param[in] p Parameters.
 * @param[in] dk Decryption key (packed s^).
 * @param[in] ct Ciphertext.
 * @param[out] m 32-byte message.
 * @param[in,out] w Working storage (wiped on return).
 */
static void mlkem_pke_decrypt(const mlkem_params_t *p, const uint8_t *dk, const uint8_t *ct, uint8_t *m, mlkem_work_t *w)
{
    uint32_t j = 0U;
    uint32_t u_bytes = 32U * (uint32_t)p->du;

    noxtls_secure_zero(&w->acc, sizeof(w->acc));
    for(j = 0U; j < (uint32_t)p->k; j += 1U) {
        mlkem_poly_decompress(&w->a, &ct[j * u_bytes], (uint32_t)p->du);
        mlkem_poly_ntt(&w->a);
        mlkem_poly_basemul_acc_packed(&w->acc, &w->a, &dk[j * MLKEM_POLY_BYTES]);
    }
    mlkem_poly_reduce(&w->acc);
    mlkem_poly_invntt_tomont(&w->acc);
    mlkem_poly_decompress(&w->a, &ct[(uint32_t)p->k * u_bytes], (uint32_t)p->dv);
    mlkem_poly_rsub(&w->acc, &w->a);
    mlkem_poly_reduce(&w->acc);
    mlkem_poly_tomsg(m, &w->acc);
    noxtls_secure_zero(&w->acc, sizeof(w->acc));
    noxtls_secure_zero(&w->a, sizeof(w->a));
}

/* ------------------------------------------------------------------------ */
/* Randomness and input checks                                               */
/* ------------------------------------------------------------------------ */

/**
 * @internal
 * @brief Draw @p byte_len random bytes from the shared PKC CTR_DRBG (or the test hook).
 * @param[out] out Output buffer.
 * @param[in] byte_len Number of bytes to draw (32 or 64).
 * @return Status.
 */
static noxtls_return_t mlkem_gen_random(uint8_t *out, uint32_t byte_len)
{
#if NOXTLS_ENABLE_TEST_HOOKS
    if((g_mlkem_test_random_seq != NULL) &&
       ((g_mlkem_test_random_seq_off + byte_len) <= g_mlkem_test_random_seq_len)) {
        noxtls_copy_u8(out, byte_len, &g_mlkem_test_random_seq[g_mlkem_test_random_seq_off], byte_len);
        g_mlkem_test_random_seq_off += byte_len;
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
    return noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_ECC, out, byte_len * 8U);
}

/**
 * @internal
 * @brief Encapsulation-key modulus check (FIPS 203 §7.2): every 12-bit
 *        coefficient of ek must be < q, i.e. ByteEncode12(ByteDecode12(ek)) == ek.
 * @param[in] p Parameters.
 * @param[in] ek Encapsulation key.
 * @return NOXTLS_RETURN_SUCCESS when valid, NOXTLS_RETURN_BAD_DATA otherwise.
 */
static noxtls_return_t mlkem_check_ek(const mlkem_params_t *p, const uint8_t *ek)
{
    const uint8_t *s = ek;
    uint32_t i = 0U;
    uint32_t bad = 0U;
    uint32_t pairs = (uint32_t)p->k * ((uint32_t)MLKEM_N / 2U);

    for(i = 0U; i < pairs; i += 1U) {
        uint32_t b0 = (uint32_t)s[0];
        uint32_t b1 = (uint32_t)s[1];
        uint32_t b2 = (uint32_t)s[2];
        uint32_t c0 = b0 | ((b1 & 0x0FU) << 8U);
        uint32_t c1 = (b1 >> 4U) | (b2 << 4U);

        s = &s[3];
        /* ((q - 1) - c) has bit 31 set iff c >= q. */
        bad |= ((uint32_t)(MLKEM_Q - 1) - c0) | ((uint32_t)(MLKEM_Q - 1) - c1);
    }
    return ((bad >> 31U) == 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_BAD_DATA;
}

/**
 * @internal
 * @brief Decapsulation-key hash check (FIPS 203 §7.3): H(ek) stored in dk must match.
 * @param[in] p Parameters.
 * @param[in] dk Decapsulation key.
 * @return NOXTLS_RETURN_SUCCESS when valid, NOXTLS_RETURN_BAD_DATA on mismatch.
 */
static noxtls_return_t mlkem_check_dk(const mlkem_params_t *p, const uint8_t *dk)
{
    uint8_t h[MLKEM_SYM_BYTES];
    uint32_t off = (uint32_t)p->k * MLKEM_POLY_BYTES;
    noxtls_return_t rc = mlkem_hash_h(&dk[off], p->public_key_len, h);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(noxtls_ct_memcmp(h, &dk[off + p->public_key_len], MLKEM_SYM_BYTES) != 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
    }
    noxtls_secure_zero(h, sizeof(h));
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Public API                                                                */
/* ------------------------------------------------------------------------ */

/**
 * @brief Set a test-only deterministic random byte sequence (32 bytes per draw).
 *
 * Keygen consumes d then z, encaps consumes m.  When the sequence is exhausted
 * (or NULL) the DRBG is used again.  Production code must never call this;
 * prefer noxtls_mlkem_keygen_derand / noxtls_mlkem_encaps_derand in tests.
 *
 * @param[in] bytes Sequence (kept by reference) or NULL to disable.
 * @param[in] byte_len Sequence length in bytes.
 */
void noxtls_mlkem_set_test_random_sequence(const uint8_t *bytes, uint32_t byte_len)
{
#if NOXTLS_ENABLE_TEST_HOOKS
    g_mlkem_test_random_seq = bytes;
    g_mlkem_test_random_seq_len = byte_len;
    g_mlkem_test_random_seq_off = 0U;
#else
    /* Neutered in production builds (NX-B44); use *_derand APIs for KATs. */
    (void)bytes;
    (void)byte_len;
#endif
}

/**
 * @brief Get the encapsulation (public) key length.
 * @param[in] param Parameter set.
 * @return Length in bytes, or 0 for an unsupported parameter set.
 */
uint32_t noxtls_mlkem_public_key_len(noxtls_mlkem_param_t param)
{
    mlkem_params_t p;
    return (mlkem_get_params(param, &p) == NOXTLS_RETURN_SUCCESS) ? p.public_key_len : 0U;
}

/**
 * @brief Get the decapsulation (secret) key length.
 * @param[in] param Parameter set.
 * @return Length in bytes, or 0 for an unsupported parameter set.
 */
uint32_t noxtls_mlkem_secret_key_len(noxtls_mlkem_param_t param)
{
    mlkem_params_t p;
    return (mlkem_get_params(param, &p) == NOXTLS_RETURN_SUCCESS) ? p.secret_key_len : 0U;
}

/**
 * @brief Get the ciphertext length.
 * @param[in] param Parameter set.
 * @return Length in bytes, or 0 for an unsupported parameter set.
 */
uint32_t noxtls_mlkem_ciphertext_len(noxtls_mlkem_param_t param)
{
    mlkem_params_t p;
    return (mlkem_get_params(param, &p) == NOXTLS_RETURN_SUCCESS) ? p.ciphertext_len : 0U;
}

/**
 * @brief Deterministic ML-KEM.KeyGen_internal(d, z) (FIPS 203 Alg. 16).
 *
 * @param[in] param Parameter set.
 * @param[in] d 32-byte seed d.
 * @param[in] z 32-byte implicit-rejection seed z.
 * @param[out] public_key Encapsulation key (noxtls_mlkem_public_key_len bytes).
 * @param[out] secret_key Decapsulation key (noxtls_mlkem_secret_key_len bytes).
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or a hash error.
 */
noxtls_return_t noxtls_mlkem_keygen_derand(noxtls_mlkem_param_t param,
                                           const uint8_t *d,
                                           const uint8_t *z,
                                           uint8_t *public_key,
                                           uint8_t *secret_key)
{
    mlkem_params_t p;
    mlkem_work_t w;
    mlkem_rhat_t sh;
    uint32_t off = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((d == NULL) || (z == NULL) || (public_key == NULL) || (secret_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = mlkem_get_params(param, &p);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = mlkem_pke_keygen(&p, d, public_key, secret_key, &w, &sh);
    off = (uint32_t)p.k * MLKEM_POLY_BYTES;
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(&secret_key[off], p.public_key_len, public_key, p.public_key_len);
        off += p.public_key_len;
        rc = mlkem_hash_h(public_key, p.public_key_len, &secret_key[off]);
        off += MLKEM_SYM_BYTES;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(&secret_key[off], MLKEM_SYM_BYTES, z, MLKEM_SYM_BYTES);
    } else {
        noxtls_secure_zero(secret_key, p.secret_key_len);
    }
    return rc;
}

/**
 * @brief Generate an ML-KEM key pair (FIPS 203 ML-KEM.KeyGen, Alg. 19).
 *
 * @param[in] param Parameter set.
 * @param[out] public_key Encapsulation key.
 * @param[out] secret_key Decapsulation key.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or an entropy/hash error.
 */
noxtls_return_t noxtls_mlkem_keygen(noxtls_mlkem_param_t param, uint8_t *public_key, uint8_t *secret_key)
{
    uint8_t dz[2U * MLKEM_SYM_BYTES];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((public_key == NULL) || (secret_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_mlkem_public_key_len(param) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = mlkem_gen_random(dz, 2U * MLKEM_SYM_BYTES);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_keygen_derand(param, dz, &dz[MLKEM_SYM_BYTES], public_key, secret_key);
    }
#if NOXTLS_FEATURE_KEYGEN_PCT
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_pct_mlkem(param, public_key, secret_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(secret_key, noxtls_mlkem_secret_key_len(param));
        }
    }
#endif
    noxtls_secure_zero(dz, sizeof(dz));
    return rc;
}

/**
 * @brief Check an encapsulation key (FIPS 203 §7.2 modulus check).
 * @param[in] param Parameter set.
 * @param[in] public_key Encapsulation key (noxtls_mlkem_public_key_len bytes).
 * @return NOXTLS_RETURN_SUCCESS when valid, NOXTLS_RETURN_BAD_DATA when the modulus check fails.
 */
noxtls_return_t noxtls_mlkem_check_public_key(noxtls_mlkem_param_t param, const uint8_t *public_key)
{
    mlkem_params_t p;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(public_key == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = mlkem_get_params(param, &p);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return mlkem_check_ek(&p, public_key);
}

/**
 * @brief Check a decapsulation key (FIPS 203 §7.3 hash check H(ek) == h).
 * @param[in] param Parameter set.
 * @param[in] secret_key Decapsulation key (noxtls_mlkem_secret_key_len bytes).
 * @return NOXTLS_RETURN_SUCCESS when valid, NOXTLS_RETURN_BAD_DATA on mismatch.
 */
noxtls_return_t noxtls_mlkem_check_secret_key(noxtls_mlkem_param_t param, const uint8_t *secret_key)
{
    mlkem_params_t p;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(secret_key == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = mlkem_get_params(param, &p);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return mlkem_check_dk(&p, secret_key);
}

/**
 * @brief Deterministic ML-KEM.Encaps_internal(ek, m) (FIPS 203 Alg. 17) with
 *        the §7.2 encapsulation-key modulus check.
 *
 * @param[in] param Parameter set.
 * @param[in] public_key Encapsulation key.
 * @param[in] m 32-byte message (randomness).
 * @param[out] ciphertext Ciphertext (noxtls_mlkem_ciphertext_len bytes).
 * @param[out] shared_secret_32 32-byte shared secret K.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM,
 *         NOXTLS_RETURN_BAD_DATA (modulus check failed) or a hash error.
 */
noxtls_return_t noxtls_mlkem_encaps_derand(noxtls_mlkem_param_t param,
                                           const uint8_t *public_key,
                                           const uint8_t *m,
                                           uint8_t *ciphertext,
                                           uint8_t *shared_secret_32)
{
    mlkem_params_t p;
    mlkem_work_t w;
    mlkem_rhat_t rh;
    uint8_t h[MLKEM_SYM_BYTES];
    uint8_t kr[2U * MLKEM_SYM_BYTES];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((public_key == NULL) || (m == NULL) || (ciphertext == NULL) || (shared_secret_32 == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = mlkem_get_params(param, &p);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = mlkem_check_ek(&p, public_key);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = mlkem_hash_h(public_key, p.public_key_len, h);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = mlkem_hash_g(m, MLKEM_SYM_BYTES, h, MLKEM_SYM_BYTES, kr);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = mlkem_pke_encrypt(&p, public_key, m, &kr[MLKEM_SYM_BYTES], ciphertext, NULL, NULL, &w, &rh);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(shared_secret_32, NOXTLS_MLKEM_SHARED_SECRET_LEN, kr, MLKEM_SYM_BYTES);
    }
    noxtls_secure_zero(h, sizeof(h));
    noxtls_secure_zero(kr, sizeof(kr));
    return rc;
}

/**
 * @brief Encapsulate to a peer encapsulation key (FIPS 203 ML-KEM.Encaps, Alg. 20).
 *
 * @param[in] param Parameter set.
 * @param[in] public_key Peer encapsulation key (modulus-checked).
 * @param[out] ciphertext Ciphertext.
 * @param[out] shared_secret_32 32-byte shared secret.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM,
 *         NOXTLS_RETURN_BAD_DATA (invalid key) or an entropy/hash error.
 */
noxtls_return_t noxtls_mlkem_encaps(noxtls_mlkem_param_t param, const uint8_t *public_key, uint8_t *ciphertext, uint8_t *shared_secret_32)
{
    uint8_t m[MLKEM_SYM_BYTES];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((public_key == NULL) || (ciphertext == NULL) || (shared_secret_32 == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(noxtls_mlkem_public_key_len(param) == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = mlkem_gen_random(m, MLKEM_SYM_BYTES);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mlkem_encaps_derand(param, public_key, m, ciphertext, shared_secret_32);
    }
    noxtls_secure_zero(m, sizeof(m));
    return rc;
}

/**
 * @brief Decapsulate (FIPS 203 ML-KEM.Decaps, Alg. 21 / Decaps_internal Alg. 18).
 *
 * Performs the §7.3 decapsulation-key hash check, requires @p public_key to
 * equal the encapsulation key embedded in @p secret_key, and applies implicit
 * rejection in constant time: on a re-encryption mismatch the returned key is
 * J(z || c) and the function still returns NOXTLS_RETURN_SUCCESS.
 *
 * @param[in] param Parameter set.
 * @param[in] public_key Own encapsulation key.
 * @param[in] secret_key Own decapsulation key.
 * @param[in] ciphertext Ciphertext (noxtls_mlkem_ciphertext_len bytes).
 * @param[out] shared_secret_32 32-byte shared secret.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM,
 *         NOXTLS_RETURN_FAILED (public key mismatch), NOXTLS_RETURN_BAD_DATA
 *         (decapsulation-key check failed) or a hash error.
 */
noxtls_return_t noxtls_mlkem_decaps(noxtls_mlkem_param_t param, const uint8_t *public_key, const uint8_t *secret_key, const uint8_t *ciphertext, uint8_t *shared_secret_32)
{
    mlkem_params_t p;
    mlkem_work_t w;
    mlkem_rhat_t rh;
    uint8_t m_h[2U * MLKEM_SYM_BYTES];
    uint8_t kr[2U * MLKEM_SYM_BYTES];
    uint8_t k_bar[MLKEM_SYM_BYTES];
    uint8_t diff = 0U;
    uint8_t mask = 0U;
    uint32_t i = 0U;
    const uint8_t *ek = NULL;
    const uint8_t *h = NULL;
    const uint8_t *z = NULL;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((public_key == NULL) || (secret_key == NULL) || (ciphertext == NULL) || (shared_secret_32 == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = mlkem_get_params(param, &p);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ek = &secret_key[(uint32_t)p.k * MLKEM_POLY_BYTES];
    h = &ek[p.public_key_len];
    z = &h[MLKEM_SYM_BYTES];
    if(noxtls_ct_memcmp(public_key, ek, (size_t)p.public_key_len) != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = mlkem_check_dk(&p, secret_key);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    mlkem_pke_decrypt(&p, secret_key, ciphertext, m_h, &w);
    noxtls_copy_u8(&m_h[MLKEM_SYM_BYTES], MLKEM_SYM_BYTES, h, MLKEM_SYM_BYTES);
    rc = mlkem_hash_g(m_h, (uint32_t)sizeof(m_h), NULL, 0U, kr);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = mlkem_shake256(z, MLKEM_SYM_BYTES, ciphertext, p.ciphertext_len, k_bar, MLKEM_SYM_BYTES);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = mlkem_pke_encrypt(&p, ek, m_h, &kr[MLKEM_SYM_BYTES], NULL, ciphertext, &diff, &w, &rh);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* mask = 0xFF when the ciphertexts differ, 0x00 otherwise. */
        mask = (uint8_t)(0U - ((((uint32_t)diff + 0xFFU) >> 8U) ^ g_mlkem_opt_blocker));
        for(i = 0U; i < MLKEM_SYM_BYTES; i += 1U) {
            shared_secret_32[i] = (uint8_t)((kr[i] & (uint8_t)~mask) | (k_bar[i] & mask));
        }
    }
    noxtls_secure_zero(m_h, sizeof(m_h));
    noxtls_secure_zero(kr, sizeof(kr));
    noxtls_secure_zero(k_bar, sizeof(k_bar));
    return rc;
}

/**
 * @brief Length-checked encapsulation (see noxtls_mlkem_encaps()).
 *
 * @param[in] param Parameter set.
 * @param[in] public_key Peer encapsulation key.
 * @param[in] public_key_len Length of @p public_key in bytes.
 * @param[out] ciphertext Ciphertext.
 * @param[out] shared_secret_32 32-byte shared secret.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM,
 *         NOXTLS_RETURN_BAD_DATA (wrong length or invalid key) or an entropy/hash error.
 */
noxtls_return_t noxtls_mlkem_encaps_ex(noxtls_mlkem_param_t param,
                                       const uint8_t *public_key,
                                       uint32_t public_key_len,
                                       uint8_t *ciphertext,
                                       uint8_t *shared_secret_32)
{
    uint32_t expected_len = noxtls_mlkem_public_key_len(param);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((public_key == NULL) || (ciphertext == NULL) || (shared_secret_32 == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if(expected_len == 0U) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else if(public_key_len != expected_len) {
        rc = NOXTLS_RETURN_BAD_DATA;
    } else {
        rc = noxtls_mlkem_encaps(param, public_key, ciphertext, shared_secret_32);
    }
    return rc;
}

/**
 * @brief Length-checked decapsulation (see noxtls_mlkem_decaps()).
 *
 * @param[in] param Parameter set.
 * @param[in] public_key Own encapsulation key.
 * @param[in] secret_key Own decapsulation key.
 * @param[in] ciphertext Peer ciphertext.
 * @param[in] ciphertext_len Length of @p ciphertext in bytes.
 * @param[out] shared_secret_32 32-byte shared secret.
 * @return As noxtls_mlkem_decaps(), plus NOXTLS_RETURN_BAD_DATA for a wrong length.
 */
noxtls_return_t noxtls_mlkem_decaps_ex(noxtls_mlkem_param_t param,
                                       const uint8_t *public_key,
                                       const uint8_t *secret_key,
                                       const uint8_t *ciphertext,
                                       uint32_t ciphertext_len,
                                       uint8_t *shared_secret_32)
{
    uint32_t expected_len = noxtls_mlkem_ciphertext_len(param);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((public_key == NULL) || (secret_key == NULL) || (ciphertext == NULL) || (shared_secret_32 == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if(expected_len == 0U) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else if(ciphertext_len != expected_len) {
        rc = NOXTLS_RETURN_BAD_DATA;
    } else {
        rc = noxtls_mlkem_decaps(param, public_key, secret_key, ciphertext, shared_secret_32);
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_ML_KEM */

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
* File:    noxtls_mldsa_polyarith.c
* Summary: ML-DSA polynomial arithmetic helpers (add, sub, reduce, norm check).
*
*
*****************************************************************************/

#include <stdint.h>
#include <stddef.h>

#include "noxtls_mldsa_internal.h"

#if NOXTLS_FEATURE_ML_DSA

/**
 * @brief Set all coefficients to zero.
 * @param[out] p Polynomial.
 */
void noxtls_mldsa_poly_zero(noxtls_mldsa_poly_t *p)
{
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 1U) {
        p->coeff[i] = 0;
    }
}

/**
 * @internal
 * @brief ML-DSA poly opaque q.
 * @return Computed result or status value.
 */
static inline int32_t mldsa_poly_opaque_q(void)
{
    int32_t q = NOXTLS_MLDSA_Q;
#if (defined(__GNUC__) || defined(__clang__)) && defined(__arm__) && defined(__thumb2__)
    __asm__("" : "+r"(q));
#endif
    return q;
}

/**
 * @brief r += a (no reduction).
 * @param[in,out] r Accumulator.
 * @param[in] a Addend.
 */
void noxtls_mldsa_poly_add(noxtls_mldsa_poly_t *r, const noxtls_mldsa_poly_t *a)
{
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 4U) {
        r->coeff[i]      += a->coeff[i];
        r->coeff[i + 1U] += a->coeff[i + 1U];
        r->coeff[i + 2U] += a->coeff[i + 2U];
        r->coeff[i + 3U] += a->coeff[i + 3U];
    }
}

/**
 * @brief r -= a (no reduction).
 * @param[in,out] r Minuend / result.
 * @param[in] a Subtrahend.
 */
void noxtls_mldsa_poly_sub(noxtls_mldsa_poly_t *r, const noxtls_mldsa_poly_t *a)
{
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 4U) {
        r->coeff[i]      -= a->coeff[i];
        r->coeff[i + 1U] -= a->coeff[i + 1U];
        r->coeff[i + 2U] -= a->coeff[i + 2U];
        r->coeff[i + 3U] -= a->coeff[i + 3U];
    }
}

/**
 * @brief Apply noxtls_mldsa_reduce32 to every coefficient (inlined to avoid per-coeff calls).
 * @param[in,out] p Polynomial.
 */
void noxtls_mldsa_poly_reduce(noxtls_mldsa_poly_t *p)
{
    const int32_t q = mldsa_poly_opaque_q();
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 4U) {
        int32_t a0 = p->coeff[i];
        int32_t a1 = p->coeff[i + 1U];
        int32_t a2 = p->coeff[i + 2U];
        int32_t a3 = p->coeff[i + 3U];
        uint32_t u0 = ((uint32_t)a0 + 0x80400000U) >> 23U;
        uint32_t u1 = ((uint32_t)a1 + 0x80400000U) >> 23U;
        uint32_t u2 = ((uint32_t)a2 + 0x80400000U) >> 23U;
        uint32_t u3 = ((uint32_t)a3 + 0x80400000U) >> 23U;
        int32_t t0 = (int32_t)u0 - 256;
        int32_t t1 = (int32_t)u1 - 256;
        int32_t t2 = (int32_t)u2 - 256;
        int32_t t3 = (int32_t)u3 - 256;

        p->coeff[i]      = a0 - (t0 * q);
        p->coeff[i + 1U] = a1 - (t1 * q);
        p->coeff[i + 2U] = a2 - (t2 * q);
        p->coeff[i + 3U] = a3 - (t3 * q);
    }
}

/**
 * @brief Map every coefficient from (-q, q) to [0, q) (inlined to avoid per-coeff calls).
 * @param[in,out] p Polynomial.
 */
void noxtls_mldsa_poly_caddq(noxtls_mldsa_poly_t *p)
{
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 4U) {
        int32_t a0 = p->coeff[i];
        int32_t a1 = p->coeff[i + 1U];
        int32_t a2 = p->coeff[i + 2U];
        int32_t a3 = p->coeff[i + 3U];
        uint32_t q0 = (0U - ((uint32_t)a0 >> 31U)) & (uint32_t)NOXTLS_MLDSA_Q;
        uint32_t q1 = (0U - ((uint32_t)a1 >> 31U)) & (uint32_t)NOXTLS_MLDSA_Q;
        uint32_t q2 = (0U - ((uint32_t)a2 >> 31U)) & (uint32_t)NOXTLS_MLDSA_Q;
        uint32_t q3 = (0U - ((uint32_t)a3 >> 31U)) & (uint32_t)NOXTLS_MLDSA_Q;

        p->coeff[i]      = a0 + (int32_t)q0;
        p->coeff[i + 1U] = a1 + (int32_t)q1;
        p->coeff[i + 2U] = a2 + (int32_t)q2;
        p->coeff[i + 3U] = a3 + (int32_t)q3;
    }
}

/**
 * @brief Multiply every coefficient by 2^d (t1 * 2^d).
 * @param[in,out] p Polynomial with coefficients < 2^10.
 */
void noxtls_mldsa_poly_shiftl(noxtls_mldsa_poly_t *p)
{
    uint32_t i = 0U;

    for(i = 0U; i < NOXTLS_MLDSA_N; i += 1U) {
        uint32_t shifted = (uint32_t)p->coeff[i] << NOXTLS_MLDSA_D;

        p->coeff[i] = (int32_t)shifted;
    }
}

/**
 * @internal
 * @brief Infinity-norm check of a reduced polynomial.
 *
 * Leaks only which coefficient violates the bound (independent of secret data
 * for the rejection-sampled quantities), never the sign of the centred value.
 *
 * @param v V parameter.
 * @return 0 if all |coeff| < bound, 1 otherwise.
 */
static uint32_t mldsa_poly_ct_barrier_u32(uint32_t v)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(v));
    return v;
#else
    volatile uint32_t tmp = v;
    return tmp;
#endif
}

/**
 * @brief ML-DSA poly chknorm.
 * @param p P input.
 * @param bound Bound parameter.
 * @return Computed result or status value.
 */
uint32_t noxtls_mldsa_poly_chknorm(const noxtls_mldsa_poly_t *p, int32_t bound)
{
    uint32_t i = 0U;
    uint32_t bad = 0U;
    uint32_t bound_m1 = 0U;

    if((bound <= 0) || (bound > ((NOXTLS_MLDSA_Q - 1) / 8))) {
        return 1U;
    }
    bound_m1 = (uint32_t)bound - 1U;
    /* Scan all 256 coefficients branchlessly with no early exit (NX-B24), 4x unrolled. */
    for(i = 0U; i < NOXTLS_MLDSA_N; i += 4U) {
        uint32_t c0 = (uint32_t)p->coeff[i];
        uint32_t c1 = (uint32_t)p->coeff[i + 1U];
        uint32_t c2 = (uint32_t)p->coeff[i + 2U];
        uint32_t c3 = (uint32_t)p->coeff[i + 3U];
        uint32_t m0 = 0U - (c0 >> 31U);
        uint32_t m1 = 0U - (c1 >> 31U);
        uint32_t m2 = 0U - (c2 >> 31U);
        uint32_t m3 = 0U - (c3 >> 31U);
        uint32_t a0 = (c0 ^ m0) - m0;
        uint32_t a1 = (c1 ^ m1) - m1;
        uint32_t a2 = (c2 ^ m2) - m2;
        uint32_t a3 = (c3 ^ m3) - m3;

        bad |= (bound_m1 - a0) | (bound_m1 - a1) | (bound_m1 - a2) | (bound_m1 - a3);
    }
    return mldsa_poly_ct_barrier_u32((bad >> 31U) & 1U);
}

#endif /* NOXTLS_FEATURE_ML_DSA */

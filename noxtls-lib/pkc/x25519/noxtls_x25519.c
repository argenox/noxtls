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

#include "common/noxtls_memory.h"
#include "noxtls_common.h"
#include "noxtls_x25519.h"
#include "pkc/noxtls_pkc_rng.h"
#include "noxtls_ct.h"
#if NOXTLS_FEATURE_CC13XX_X25519_ACCEL
#include "common/noxtls_cc13xx_crypto.h"
#endif

#if NOXTLS_FEATURE_X25519

/*
 * Keep the X25519 backend portable across the embedded targets we actually
 * support. A 5x51 backend built around 128-bit intermediates is attractive on
 * host CPUs, but it is not a valid optimization direction for our 32-bit
 * embedded platforms.
 */
#define NOXTLS_X25519_USE_FE51 0

#if NOXTLS_X25519_USE_FE51

#define X25519_FE_LIMBS 5U
#define X25519_FE51_MASK UINT64_C(0x7FFFFFFFFFFFF)

typedef struct {
    uint64_t v[X25519_FE_LIMBS];
} fe25519_t;

typedef unsigned __int128 fe25519_u128_t;

/**
 * @brief The p limbs.
 *
 * @param[in] X25519_FE_LIMBS The X25519_FE_LIMBS value.
 * @param[in] X25519_FE51_MASK The X25519_FE51_MASK value.
 * @return The p limbs.
 */
static const uint64_t x25519_p_limbs[X25519_FE_LIMBS] = {
    X25519_FE51_MASK - 18U,
    X25519_FE51_MASK,
    X25519_FE51_MASK,
    X25519_FE51_MASK,
    X25519_FE51_MASK
};

/**
 * @brief Load 64 bits from a little-endian source.
 *
 * @param[in] src The source value.
 * @return The loaded value.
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
 * @brief Store 64 bits to a little-endian destination.
 *
 * @param[out] dst The destination value.
 * @param[in] value The value to store.
 */
static void store64_le(uint8_t *dst, uint64_t value)
{
    uint32_t i = 0U;

    for(i = 0U; i < 8U; i += 1U) {
        dst[i] = (uint8_t)(value >> (8U * i));
    }
}

/**
 * @brief Carry the fe25519_t.
 *
 * @param[in] a The a value.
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
 * @brief Check if the fe25519_t is greater than or equal to p.
 *
 * @param[in] a The a value.
 * @return 1 if the fe25519_t is greater than or equal to p, 0 otherwise.
 */
static int fe25519_ge_p(const fe25519_t *a)
{
    int i = 0;

    for(i = (int)X25519_FE_LIMBS - 1; i >= 0; i -= 1) {
        if(a->v[i] > x25519_p_limbs[i]) {
            return 1;
        }
        if(a->v[i] < x25519_p_limbs[i]) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Subtract p from the fe25519_t.
 *
 * @param[in] a The a value.
 */
static void fe25519_sub_p(fe25519_t *a)
{
    uint32_t i = 0U;
    uint64_t borrow = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        uint64_t bi = (uint64_t)(x25519_p_limbs[i] + borrow);
        if(a->v[i] < bi) {
            a->v[i] = (a->v[i] + (X25519_FE51_MASK + 1U)) - bi;
            borrow = 1U;
        } else {
            a->v[i] -= bi;
            borrow = 0U;
        }
    }
}

/**
 * @brief Normalize the fe25519_t.
 *
 * @param[in] a The a value.
 */
static void fe25519_normalize(fe25519_t *a)
{
    fe25519_carry(a);
    fe25519_carry(a);
    if(fe25519_ge_p(a) != 0) {
        fe25519_sub_p(a);
    }
}

/**
 * @brief Copy the fe25519_t.
 *
 * @param[out] dst The destination value.
 * @param[in] src The source value.
 */
static void fe25519_copy(fe25519_t *dst, const fe25519_t *src)
{
    *(dst) = *(src);
}

/**
 * @brief Zero the fe25519_t.
 *
 * @param[in] a The a value.
 */
static void fe25519_zero(fe25519_t *a)
{
    noxtls_secure_zero((a), sizeof(*(a)));
}

/**
 * @brief One the fe25519_t.
 *
 * @param[in] a The a value.
 */
static void fe25519_one(fe25519_t *a)
{
    fe25519_zero(a);
    a->v[0U] = 1U;
}

/**
 * @brief From little-endian to fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] in The input value.
 */
static void fe25519_from_le(fe25519_t *out, const uint8_t *in)
{
    uint64_t x0 = load64_le(in);
    uint64_t x1 = (uint64_t)(load64_le(&in[8U]));
    uint64_t x2 = (uint64_t)(load64_le(&in[16U]));
    uint64_t x3 = (uint64_t)(load64_le(&in[24U]));

    out->v[0U] = x0 & X25519_FE51_MASK;
    out->v[1U] = ((x0 >> 51U) | (x1 << 13U)) & X25519_FE51_MASK;
    out->v[2U] = ((x1 >> 38U) | (x2 << 26U)) & X25519_FE51_MASK;
    out->v[3U] = ((x2 >> 25U) | (x3 << 39U)) & X25519_FE51_MASK;
    out->v[4U] = (x3 >> 12U) & X25519_FE51_MASK;
    fe25519_normalize(out);
}

/**
 * @brief To little-endian from fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] in The input value.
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
}

/**
 * @brief Conditional swap the fe25519_t.
 *
 * @param[in] swap The swap value.
 * @param[in] a The a value.
 * @param[in] b The b value.
 */
static void fe25519_cswap(uint8_t swap, fe25519_t *a, fe25519_t *b)
{
    uint64_t swap_bit = (uint64_t)swap;
    swap_bit &= 1U;
    uint64_t mask = 0U - swap_bit;
    uint32_t i = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        uint64_t xored = a->v[i] ^ b->v[i];
        uint64_t d = mask & xored;
        a->v[i] ^= d;
        b->v[i] ^= d;
    }
}

/**
 * @brief Add the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 * @param[in] b The b value.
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
 * @brief Subtract the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 * @param[in] b The b value.
 */
static void fe25519_sub(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    out->v[0U] = a->v[0U] + ((x25519_p_limbs[0U]) << 2U) - b->v[0U];
    out->v[1U] = a->v[1U] + ((x25519_p_limbs[1U]) << 2U) - b->v[1U];
    out->v[2U] = a->v[2U] + ((x25519_p_limbs[2U]) << 2U) - b->v[2U];
    out->v[3U] = a->v[3U] + ((x25519_p_limbs[3U]) << 2U) - b->v[3U];
    out->v[4U] = a->v[4U] + ((x25519_p_limbs[4U]) << 2U) - b->v[4U];
    fe25519_carry(out);
}

/**
 * @brief Multiply the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 * @param[in] b The b value.
 */
static void fe25519_mul(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    const uint64_t f0 = (uint64_t)(a->v[0U]);
    const uint64_t f1 = (uint64_t)(a->v[1U]);
    const uint64_t f2 = (uint64_t)(a->v[2U]);
    const uint64_t f3 = (uint64_t)(a->v[3U]);
    const uint64_t f4 = (uint64_t)(a->v[4U]);
    const uint64_t g0 = (uint64_t)(b->v[0U]);
    const uint64_t g1 = (uint64_t)(b->v[1U]);
    const uint64_t g2 = (uint64_t)(b->v[2U]);
    const uint64_t g3 = (uint64_t)(b->v[3U]);
    const uint64_t g4 = (uint64_t)(b->v[4U]);
    const uint64_t g1_19 = (uint64_t)(g1 * 19U);
    const uint64_t g2_19 = (uint64_t)(g2 * 19U);
    const uint64_t g3_19 = (uint64_t)(g3 * 19U);
    const uint64_t g4_19 = (uint64_t)(g4 * 19U);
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
    fe25519_carry(out);
}

/**
 * @brief Square the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 */
static void fe25519_sq(fe25519_t *out, const fe25519_t *a)
{
    const uint64_t f0 = (uint64_t)(a->v[0U]);
    const uint64_t f1 = (uint64_t)(a->v[1U]);
    const uint64_t f2 = (uint64_t)(a->v[2U]);
    const uint64_t f3 = (uint64_t)(a->v[3U]);
    const uint64_t f4 = (uint64_t)(a->v[4U]);
    const uint64_t f0_2 = (uint64_t)(f0 * 2U);
    const uint64_t f1_2 = (uint64_t)(f1 * 2U);
    const uint64_t f2_2 = (uint64_t)(f2 * 2U);
    const uint64_t f3_2 = (uint64_t)(f3 * 2U);
    const uint64_t f1_38 = (uint64_t)(f1 * 38U);
    const uint64_t f2_38 = (uint64_t)(f2 * 38U);
    const uint64_t f3_38 = (uint64_t)(f3 * 38U);
    const uint64_t f4_19 = (uint64_t)(f4 * 19U);
    const uint64_t f4_38 = (uint64_t)(f4 * 38U);
    fe25519_u128_t h0 = ((fe25519_u128_t)f0 * f0) + ((fe25519_u128_t)f1_38 * f4) + ((fe25519_u128_t)f2_38 * f3);
    fe25519_u128_t h1 = ((fe25519_u128_t)f0_2 * f1) + ((fe25519_u128_t)f2_38 * f4) + ((fe25519_u128_t)f3 * (f3 * 19U));
    fe25519_u128_t h2 = ((fe25519_u128_t)f0_2 * f2) + ((fe25519_u128_t)f1 * f1) + ((fe25519_u128_t)f3_38 * f4);
    fe25519_u128_t h3 = ((fe25519_u128_t)f0_2 * f3) + ((fe25519_u128_t)f1_2 * f2) + ((fe25519_u128_t)f4_19 * f4);
    fe25519_u128_t h4 = ((fe25519_u128_t)f0_2 * f4) + ((fe25519_u128_t)f1_2 * f3) + ((fe25519_u128_t)f2 * f2);
    uint64_t carry = 0U;

    (void)f2_2;
    (void)f3_2;
    (void)f4_38;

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
    fe25519_carry(out);
}

/**
 * @brief Multiply the fe25519_t by a small constant.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 * @param[in] c The c value.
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
    fe25519_carry(out);
}

/**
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
 * @brief Inverse the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] z The z value.
 */
static void fe25519_inv(fe25519_t *out, const fe25519_t *z)
{
    fe25519_t z2;
    fe25519_t z9;
    fe25519_t z11;
    fe25519_t z2_5_0;
    fe25519_t z2_10_0;
    fe25519_t z2_20_0;
    fe25519_t z2_50_0;
    fe25519_t z2_100_0;
    fe25519_t t0;
    fe25519_t t1;

    fe25519_sq(&z2, z);
    fe25519_sq(&t0, &z2);
    fe25519_sq(&t0, &t0);
    fe25519_mul(&z9, &t0, z);
    fe25519_mul(&z11, &z9, &z2);
    fe25519_sq(&t0, &z11);
    fe25519_mul(&z2_5_0, &t0, &z9);

    fe25519_sq_times(&t0, &z2_5_0, 5U);
    fe25519_mul(&z2_10_0, &t0, &z2_5_0);

    fe25519_sq_times(&t0, &z2_10_0, 10U);
    fe25519_mul(&z2_20_0, &t0, &z2_10_0);

    fe25519_sq_times(&t0, &z2_20_0, 20U);
    fe25519_mul(&t0, &t0, &z2_20_0);

    fe25519_sq_times(&t0, &t0, 10U);
    fe25519_mul(&z2_50_0, &t0, &z2_10_0);

    fe25519_sq_times(&t0, &z2_50_0, 50U);
    fe25519_mul(&z2_100_0, &t0, &z2_50_0);

    fe25519_sq_times(&t1, &z2_100_0, 100U);
    fe25519_mul(&t1, &t1, &z2_100_0);

    fe25519_sq_times(&t1, &t1, 50U);
    fe25519_mul(&t1, &t1, &z2_50_0);

    fe25519_sq_times(&t1, &t1, 5U);
    fe25519_mul(out, &t1, &z11);
}

/**
 * @brief Scalar multiply the fe25519_t.
 *
 * @param[in] k The k value.
 * @param[in] u The u value.
 * @param[out] result The result value.
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the input or output is NULL, or another NOXTLS_RETURN_t on failure.
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static noxtls_return_t x25519_scalar_mult(const uint8_t *k,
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
    fe25519_t a;
    fe25519_t aa;
    fe25519_t b;
    fe25519_t bb;
    fe25519_t e;
    fe25519_t c;
    fe25519_t d;
    fe25519_t da;
    fe25519_t cb;
    fe25519_t t0;
    fe25519_t t1;
    fe25519_t inv;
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
    static const uint8_t x25519_s_bit8[8] = {0x01U,0x02U,0x04U,0x08U,0x10U,0x20U,0x40U,0x80U};
        uint8_t k_t = ((k_clamped[(uint32_t)ti >> 3U] & x25519_s_bit8[ti & 7U]) != 0U) ? 1U : 0U;
        swap ^= k_t;
        fe25519_cswap(swap, &x2, &x3);
        fe25519_cswap(swap, &z2, &z3);
        swap = k_t;

        fe25519_add(&a, &x2, &z2);
        fe25519_sq(&aa, &a);
        fe25519_sub(&b, &x2, &z2);
        fe25519_sq(&bb, &b);
        fe25519_sub(&e, &aa, &bb);
        fe25519_add(&c, &x3, &z3);
        fe25519_sub(&d, &x3, &z3);
        fe25519_mul(&da, &d, &a);
        fe25519_mul(&cb, &c, &b);
        fe25519_add(&t0, &da, &cb);
        fe25519_sub(&t1, &da, &cb);
        fe25519_sq(&x3, &t0);
        fe25519_sq(&t0, &t1);
        fe25519_mul(&z3, &x1, &t0);
        fe25519_mul(&x2, &aa, &bb);
        fe25519_mul_small(&t0, &e, 121665U);
        fe25519_add(&t0, &aa, &t0);
        fe25519_mul(&z2, &e, &t0);
    }

    fe25519_cswap(swap, &x2, &x3);
    fe25519_cswap(swap, &z2, &z3);

    fe25519_inv(&inv, &z2);
    fe25519_mul(&x2, &x2, &inv);
    fe25519_to_le(result, &x2);
    return NOXTLS_RETURN_SUCCESS;
}

#else

#define X25519_FE_LIMBS 10U

/* Keep the inversion out of line: its temporaries then never share the ladder frame. */
#if defined(__GNUC__) || defined(__clang__)
#define X25519_NOINLINE __attribute__((noinline))
#else
#define X25519_NOINLINE
#endif

typedef struct {
    int32_t v[X25519_FE_LIMBS];
} fe25519_t;

/**
 * @brief Load 32 bits from a little-endian source.
 *
 * @param[in] src The source value.
 * @return The loaded value.
 */
static uint32_t load32_le(const uint8_t *src)
{
    return ((uint32_t)src[0U]) |
           ((uint32_t)src[1U] << 8U) |
           ((uint32_t)src[2U] << 16U) |
           ((uint32_t)src[3U] << 24U);
}

/**
 * @brief Load 24 bits from a little-endian source.
 *
 * @param[in] src The source value.
 * @return The loaded value.
 */
static uint32_t load24_le(const uint8_t *src)
{
    return ((uint32_t)src[0U]) |
           ((uint32_t)src[1U] << 8U) |
           ((uint32_t)src[2U] << 16U);
}

/**
 * @brief Portable arithmetic right shift for int64_t (toward -infinity).
 */


static int64_t fe25519_asr64(int64_t value, uint32_t shift)
{
    uint64_t u = (uint64_t)value;
    uint64_t shifted = 0U;

    if(shift == 0U) {
        return value;
    }
    /* Field reduction only uses arithmetic shifts of 25 or 26. */
    if(value >= 0) {
        switch(shift) {
        case 25U: shifted = u >> 25U; break;
        case 26U: shifted = u >> 26U; break;
        default: shifted = 0U; break;
        }
        return (int64_t)shifted;
    }
    switch(shift) {
    case 25U: shifted = ~((~u) >> 25U); break;
    case 26U: shifted = ~((~u) >> 26U); break;
    default: shifted = ~0ULL; break;
    }
    return (int64_t)shifted;
}


/**
 * @brief Copy the fe25519_t.
 *
 * @param[out] dst The destination value.
 * @param[in] src The source value.
 */
static void fe25519_copy(fe25519_t *dst, const fe25519_t *src)
{
    *(dst) = *(src);
}

/**
 * @brief Zero the fe25519_t.
 *
 * @param[in] a The a value.
 */
static void fe25519_zero(fe25519_t *a)
{
    noxtls_secure_zero((a), sizeof(*(a)));
}

/**
 * @brief One the fe25519_t.
 *
 * @param[in] a The a value.
 */
static void fe25519_one(fe25519_t *a)
{
    fe25519_zero(a);
    a->v[0U] = 1;
}

/**
 * @brief From little-endian to fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] in The input value.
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

    carry = fe25519_asr64(h9 + (int64_t)(1ULL << 24U), 25U);
    h0 += carry * (int64_t)19;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h9 -= (int64_t)csh; }
    carry = fe25519_asr64(h1 + (int64_t)(1ULL << 24U), 25U);
    h2 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h1 -= (int64_t)csh; }
    carry = fe25519_asr64(h3 + (int64_t)(1ULL << 24U), 25U);
    h4 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h3 -= (int64_t)csh; }
    carry = fe25519_asr64(h5 + (int64_t)(1ULL << 24U), 25U);
    h6 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h5 -= (int64_t)csh; }
    carry = fe25519_asr64(h7 + (int64_t)(1ULL << 24U), 25U);
    h8 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h7 -= (int64_t)csh; }

    carry = fe25519_asr64(h0 + (int64_t)(1ULL << 25U), 26U);
    h1 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h0 -= (int64_t)csh; }
    carry = fe25519_asr64(h2 + (int64_t)(1ULL << 25U), 26U);
    h3 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h2 -= (int64_t)csh; }
    carry = fe25519_asr64(h4 + (int64_t)(1ULL << 25U), 26U);
    h5 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h4 -= (int64_t)csh; }
    carry = fe25519_asr64(h6 + (int64_t)(1ULL << 25U), 26U);
    h7 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h6 -= (int64_t)csh; }
    carry = fe25519_asr64(h8 + (int64_t)(1ULL << 25U), 26U);
    h9 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h8 -= (int64_t)csh; }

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
 * @brief To little-endian from fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] in The input value.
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

    q = fe25519_asr64(((int64_t)19 * h9) + (int64_t)(1ULL << 24U), 25U);
    q = fe25519_asr64(h0 + q, 26U);
    q = fe25519_asr64(h1 + q, 25U);
    q = fe25519_asr64(h2 + q, 26U);
    q = fe25519_asr64(h3 + q, 25U);
    q = fe25519_asr64(h4 + q, 26U);
    q = fe25519_asr64(h5 + q, 25U);
    q = fe25519_asr64(h6 + q, 26U);
    q = fe25519_asr64(h7 + q, 25U);
    q = fe25519_asr64(h8 + q, 26U);
    q = fe25519_asr64(h9 + q, 25U);

    h0 += (int64_t)19 * q;

    carry = fe25519_asr64(h0, 26U);
    h1 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h0 -= (int64_t)csh; }
    carry = fe25519_asr64(h1, 25U);
    h2 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h1 -= (int64_t)csh; }
    carry = fe25519_asr64(h2, 26U);
    h3 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h2 -= (int64_t)csh; }
    carry = fe25519_asr64(h3, 25U);
    h4 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h3 -= (int64_t)csh; }
    carry = fe25519_asr64(h4, 26U);
    h5 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h4 -= (int64_t)csh; }
    carry = fe25519_asr64(h5, 25U);
    h6 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h5 -= (int64_t)csh; }
    carry = fe25519_asr64(h6, 26U);
    h7 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h6 -= (int64_t)csh; }
    carry = fe25519_asr64(h7, 25U);
    h8 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h7 -= (int64_t)csh; }
    carry = fe25519_asr64(h8, 26U);
    h9 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h8 -= (int64_t)csh; }
    carry = fe25519_asr64(h9, 25U);
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h9 -= (int64_t)csh; }

    out[0U] = (uint8_t)h0;
    { uint64_t b = (uint64_t)h0; b >>= 8U; out[1U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h0; b >>= 16U; out[2U] = (uint8_t)b; }
    { uint64_t b = ((uint64_t)h0 >> 24U) | ((uint64_t)h1 << 2U); out[3U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h1; b >>= 6U; out[4U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h1; b >>= 14U; out[5U] = (uint8_t)b; }
    { uint64_t b = ((uint64_t)h1 >> 22U) | ((uint64_t)h2 << 3U); out[6U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h2; b >>= 5U; out[7U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h2; b >>= 13U; out[8U] = (uint8_t)b; }
    { uint64_t b = ((uint64_t)h2 >> 21U) | ((uint64_t)h3 << 5U); out[9U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h3; b >>= 3U; out[10U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h3; b >>= 11U; out[11U] = (uint8_t)b; }
    { uint64_t b = ((uint64_t)h3 >> 19U) | ((uint64_t)h4 << 6U); out[12U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h4; b >>= 2U; out[13U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h4; b >>= 10U; out[14U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h4; b >>= 18U; out[15U] = (uint8_t)b; }
    out[16U] = (uint8_t)h5;
    { uint64_t b = (uint64_t)h5; b >>= 8U; out[17U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h5; b >>= 16U; out[18U] = (uint8_t)b; }
    { uint64_t b = ((uint64_t)h5 >> 24U) | ((uint64_t)h6 << 1U); out[19U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h6; b >>= 7U; out[20U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h6; b >>= 15U; out[21U] = (uint8_t)b; }
    { uint64_t b = ((uint64_t)h6 >> 23U) | ((uint64_t)h7 << 3U); out[22U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h7; b >>= 5U; out[23U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h7; b >>= 13U; out[24U] = (uint8_t)b; }
    { uint64_t b = ((uint64_t)h7 >> 21U) | ((uint64_t)h8 << 4U); out[25U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h8; b >>= 4U; out[26U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h8; b >>= 12U; out[27U] = (uint8_t)b; }
    { uint64_t b = ((uint64_t)h8 >> 20U) | ((uint64_t)h9 << 6U); out[28U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h9; b >>= 2U; out[29U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h9; b >>= 10U; out[30U] = (uint8_t)b; }
    { uint64_t b = (uint64_t)h9; b >>= 18U; out[31U] = (uint8_t)b; }
    out[31U] &= (uint8_t)NOXTLS_X25519_RESULT_HIGH_CLEAR;
}

/**
 * @brief Conditional swap the fe25519_t.
 *
 * @param[in] swap The swap value.
 * @param[in] a The a value.
 * @param[in] b The b value.
 */
static void fe25519_cswap(uint8_t swap, fe25519_t *a, fe25519_t *b)
{
    uint32_t swap_bit = (uint32_t)swap;
    swap_bit &= 1U;
    uint32_t mask = 0U - swap_bit;
    uint32_t i = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        uint32_t ai = (uint32_t)a->v[i];
        uint32_t bi = (uint32_t)b->v[i];
        uint32_t xored = ai ^ bi;
        uint32_t d = mask & xored;
        uint32_t a_new = ai ^ d;
        uint32_t b_new = bi ^ d;
        a->v[i] = (int32_t)a_new;
        b->v[i] = (int32_t)b_new;
    }
}

/**
 * @brief Add the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 * @param[in] b The b value.
 */
static void fe25519_add(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    uint32_t i = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        out->v[i] = a->v[i] + b->v[i];
    }
}

/**
 * @brief Subtract the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 * @param[in] b The b value.
 */
static void fe25519_sub(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    uint32_t i = 0U;

    for(i = 0U; i < X25519_FE_LIMBS; i += 1U) {
        out->v[i] = a->v[i] - b->v[i];
    }
}

/**
 * @brief Multiply the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 * @param[in] b The b value.
 */
static void fe25519_mul(fe25519_t *out, const fe25519_t *a, const fe25519_t *b)
{
    const int64_t f0 = a->v[0U];
    const int64_t f1 = a->v[1U];
    const int64_t f2 = a->v[2U];
    const int64_t f3 = a->v[3U];
    const int64_t f4 = a->v[4U];
    const int64_t f5 = a->v[5U];
    const int64_t f6 = a->v[6U];
    const int64_t f7 = a->v[7U];
    const int64_t f8 = a->v[8U];
    const int64_t f9 = a->v[9U];
    const int64_t g0 = b->v[0U];
    const int64_t g1 = b->v[1U];
    const int64_t g2 = b->v[2U];
    const int64_t g3 = b->v[3U];
    const int64_t g4 = b->v[4U];
    const int64_t g5 = b->v[5U];
    const int64_t g6 = b->v[6U];
    const int64_t g7 = b->v[7U];
    const int64_t g8 = b->v[8U];
    const int64_t g9 = b->v[9U];
    const int64_t g1_19 = ((int64_t)19 * g1);
    const int64_t g2_19 = ((int64_t)19 * g2);
    const int64_t g3_19 = ((int64_t)19 * g3);
    const int64_t g4_19 = ((int64_t)19 * g4);
    const int64_t g5_19 = ((int64_t)19 * g5);
    const int64_t g6_19 = ((int64_t)19 * g6);
    const int64_t g7_19 = ((int64_t)19 * g7);
    const int64_t g8_19 = ((int64_t)19 * g8);
    const int64_t g9_19 = ((int64_t)19 * g9);
    const int64_t f1_2 = ((int64_t)2 * f1);
    const int64_t f3_2 = ((int64_t)2 * f3);
    const int64_t f5_2 = ((int64_t)2 * f5);
    const int64_t f7_2 = ((int64_t)2 * f7);
    const int64_t f9_2 = ((int64_t)2 * f9);
    int64_t h0 = (f0 * g0) + (f1_2 * g9_19) + (f2 * g8_19) + (f3_2 * g7_19) + (f4 * g6_19) + (f5_2 * g5_19) + (f6 * g4_19) + (f7_2 * g3_19) + (f8 * g2_19) + (f9_2 * g1_19);
    int64_t h1 = (f0 * g1) + (f1 * g0) + (f2 * g9_19) + (f3 * g8_19) + (f4 * g7_19) + (f5 * g6_19) + (f6 * g5_19) + (f7 * g4_19) + (f8 * g3_19) + (f9 * g2_19);
    int64_t h2 = (f0 * g2) + (f1_2 * g1) + (f2 * g0) + (f3_2 * g9_19) + (f4 * g8_19) + (f5_2 * g7_19) + (f6 * g6_19) + (f7_2 * g5_19) + (f8 * g4_19) + (f9_2 * g3_19);
    int64_t h3 = (f0 * g3) + (f1 * g2) + (f2 * g1) + (f3 * g0) + (f4 * g9_19) + (f5 * g8_19) + (f6 * g7_19) + (f7 * g6_19) + (f8 * g5_19) + (f9 * g4_19);
    int64_t h4 = (f0 * g4) + (f1_2 * g3) + (f2 * g2) + (f3_2 * g1) + (f4 * g0) + (f5_2 * g9_19) + (f6 * g8_19) + (f7_2 * g7_19) + (f8 * g6_19) + (f9_2 * g5_19);
    int64_t h5 = (f0 * g5) + (f1 * g4) + (f2 * g3) + (f3 * g2) + (f4 * g1) + (f5 * g0) + (f6 * g9_19) + (f7 * g8_19) + (f8 * g7_19) + (f9 * g6_19);
    int64_t h6 = (f0 * g6) + (f1_2 * g5) + (f2 * g4) + (f3_2 * g3) + (f4 * g2) + (f5_2 * g1) + (f6 * g0) + (f7_2 * g9_19) + (f8 * g8_19) + (f9_2 * g7_19);
    int64_t h7 = (f0 * g7) + (f1 * g6) + (f2 * g5) + (f3 * g4) + (f4 * g3) + (f5 * g2) + (f6 * g1) + (f7 * g0) + (f8 * g9_19) + (f9 * g8_19);
    int64_t h8 = (f0 * g8) + (f1_2 * g7) + (f2 * g6) + (f3_2 * g5) + (f4 * g4) + (f5_2 * g3) + (f6 * g2) + (f7_2 * g1) + (f8 * g0) + (f9_2 * g9_19);
    int64_t h9 = (f0 * g9) + (f1 * g8) + (f2 * g7) + (f3 * g6) + (f4 * g5) + (f5 * g4) + (f6 * g3) + (f7 * g2) + (f8 * g1) + (f9 * g0);
    int64_t carry = 0;

    carry = fe25519_asr64(h0 + (int64_t)(1ULL << 25U), 26U);
    h1 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h0 -= (int64_t)csh; }
    carry = fe25519_asr64(h4 + (int64_t)(1ULL << 25U), 26U);
    h5 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h4 -= (int64_t)csh; }

    carry = fe25519_asr64(h1 + (int64_t)(1ULL << 24U), 25U);
    h2 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h1 -= (int64_t)csh; }
    carry = fe25519_asr64(h5 + (int64_t)(1ULL << 24U), 25U);
    h6 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h5 -= (int64_t)csh; }

    carry = fe25519_asr64(h2 + (int64_t)(1ULL << 25U), 26U);
    h3 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h2 -= (int64_t)csh; }
    carry = fe25519_asr64(h6 + (int64_t)(1ULL << 25U), 26U);
    h7 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h6 -= (int64_t)csh; }

    carry = fe25519_asr64(h3 + (int64_t)(1ULL << 24U), 25U);
    h4 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h3 -= (int64_t)csh; }
    carry = fe25519_asr64(h7 + (int64_t)(1ULL << 24U), 25U);
    h8 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h7 -= (int64_t)csh; }

    carry = fe25519_asr64(h4 + (int64_t)(1ULL << 25U), 26U);
    h5 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h4 -= (int64_t)csh; }
    carry = fe25519_asr64(h8 + (int64_t)(1ULL << 25U), 26U);
    h9 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h8 -= (int64_t)csh; }

    carry = fe25519_asr64(h9 + (int64_t)(1ULL << 24U), 25U);
    h0 += carry * (int64_t)19;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h9 -= (int64_t)csh; }
    carry = fe25519_asr64(h0 + (int64_t)(1ULL << 25U), 26U);
    h1 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h0 -= (int64_t)csh; }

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
 * @brief Square the fe25519_t.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 */
static void fe25519_sq(fe25519_t *out, const fe25519_t *a)
{
    fe25519_mul(out, a, a);
}

/**
 * @brief Multiply the fe25519_t by a small constant.
 *
 * @param[out] out The output value.
 * @param[in] a The a value.
 * @param[in] c The c value.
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

    carry = fe25519_asr64(h0 + (int64_t)(1ULL << 25U), 26U);
    h1 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h0 -= (int64_t)csh; }
    carry = fe25519_asr64(h4 + (int64_t)(1ULL << 25U), 26U);
    h5 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h4 -= (int64_t)csh; }

    carry = fe25519_asr64(h1 + (int64_t)(1ULL << 24U), 25U);
    h2 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h1 -= (int64_t)csh; }
    carry = fe25519_asr64(h5 + (int64_t)(1ULL << 24U), 25U);
    h6 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h5 -= (int64_t)csh; }

    carry = fe25519_asr64(h2 + (int64_t)(1ULL << 25U), 26U);
    h3 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h2 -= (int64_t)csh; }
    carry = fe25519_asr64(h6 + (int64_t)(1ULL << 25U), 26U);
    h7 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h6 -= (int64_t)csh; }

    carry = fe25519_asr64(h3 + (int64_t)(1ULL << 24U), 25U);
    h4 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h3 -= (int64_t)csh; }
    carry = fe25519_asr64(h7 + (int64_t)(1ULL << 24U), 25U);
    h8 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h7 -= (int64_t)csh; }

    carry = fe25519_asr64(h4 + (int64_t)(1ULL << 25U), 26U);
    h5 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h4 -= (int64_t)csh; }
    carry = fe25519_asr64(h8 + (int64_t)(1ULL << 25U), 26U);
    h9 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h8 -= (int64_t)csh; }

    carry = fe25519_asr64(h9 + (int64_t)(1ULL << 24U), 25U);
    h0 += carry * (int64_t)19;
    { uint64_t csh = (uint64_t)carry; csh <<= 25U; h9 -= (int64_t)csh; }
    carry = fe25519_asr64(h0 + (int64_t)(1ULL << 25U), 26U);
    h1 += carry;
    { uint64_t csh = (uint64_t)carry; csh <<= 26U; h0 -= (int64_t)csh; }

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
    static const uint8_t x25519_s_bit8[8] = {0x01U,0x02U,0x04U,0x08U,0x10U,0x20U,0x40U,0x80U};
        uint8_t k_t = ((k_clamped[(uint32_t)ti >> 3U] & x25519_s_bit8[ti & 7U]) != 0U) ? 1U : 0U;
        swap ^= k_t;
        fe25519_cswap(swap, &x2, &x3);
        fe25519_cswap(swap, &z2, &z3);
        swap = k_t;

        /*
         * RFC 7748 ladder step with the same field operations as before, on
         * four temporaries (ta..td) instead of twelve:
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

    fe25519_cswap(swap, &x2, &x3);
    fe25519_cswap(swap, &z2, &z3);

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

#endif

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
 * @return None.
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
    if((private_key == NULL) || (public_key == NULL)) { return NOXTLS_RETURN_NULL; }
#if NOXTLS_FEATURE_CC13XX_X25519_ACCEL
    const noxtls_return_t native = noxtls_cc13xx_x25519(private_key, base_point, public_key);
    if (native != NOXTLS_RETURN_NOT_SUPPORTED) { return native; }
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

    if((private_key == NULL) || (peer_public_key == NULL) || (shared_secret == NULL)) { return NOXTLS_RETURN_NULL; }
#if NOXTLS_FEATURE_CC13XX_X25519_ACCEL
    rc = noxtls_cc13xx_x25519(private_key, peer_public_key, shared_secret);
    if (rc == NOXTLS_RETURN_NOT_SUPPORTED) {
        rc = x25519_scalar_mult_wiped(private_key, peer_public_key, shared_secret);
    }
#else
    rc = x25519_scalar_mult_wiped(private_key, peer_public_key, shared_secret);
#endif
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

    if((private_key == NULL) || (public_key == NULL)) { return NOXTLS_RETURN_NULL; }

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

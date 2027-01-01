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
* File:    noxtls_ecc_p256_fast.h
* Summary: secp256r1 scalar multiplication on 32-bit limbs
*
*
*****************************************************************************/

/*
 * Private implementation unit of noxtls_ecc.c (included once, there, after the
 * common ECC helpers; not a public header and not compiled on its own).
 *
 * Field elements are 8 little-endian 32-bit limbs, always fully reduced
 * (< p) between operations; big-endian octets are converted only at the API
 * boundary. Points are Jacobian (X/Z^2, Y/Z^3); Z == 0 is the identity.
 *
 * Secret scalars (noxtls_ecc_point_multiply: key generation, ECDH, ECDSA
 * nonces):
 *   - variable base: signed 5-bit Booth windows over a 16-entry table,
 *   - generator: fixed-base comb over a read-only affine table
 *     (NOXTLS_ECC_P256_FLASH_PRECOMPUTE),
 *   both with a fixed sequence of field operations, constant-time table
 *   selection (every entry is read) and no branch or memory index that
 *   depends on the scalar or on an intermediate value. The addition formulas
 *   are made exception-free by masked selection: an identity operand selects
 *   the other operand, and the one addition that can meet P + P for some
 *   scalar (the last one, see p256f_mul_var()) also computes the doubling and
 *   selects it.
 *
 * Public scalars (noxtls_ecc_point_muladd: ECDSA verification): interleaved
 * width-5 wNAF with the comb columns of the generator, VARIABLE TIME. Never
 * call the *_vartime functions with secret data.
 *
 * All field and point temporaries live in one workspace (p256f_ws_t) that the
 * entry points wipe once, on every path, instead of after every field
 * operation.
 */

#ifndef NOXTLS_ECC_P256_FAST_H_
#define NOXTLS_ECC_P256_FAST_H_

#ifdef __cplusplus
extern "C" {
#endif

#define P256F_LIMBS      8U
#define P256F_PROD_LIMBS 16U
#define P256F_BITS       256U

/* Signed 5-bit Booth windows: 52 windows cover 260 bits. */
#define P256F_WINDOW      5U
#define P256F_WINDOWS     52U
#define P256F_TABLE_LEN   16U

/* Public-scalar wNAF width: odd multiples 1, 3, ..., 15. */
#define P256F_WNAF_WIDTH  5U
#define P256F_WNAF_TABLE  8U
#define P256F_WNAF_LEN    (P256F_BITS + 1U)

#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE
#define P256F_COMB_W       ((uint32_t)NOXTLS_ECC_P256_COMB_WIDTH)
/* Columns: the comb covers W * D >= 256 scalar bits (bits at or above 256 read as 0). */
#define P256F_COMB_D       (((P256F_BITS + P256F_COMB_W) - 1U) / P256F_COMB_W)
#define P256F_COMB_ENTRIES ((1U << P256F_COMB_W) - 1U)
#include "noxtls_p256_comb_g.h"
#endif

/* Bias that keeps the signed limb sums of the reduction non-negative. */
#define P256F_BIAS      INT64_C(0x10000000000)   /* 2^40 */
#define P256F_BIAS_HIGH ((int64_t)256)

/* 32-bit Arm (Thumb-2 or Arm state) with GCC or Clang: carry chains in assembly; with the
 * DSP extension also UMAAL for the limb products. */
#if NOXTLS_ECC_P256_ASM && defined(__GNUC__) && defined(__arm__) && \
    (defined(__thumb2__) || !defined(__thumb__))
#define P256F_USE_ARM_ASM 1
#else
#define P256F_USE_ARM_ASM 0
#endif
#if P256F_USE_ARM_ASM && defined(__ARM_FEATURE_DSP)
#define P256F_USE_UMAAL 1
#define P256F_USE_MONT  1
#else
#define P256F_USE_UMAAL 0
#define P256F_USE_MONT  0
#endif
#ifndef NOXTLS_ECC_P256_LIMB64
#if !P256F_USE_ARM_ASM && defined(__SIZEOF_INT128__)
#define NOXTLS_ECC_P256_LIMB64 1
#else
#define NOXTLS_ECC_P256_LIMB64 0
#endif
#endif
#if defined(__GNUC__) && !defined(__clang__)
#define P256F_UNROLL4  _Pragma("GCC unroll 4")
#define P256F_UNROLL8  _Pragma("GCC unroll 8")
#define P256F_UNROLL16 _Pragma("GCC unroll 16")
#else
#define P256F_UNROLL4
#define P256F_UNROLL8
#define P256F_UNROLL16
#endif
#if defined(__GNUC__)
#define P256F_INLINE static inline __attribute__((always_inline))
#else
#define P256F_INLINE static
#endif

typedef struct {
    uint32_t X[P256F_LIMBS];
    uint32_t Y[P256F_LIMBS];
    uint32_t Z[P256F_LIMBS];
} p256f_jac_t;

typedef struct {
    uint32_t x[P256F_LIMBS];
    uint32_t y[P256F_LIMBS];
} p256f_aff_t;

/* Every temporary of the field and point arithmetic. */
typedef struct {
    uint32_t prod[P256F_PROD_LIMBS];
    uint32_t t0[P256F_LIMBS];
    uint32_t t1[P256F_LIMBS];
    uint32_t t2[P256F_LIMBS];
    uint32_t t3[P256F_LIMBS];
    uint32_t t4[P256F_LIMBS];
    uint32_t t5[P256F_LIMBS];
    uint32_t t6[P256F_LIMBS];
    uint32_t t7[P256F_LIMBS];
    uint32_t t8[P256F_LIMBS];
    p256f_jac_t sum;    /* raw result of an addition */
    p256f_jac_t dbl;    /* doubling computed next to the last addition */
    p256f_jac_t sel;    /* selected table entry */
    uint32_t blind[3][P256F_LIMBS];   /* l, l^2, l^3 of the fixed-base randomization */
} p256f_ws_t;

static const uint32_t s_p256f_p[P256F_LIMBS] = {
    0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000001U, 0xFFFFFFFFU
};

#if P256F_USE_MONT
/* Field element 1 in Montgomery form: R = 2^256 mod p. */
static const uint32_t s_p256f_one[P256F_LIMBS] = {
    0x00000001U, 0x00000000U, 0x00000000U, 0xFFFFFFFFU,
    0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFEU, 0x00000000U
};

/* R^2 mod p (to convert standard-domain limbs into Montgomery form). */
static const uint32_t s_p256f_r2[P256F_LIMBS] = {
    0x00000003U, 0x00000000U, 0xFFFFFFFFU, 0xFFFFFFFBU,
    0xFFFFFFFEU, 0xFFFFFFFFU, 0xFFFFFFFDU, 0x00000004U
};

/* R^3 mod p (to re-enter Montgomery form after binary GCD inversion). */
static const uint32_t s_p256f_r3[P256F_LIMBS] = {
    0x0000000AU, 0xFFFFFFFDU, 0xFFFFFFF7U, 0xFFFFFFEDU,
    0xFFFFFFFCU, 0x00000005U, 0x00000001U, 0x00000018U
};

/* Standard integer 1 (to convert Montgomery limbs back to standard form). */
static const uint32_t s_p256f_std_one[P256F_LIMBS] = {
    0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U
};
#else
static const uint32_t s_p256f_one[P256F_LIMBS] = {
    0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U
};
#endif

/* The generator (also entry 1 of every comb table). */
static const p256f_aff_t s_p256f_g = {
    { 0xD898C296U, 0xF4A13945U, 0x2DEB33A0U, 0x77037D81U, 0x63A440F2U, 0xF8BCE6E5U, 0xE12C4247U, 0x6B17D1F2U },
    { 0x37BF51F5U, 0xCBB64068U, 0x6B315ECEU, 0x2BCE3357U, 0x7C0F9E16U, 0x8EE7EB4AU, 0xFE1A7F9BU, 0x4FE342E2U }
};

/* ------------------------------------------------------------------------- */
/* Word helpers                                                               */
/* ------------------------------------------------------------------------- */

/**
 * @internal
 * @brief All-ones when @p v is zero, else 0 (constant time).
 * @param v V parameter.
 * @return Computed result or status value.
 */
P256F_INLINE uint32_t p256f_mask_is_zero_u32(uint32_t v)
{
    const uint32_t w = ecc_ct_barrier_u32(v);
    const uint32_t nz = (w | ((uint32_t)0U - w)) >> 31U;

    return nz - 1U;
}

/**
 * @internal
 * @brief All-ones when the field element is zero, else 0 (constant time).
 * @param a A input.
 * @return Computed result or status value.
 */
static uint32_t p256f_mask_is_zero(const uint32_t a[P256F_LIMBS])
{
    uint32_t acc = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        acc |= a[i];
    }
    return p256f_mask_is_zero_u32(acc);
}

/**
 * @internal
 * @brief Fast P-256 copy.
 * @param r R parameter.
 * @param a A input.
 */
static void p256f_copy(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        r[i] = a[i];
    }
}

/**
 * @internal
 * @brief Fast P-256 set small.
 * @param r R parameter.
 * @param v V parameter.
 */
static void p256f_set_small(uint32_t r[P256F_LIMBS], uint32_t v)
{
    uint32_t i;

    r[0] = v;
    for(i = 1U; i < P256F_LIMBS; i += 1U) {
        r[i] = 0U;
    }
}

/**
 * @internal
 * @brief r = mask ? a : r for @p count words; @p mask is all-ones or 0 (constant time).
 * @param r R parameter.
 * @param a A input.
 * @param count Count parameter.
 * @param mask Mask parameter.
 */
static void p256f_cmov_words(uint32_t *r, const uint32_t *a, uint32_t count, uint32_t mask)
{
    uint32_t i;

    for(i = 0U; i < count; i += 1U) {
        r[i] ^= (r[i] ^ a[i]) & mask;
    }
}

/**
 * @internal
 * @brief Big-endian 32 octets to limbs (no reduction).
 * @param r R parameter.
 * @param in Input buffer or value.
 */
static void p256f_from_be(uint32_t r[P256F_LIMBS], const uint8_t *in)
{
    uint32_t k;

    for(k = 0U; k < P256F_LIMBS; k += 1U) {
        const uint32_t o = 32U - (4U * (k + 1U));
        r[k] = ((uint32_t)in[o] << 24U) | ((uint32_t)in[o + 1U] << 16U) |
               ((uint32_t)in[o + 2U] << 8U) | (uint32_t)in[o + 3U];
    }
}

/**
 * @internal
 * @brief Limbs to big-endian 32 octets.
 * @param out Output buffer or value.
 * @param a A input.
 */
static void p256f_to_be(uint8_t *out, const uint32_t a[P256F_LIMBS])
{
    uint32_t k;

    for(k = 0U; k < P256F_LIMBS; k += 1U) {
        const uint32_t o = 32U - (4U * (k + 1U));
        out[o] = (uint8_t)(a[k] >> 24U);
        out[o + 1U] = (uint8_t)((a[k] >> 16U) & 0xFFU);
        out[o + 2U] = (uint8_t)((a[k] >> 8U) & 0xFFU);
        out[o + 3U] = (uint8_t)(a[k] & 0xFFU);
    }
}

/* ------------------------------------------------------------------------- */
/* Field arithmetic mod p = 2^256 - 2^224 + 2^192 + 2^96 - 1                   */
/* ------------------------------------------------------------------------- */

#if P256F_USE_ARM_ASM
/* One limb of a carry chain: r[i] = a[i] op b[i], pointers post-incremented. */
#define P256F_ASM_LIMB3(op) \
    "ldr %[t0], [%[a]], #4\n\t" \
    "ldr %[t1], [%[b]], #4\n\t" \
    #op " %[t0], %[t0], %[t1]\n\t" \
    "str %[t0], [%[r]], #4\n\t"
/* One limb of r[i] = r[i] op reg. */
#define P256F_ASM_LIMB_REG(op, reg) \
    "ldr %[t0], [%[r]]\n\t" \
    #op " %[t0], %[t0], %[" #reg "]\n\t" \
    "str %[t0], [%[r]], #4\n\t"
/* One limb of a compare chain: flags of a[i] - reg - borrow. */
#define P256F_ASM_CMP_REG(op, reg) \
    "ldr %[t0], [%[a]], #4\n\t" \
    #op " %[t0], %[t0], %[" #reg "]\n\t"
#endif

#if NOXTLS_ECC_P256_LIMB64
typedef unsigned __int128 p256f_u128_t;
typedef __int128 p256f_i128_t;

static const uint64_t s_p256f_p64[4U] = {
    UINT64_C(0xFFFFFFFFFFFFFFFF),
    UINT64_C(0x00000000FFFFFFFF),
    UINT64_C(0x0000000000000000),
    UINT64_C(0xFFFFFFFF00000001)
};

/**
 * @internal
 * @brief Fast P-256 load 64-bit unsigned.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
P256F_INLINE void p256f_load_u64(uint64_t out[4U], const uint32_t *in)
{
    out[0U] = (uint64_t)in[0U] | ((uint64_t)in[1U] << 32U);
    out[1U] = (uint64_t)in[2U] | ((uint64_t)in[3U] << 32U);
    out[2U] = (uint64_t)in[4U] | ((uint64_t)in[5U] << 32U);
    out[3U] = (uint64_t)in[6U] | ((uint64_t)in[7U] << 32U);
}

/**
 * @internal
 * @brief Fast P-256 store 64-bit unsigned.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
P256F_INLINE void p256f_store_u64(uint32_t *out, const uint64_t in[4U])
{
    out[0U] = (uint32_t)in[0U];
    out[1U] = (uint32_t)(in[0U] >> 32U);
    out[2U] = (uint32_t)in[1U];
    out[3U] = (uint32_t)(in[1U] >> 32U);
    out[4U] = (uint32_t)in[2U];
    out[5U] = (uint32_t)(in[2U] >> 32U);
    out[6U] = (uint32_t)in[3U];
    out[7U] = (uint32_t)(in[3U] >> 32U);
}
#endif

#if !P256F_USE_ARM_ASM
/**
 * @internal
 * @brief r = a + b over 8 limbs; returns the carry (0 or 1). r may alias a or b.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @return Computed result or status value.
 */
P256F_INLINE uint32_t p256f_add_n(uint32_t *r, const uint32_t *a, const uint32_t *b)
{
#if NOXTLS_ECC_P256_LIMB64
    uint64_t a64[4U];
    uint64_t b64[4U];
    uint64_t r64[4U];
    p256f_u128_t carry = 0U;
    uint32_t i;

    p256f_load_u64(a64, a);
    p256f_load_u64(b64, b);
    P256F_UNROLL4
    for(i = 0U; i < 4U; i += 1U) {
        carry += (p256f_u128_t)a64[i] + (p256f_u128_t)b64[i];
        r64[i] = (uint64_t)carry;
        carry >>= 64U;
    }
    p256f_store_u64(r, r64);
    return (uint32_t)carry;
#else
    uint64_t carry = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        carry += (uint64_t)a[i] + (uint64_t)b[i];
        r[i] = (uint32_t)(carry & 0xFFFFFFFFU);
        carry >>= 32U;
    }
    return (uint32_t)carry;
#endif
}
#endif /* !P256F_USE_ARM_ASM */

/**
 * @internal
 * @brief r = a - b over 8 limbs; returns all-ones when it borrowed (a < b), else 0. r may alias a or b.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @return Computed result or status value.
 */
P256F_INLINE uint32_t p256f_sub_n(uint32_t *r, const uint32_t *a, const uint32_t *b)
{
#if P256F_USE_ARM_ASM
    uint32_t t0;
    uint32_t t1;
    uint32_t mask = 0U; /* written by the asm below; the init is for Rule 9.1 */
    const uint32_t zero = 0U;

    __asm__ volatile(
        P256F_ASM_LIMB3(subs)
        P256F_ASM_LIMB3(sbcs) P256F_ASM_LIMB3(sbcs) P256F_ASM_LIMB3(sbcs) P256F_ASM_LIMB3(sbcs)
        P256F_ASM_LIMB3(sbcs) P256F_ASM_LIMB3(sbcs) P256F_ASM_LIMB3(sbcs)
        "sbc %[c], %[z], %[z]\n\t"
        : [r] "+r" (r), [a] "+r" (a), [b] "+r" (b), [t0] "=&r" (t0), [t1] "=&r" (t1), [c] "=&r" (mask)
        : [z] "r" (zero)
        : "cc", "memory");
    return mask;
#elif NOXTLS_ECC_P256_LIMB64
    uint64_t a64[4U];
    uint64_t b64[4U];
    uint64_t r64[4U];
    p256f_u128_t borrow = 0U;
    uint32_t i;

    p256f_load_u64(a64, a);
    p256f_load_u64(b64, b);
    P256F_UNROLL4
    for(i = 0U; i < 4U; i += 1U) {
        const p256f_u128_t v = ((p256f_u128_t)a64[i] - (p256f_u128_t)b64[i]) - borrow;
        r64[i] = (uint64_t)v;
        borrow = (v >> 127U) & 1U;
    }
    p256f_store_u64(r, r64);
    return (uint32_t)0U - ecc_ct_barrier_u32((uint32_t)borrow);
#else
    uint64_t borrow = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        const uint64_t v = ((uint64_t)a[i] - (uint64_t)b[i]) - borrow;
        r[i] = (uint32_t)(v & 0xFFFFFFFFU);
        borrow = (v >> 63U) & 1U;
    }
    return (uint32_t)0U - ecc_ct_barrier_u32((uint32_t)borrow);
#endif
}

/**
 * @internal
 * @brief All-ones when a < p, else 0 (constant time).
 * @param a A input.
 * @return Computed result or status value.
 */
P256F_INLINE uint32_t p256f_lt_p(const uint32_t *a)
{
#if P256F_USE_ARM_ASM
    uint32_t t0;
    uint32_t mask = 0U; /* written by the asm below; the init is for Rule 9.1 */
    const uint32_t zero = 0U;
    const uint32_t ones = 0xFFFFFFFFU;
    const uint32_t one = 1U;

    /* p = { f, f, f, 0, 0, 0, 1, f } */
    __asm__ volatile(
        P256F_ASM_CMP_REG(subs, f)
        P256F_ASM_CMP_REG(sbcs, f) P256F_ASM_CMP_REG(sbcs, f)
        P256F_ASM_CMP_REG(sbcs, z) P256F_ASM_CMP_REG(sbcs, z) P256F_ASM_CMP_REG(sbcs, z)
        P256F_ASM_CMP_REG(sbcs, e)
        P256F_ASM_CMP_REG(sbcs, f)
        "sbc %[c], %[z], %[z]\n\t"
        : [a] "+r" (a), [t0] "=&r" (t0), [c] "=&r" (mask)
        : [z] "r" (zero), [f] "r" (ones), [e] "r" (one)
        : "cc", "memory");   /* a[] is read: earlier stores to it must be done */
    return mask;
#elif NOXTLS_ECC_P256_LIMB64
    uint64_t a64[4U];
    p256f_u128_t borrow = 0U;
    uint32_t i;

    p256f_load_u64(a64, a);
    P256F_UNROLL4
    for(i = 0U; i < 4U; i += 1U) {
        const p256f_u128_t v = ((p256f_u128_t)a64[i] - (p256f_u128_t)s_p256f_p64[i]) - borrow;
        borrow = (v >> 127U) & 1U;
    }
    return (uint32_t)0U - ecc_ct_barrier_u32((uint32_t)borrow);
#else
    uint64_t borrow = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        const uint64_t v = ((uint64_t)a[i] - (uint64_t)s_p256f_p[i]) - borrow;
        borrow = (v >> 63U) & 1U;
    }
    return (uint32_t)0U - ecc_ct_barrier_u32((uint32_t)borrow);
#endif
}

/**
 * @internal
 * @brief r -= p & mask (mod 2^256); @p mask is all-ones or 0 (constant time).
 * @param r R parameter.
 * @param mask Mask parameter.
 */
P256F_INLINE void p256f_sub_p_masked(uint32_t *r, uint32_t mask)
{
#if P256F_USE_ARM_ASM
    uint32_t t0;
    const uint32_t zero = 0U;
    const uint32_t mask_e = mask & 1U;      /* p[6] = 1 */

    __asm__ volatile(
        P256F_ASM_LIMB_REG(subs, f)
        P256F_ASM_LIMB_REG(sbcs, f) P256F_ASM_LIMB_REG(sbcs, f)
        P256F_ASM_LIMB_REG(sbcs, z) P256F_ASM_LIMB_REG(sbcs, z) P256F_ASM_LIMB_REG(sbcs, z)
        P256F_ASM_LIMB_REG(sbcs, e)
        P256F_ASM_LIMB_REG(sbcs, f)
        : [r] "+r" (r), [t0] "=&r" (t0)
        : [z] "r" (zero), [f] "r" (mask), [e] "r" (mask_e)
        : "cc", "memory");
#elif NOXTLS_ECC_P256_LIMB64
    uint64_t r64[4U];
    const uint64_t m64 = (uint64_t)0U - (uint64_t)(mask & 1U);
    p256f_u128_t borrow = 0U;
    uint32_t i;

    p256f_load_u64(r64, r);
    P256F_UNROLL4
    for(i = 0U; i < 4U; i += 1U) {
        const p256f_u128_t v = ((p256f_u128_t)r64[i] - (p256f_u128_t)(s_p256f_p64[i] & m64)) - borrow;
        r64[i] = (uint64_t)v;
        borrow = (v >> 127U) & 1U;
    }
    p256f_store_u64(r, r64);
#else
    uint64_t borrow = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        const uint64_t v = ((uint64_t)r[i] - (uint64_t)(s_p256f_p[i] & mask)) - borrow;
        r[i] = (uint32_t)(v & 0xFFFFFFFFU);
        borrow = (v >> 63U) & 1U;
    }
#endif
}

#if !P256F_USE_ARM_ASM
/**
 * @internal
 * @brief r += p & mask (mod 2^256); @p mask is all-ones or 0 (constant time).
 * @param r R parameter.
 * @param mask Mask parameter.
 */
P256F_INLINE void p256f_add_p_masked(uint32_t *r, uint32_t mask)
{
#if NOXTLS_ECC_P256_LIMB64
    uint64_t r64[4U];
    const uint64_t m64 = (uint64_t)0U - (uint64_t)(mask & 1U);
    p256f_u128_t carry = 0U;
    uint32_t i;

    p256f_load_u64(r64, r);
    P256F_UNROLL4
    for(i = 0U; i < 4U; i += 1U) {
        carry += (p256f_u128_t)r64[i] + (p256f_u128_t)(s_p256f_p64[i] & m64);
        r64[i] = (uint64_t)carry;
        carry >>= 64U;
    }
    p256f_store_u64(r, r64);
#else
    uint64_t carry = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        carry += (uint64_t)r[i] + (uint64_t)(s_p256f_p[i] & mask);
        r[i] = (uint32_t)(carry & 0xFFFFFFFFU);
        carry >>= 32U;
    }
#endif
}
#endif /* !P256F_USE_ARM_ASM */

/**
 * @brief r = r - p when r >= p or @p carry is set (value carry * 2^256 + r < 2p), constant time.
 */
#if NOXTLS_ECC_P256_LIMB64
P256F_INLINE void p256f_cond_sub_p(uint32_t r[P256F_LIMBS], uint32_t carry)
#else
/**
 * @internal
 * @brief Fast P-256 cond sub p.
 * @param r R parameter.
 * @param carry Carry parameter.
 */
static void p256f_cond_sub_p(uint32_t r[P256F_LIMBS], uint32_t carry)
#endif
{
    const uint32_t lt = p256f_lt_p(r);
    const uint32_t mask = ((uint32_t)0U - ecc_ct_barrier_u32(carry)) | ~lt;

    p256f_sub_p_masked(r, mask);
}

#if P256F_USE_ARM_ASM
/* Constant-time in-register reduction of (r12, r11..r4) < 2p modulo p.
 * Clobbers r1, r2, r3, r12, cc; preserves r0. */
#define P256F_ARM_COND_SUB_P_R4_R11 \
    "mvn   r1, #0\n\t" \
    "mov.w r2, #1\n\t" \
    "mov.w r3, #0\n\t" \
    "subs  r4, r4, r1\n\t" \
    "sbcs  r5, r5, r1\n\t" \
    "sbcs  r6, r6, r1\n\t" \
    "sbcs  r7, r7, r3\n\t" \
    "sbcs  r8, r8, r3\n\t" \
    "sbcs  r9, r9, r3\n\t" \
    "sbcs  r10, r10, r2\n\t" \
    "sbcs  r11, r11, r1\n\t" \
    "sbcs  r12, r12, r3\n\t" \
    "sbc   r1, r1, r1\n\t" \
    "and   r2, r1, #1\n\t" \
    "adds  r4, r4, r1\n\t" \
    "adcs  r5, r5, r1\n\t" \
    "adcs  r6, r6, r1\n\t" \
    "adcs  r7, r7, r3\n\t" \
    "adcs  r8, r8, r3\n\t" \
    "adcs  r9, r9, r3\n\t" \
    "adcs  r10, r10, r2\n\t" \
    "adc   r11, r11, r1\n\t"

/** r = a + b mod p in registers (r may alias a or b), constant time. */
static __attribute__((naked, noinline)) void p256f_add(uint32_t r[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                       const uint32_t a[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                       const uint32_t b[P256F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "adds  r4, r4, r1\n\t"
        "adcs  r5, r5, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "adcs  r6, r6, r1\n\t"
        "adcs  r7, r7, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "adcs  r8, r8, r1\n\t"
        "adcs  r9, r9, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "adcs  r10, r10, r1\n\t"
        "adcs  r11, r11, r3\n\t"
        "mov.w r12, #0\n\t"
        "adc   r12, r12, #0\n\t"
        P256F_ARM_COND_SUB_P_R4_R11
        "stmia r0, {r4-r11}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = a - b mod p in registers (r may alias a or b), constant time.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static __attribute__((naked, noinline)) void p256f_sub(uint32_t r[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                       const uint32_t a[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                       const uint32_t b[P256F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "subs  r4, r4, r1\n\t"
        "sbcs  r5, r5, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "sbcs  r6, r6, r1\n\t"
        "sbcs  r7, r7, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "sbcs  r8, r8, r1\n\t"
        "sbcs  r9, r9, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "sbcs  r10, r10, r1\n\t"
        "sbcs  r11, r11, r3\n\t"
        "sbc   r1, r1, r1\n\t"
        "and   r2, r1, #1\n\t"
        "mov.w r3, #0\n\t"
        "adds  r4, r4, r1\n\t"
        "adcs  r5, r5, r1\n\t"
        "adcs  r6, r6, r1\n\t"
        "adcs  r7, r7, r3\n\t"
        "adcs  r8, r8, r3\n\t"
        "adcs  r9, r9, r3\n\t"
        "adcs  r10, r10, r2\n\t"
        "adc   r11, r11, r1\n\t"
        "stmia r0, {r4-r11}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = 2 * a mod p in registers (r may alias a), constant time.
 * @param r R parameter.
 * @param a A input.
 */
static __attribute__((naked, noinline)) void p256f_dbl2(uint32_t r[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                        const uint32_t a[P256F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "adds  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adcs  r8, r8, r8\n\t"
        "adcs  r9, r9, r9\n\t"
        "adcs  r10, r10, r10\n\t"
        "adcs  r11, r11, r11\n\t"
        "mov.w r12, #0\n\t"
        "adc   r12, r12, #0\n\t"
        P256F_ARM_COND_SUB_P_R4_R11
        "stmia r0, {r4-r11}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = 3 * a mod p in registers (r may alias a), constant time.
 * @param r R parameter.
 * @param a A input.
 */
static __attribute__((naked, noinline)) void p256f_mul3(uint32_t r[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                        const uint32_t a[P256F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r1, r4-r11, lr}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "adds  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adcs  r8, r8, r8\n\t"
        "adcs  r9, r9, r9\n\t"
        "adcs  r10, r10, r10\n\t"
        "adcs  r11, r11, r11\n\t"
        "mov.w r12, #0\n\t"
        "adc   r12, r12, #0\n\t"
        P256F_ARM_COND_SUB_P_R4_R11
        "ldr   r2, [sp, #0]\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "adds  r4, r4, r1\n\t"
        "adcs  r5, r5, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "adcs  r6, r6, r1\n\t"
        "adcs  r7, r7, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "adcs  r8, r8, r1\n\t"
        "adcs  r9, r9, r3\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "adcs  r10, r10, r1\n\t"
        "adcs  r11, r11, r3\n\t"
        "mov.w r12, #0\n\t"
        "adc   r12, r12, #0\n\t"
        P256F_ARM_COND_SUB_P_R4_R11
        "stmia r0, {r4-r11}\n\t"
        "add   sp, sp, #4\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = a - 2 * b mod p in registers (r may alias a or b), constant time.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static __attribute__((naked, noinline)) void p256f_sub_dbl(uint32_t r[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                           const uint32_t a[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                           const uint32_t b[P256F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r1, r4-r11, lr}\n\t"
        "ldmia r2, {r4-r11}\n\t"
        "adds  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adcs  r8, r8, r8\n\t"
        "adcs  r9, r9, r9\n\t"
        "adcs  r10, r10, r10\n\t"
        "adcs  r11, r11, r11\n\t"
        "mov.w r12, #0\n\t"
        "adc   r12, r12, #0\n\t"
        P256F_ARM_COND_SUB_P_R4_R11
        "ldr   r2, [sp, #0]\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "subs  r4, r1, r4\n\t"
        "sbcs  r5, r3, r5\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "sbcs  r6, r1, r6\n\t"
        "sbcs  r7, r3, r7\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "sbcs  r8, r1, r8\n\t"
        "sbcs  r9, r3, r9\n\t"
        "ldmia r2!, {r1, r3}\n\t"
        "sbcs  r10, r1, r10\n\t"
        "sbcs  r11, r3, r11\n\t"
        "sbc   r1, r1, r1\n\t"
        "and   r2, r1, #1\n\t"
        "mov.w r3, #0\n\t"
        "adds  r4, r4, r1\n\t"
        "adcs  r5, r5, r1\n\t"
        "adcs  r6, r6, r1\n\t"
        "adcs  r7, r7, r3\n\t"
        "adcs  r8, r8, r3\n\t"
        "adcs  r9, r9, r3\n\t"
        "adcs  r10, r10, r2\n\t"
        "adc   r11, r11, r1\n\t"
        "stmia r0, {r4-r11}\n\t"
        "add   sp, sp, #4\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = a / 2 mod p in registers (r may alias a), constant time.
 * @param r R parameter.
 * @param a A input.
 */
static __attribute__((naked, noinline)) void p256f_halve(uint32_t r[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                         const uint32_t a[P256F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "sbfx  r1, r4, #0, #1\n\t"
        "and   r2, r1, #1\n\t"
        "mov.w r3, #0\n\t"
        "adds  r4, r4, r1\n\t"
        "adcs  r5, r5, r1\n\t"
        "adcs  r6, r6, r1\n\t"
        "adcs  r7, r7, r3\n\t"
        "adcs  r8, r8, r3\n\t"
        "adcs  r9, r9, r3\n\t"
        "adcs  r10, r10, r2\n\t"
        "adcs  r11, r11, r1\n\t"
        "mov.w r12, #0\n\t"
        "adc   r12, r12, #0\n\t"
        "lsrs  r12, r12, #1\n\t"
        "rrxs  r11, r11\n\t"
        "rrxs  r10, r10\n\t"
        "rrxs  r9, r9\n\t"
        "rrxs  r8, r8\n\t"
        "rrxs  r7, r7\n\t"
        "rrxs  r6, r6\n\t"
        "rrxs  r5, r5\n\t"
        "rrx   r4, r4\n\t"
        "stmia r0, {r4-r11}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}
#else
/** r = a + b mod p (operands reduced; r may alias a or b). */
#if NOXTLS_ECC_P256_LIMB64
P256F_INLINE void p256f_add(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
#else
/**
 * @internal
 * @brief Fast P-256 add.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static void p256f_add(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
#endif
{
    const uint32_t carry = p256f_add_n(r, a, b);

    p256f_cond_sub_p(r, carry);
}

/** r = a - b mod p (operands reduced; r may alias a or b). */
#if NOXTLS_ECC_P256_LIMB64
P256F_INLINE void p256f_sub(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
#else
/**
 * @internal
 * @brief Fast P-256 sub.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static void p256f_sub(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
#endif
{
    const uint32_t borrow_mask = p256f_sub_n(r, a, b);

    p256f_add_p_masked(r, borrow_mask);
}

/**
 * @internal
 * @brief Fast P-256 dbl2.
 * @param r R parameter.
 * @param a A input.
 */
P256F_INLINE void p256f_dbl2(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    p256f_add(r, a, a);
}

/**
 * @internal
 * @brief Fast P-256 mul3.
 * @param r R parameter.
 * @param a A input.
 */
P256F_INLINE void p256f_mul3(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    uint32_t t[P256F_LIMBS];

    p256f_dbl2(t, a);
    p256f_add(r, a, t);
}

/**
 * @internal
 * @brief Fast P-256 sub dbl.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
P256F_INLINE void p256f_sub_dbl(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
{
    uint32_t t[P256F_LIMBS];

    p256f_dbl2(t, b);
    p256f_sub(r, a, t);
}

/**
 * @internal
 * @brief r = a / 2 mod p (operand reduced; r may alias a), constant time.
 * @param r R parameter.
 * @param a A input.
 */
static void p256f_halve(uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    const uint32_t mask = (uint32_t)0U - (a[0] & 1U);
    uint64_t carry = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        carry += (uint64_t)a[i] + (uint64_t)(s_p256f_p[i] & mask);
        r[i] = (uint32_t)(carry & 0xFFFFFFFFU);
        carry >>= 32U;
    }
    for(i = 0U; i < (P256F_LIMBS - 1U); i += 1U) {
        r[i] = (r[i] >> 1U) | (r[i + 1U] << 31U);
    }
    r[P256F_LIMBS - 1U] = (r[P256F_LIMBS - 1U] >> 1U) | ((uint32_t)carry << 31U);
}
#endif /* P256F_USE_ARM_ASM */

#if NOXTLS_ECC_P256_LIMB64
/**
 * @internal
 * @brief 64-bit limb fold: r64 += c * (2^224 - 2^192 - 2^96 + 1) mod 2^256; returns signed carry.
 * @param r R parameter.
 * @param c C parameter.
 * @return Computed result or status value.
 */
P256F_INLINE int64_t p256f_fold_u64(uint64_t r[4U], int64_t c)
{
    const p256f_i128_t bias = ((p256f_i128_t)1 << 72U);
    const int64_t bias_high = (int64_t)256;
    const p256f_i128_t c128 = (p256f_i128_t)c;
    const p256f_i128_t c32 = c128 * ((p256f_i128_t)1 << 32U);
    p256f_i128_t carry = 0;
    p256f_i128_t v;
    p256f_u128_t u;

    v = (p256f_i128_t)r[0U] + carry + bias + c128;
    u = (p256f_u128_t)v; r[0U] = (uint64_t)u; carry = (p256f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    v = (p256f_i128_t)r[1U] + carry + bias - c32;
    u = (p256f_u128_t)v; r[1U] = (uint64_t)u; carry = (p256f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    v = (p256f_i128_t)r[2U] + carry + bias;
    u = (p256f_u128_t)v; r[2U] = (uint64_t)u; carry = (p256f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    v = (p256f_i128_t)r[3U] + carry + bias + (c32 - c128);
    u = (p256f_u128_t)v; r[3U] = (uint64_t)u; carry = (p256f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    return (int64_t)carry;
}

/**
 * @internal
 * @brief 64-bit limb NIST FIPS 186-4 D.2.3 reduction of 512-bit product P[0..7] mod p, canonical CT.
 * @param out Output buffer or value.
 * @param P P input.
 */
P256F_INLINE void p256f_reduce_u64(uint32_t out[P256F_LIMBS], const uint64_t P[8U])
{
    const p256f_i128_t bias = ((p256f_i128_t)1 << 72U);
    const int64_t bias_high = (int64_t)256;
    const int64_t c8  = (int64_t)(uint32_t)P[4U];
    const int64_t c9  = (int64_t)(uint32_t)(P[4U] >> 32U);
    const int64_t c10 = (int64_t)(uint32_t)P[5U];
    const int64_t c11 = (int64_t)(uint32_t)(P[5U] >> 32U);
    const int64_t c12 = (int64_t)(uint32_t)P[6U];
    const int64_t c13 = (int64_t)(uint32_t)(P[6U] >> 32U);
    const int64_t c14 = (int64_t)(uint32_t)P[7U];
    const int64_t c15 = (int64_t)(uint32_t)(P[7U] >> 32U);
    uint64_t r64[4U];
    p256f_i128_t acc = 0;
    p256f_u128_t u;
    int64_t carry;
    p256f_u128_t borrow = 0U;
    uint32_t i;

    {
        const int64_t l0 = (((int64_t)(uint32_t)P[0U] + c8) + c9) - ((c11 + c12) + (c13 + c14));
        const int64_t l1 = (((int64_t)(uint32_t)(P[0U] >> 32U) + c9) + c10) - ((c12 + c13) + (c14 + c15));
        acc += (p256f_i128_t)l0 + ((p256f_i128_t)l1 * ((p256f_i128_t)1 << 32U)) + bias;
        u = (p256f_u128_t)acc; r64[0U] = (uint64_t)u; acc = (p256f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;
    }
    {
        const int64_t l2 = (((int64_t)(uint32_t)P[1U] + c10) + c11) - ((c13 + c14) + c15);
        const int64_t l3 = (((int64_t)(uint32_t)(P[1U] >> 32U) + c13) + (2 * (c11 + c12))) - ((c15 + c8) + c9);
        acc += (p256f_i128_t)l2 + ((p256f_i128_t)l3 * ((p256f_i128_t)1 << 32U)) + bias;
        u = (p256f_u128_t)acc; r64[1U] = (uint64_t)u; acc = (p256f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;
    }
    {
        const int64_t l4 = (((int64_t)(uint32_t)P[2U] + c14) + (2 * (c12 + c13))) - (c9 + c10);
        const int64_t l5 = (((int64_t)(uint32_t)(P[2U] >> 32U) + c15) + (2 * (c13 + c14))) - (c10 + c11);
        acc += (p256f_i128_t)l4 + ((p256f_i128_t)l5 * ((p256f_i128_t)1 << 32U)) + bias;
        u = (p256f_u128_t)acc; r64[2U] = (uint64_t)u; acc = (p256f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;
    }
    {
        const int64_t l6 = ((((int64_t)(uint32_t)P[3U] + c13) + (3 * c14)) + (2 * c15)) - (c8 + c9);
        const int64_t l7 = (((int64_t)(uint32_t)(P[3U] >> 32U) + c8) + (3 * c15)) - ((c10 + c11) + (c12 + c13));
        acc += (p256f_i128_t)l6 + ((p256f_i128_t)l7 * ((p256f_i128_t)1 << 32U)) + bias;
        u = (p256f_u128_t)acc; r64[3U] = (uint64_t)u; acc = (p256f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;
    }

    carry = p256f_fold_u64(r64, (int64_t)acc);
    P256F_UNROLL4
    for(i = 0U; i < 4U; i += 1U) {
        const p256f_u128_t v = ((p256f_u128_t)r64[i] - (p256f_u128_t)s_p256f_p64[i]) - borrow;
        borrow = (v >> 127U) & 1U;
    }
    {
        const uint32_t ge = (1U - ecc_ct_barrier_u32((uint32_t)borrow)) & 1U;
        const uint32_t c_is_zero = p256f_mask_is_zero_u32((uint32_t)(int32_t)carry) & 1U;
        const int64_t add_p = (int64_t)(ge & c_is_zero);

        (void)p256f_fold_u64(r64, carry + add_p);
    }
    p256f_store_u64(out, r64);
}

/**
 * @internal
 * @brief r = a * b mod p using unrolled 4x4 64-bit limbs (16 64x64->128 multiplies).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static void p256f_mul(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
{
    uint64_t a64[4U];
    uint64_t b64[4U];
    uint64_t P[8U];
    p256f_u128_t t;
    uint64_t carry;
    uint32_t i;
    uint32_t j;

    (void)ws;
    p256f_load_u64(a64, a);
    p256f_load_u64(b64, b);

    carry = 0U;
    P256F_UNROLL4
    for(j = 0U; j < 4U; j += 1U) {
        t = ((p256f_u128_t)a64[0U] * (p256f_u128_t)b64[j]) + (p256f_u128_t)carry;
        P[j] = (uint64_t)t;
        carry = (uint64_t)(t >> 64U);
    }
    P[4U] = carry;
    P256F_UNROLL4
    for(i = 1U; i < 4U; i += 1U) {
        carry = 0U;
        P256F_UNROLL4
        for(j = 0U; j < 4U; j += 1U) {
            t = ((p256f_u128_t)a64[i] * (p256f_u128_t)b64[j]) + (p256f_u128_t)P[i + j] + (p256f_u128_t)carry;
            P[i + j] = (uint64_t)t;
            carry = (uint64_t)(t >> 64U);
        }
        P[i + 4U] = carry;
    }
    p256f_reduce_u64(r, P);
}

/**
 * @internal
 * @brief r = a^2 mod p using unrolled 4-limb 64-bit squaring (6 cross + 4 diagonal = 10 64x64->128 muls).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
static void p256f_sqr(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    uint64_t a64[4U];
    uint64_t P[8U];
    p256f_u128_t t;
    uint64_t carry;
    uint64_t top = 0U;
    uint32_t i;
    uint32_t j;

    (void)ws;
    p256f_load_u64(a64, a);

    P[0U] = 0U;
    carry = 0U;
    P256F_UNROLL4
    for(j = 1U; j < 4U; j += 1U) {
        t = ((p256f_u128_t)a64[0U] * (p256f_u128_t)a64[j]) + (p256f_u128_t)carry;
        P[j] = (uint64_t)t;
        carry = (uint64_t)(t >> 64U);
    }
    P[4U] = carry;
    P256F_UNROLL4
    for(i = 1U; i < 3U; i += 1U) {
        carry = 0U;
        P256F_UNROLL4
        for(j = i + 1U; j < 4U; j += 1U) {
            t = ((p256f_u128_t)a64[i] * (p256f_u128_t)a64[j]) + (p256f_u128_t)P[i + j] + (p256f_u128_t)carry;
            P[i + j] = (uint64_t)t;
            carry = (uint64_t)(t >> 64U);
        }
        P[i + 4U] = carry;
    }
    P[7U] = 0U;

    carry = 0U;
    P256F_UNROLL4
    for(i = 0U; i < 4U; i += 1U) {
        const p256f_u128_t sq = (p256f_u128_t)a64[i] * (p256f_u128_t)a64[i];
        const uint64_t lo = P[2U * i];
        const uint64_t hi = P[(2U * i) + 1U];
        const uint64_t lo2 = (lo << 1U) | top;
        const uint64_t hi2 = (hi << 1U) | (lo >> 63U);

        top = hi >> 63U;
        t = (p256f_u128_t)lo2 + (p256f_u128_t)(uint64_t)sq + (p256f_u128_t)carry;
        P[2U * i] = (uint64_t)t;
        t = (p256f_u128_t)hi2 + (sq >> 64U) + (t >> 64U);
        P[(2U * i) + 1U] = (uint64_t)t;
        carry = (uint64_t)(t >> 64U);
    }
    p256f_reduce_u64(r, P);
}
#elif P256F_USE_MONT
/* One 32-bit P-256 Montgomery reduction step on rotating window (w0..w7) with
 * r8 = prod_ptr, r9 = carry, r10 = tmp, r11 = 0xFFFFFFFF, r12 = 1, lr = 0.
 * Since p = 2^256 - 2^224 + 2^192 + 2^96 - 1 has -p^-1 mod 2^32 = 1, m = w0. */
#define P256F_ARM_MONT_STEP(off, w0, w1, w2, w3, w4, w5, w6, w7) \
    "adds  " #w3 ", " #w3 ", " #w0 "\n\t" \
    "adcs  " #w4 ", " #w4 ", #0\n\t" \
    "adcs  " #w5 ", " #w5 ", #0\n\t" \
    "adcs  " #w6 ", " #w6 ", " #w0 "\n\t" \
    "adc   r10, lr, #0\n\t" \
    "umaal " #w7 ", r10, " #w0 ", r11\n\t" \
    "ldr   " #w0 ", [r8, #" #off "]\n\t" \
    "umaal " #w0 ", r9, r10, r12\n\t"

/* Core Montgomery reduction assuming r0..r7 = prod[0..7], r8 = prod_ptr,
 * r9 = initial carry into prod[8] (0..2), r11 = 0xFFFFFFFF, r12 = 1, lr = 0.
 * Stores canonical 8-limb result to [sp, #0] (original r0). */
#define P256F_ARM_MONT_REDUCE_CORE \
    P256F_ARM_MONT_STEP(32, r0, r1, r2, r3, r4, r5, r6, r7) \
    P256F_ARM_MONT_STEP(36, r1, r2, r3, r4, r5, r6, r7, r0) \
    P256F_ARM_MONT_STEP(40, r2, r3, r4, r5, r6, r7, r0, r1) \
    P256F_ARM_MONT_STEP(44, r3, r4, r5, r6, r7, r0, r1, r2) \
    P256F_ARM_MONT_STEP(48, r4, r5, r6, r7, r0, r1, r2, r3) \
    P256F_ARM_MONT_STEP(52, r5, r6, r7, r0, r1, r2, r3, r4) \
    P256F_ARM_MONT_STEP(56, r6, r7, r0, r1, r2, r3, r4, r5) \
    P256F_ARM_MONT_STEP(60, r7, r0, r1, r2, r3, r4, r5, r6) \
    "subs  r0, r0, r11\n\t" \
    "sbcs  r1, r1, r11\n\t" \
    "sbcs  r2, r2, r11\n\t" \
    "sbcs  r3, r3, lr\n\t" \
    "sbcs  r4, r4, lr\n\t" \
    "sbcs  r5, r5, lr\n\t" \
    "sbcs  r6, r6, r12\n\t" \
    "sbcs  r7, r7, r11\n\t" \
    "sbcs  r9, r9, lr\n\t" \
    "sbc   r10, r10, r10\n\t" \
    "and   r12, r10, #1\n\t" \
    "adds  r0, r0, r10\n\t" \
    "adcs  r1, r1, r10\n\t" \
    "adcs  r2, r2, r10\n\t" \
    "adcs  r3, r3, lr\n\t" \
    "adcs  r4, r4, lr\n\t" \
    "adcs  r5, r5, lr\n\t" \
    "adcs  r6, r6, r12\n\t" \
    "adc   r7, r7, r10\n\t" \
    "ldr   r8, [sp, #0]\n\t" \
    "stmia r8, {r0-r7}\n\t"

/* Reduce 512-bit prod[0..15] at r8 by 2^-256 mod p, canonical CT, and store
 * 8 limbs to [sp, #0] (original r0). Clobbers r0-r12, lr, cc. */
#define P256F_ARM_MONT_REDUCE_R8 \
    "ldmia r8, {r0-r7}\n\t" \
    "mov.w r9, #0\n\t" \
    "mvn   r11, #0\n\t" \
    "mov.w r12, #1\n\t" \
    "mov.w lr, #0\n\t" \
    P256F_ARM_MONT_REDUCE_CORE

/* Pass-1 row for 5+3 split multiply: emits prod[idx] to [r14, #4*idx]. */
#define P256F_ARM_M5_EMIT(off, w0, w1, w2, w3, w4, w5) \
    "ldr   r2, [r1, #" #off "]\n\t" \
    "mov.w " #w5 ", #0\n\t" \
    "umaal " #w0 ", " #w5 ", r2, r0\n\t" \
    "str   " #w0 ", [r14, #" #off "]\n\t" \
    "umaal " #w1 ", " #w5 ", r2, r3\n\t" \
    "umaal " #w2 ", " #w5 ", r2, r4\n\t" \
    "umaal " #w3 ", " #w5 ", r2, r5\n\t" \
    "umaal " #w4 ", " #w5 ", r2, r6\n\t"

/**
 * @internal
 * @brief Fused 256x256->512 UMAAL 5+3 split multiply + P-256 Montgomery reduction:
 *        r = a * b * 2^-256 mod p, canonical, constant time. r may alias a or b.
 *        Uses caller-owned scratch prod[16] (wiped once with p256f_ws_t).
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @param prod Prod parameter.
 */
static __attribute__((naked, noinline)) void p256f_mont_mul_arm(uint32_t r[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                const uint32_t a[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                const uint32_t b[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                uint32_t prod[P256F_PROD_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r0, r1, r2, r3, r4-r11, lr}\n\t"
        "mov   r14, r3\n\t"
        /* Pass 1: a[0..7] * b[0..4]; prod[0..4] stored, cols 5..12 kept in regs. */
        "ldr   r0, [r2, #0]\n\t"
        "ldr   r3, [r2, #4]\n\t"
        "ldr   r4, [r2, #8]\n\t"
        "ldr   r5, [r2, #12]\n\t"
        "ldr   r6, [r2, #16]\n\t"
        /* i = 0 */
        "ldr   r2, [r1, #0]\n\t"
        "umull r7, r8, r2, r0\n\t"
        "str   r7, [r14, #0]\n\t"
        "mov.w r9, #0\n\t"
        "umlal r8, r9, r2, r3\n\t"
        "mov.w r10, #0\n\t"
        "umlal r9, r10, r2, r4\n\t"
        "mov.w r11, #0\n\t"
        "umlal r10, r11, r2, r5\n\t"
        "mov.w r12, #0\n\t"
        "umlal r11, r12, r2, r6\n\t"
        /* i = 1..4 */
        P256F_ARM_M5_EMIT(4,  r8,  r9,  r10, r11, r12, r7)
        P256F_ARM_M5_EMIT(8,  r9,  r10, r11, r12, r7,  r8)
        P256F_ARM_M5_EMIT(12, r10, r11, r12, r7,  r8,  r9)
        P256F_ARM_M5_EMIT(16, r11, r12, r7,  r8,  r9,  r10)
        /* Window is (r12, r7, r8, r9, r10) = cols 5..9; i = 5..7 accumulate cols 5..12. */
        "ldr   r2, [r1, #20]\n\t"
        "mov.w r11, #0\n\t"
        "umaal r12, r11, r2, r0\n\t"
        "umaal r7,  r11, r2, r3\n\t"
        "umaal r8,  r11, r2, r4\n\t"
        "umaal r9,  r11, r2, r5\n\t"
        "umaal r10, r11, r2, r6\n\t"
        /* i = 6 */
        "ldr   r2, [r1, #24]\n\t"
        "mov.w r14, #0\n\t"
        "umaal r7,  r14, r2, r0\n\t"
        "umaal r8,  r14, r2, r3\n\t"
        "umaal r9,  r14, r2, r4\n\t"
        "umaal r10, r14, r2, r5\n\t"
        "umaal r11, r14, r2, r6\n\t"
        /* i = 7 (r1 freed after reading a[7], holds col 12) */
        "ldr   r2, [r1, #28]\n\t"
        "mov.w r1, #0\n\t"
        "umaal r8,  r1, r2, r0\n\t"
        "umaal r9,  r1, r2, r3\n\t"
        "umaal r10, r1, r2, r4\n\t"
        "umaal r11, r1, r2, r5\n\t"
        "umaal r14, r1, r2, r6\n\t"
        /* Pass 2: a[0..7] * b[5..7] added into (r12, r7, r8, r9, r10, r11, r14, r1). */
        "ldr   r0, [sp, #8]\n\t"
        "ldr   r4, [r0, #20]\n\t"
        "ldr   r5, [r0, #24]\n\t"
        "ldr   r6, [r0, #28]\n\t"
        "ldr   r0, [sp, #4]\n\t"
        /* i = 0 -> prod[5] */
        "ldr   r2, [r0, #0]\n\t"
        "mov.w r3, #0\n\t"
        "umaal r12, r3, r2, r4\n\t"
        "umaal r7,  r3, r2, r5\n\t"
        "umaal r8,  r3, r2, r6\n\t"
        "ldr   r2, [sp, #12]\n\t"
        "str   r12, [r2, #20]\n\t"
        "adds  r9, r9, r3\n\t"
        /* i = 1 -> prod[6] */
        "ldr   r2, [r0, #4]\n\t"
        "mov.w r3, #0\n\t"
        "umaal r7, r3, r2, r4\n\t"
        "umaal r8, r3, r2, r5\n\t"
        "umaal r9, r3, r2, r6\n\t"
        "ldr   r2, [sp, #12]\n\t"
        "str   r7, [r2, #24]\n\t"
        "adcs  r10, r10, r3\n\t"
        /* i = 2 -> prod[7] */
        "ldr   r2, [r0, #8]\n\t"
        "mov.w r3, #0\n\t"
        "umaal r8,  r3, r2, r4\n\t"
        "umaal r9,  r3, r2, r5\n\t"
        "umaal r10, r3, r2, r6\n\t"
        "ldr   r2, [sp, #12]\n\t"
        "str   r8, [r2, #28]\n\t"
        "adcs  r11, r11, r3\n\t"
        /* i = 3 -> prod[8] = r9 */
        "ldr   r2, [r0, #12]\n\t"
        "mov.w r3, #0\n\t"
        "umaal r9,  r3, r2, r4\n\t"
        "umaal r10, r3, r2, r5\n\t"
        "umaal r11, r3, r2, r6\n\t"
        "adcs  r14, r14, r3\n\t"
        /* i = 4 -> prod[9] = r10 */
        "ldr   r2, [r0, #16]\n\t"
        "mov.w r3, #0\n\t"
        "umaal r10, r3, r2, r4\n\t"
        "umaal r11, r3, r2, r5\n\t"
        "umaal r14, r3, r2, r6\n\t"
        "adcs  r1, r1, r3\n\t"
        /* i = 5 -> prod[10] = r11, col 13 = r12 */
        "ldr   r2, [r0, #20]\n\t"
        "mov.w r3, #0\n\t"
        "umaal r11, r3, r2, r4\n\t"
        "umaal r14, r3, r2, r5\n\t"
        "umaal r1,  r3, r2, r6\n\t"
        "adcs  r12, r3, #0\n\t"
        /* i = 6 -> prod[11] = r14, col 14 = r7 */
        "ldr   r2, [r0, #24]\n\t"
        "mov.w r3, #0\n\t"
        "umaal r14, r3, r2, r4\n\t"
        "umaal r1,  r3, r2, r5\n\t"
        "umaal r12, r3, r2, r6\n\t"
        "adcs  r7, r3, #0\n\t"
        /* i = 7 -> prod[12..15] = (r1, r12, r7, r8) */
        "ldr   r2, [r0, #28]\n\t"
        "mov.w r3, #0\n\t"
        "umaal r1,  r3, r2, r4\n\t"
        "umaal r12, r3, r2, r5\n\t"
        "umaal r7,  r3, r2, r6\n\t"
        "adc   r8, r3, #0\n\t"
        /* Store prod[8..15] to prod_ptr + 32, then Montgomery reduce. */
        "ldr   r0, [sp, #12]\n\t"
        "str   r9,  [r0, #32]\n\t"
        "str   r10, [r0, #36]\n\t"
        "str   r11, [r0, #40]\n\t"
        "str   r14, [r0, #44]\n\t"
        "str   r1,  [r0, #48]\n\t"
        "str   r12, [r0, #52]\n\t"
        "str   r7,  [r0, #56]\n\t"
        "str   r8,  [r0, #60]\n\t"
        "mov   r8, r0\n\t"
        P256F_ARM_MONT_REDUCE_R8
        "add   sp, sp, #16\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief Fused 256-bit UMAAL squaring + P-256 Montgomery reduction:
 *        r = a^2 * 2^-256 mod p, canonical, constant time. r may alias a.
 *        Uses caller-owned scratch prod[16] (wiped once with p256f_ws_t).
 * @param r R parameter.
 * @param a A input.
 * @param prod Prod parameter.
 */
static __attribute__((naked, noinline)) void p256f_mont_sqr_arm(uint32_t r[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                const uint32_t a[P256F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                uint32_t prod[P256F_PROD_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r0, r1, r2, r4-r11, lr}\n\t"
        "mov   r12, r2\n\t"
        "mov   r11, r1\n\t"
        /* Cross products group 1: a[i]*a[j], i in 0..3, j > i. */
        "ldmia r11, {r0, r1, r2, r3}\n\t"
        /* j = 1 */
        "umull r4, r5, r0, r1\n\t"
        "str   r4, [r12, #4]\n\t"
        /* j = 2 */
        "mov.w r6, #0\n\t"
        "umaal r5, r6, r0, r2\n\t"
        "str   r5, [r12, #8]\n\t"
        "mov.w r7, #0\n\t"
        "umaal r6, r7, r1, r2\n\t"
        /* j = 3 */
        "mov.w r8, #0\n\t"
        "umaal r6, r8, r0, r3\n\t"
        "str   r6, [r12, #12]\n\t"
        "umaal r7, r8, r1, r3\n\t"
        "mov.w r9, #0\n\t"
        "umaal r8, r9, r2, r3\n\t"
        /* j = 4 */
        "ldr   r10, [r11, #16]\n\t"
        "mov.w r4, #0\n\t"
        "umaal r7, r4, r0, r10\n\t"
        "str   r7, [r12, #16]\n\t"
        "umaal r8, r4, r1, r10\n\t"
        "umaal r9, r4, r2, r10\n\t"
        "mov.w r5, #0\n\t"
        "umaal r4, r5, r3, r10\n\t"
        /* j = 5 */
        "ldr   r10, [r11, #20]\n\t"
        "mov.w r6, #0\n\t"
        "umaal r8, r6, r0, r10\n\t"
        "str   r8, [r12, #20]\n\t"
        "umaal r9, r6, r1, r10\n\t"
        "umaal r4, r6, r2, r10\n\t"
        "umaal r5, r6, r3, r10\n\t"
        /* j = 6 */
        "ldr   r10, [r11, #24]\n\t"
        "mov.w r7, #0\n\t"
        "umaal r9, r7, r0, r10\n\t"
        "str   r9, [r12, #24]\n\t"
        "umaal r4, r7, r1, r10\n\t"
        "umaal r5, r7, r2, r10\n\t"
        "umaal r6, r7, r3, r10\n\t"
        /* j = 7 */
        "ldr   r10, [r11, #28]\n\t"
        "mov.w r8, #0\n\t"
        "umaal r4, r8, r0, r10\n\t"
        "str   r4, [r12, #28]\n\t"
        "umaal r5, r8, r1, r10\n\t"
        "umaal r6, r8, r2, r10\n\t"
        "umaal r7, r8, r3, r10\n\t"
        /* Cross products group 2: a[4..7] in r0..r3, cols 8..11 in (r5,r6,r7,r8). */
        "add   r11, r11, #16\n\t"
        "ldmia r11, {r0, r1, r2, r3}\n\t"
        "mov.w r14, #0\n\t"
        "mov.w r10, #0\n\t"
        "umaal r6, r10, r0, r1\n\t"
        "adds  r7, r7, r10\n\t"
        "adcs  r8, r8, #0\n\t"
        "adc   r9, r14, #0\n\t"
        "mov.w r10, #0\n\t"
        "umaal r7, r10, r0, r2\n\t"
        "umaal r8, r10, r1, r2\n\t"
        "adds  r9, r9, r10\n\t"
        "adc   r4, r14, #0\n\t"
        "mov.w r10, #0\n\t"
        "umaal r8, r10, r0, r3\n\t"
        "umaal r9, r10, r1, r3\n\t"
        "umaal r4, r10, r2, r3\n\t"
        /* Double high half (r5,r6,r7,r8,r9,r4,r10) + a[4..7]^2 (already in r0..r3) in regs. */
        "adds  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adcs  r8, r8, r8\n\t"
        "adcs  r9, r9, r9\n\t"
        "adcs  r4, r4, r4\n\t"
        "adcs  r10, r10, r10\n\t"
        "adc   r11, r14, #0\n\t"
        "mov.w r12, #0\n\t"
        "umaal r5,  r12, r0, r0\n\t"
        "umaal r6,  r12, r14, r14\n\t"
        "umaal r7,  r12, r1, r1\n\t"
        "umaal r8,  r12, r14, r14\n\t"
        "umaal r9,  r12, r2, r2\n\t"
        "umaal r4,  r12, r14, r14\n\t"
        "umaal r10, r12, r3, r3\n\t"
        "umaal r11, r12, r14, r14\n\t"
        /* Store finalized prod[8..15] (minus low->high mid-carry) to prod_ptr + 32. */
        "ldr   r12, [sp, #8]\n\t"
        "str   r5,  [r12, #32]\n\t"
        "str   r6,  [r12, #36]\n\t"
        "str   r7,  [r12, #40]\n\t"
        "str   r8,  [r12, #44]\n\t"
        "str   r9,  [r12, #48]\n\t"
        "str   r4,  [r12, #52]\n\t"
        "str   r10, [r12, #56]\n\t"
        "str   r11, [r12, #60]\n\t"
        /* Double low half prod[1..7] and add a[0..3]^2 directly into r0..r7;
         * fold low->high topbit + diag carry directly into Montgomery initial carry r9! */
        "add   r8, r12, #4\n\t"
        "ldmia r8, {r1-r7}\n\t"
        "adds  r1, r1, r1\n\t"
        "adcs  r2, r2, r2\n\t"
        "adcs  r3, r3, r3\n\t"
        "adcs  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adc   r9, r14, #0\n\t"
        "ldr   r8, [sp, #4]\n\t"
        "ldmia r8, {r8, r10, r11, r12}\n\t"
        "umull r0, r8, r8, r8\n\t"
        "umaal r1, r8, r14, r14\n\t"
        "umaal r2, r8, r10, r10\n\t"
        "umaal r3, r8, r14, r14\n\t"
        "umaal r4, r8, r11, r11\n\t"
        "umaal r5, r8, r14, r14\n\t"
        "umaal r6, r8, r12, r12\n\t"
        "umaal r7, r8, r14, r14\n\t"
        "add   r9, r9, r8\n\t"
        "ldr   r8, [sp, #8]\n\t"
        "mvn   r11, #0\n\t"
        "mov.w r12, #1\n\t"
        P256F_ARM_MONT_REDUCE_CORE
        "add   sp, sp, #12\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = a * b * 2^-256 mod p (Montgomery domain; r may alias a or b).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
P256F_INLINE void p256f_mul(p256f_ws_t *ws, uint32_t r[P256F_LIMBS],
                            const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
{
    p256f_mont_mul_arm(r, a, b, ws->prod);
}

/**
 * @internal
 * @brief r = a^2 * 2^-256 mod p (Montgomery domain; r may alias a).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
P256F_INLINE void p256f_sqr(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    p256f_mont_sqr_arm(r, a, ws->prod);
}

/**
 * @internal
 * @brief Convert standard-domain element a < p into Montgomery domain: r = a * R mod p.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
P256F_INLINE void p256f_to_mont(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    p256f_mont_mul_arm(r, a, s_p256f_r2, ws->prod);
}

/**
 * @internal
 * @brief Convert Montgomery-domain element a < p back to standard domain: r = a * R^-1 mod p.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
P256F_INLINE void p256f_from_mont(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    p256f_mont_mul_arm(r, a, s_p256f_std_one, ws->prod);
}
#else
/**
 * @internal
 * @brief r += c * (2^224 - 2^192 - 2^96 + 1) mod 2^256, that is c * 2^256 mod p; returns the
 *        signed carry out of limb 7.
 *
 * |c| is small (at most 16), so every biased limb sum is non-negative.
 * @param r R parameter.
 * @param c C parameter.
 * @return Computed result or status value.
 */
static int32_t p256f_fold(uint32_t r[P256F_LIMBS], int32_t c)
{
    const int64_t c64 = (int64_t)c;
    int64_t carry = 0;
    int64_t v;
    uint64_t u;
    uint64_t high;

#define P256F_FOLD_STEP(limb, term) \
    do { \
        v = ((int64_t)r[(limb)] + carry + P256F_BIAS) + (term); \
        u = (uint64_t)v; \
        high = u >> 32U; \
        r[(limb)] = (uint32_t)(u & 0xFFFFFFFFU); \
        carry = (int64_t)high - P256F_BIAS_HIGH; \
    } while(0 == 1)

    P256F_FOLD_STEP(0U, c64);
    P256F_FOLD_STEP(1U, (int64_t)0);
    P256F_FOLD_STEP(2U, (int64_t)0);
    P256F_FOLD_STEP(3U, -c64);
    P256F_FOLD_STEP(4U, (int64_t)0);
    P256F_FOLD_STEP(5U, (int64_t)0);
    P256F_FOLD_STEP(6U, -c64);
    P256F_FOLD_STEP(7U, c64);
#undef P256F_FOLD_STEP
    return (int32_t)carry;
}

/**
 * @internal
 * @brief r = c mod p for a 512-bit value c (16 limbs), canonical, constant time.
 *
 * FIPS 186-4 D.2.3: r = T + 2 S1 + 2 S2 + S3 + S4 - D1 - D2 - D3 - D4, summed per limb with
 * a signed carry. The value is then r + c * 2^256 with r < 2^256 and -4 <= c <= 6.
 * Folding c * 2^256 = c * (2^224 - 2^192 - 2^96 + 1) leaves r' + c' * 2^256 with c' in
 * {-1, 0, 1} (c' = -1 means r' > 2^256 - 2^227, c' = +1 means r' < 2^227), a value in
 * (-p, 2p). The last fold adds -p, 0 or +p modulo 2^256, which is canonical.
 * @param r R parameter.
 * @param c C input.
 */
static void p256f_reduce(uint32_t r[P256F_LIMBS], const uint32_t c[P256F_PROD_LIMBS])
{
    int64_t acc;
    uint64_t u;
    uint64_t high;
    int32_t carry;

#define P256F_C(i) ((int64_t)c[(i)])
#define P256F_REDUCE_STEP(limb, expr) \
    do { \
        acc += (expr) + P256F_BIAS; \
        u = (uint64_t)acc; \
        high = u >> 32U; \
        r[(limb)] = (uint32_t)(u & 0xFFFFFFFFU); \
        acc = (int64_t)high - P256F_BIAS_HIGH; \
    } while(0 == 1)

    acc = 0;
    P256F_REDUCE_STEP(0U, ((P256F_C(0) + P256F_C(8)) + P256F_C(9)) -
                          ((P256F_C(11) + P256F_C(12)) + (P256F_C(13) + P256F_C(14))));
    P256F_REDUCE_STEP(1U, ((P256F_C(1) + P256F_C(9)) + P256F_C(10)) -
                          ((P256F_C(12) + P256F_C(13)) + (P256F_C(14) + P256F_C(15))));
    P256F_REDUCE_STEP(2U, ((P256F_C(2) + P256F_C(10)) + P256F_C(11)) -
                          ((P256F_C(13) + P256F_C(14)) + P256F_C(15)));
    P256F_REDUCE_STEP(3U, (((P256F_C(3) + P256F_C(13)) + ((P256F_C(11) + P256F_C(12)) + (P256F_C(11) + P256F_C(12)))) -
                           ((P256F_C(15) + P256F_C(8)) + P256F_C(9))));
    P256F_REDUCE_STEP(4U, (((P256F_C(4) + P256F_C(14)) + ((P256F_C(12) + P256F_C(13)) + (P256F_C(12) + P256F_C(13)))) -
                           (P256F_C(9) + P256F_C(10))));
    P256F_REDUCE_STEP(5U, (((P256F_C(5) + P256F_C(15)) + ((P256F_C(13) + P256F_C(14)) + (P256F_C(13) + P256F_C(14)))) -
                           (P256F_C(10) + P256F_C(11))));
    P256F_REDUCE_STEP(6U, ((((P256F_C(6) + P256F_C(13)) + (P256F_C(14) + P256F_C(14))) + (P256F_C(14) + P256F_C(15))) +
                           P256F_C(15)) - (P256F_C(8) + P256F_C(9)));
    P256F_REDUCE_STEP(7U, (((P256F_C(7) + P256F_C(8)) + (P256F_C(15) + P256F_C(15))) + P256F_C(15)) -
                          ((P256F_C(10) + P256F_C(11)) + (P256F_C(12) + P256F_C(13))));
#undef P256F_REDUCE_STEP
#undef P256F_C

    /* r + carry * 2^256 with carry in {-1, 0, 1}: add (carry + [carry == 0 and r >= p]) * 2^256
     * mod p, which is -p, 0 or +p modulo 2^256. */
    carry = p256f_fold(r, (int32_t)acc);
    {
        const uint32_t ge = (~p256f_lt_p(r)) & 1U;
        const uint32_t c_is_zero = p256f_mask_is_zero_u32((uint32_t)carry) & 1U;

        const uint32_t add_p = ge & c_is_zero;

        (void)p256f_fold(r, carry + (int32_t)add_p);
    }
}

#if P256F_USE_UMAAL
/** (hi, lo) = a * b + lo + hi; cannot overflow 64 bits. */
#define P256F_UMAAL(lo, hi, a, b) \
    __asm__("umaal %0, %1, %2, %3" : "+r" (lo), "+r" (hi) : "r" (a), "r" (b))
#endif

/**
 * @internal
 * @brief prod = a * b (16 limbs); prod must not alias a or b.
 * @param prod Prod parameter.
 * @param a A input.
 * @param b B input.
 */
static void p256f_mul_wide(uint32_t prod[P256F_PROD_LIMBS], const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
{
    uint32_t i;
    uint32_t j;
#if P256F_USE_UMAAL
    uint32_t carry = 0U;
    const uint32_t b0 = b[0];

    P256F_UNROLL8
    for(j = 0U; j < P256F_LIMBS; j += 1U) {
        uint32_t lo = 0U;
        const uint32_t aj = a[j];

        P256F_UMAAL(lo, carry, aj, b0);
        prod[j] = lo;
    }
    prod[P256F_LIMBS] = carry;
    for(i = 1U; i < P256F_LIMBS; i += 1U) {
        const uint32_t bi = b[i];

        carry = 0U;
        P256F_UNROLL8
        for(j = 0U; j < P256F_LIMBS; j += 1U) {
            uint32_t lo = prod[i + j];
            const uint32_t aj = a[j];

            P256F_UMAAL(lo, carry, aj, bi);
            prod[i + j] = lo;
        }
        prod[i + P256F_LIMBS] = carry;
    }
#else
    uint64_t t;
    uint64_t carry = 0U;

    for(j = 0U; j < P256F_LIMBS; j += 1U) {
        t = ((uint64_t)a[0] * (uint64_t)b[j]) + carry;
        prod[j] = (uint32_t)(t & 0xFFFFFFFFU);
        carry = t >> 32U;
    }
    prod[P256F_LIMBS] = (uint32_t)carry;
    for(i = 1U; i < P256F_LIMBS; i += 1U) {
        carry = 0U;
        for(j = 0U; j < P256F_LIMBS; j += 1U) {
            t = ((uint64_t)a[i] * (uint64_t)b[j]) + (uint64_t)prod[i + j] + carry;
            prod[i + j] = (uint32_t)(t & 0xFFFFFFFFU);
            carry = t >> 32U;
        }
        prod[i + P256F_LIMBS] = (uint32_t)carry;
    }
#endif
}

/**
 * @internal
 * @brief prod = a * a (16 limbs): 28 cross products, doubled, plus the 8 squares.
 * @param prod Prod parameter.
 * @param a A input.
 */
static void p256f_sqr_wide(uint32_t prod[P256F_PROD_LIMBS], const uint32_t a[P256F_LIMBS])
{
    uint32_t i;
    uint32_t j;
#if P256F_USE_UMAAL
    uint32_t carry = 0U;
    const uint32_t a0 = a[0];
    const uint32_t zero = 0U;

    /* Cross products a[i] * a[j], i < j. */
    P256F_UNROLL8
    for(j = 1U; j < P256F_LIMBS; j += 1U) {
        uint32_t lo = 0U;
        const uint32_t aj = a[j];

        P256F_UMAAL(lo, carry, a0, aj);
        prod[j] = lo;
    }
    prod[P256F_LIMBS] = carry;
    P256F_UNROLL8
    for(i = 1U; i < (P256F_LIMBS - 1U); i += 1U) {
        const uint32_t ai = a[i];

        carry = 0U;
        P256F_UNROLL8
        for(j = i + 1U; j < P256F_LIMBS; j += 1U) {
            uint32_t lo = prod[i + j];
            const uint32_t aj = a[j];

            P256F_UMAAL(lo, carry, ai, aj);
            prod[i + j] = lo;
        }
        prod[i + P256F_LIMBS] = carry;
    }
    /* Double: shift the 14 cross-product limbs prod[1..14] left by one bit. */
    prod[P256F_PROD_LIMBS - 1U] = prod[P256F_PROD_LIMBS - 2U] >> 31U;
    P256F_UNROLL16
    for(i = P256F_PROD_LIMBS - 2U; i > 1U; i -= 1U) {
        prod[i] = (prod[i] << 1U) | (prod[i - 1U] >> 31U);
    }
    prod[1] <<= 1U;
    prod[0] = 0U;
    /* Add the squares a[i]^2 at limb 2 i. */
    carry = 0U;
    P256F_UNROLL8
    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        uint32_t lo = prod[2U * i];
        uint32_t hi = prod[(2U * i) + 1U];
        const uint32_t ai = a[i];

        P256F_UMAAL(lo, carry, ai, ai);
        P256F_UMAAL(hi, carry, zero, zero);    /* (carry, hi) = hi + carry */
        prod[2U * i] = lo;
        prod[(2U * i) + 1U] = hi;
    }
#else
    uint64_t t;
    uint64_t carry = 0U;
    uint32_t top = 0U;

    /* Cross products a[i] * a[j], i < j. */
    prod[0] = 0U;
    for(j = 1U; j < P256F_LIMBS; j += 1U) {
        t = ((uint64_t)a[0] * (uint64_t)a[j]) + carry;
        prod[j] = (uint32_t)(t & 0xFFFFFFFFU);
        carry = t >> 32U;
    }
    prod[P256F_LIMBS] = (uint32_t)carry;
    for(i = 1U; i < (P256F_LIMBS - 1U); i += 1U) {
        carry = 0U;
        for(j = i + 1U; j < P256F_LIMBS; j += 1U) {
            t = ((uint64_t)a[i] * (uint64_t)a[j]) + (uint64_t)prod[i + j] + carry;
            prod[i + j] = (uint32_t)(t & 0xFFFFFFFFU);
            carry = t >> 32U;
        }
        prod[i + P256F_LIMBS] = (uint32_t)carry;
    }
    prod[P256F_PROD_LIMBS - 1U] = 0U;

    /* prod = 2 * prod + sum of a[i]^2 * 2^(64 i). */
    carry = 0U;
    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        const uint64_t sq = (uint64_t)a[i] * (uint64_t)a[i];
        const uint32_t lo = prod[2U * i];
        const uint32_t hi = prod[(2U * i) + 1U];
        const uint32_t lo2 = (lo << 1U) | top;
        const uint32_t hi2 = (hi << 1U) | (lo >> 31U);

        top = hi >> 31U;
        t = (uint64_t)lo2 + (sq & 0xFFFFFFFFU) + carry;
        prod[2U * i] = (uint32_t)(t & 0xFFFFFFFFU);
        t = (uint64_t)hi2 + (sq >> 32U) + (t >> 32U);
        prod[(2U * i) + 1U] = (uint32_t)(t & 0xFFFFFFFFU);
        carry = t >> 32U;
    }
#endif
}

/**
 * @internal
 * @brief r = a * b mod p (r may alias a or b).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static void p256f_mul(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS], const uint32_t b[P256F_LIMBS])
{
    p256f_mul_wide(ws->prod, a, b);
    p256f_reduce(r, ws->prod);
}

/**
 * @internal
 * @brief r = a^2 mod p (r may alias a).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
static void p256f_sqr(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    p256f_sqr_wide(ws->prod, a);
    p256f_reduce(r, ws->prod);
}
#endif /* NOXTLS_ECC_P256_LIMB64 */

/**
 * @internal
 * @brief r = a^(2^n) mod p, n >= 1.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 * @param n N parameter.
 */
static void p256f_sqr_n(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS], uint32_t n)
{
    uint32_t i;

    p256f_sqr(ws, r, a);
    for(i = 1U; i < n; i += 1U) {
        p256f_sqr(ws, r, r);
    }
}

/**
 * @internal
 * @brief r = a^(p - 2) mod p: the inverse of a, or 0 for a == 0. Fixed addition chain.
 *
 * p - 2 = (2^32 - 1) * 2^224 + 2^192 + (2^94 - 1) * 2^2 + 1.
 * Uses ws->t0..t5; r may alias a.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
static void p256f_inv(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    uint32_t *x1 = ws->t0;    /* a */
    uint32_t *x2 = ws->t1;    /* a^(2^2 - 1) */
    uint32_t *x3 = ws->t2;    /* a^(2^3 - 1), then a^(2^32 - 1) */
    uint32_t *x15 = ws->t3;   /* a^(2^15 - 1) */
    uint32_t *x30 = ws->t4;   /* a^(2^30 - 1) */
    uint32_t *acc = ws->t5;

    p256f_copy(x1, a);
    p256f_sqr(ws, x2, x1);
    p256f_mul(ws, x2, x2, x1);
    p256f_sqr(ws, x3, x2);
    p256f_mul(ws, x3, x3, x1);
    p256f_sqr_n(ws, acc, x3, 3U);
    p256f_mul(ws, acc, acc, x3);           /* 2^6 - 1 */
    p256f_sqr_n(ws, x15, acc, 6U);
    p256f_mul(ws, x15, x15, acc);          /* 2^12 - 1 */
    p256f_sqr_n(ws, x15, x15, 3U);
    p256f_mul(ws, x15, x15, x3);           /* 2^15 - 1 */
    p256f_sqr_n(ws, x30, x15, 15U);
    p256f_mul(ws, x30, x30, x15);          /* 2^30 - 1 */
    p256f_sqr_n(ws, x3, x30, 2U);
    p256f_mul(ws, x3, x3, x2);             /* 2^32 - 1 (x3 reused) */
    p256f_sqr_n(ws, acc, x3, 32U);
    p256f_mul(ws, acc, acc, x1);           /* exponent bits 255..192 */
    p256f_sqr_n(ws, acc, acc, 128U);       /* 96 clear bits, then 32 set bits */
    p256f_mul(ws, acc, acc, x3);
    p256f_sqr_n(ws, acc, acc, 32U);
    p256f_mul(ws, acc, acc, x3);
    p256f_sqr_n(ws, acc, acc, 30U);
    p256f_mul(ws, acc, acc, x30);          /* 94 set bits */
    p256f_sqr_n(ws, acc, acc, 2U);         /* bit 1 clear, bit 0 set */
    p256f_mul(ws, r, acc, x1);
}

/* ------------------------------------------------------------------------- */
/* Point arithmetic                                                           */
/* ------------------------------------------------------------------------- */

/**
 * @internal
 * @brief R = 2 P (a = -3, dbl-2004-hmv: 4M + 4S, minimal add/sub). R may alias P.
 *        The identity maps to the identity. Uses ws->t0..t3.
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param P P input.
 */
static void p256f_jac_dbl(p256f_ws_t *ws, p256f_jac_t *R, const p256f_jac_t *P)
{
    uint32_t *t0 = ws->t0;
    uint32_t *t1 = ws->t1;
    uint32_t *alpha = ws->t2;
    uint32_t *beta = ws->t3;

    p256f_sqr(ws, t0, P->Z);                /* Z^2 */
    p256f_sub(t1, P->X, t0);                /* X - Z^2 */
    p256f_add(alpha, P->X, t0);             /* X + Z^2 */
    p256f_mul(ws, alpha, alpha, t1);        /* X^2 - Z^4 */
    p256f_mul3(alpha, alpha);               /* M = 3 (X^2 - Z^4) */
    p256f_dbl2(t1, P->Y);                   /* 2 Y */
    p256f_mul(ws, R->Z, t1, P->Z);          /* Z3 = 2 Y Z */
    p256f_sqr(ws, t0, t1);                  /* 4 Y^2 */
    p256f_mul(ws, beta, P->X, t0);          /* S = 4 X Y^2 */
    p256f_sqr(ws, t0, t0);                  /* 16 Y^4 */
    p256f_halve(t0, t0);                    /* 8 Y^4 */
    p256f_sqr(ws, R->X, alpha);             /* M^2 */
    p256f_sub_dbl(R->X, R->X, beta);        /* X3 = M^2 - 2 S */
    p256f_sub(t1, beta, R->X);              /* S - X3 */
    p256f_mul(ws, t1, alpha, t1);           /* M (S - X3) */
    p256f_sub(R->Y, t1, t0);                /* Y3 = M (S - X3) - 8 Y^4 */
}

/**
 * @internal
 * @brief ws->sum = P + Q by the generic formulas (add-2007-bl, 11M + 5S), valid for P != +-Q, both finite.
 *
 * Returns all-ones when H == 0 and r == 0 (P == Q as finite points, where the formulas
 * return garbage), else 0. For P == -Q the formulas give Z == 0, the identity.
 * Uses ws->t0..t8.
 * @param ws Scratch workspace buffer.
 * @param P P input.
 * @param Q Q input.
 * @return Computed result or status value.
 */
static uint32_t p256f_jac_add_raw(p256f_ws_t *ws, const p256f_jac_t *P, const p256f_jac_t *Q)
{
    uint32_t *z1z1 = ws->t0;
    uint32_t *z2z2 = ws->t1;
    uint32_t *u1 = ws->t2;
    uint32_t *u2 = ws->t3;
    uint32_t *s1 = ws->t4;
    uint32_t *s2 = ws->t5;
    uint32_t *h = ws->t6;
    uint32_t *r = ws->t7;
    uint32_t *t = ws->t8;
    p256f_jac_t *S = &ws->sum;
    uint32_t same;

    p256f_sqr(ws, z1z1, P->Z);
    p256f_sqr(ws, z2z2, Q->Z);
    p256f_mul(ws, u1, P->X, z2z2);
    p256f_mul(ws, u2, Q->X, z1z1);
    p256f_mul(ws, s1, Q->Z, z2z2);
    p256f_mul(ws, s1, s1, P->Y);
    p256f_mul(ws, s2, P->Z, z1z1);
    p256f_mul(ws, s2, s2, Q->Y);
    p256f_sub(h, u2, u1);
    p256f_sub(r, s2, s1);
    same = p256f_mask_is_zero(h) & p256f_mask_is_zero(r);
    p256f_dbl2(r, r);
    p256f_add(t, P->Z, Q->Z);
    p256f_sqr(ws, t, t);
    p256f_sub(t, t, z1z1);
    p256f_sub(t, t, z2z2);
    p256f_mul(ws, S->Z, t, h);
    p256f_dbl2(t, h);
    p256f_sqr(ws, t, t);                   /* I = (2H)^2 */
    p256f_mul(ws, h, h, t);                /* J = H I */
    p256f_mul(ws, u1, u1, t);              /* V = U1 I */
    p256f_sqr(ws, S->X, r);
    p256f_sub(S->X, S->X, h);
    p256f_sub(S->X, S->X, u1);
    p256f_sub(S->X, S->X, u1);
    p256f_sub(t, u1, S->X);
    p256f_mul(ws, S->Y, r, t);
    p256f_mul(ws, t, s1, h);
    p256f_dbl2(t, t);
    p256f_sub(S->Y, S->Y, t);
    return same;
}

/**
 * @internal
 * @brief ws->sum = P + Q for an affine Q (madd-2004-hmv, 8M + 3S, minimal add/sub), valid for P != +-Q, both finite.
 *
 * Uses @p pz as P's Z-coordinate (either P->Z, or ws->blind[0] when P is the identity and
 * blinding is active so ws->t1 = l^2 * Q->x and ws->t2 = l^3 * Q->y are computed for free).
 * Same return value and conventions as p256f_jac_add_raw(). Uses ws->t0..t6.
 * @param ws Scratch workspace buffer.
 * @param P P input.
 * @param pz Pz input.
 * @param Q Q input.
 * @return Computed result or status value.
 */
static uint32_t p256f_jac_madd_raw_z(p256f_ws_t *ws, const p256f_jac_t *P, const uint32_t *pz, const p256f_aff_t *Q)
{
    uint32_t *z1z1 = ws->t0;
    uint32_t *u2 = ws->t1;
    uint32_t *s2 = ws->t2;
    uint32_t *h = ws->t3;
    uint32_t *hh = ws->t4;
    uint32_t *r = ws->t5;
    uint32_t *v = ws->t6;
    p256f_jac_t *S = &ws->sum;
    uint32_t same;

    p256f_sqr(ws, z1z1, pz);
    p256f_mul(ws, u2, Q->x, z1z1);          /* ws->t1 = pz^2 * Q->x */
    p256f_mul(ws, s2, pz, z1z1);
    p256f_mul(ws, s2, s2, Q->y);            /* ws->t2 = pz^3 * Q->y */
    p256f_sub(h, u2, P->X);
    p256f_sub(r, s2, P->Y);
    same = p256f_mask_is_zero(h) & p256f_mask_is_zero(r);
    p256f_mul(ws, S->Z, pz, h);             /* Z3 = Z1 * H */
    p256f_sqr(ws, hh, h);                   /* HH = H^2 */
    p256f_mul(ws, h, hh, h);                /* HHH = H^3 */
    p256f_mul(ws, v, P->X, hh);             /* V = X1 * H^2 */
    p256f_sqr(ws, S->X, r);                 /* r^2 */
    p256f_sub_dbl(S->X, S->X, v);           /* r^2 - 2 V */
    p256f_sub(S->X, S->X, h);               /* X3 = r^2 - H^3 - 2 V */
    p256f_sub(v, v, S->X);                  /* V - X3 */
    p256f_mul(ws, S->Y, r, v);              /* r * (V - X3) */
    p256f_mul(ws, h, P->Y, h);              /* Y1 * H^3 */
    p256f_sub(S->Y, S->Y, h);               /* Y3 = r * (V - X3) - Y1 * H^3 */
    return same;
}

/**
 * @internal
 * @brief Constant-time R = P + Q. R may alias P.
 *
 * An identity operand selects the other one. With @p complete != 0 (a public,
 * position-dependent flag) the doubling of P is computed as well and selected when
 * P == Q; without it the caller guarantees that P == Q cannot happen for finite points.
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param P P input.
 * @param Q Q input.
 * @param complete Complete parameter.
 */
static NOXTLS_UNUSED_ATTR void p256f_jac_add_ct(p256f_ws_t *ws, p256f_jac_t *R, const p256f_jac_t *P, const p256f_jac_t *Q, uint32_t complete)
{
    const uint32_t p_inf = p256f_mask_is_zero(P->Z);
    const uint32_t q_inf = p256f_mask_is_zero(Q->Z);
    const uint32_t same = p256f_jac_add_raw(ws, P, Q) & ~p_inf & ~q_inf;

    if(complete != 0U) {
        p256f_jac_dbl(ws, &ws->dbl, P);
        p256f_cmov_words(ws->sum.X, ws->dbl.X, 3U * P256F_LIMBS, same);
    }
    /* sum <- Q when P is the identity; R (== P or a copy of it) stays when Q is. */
    p256f_cmov_words(ws->sum.X, Q->X, 3U * P256F_LIMBS, p_inf);
    if((const p256f_jac_t *)R != P) {
        p256f_cmov_words(R->X, P->X, 3U * P256F_LIMBS, 0xFFFFFFFFU);
    }
    p256f_cmov_words(R->X, ws->sum.X, 3U * P256F_LIMBS, ~q_inf | p_inf);
}

/**
 * @internal
 * @brief Constant-time R = P + Q for an affine Q; @p q_inf (all-ones or 0) marks Q as the identity.
 *
 * Same conventions as p256f_jac_add_ct(). R may alias P. With @p blind != 0 an identity P
 * is replaced by Q in the representation (l^2 x, l^3 y, l) using ws->blind[0] as the
 * effective Z during madd_raw_z (zero extra multiplications).
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param P P input.
 * @param Q Q input.
 * @param q_inf Q inf parameter.
 * @param complete Complete parameter.
 * @param blind Blind parameter.
 */
static void p256f_jac_madd_ct(p256f_ws_t *ws, p256f_jac_t *R, const p256f_jac_t *P, const p256f_aff_t *Q,
                              uint32_t q_inf, uint32_t complete, uint32_t blind)
{
    const uint32_t p_inf = p256f_mask_is_zero(P->Z);
    const uint32_t *pz = P->Z;
    uint32_t same;

    if(blind != 0U) {
        p256f_copy(ws->t8, P->Z);
        p256f_cmov_words(ws->t8, ws->blind[0], P256F_LIMBS, p_inf);
        pz = ws->t8;
    }
    same = p256f_jac_madd_raw_z(ws, P, pz, Q) & ~p_inf & ~q_inf;
    if(blind != 0U) {
        /* ws->t1 holds l^2 * Q->x and ws->t2 holds l^3 * Q->y when p_inf is set. */
        p256f_cmov_words(ws->sum.X, ws->t1, P256F_LIMBS, p_inf);
        p256f_cmov_words(ws->sum.Y, ws->t2, P256F_LIMBS, p_inf);
        p256f_cmov_words(ws->sum.Z, ws->blind[0], P256F_LIMBS, p_inf);
    } else {
        /* sum <- (x, y, 1) when P is the identity. */
        p256f_cmov_words(ws->sum.X, Q->x, P256F_LIMBS, p_inf);
        p256f_cmov_words(ws->sum.Y, Q->y, P256F_LIMBS, p_inf);
        p256f_cmov_words(ws->sum.Z, s_p256f_one, P256F_LIMBS, p_inf);
    }
    if(complete != 0U) {
        p256f_jac_dbl(ws, &ws->dbl, P);
        p256f_cmov_words(ws->sum.X, ws->dbl.X, 3U * P256F_LIMBS, same);
    }
    if((const p256f_jac_t *)R != P) {
        p256f_cmov_words(R->X, P->X, 3U * P256F_LIMBS, 0xFFFFFFFFU);
    }
    p256f_cmov_words(R->X, ws->sum.X, 3U * P256F_LIMBS, ~q_inf);
}

/**
 * @internal
 * @brief Y = sign ? -Y : Y (constant time; -0 = 0). Uses ws->t0.
 * @param ws Scratch workspace buffer.
 * @param y Y parameter.
 * @param sign_mask Sign mask parameter.
 */
static void p256f_cond_neg(p256f_ws_t *ws, uint32_t y[P256F_LIMBS], uint32_t sign_mask)
{
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        ws->t0[i] = 0U;
    }
    p256f_sub(ws->t0, ws->t0, y);
    p256f_cmov_words(y, ws->t0, P256F_LIMBS, sign_mask);
}

/**
 * @internal
 * @brief Affine (x, y) of a Jacobian point; the identity gives (0, 0). Uses ws->t0..t6.
 * @param ws Scratch workspace buffer.
 * @param x X parameter.
 * @param y Y parameter.
 * @param P P input.
 */
static void p256f_jac_to_affine(p256f_ws_t *ws, uint32_t x[P256F_LIMBS], uint32_t y[P256F_LIMBS], const p256f_jac_t *P)
{
    uint32_t *zi = ws->t6;

    p256f_inv(ws, zi, P->Z);
    p256f_sqr(ws, ws->t0, zi);
    p256f_mul(ws, x, P->X, ws->t0);
    p256f_mul(ws, ws->t0, ws->t0, zi);
    p256f_mul(ws, y, P->Y, ws->t0);
}

/**
 * @internal
 * @brief Scale a Jacobian point by a non-zero field element: (l^2 X, l^3 Y, l Z).
 *
 * The same point in a different representation (projective coordinate randomization).
 * Uses ws->t0.
 * @param ws Scratch workspace buffer.
 * @param P P parameter.
 * @param lambda Optional projective randomization factor.
 */
static void p256f_jac_rescale(p256f_ws_t *ws, p256f_jac_t *P, const uint32_t lambda[P256F_LIMBS])
{
    p256f_mul(ws, P->Z, P->Z, lambda);
    p256f_sqr(ws, ws->t0, lambda);
    p256f_mul(ws, P->X, P->X, ws->t0);
    p256f_mul(ws, ws->t0, ws->t0, lambda);
    p256f_mul(ws, P->Y, P->Y, ws->t0);
}

/* ------------------------------------------------------------------------- */
/* Secret-scalar multiplication                                               */
/* ------------------------------------------------------------------------- */

/**
 * @internal
 * @brief Bits [pos, pos + 6) of the 256-bit scalar; bits at or above 256 read as 0. pos < 256 is public.
 * @param k K input.
 * @param pos Pos parameter.
 * @return Computed result or status value.
 */
static uint32_t p256f_scalar_bits6(const uint32_t k[P256F_LIMBS], uint32_t pos)
{
    const uint32_t word = pos >> 5U;
    const uint32_t shift = pos & 31U;
    const uint32_t hi = ((word + 1U) < P256F_LIMBS) ? k[word + 1U] : 0U;
    const uint64_t v = (((uint64_t)hi << 32U) | (uint64_t)k[word]) >> shift;

    return (uint32_t)(v & 0x3FU);
}

/**
 * @internal
 * @brief Signed 5-bit Booth digit from the 6 bits b5..b0 = k[5i+4 .. 5i-1] (constant time).
 *
 * The digit value is (-1)^sign * digit with 0 <= digit <= 16; the scalar is the sum of
 * digit_i * 32^i.
 * @param in Input buffer or value.
 * @param digit Digit parameter.
 * @param sign_mask Sign mask parameter.
 */
static void p256f_booth5(uint32_t in, uint32_t *digit, uint32_t *sign_mask)
{
    const uint32_t s = (uint32_t)0U - (in >> 5U);          /* all-ones when b5 is set */
    uint32_t d = (63U - in) & s;

    d |= in & ~s;
    *digit = (d >> 1U) + (d & 1U);
    *sign_mask = s;
}

/**
 * @internal
 * @brief out[0..3] = limbs off..off+3 of table[digit - 1].(is_y ? Y : X) (0 for digit == 0), register-accumulated CT.
 * @param out Output buffer or value.
 * @param table Table input.
 * @param is_y Is y parameter.
 * @param off Off parameter.
 * @param digit Digit parameter.
 */
static void p256f_table_select_aff4(uint32_t out[4], const p256f_jac_t table[P256F_TABLE_LEN], uint32_t is_y, uint32_t off, uint32_t digit)
{
    uint32_t a0 = 0U;
    uint32_t a1 = 0U;
    uint32_t a2 = 0U;
    uint32_t a3 = 0U;
    uint32_t i;

    if(is_y != 0U) {
        for(i = 0U; i < P256F_TABLE_LEN; i += 1U) {
            const uint32_t mask = p256f_mask_is_zero_u32(digit ^ (i + 1U));
            const uint32_t *t = &table[i].Y[off];

            a0 |= t[0] & mask;
            a1 |= t[1] & mask;
            a2 |= t[2] & mask;
            a3 |= t[3] & mask;
        }
    } else {
        for(i = 0U; i < P256F_TABLE_LEN; i += 1U) {
            const uint32_t mask = p256f_mask_is_zero_u32(digit ^ (i + 1U));
            const uint32_t *t = &table[i].X[off];

            a0 |= t[0] & mask;
            a1 |= t[1] & mask;
            a2 |= t[2] & mask;
            a3 |= t[3] & mask;
        }
    }
    out[0] = a0;
    out[1] = a1;
    out[2] = a2;
    out[3] = a3;
}

/**
 * @internal
 * @brief sel = aff_table[digit - 1], or (0, 0) for digit == 0; every entry is read (constant time).
 * @param sel Sel parameter.
 * @param table Table input.
 * @param digit Digit parameter.
 */
static void p256f_table_select_aff(p256f_aff_t *sel, const p256f_jac_t table[P256F_TABLE_LEN], uint32_t digit)
{
    p256f_table_select_aff4(&sel->x[0], table, 0U, 0U, digit);
    p256f_table_select_aff4(&sel->x[4], table, 0U, 4U, digit);
    p256f_table_select_aff4(&sel->y[0], table, 1U, 0U, digit);
    p256f_table_select_aff4(&sel->y[4], table, 1U, 4U, digit);
}

/**
 * @internal
 * @brief Normalize table[1..count-1] to affine in place (X, Y) using Montgomery's trick.
 *
 * Constant-time (branch-free Fermat inversion): every table[i].Z (i >= 1) is non-zero
 * for a finite point on the prime-order curve. Uses ws->t0..t7.
 * @param ws Scratch workspace buffer.
 * @param table Table parameter.
 * @param count Count parameter.
 */
static void p256f_normalize_table_ct(p256f_ws_t *ws, p256f_jac_t *table, uint32_t count)
{
    uint32_t prefix[P256F_TABLE_LEN][P256F_LIMBS];
    uint32_t *inv = ws->t6;
    uint32_t *zi = ws->t7;
    uint32_t i;

    p256f_copy(prefix[1U], table[1U].Z);
    for(i = 2U; i < count; i += 1U) {
        p256f_mul(ws, prefix[i], prefix[i - 1U], table[i].Z);
    }
    p256f_inv(ws, inv, prefix[count - 1U]);
    for(i = count - 1U; i > 1U; i -= 1U) {
        p256f_mul(ws, zi, inv, prefix[i - 1U]);
        p256f_mul(ws, inv, inv, table[i].Z);
        p256f_sqr(ws, ws->t0, zi);
        p256f_mul(ws, table[i].X, table[i].X, ws->t0);
        p256f_mul(ws, ws->t0, ws->t0, zi);
        p256f_mul(ws, table[i].Y, table[i].Y, ws->t0);
    }
    p256f_sqr(ws, ws->t0, inv);
    p256f_mul(ws, table[1U].X, table[1U].X, ws->t0);
    p256f_mul(ws, ws->t0, ws->t0, inv);
    p256f_mul(ws, table[1U].Y, table[1U].Y, ws->t0);
    noxtls_secure_zero(prefix, sizeof(prefix));
}

/**
 * @internal
 * @brief R = k * P for a secret 256-bit scalar k and a finite affine point P (constant time).
 *
 * Builds the 16-entry table using affine P (mixed additions for odd entries), normalizes
 * all entries to affine via Montgomery's trick, then runs 51 signed 5-bit Booth windows
 * with mixed additions (7M + 4S) and constant-time affine table selection.
 *
 * @param lambda Optional non-zero field element that randomizes the projective
 *               representation of the accumulator (NULL: none).
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param k K input.
 * @param P P input.
 * @param table Table parameter.
 */
static void p256f_mul_var(p256f_ws_t *ws, p256f_jac_t *R, const uint32_t k[P256F_LIMBS], const p256f_aff_t *P,
                          p256f_jac_t table[P256F_TABLE_LEN], const uint32_t *lambda)
{
    p256f_aff_t *sel = (p256f_aff_t *)(void *)&ws->sel;
    uint32_t i;
    uint32_t w;
    uint32_t digit = 0U;
    uint32_t sign = 0U;
    uint32_t inf;

    /* table[i] = (i + 1) P; table[0] is affine P (Z = 1) so odd builds use madd. */
    p256f_copy(table[0].X, P->x);
    p256f_copy(table[0].Y, P->y);
    p256f_copy(table[0].Z, s_p256f_one);
    p256f_jac_dbl(ws, &table[1], &table[0]);
    for(i = 2U; i < P256F_TABLE_LEN; i += 1U) {
        if((i & 1U) != 0U) {
            p256f_jac_dbl(ws, &table[i], &table[i >> 1U]);
        } else {
            /* (i + 1) P = i P + P with affine P: never a doubling for a prime-order point. */
            (void)p256f_jac_madd_raw_z(ws, &table[i - 1U], table[i - 1U].Z, P);
            table[i] = ws->sum;
        }
        noxtls_ecc_yield();
    }
    p256f_normalize_table_ct(ws, table, P256F_TABLE_LEN);

    p256f_booth5(p256f_scalar_bits6(k, (P256F_WINDOW * (P256F_WINDOWS - 1U)) - 1U), &digit, &sign);
    inf = p256f_mask_is_zero_u32(digit);
    p256f_table_select_aff(sel, table, digit);
    p256f_cond_neg(ws, sel->y, sign);
    p256f_copy(R->X, sel->x);
    p256f_copy(R->Y, sel->y);
    p256f_copy(R->Z, s_p256f_one);
    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        R->Z[i] &= ~inf;
    }
    if(lambda != NULL) {
        p256f_copy(ws->blind[0], lambda);
        p256f_jac_rescale(ws, R, lambda);
    }

    for(w = P256F_WINDOWS - 1U; w > 0U; w -= 1U) {
        const uint32_t idx = w - 1U;
        const uint32_t in = (idx == 0U) ? ((k[0] << 1U) & 0x3FU)
                                        : p256f_scalar_bits6(k, (P256F_WINDOW * idx) - 1U);

        for(i = 0U; i < P256F_WINDOW; i += 1U) {
            p256f_jac_dbl(ws, R, R);
        }
        p256f_booth5(in, &digit, &sign);
        inf = p256f_mask_is_zero_u32(digit);
        p256f_table_select_aff(sel, table, digit);
        p256f_cond_neg(ws, sel->y, sign);
        p256f_jac_madd_ct(ws, R, R, sel, inf, (idx == 0U) ? 1U : 0U, (lambda != NULL) ? 1U : 0U);
        noxtls_ecc_yield();
    }
}

#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE
/**
 * @internal
 * @brief Comb digit of column @p col: bits col + D * b of the scalar, b = 0 .. W - 1 (bits at or above 256 are 0).
 * @param k K input.
 * @param col Col parameter.
 * @return Computed result or status value.
 */
static uint32_t p256f_comb_digit(const uint32_t k[P256F_LIMBS], uint32_t col)
{
    uint32_t digit = 0U;
    uint32_t b;

    for(b = 0U; b < P256F_COMB_W; b += 1U) {
        const uint32_t pos = col + (P256F_COMB_D * b);    /* public */

        if(pos < P256F_BITS) {
            digit |= ((k[pos >> 5U] >> (pos & 31U)) & 1U) << b;
        }
    }
    return digit;
}

/**
 * @internal
 * @brief out[0..3] = limbs col .. col + 3 of comb entry @p digit (0 for digit == 0).
 *
 * Every entry is read and masked (constant time). Four limbs per pass keep the running
 * selection in registers.
 * @param out Output buffer or value.
 * @param col Col parameter.
 * @param digit Digit parameter.
 */
static void p256f_comb_select4(uint32_t out[4], uint32_t col, uint32_t digit)
{
    uint32_t a0 = 0U;
    uint32_t a1 = 0U;
    uint32_t a2 = 0U;
    uint32_t a3 = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_COMB_ENTRIES; i += 1U) {
        const uint32_t mask = p256f_mask_is_zero_u32(digit ^ (i + 1U));
        const uint32_t *t = &s_p256_comb_g[i][col];

        a0 |= t[0] & mask;
        a1 |= t[1] & mask;
        a2 |= t[2] & mask;
        a3 |= t[3] & mask;
    }
    out[0] = a0;
    out[1] = a1;
    out[2] = a2;
    out[3] = a3;
}

/**
 * @internal
 * @brief sel = comb entry @p digit, (0, 0) for digit == 0; every entry is read (constant time).
 * @param sel Sel parameter.
 * @param digit Digit parameter.
 */
static void p256f_comb_select(p256f_aff_t *sel, uint32_t digit)
{
    p256f_comb_select4(&sel->x[0], 0U, digit);
    p256f_comb_select4(&sel->x[4], 4U, digit);
    p256f_comb_select4(&sel->y[0], 8U, digit);
    p256f_comb_select4(&sel->y[4], 12U, digit);
}

/**
 * @internal
 * @brief R = k * G for a secret 256-bit scalar k (constant time), fixed-base comb.
 *
 * D columns from the top: D - 1 x (1 doubling + 1 mixed addition) after the first
 * selection. The accumulator m * G (m even, with bits only at positions that are not a
 * multiple of D) and the addend e * G (bits only at multiples of D) can be the same
 * finite point only in the last addition, for k = n + 2e; that addition also computes
 * the doubling.
 *
 * @param lambda Optional non-zero field element that randomizes the projective
 *               representation of the accumulator (NULL: none). The table points are
 *               affine and public; whenever one enters an identity accumulator it is
 *               scaled by lambda first.
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param k K input.
 */
static void p256f_mul_base(p256f_ws_t *ws, p256f_jac_t *R, const uint32_t k[P256F_LIMBS], const uint32_t *lambda)
{
    p256f_aff_t *sel = (p256f_aff_t *)(void *)&ws->sel;
    uint32_t digit = p256f_comb_digit(k, P256F_COMB_D - 1U);
    uint32_t inf = p256f_mask_is_zero_u32(digit);
    uint32_t col;
    uint32_t i;

    p256f_comb_select(sel, digit);
#if P256F_USE_MONT
    p256f_to_mont(ws, sel->x, sel->x);
    p256f_to_mont(ws, sel->y, sel->y);
#endif
    p256f_copy(R->X, sel->x);
    p256f_copy(R->Y, sel->y);
    p256f_copy(R->Z, s_p256f_one);
    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        R->Z[i] &= ~inf;
    }
    if(lambda != NULL) {
        p256f_copy(ws->blind[0], lambda);
        p256f_jac_rescale(ws, R, lambda);
    }
    for(col = P256F_COMB_D - 1U; col > 0U; col -= 1U) {
        const uint32_t c = col - 1U;

        p256f_jac_dbl(ws, R, R);
        digit = p256f_comb_digit(k, c);
        inf = p256f_mask_is_zero_u32(digit);
        p256f_comb_select(sel, digit);
#if P256F_USE_MONT
        p256f_to_mont(ws, sel->x, sel->x);
        p256f_to_mont(ws, sel->y, sel->y);
#endif
        p256f_jac_madd_ct(ws, R, R, sel, inf, (c == 0U) ? 1U : 0U, (lambda != NULL) ? 1U : 0U);
        noxtls_ecc_yield();
    }
}
#endif /* NOXTLS_ECC_P256_FLASH_PRECOMPUTE */

/* ------------------------------------------------------------------------- */
/* Public-scalar double multiplication (VARIABLE TIME)                        */
/* ------------------------------------------------------------------------- */

#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE && P256F_USE_MONT
/* Width-7 odd multiples of G in Montgomery form (1G, 3G, ..., 63G; 2048 B).
 * Used only by variable-time public verification (p256f_muladd_vartime) to
 * avoid per-hit Montgomery conversions and reduce generator mixed additions
 * from ~50 (width-5 comb) to ~32 (width-7 wNAF). */
#define P256F_WNAF_G_WIDTH 7U
static const p256f_aff_t s_p256f_wnaf_g_mont[32U] = {
    { { 0x18A9143CU, 0x79E730D4U, 0x5FEDB601U, 0x75BA95FCU, 0x77622510U, 0x79FB732BU, 0xA53755C6U, 0x18905F76U },
      { 0xCE95560AU, 0xDDF25357U, 0xBA19E45CU, 0x8B4AB8E4U, 0xDD21F325U, 0xD2E88688U, 0x25885D85U, 0x8571FF18U } },
    { { 0x4EEBC127U, 0xFFAC3F90U, 0x087D81FBU, 0xB027F84AU, 0x87CBBC98U, 0x66AD77DDU, 0xB6FF747EU, 0x26936A3FU },
      { 0xC983A7EBU, 0xB04C5C1FU, 0x0861FE1AU, 0x583E47ADU, 0x1A2EE98EU, 0x78820831U, 0xE587CC07U, 0xD5F06A29U } },
    { { 0xC45C61F5U, 0xBE1B8AAEU, 0x94B9537DU, 0x90EC649AU, 0xD076C20CU, 0x941CB5AAU, 0x890523C8U, 0xC9079605U },
      { 0xE7BA4F10U, 0xEB309B4AU, 0xE5EB882BU, 0x73C568EFU, 0x7E7A1F68U, 0x3540A987U, 0x2DD1E916U, 0x73A076BBU } },
    { { 0xA0173B4FU, 0x0746354EU, 0xD23C00F7U, 0x2BD20213U, 0x0C23BB08U, 0xF43EAAB5U, 0xC3123E03U, 0x13BA5119U },
      { 0x3F5B9D4DU, 0x2847D030U, 0x5DA67BDDU, 0x6742F2F2U, 0x77C94195U, 0xEF933BDCU, 0x6E240867U, 0xEAEDD915U } },
    { { 0x264E20E8U, 0x75C96E8FU, 0x59A7A841U, 0xABE6BFEDU, 0x44C8EB00U, 0x2CC09C04U, 0xF0C4E16BU, 0xE05B3080U },
      { 0xA45F3314U, 0x1EB7777AU, 0xCE5D45E3U, 0x56AF7BEDU, 0x88B12F1AU, 0x2B6E019AU, 0xFD835F9BU, 0x086659CDU } },
    { { 0x6245E404U, 0xEA7D260AU, 0x6E7FDFE0U, 0x9DE40795U, 0x8DAC1AB5U, 0x1FF3A415U, 0x649C9073U, 0x3E7090F1U },
      { 0x2B944E88U, 0x1A768561U, 0xE57F61C8U, 0x250F939EU, 0x1EAD643DU, 0x0C0DAA89U, 0xE125B88EU, 0x68930023U } },
    { { 0x4B2ED709U, 0xCCC42563U, 0x856FD30DU, 0x0E356769U, 0x559E9811U, 0xBCBCD43FU, 0x5395B759U, 0x738477ACU },
      { 0xC00EE17FU, 0x35752B90U, 0x742ED2E3U, 0x68748390U, 0xBD1F5BC1U, 0x7CD06422U, 0xC9E7B797U, 0xFBC08769U } },
    { { 0xBC60055BU, 0x72BCD8B7U, 0x56E27E4BU, 0x03CC23EEU, 0xE4819370U, 0xEE337424U, 0x0AD3DA09U, 0xE2AA0E43U },
      { 0x6383C45DU, 0x40B8524FU, 0x42A41B25U, 0xD7663554U, 0x778A4797U, 0x64EFA6DEU, 0x7079ADF4U, 0x2042170AU } },
    { { 0xD53C5C9DU, 0x97091DCBU, 0xAC0A177BU, 0xF17624B6U, 0x2CFE2DFFU, 0xB0F13975U, 0x6C7A574EU, 0xC1A35C0AU },
      { 0x93E79987U, 0x227D3146U, 0xE89CB80EU, 0x0575BF30U, 0x0D1883BBU, 0x2F4E247FU, 0x3274C3D0U, 0xEBD51226U } },
    { { 0xA5659AE8U, 0xFEA912BAU, 0x25E1A16EU, 0x68363ABAU, 0x752C41ACU, 0xB8842277U, 0x2897C3FCU, 0xFE545C28U },
      { 0xDC4C696BU, 0x2D36E9E7U, 0xFBA977C5U, 0x5806244AU, 0xE39508C1U, 0x85665E9BU, 0x6D12597BU, 0xF720EE25U } },
    { { 0xC135B208U, 0x562E4CECU, 0x4783F47DU, 0x74E1B265U, 0x5A3F3B30U, 0x6D2A506CU, 0xC16762FCU, 0xECEAD9F4U },
      { 0xE286E5B9U, 0xF29DD4B2U, 0x83BB3C61U, 0x1B0FADC0U, 0x7FAC29A4U, 0x7A75023EU, 0xC9477FA3U, 0xC086D5F1U } },
    { { 0x2DE45068U, 0xF4F87653U, 0x9E2E1F6EU, 0x37C7A7E8U, 0xA3584069U, 0xD0825FA2U, 0x1727BF42U, 0xAF2CEA7CU },
      { 0x9E4785A9U, 0x0360A4FBU, 0x27299F4AU, 0xE5FDA49CU, 0x71AC2F71U, 0x48068E13U, 0x9077666FU, 0x83D0687BU } },
    { { 0xD837879FU, 0xA4A319ACU, 0xED6B67B0U, 0x6FC1B49EU, 0x32F1F3AFU, 0xE3959933U, 0x65432A2EU, 0x966742EBU },
      { 0xB4966228U, 0x4B8DC9FEU, 0x43F43950U, 0x96CC6312U, 0xC9B731EEU, 0x12068859U, 0x56F79968U, 0x7B948DC3U } },
    { { 0x97E2FEB4U, 0x042C2AF4U, 0xAEBF7313U, 0xD36A42D7U, 0x084FFDD7U, 0x49D2C9EBU, 0x2EF7C76AU, 0x9F8AA54BU },
      { 0x09895E70U, 0x9200B7BAU, 0xDDB7FB58U, 0x3BD0C66FU, 0x78EB4CBBU, 0x2D97D108U, 0xD84BDE31U, 0x2D431068U } },
    { { 0xCB66E132U, 0x5E5DB46AU, 0x0D925880U, 0xF1BE963AU, 0x0317B9E2U, 0x944A7027U, 0x48603D48U, 0xE266F959U },
      { 0x5C208899U, 0x98DB6673U, 0xA2FB18A3U, 0x90472447U, 0x777C619FU, 0x8A966939U, 0x2A3BE21BU, 0x3798142AU } },
    { { 0x6755FF89U, 0xE2F73C69U, 0x473017E6U, 0xDD3CF7E7U, 0x3CF7600DU, 0x8EF5689DU, 0xB1FC87B4U, 0x948DC4F8U },
      { 0x4EA53299U, 0xD9E9FE81U, 0x98EB6028U, 0x2D921CA2U, 0x0C9803FCU, 0xFAECEDFDU, 0x4D7B4745U, 0xF38AE891U } },
    { { 0x0F664534U, 0x87151456U, 0x4B68F103U, 0x85CEAE7CU, 0x65578AB9U, 0xAC09C4AEU, 0xF044B10CU, 0x33EC6868U },
      { 0x3A8EC1F1U, 0x6AC4832BU, 0x5847D5EFU, 0x5509D128U, 0x763F1574U, 0xF909604FU, 0xC32F63C4U, 0xB16C4303U } },
    { { 0xDEC67EF5U, 0xFD16847FU, 0x233E76B7U, 0x742EE464U, 0xEFC2B4C8U, 0x0B8E4134U, 0x42A3E521U, 0xCA640B86U },
      { 0x8CEB6AA9U, 0x653A0190U, 0x547852D5U, 0x313C300CU, 0x6B237AF7U, 0x24E4AB12U, 0x8BB47AF8U, 0x2BA90162U } },
    { { 0x8CCE08B5U, 0x00467BC5U, 0x7F178D55U, 0xB636458CU, 0xA677D806U, 0xC5748BAEU, 0xDFA394EBU, 0x2763A387U },
      { 0x7D3CEBB6U, 0xA12B448AU, 0x6F20D850U, 0xE7ADDA3EU, 0x1558462CU, 0xF63EBCE5U, 0x620088A8U, 0x58B36143U } },
    { { 0xA059C142U, 0xA9D89488U, 0xFF0B9346U, 0x6F5AE714U, 0x16FB3664U, 0x068F237DU, 0x363186ACU, 0x5853E4C4U },
      { 0x63C52F98U, 0xE2D87D23U, 0x81828876U, 0x2EC4A766U, 0xE14E7B1CU, 0x47B864FAU, 0x69192408U, 0x0C0BC0E5U } },
    { { 0x2ED22E91U, 0x624D6049U, 0x6F072822U, 0x6FDFE0B5U, 0x39CE2271U, 0xEECA1115U, 0xDB01614FU, 0x98100A4FU },
      { 0xA35C628FU, 0xB6B0DAA2U, 0xC87E9A47U, 0xB6F94D2EU, 0x1D57D9CEU, 0xC6773259U, 0x03884A7BU, 0xF70BFEECU } },
    { { 0x248A7D06U, 0x4FF23FFDU, 0x878873FAU, 0x80C5BFB4U, 0x05745981U, 0xB7D9AD90U, 0x3DB01994U, 0x179C85DBU },
      { 0x61A6966CU, 0xBA41B062U, 0xEADCE5A8U, 0x4D82D052U, 0xA5E6A318U, 0x9E91CD3BU, 0x95B2DDA0U, 0x47795F4FU } },
    { { 0xD5CD79BFU, 0x1EE426CCU, 0x946C6E18U, 0x0032940BU, 0x57477F58U, 0x1B1E8AE0U, 0x6D823278U, 0xE94F7D34U },
      { 0x782BA21AU, 0xC747CB96U, 0xF72B33A5U, 0xC5254469U, 0xC7F80C81U, 0x772EF6DEU, 0x2CD9E6B5U, 0xD73ACBFEU } },
    { { 0xCAA76097U, 0x283C7513U, 0x36C83906U, 0x0A624FA9U, 0x715AF2C7U, 0x6B20AFECU, 0xEBA78BFDU, 0x4B969974U },
      { 0xD921D60EU, 0x220755CCU, 0x7BAECA13U, 0x9B944E10U, 0x5DED93D4U, 0x04819D51U, 0x6DDDFD27U, 0x9BBFF86EU } },
    { { 0x1FF6ACD3U, 0x21950B42U, 0x53DC6909U, 0xFFE70484U, 0x28766127U, 0xFF4CD0B2U, 0x4FB7DB2BU, 0xABDBE608U },
      { 0x5E1109E8U, 0x837C9228U, 0xF4645B5AU, 0x26147D27U, 0xF7818ED8U, 0x4D78F592U, 0xF247FA36U, 0xD394077EU } },
    { { 0x3B3F64C9U, 0x508CEC1CU, 0x1E5EDF3FU, 0xE20BC0BAU, 0x2F4318D4U, 0xDA1DEB85U, 0x5C3FA443U, 0xD20EBE0DU },
      { 0x73241EA3U, 0x370B4EA7U, 0x5E1A5F65U, 0x61F1511CU, 0x82681C62U, 0x99A5E23DU, 0xA2F54C2DU, 0xD731E383U } },
    { { 0x546C4D8DU, 0x97359638U, 0x92F24679U, 0x5F9C3FC4U, 0xA8C8ACD9U, 0x912E8BEDU, 0x306634B0U, 0xEC3A318DU },
      { 0xC31CB264U, 0x80167F41U, 0x522113F2U, 0x3DB82F6FU, 0xDCAFE197U, 0xB155BCD2U, 0x43465283U, 0xFBA1DA59U } },
    { { 0xE7305683U, 0x258BBBF9U, 0x07EF5BE6U, 0x31EEA5BFU, 0x46C814C1U, 0x0DEB0E4AU, 0xA7B730DDU, 0x5CEE8449U },
      { 0xA0182BDEU, 0xEAB495C5U, 0x9E27A6B4U, 0xEE759F87U, 0x80E518CAU, 0xC2CF6A68U, 0xF14CF3F4U, 0x25E8013FU } },
    { { 0x7ACACA28U, 0x3EC832E7U, 0xC7385B29U, 0x1BFEEA57U, 0xFD1EAF38U, 0x068212E3U, 0x6ACF8CCCU, 0xC1329830U },
      { 0x2AAC9E59U, 0xB909F2DBU, 0xB661782AU, 0x5748060DU, 0xC79B7A01U, 0xC5AB2632U, 0x00017626U, 0xDA44C6C6U } },
    { { 0x5C46AA8EU, 0x69D44ED6U, 0xA8D063D1U, 0x2100D5D3U, 0xA2D17C36U, 0xCB9727EAU, 0x8ADD53B7U, 0x4C2BAB1BU },
      { 0x15426704U, 0xA084E90CU, 0xA837EBEAU, 0x778AFCD3U, 0x7CE477F8U, 0x6651F701U, 0x46FB7A8BU, 0xA0624998U } },
    { { 0x7F4C04CCU, 0x3667EB1AU, 0xA9404F84U, 0x59556621U, 0x7ECEB50AU, 0x71CDF653U, 0x9B8335FAU, 0x994A44A6U },
      { 0xDBEB9B69U, 0xD7FAF819U, 0xEED4350DU, 0x473C5680U, 0xDA44BBA2U, 0xB6658466U, 0x872BDBF3U, 0x0D1BC780U } },
    { { 0x9FF91FE5U, 0xB8D3D931U, 0xF0518EEDU, 0x039C4800U, 0x9182CB26U, 0x95C37632U, 0x82FC568DU, 0x0763A434U },
      { 0x383E76BAU, 0x707C04D5U, 0x824E8197U, 0xAC98B930U, 0x91230DE0U, 0x92BF7C8FU, 0x40959B70U, 0x90876A01U } }
};
#endif

/**
 * @internal
 * @brief VARIABLE TIME: out = (u * x + v * y) / 2^29 for signed 256+1-limb integers
 *        with |u| + |v| <= 2^29 and (u * x + v * y) divisible by 2^29. Returns top sign limb (-1 or 0).
 * @param out Output buffer or value.
 * @param u U parameter.
 * @param v V parameter.
 * @param x X input.
 * @param x_hi X hi parameter.
 * @param y Y input.
 * @param y_hi Y hi parameter.
 * @return Computed result or status value.
 */
static int32_t p256f_div29_lincomb_fg(uint32_t out[P256F_LIMBS],
                                      int32_t u, int32_t v,
                                      const uint32_t x[P256F_LIMBS], int32_t x_hi,
                                      const uint32_t y[P256F_LIMBS], int32_t y_hi)
{
    const int64_t bias = INT64_C(0x4000000000000000);
    const int64_t bias_hi = INT64_C(0x40000000);
    const uint32_t au = (u < 0) ? (uint32_t)(-u) : (uint32_t)u;
    const uint32_t av = (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
    int64_t carry = 0;
    uint32_t prev = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        const uint64_t pu = (uint64_t)au * (uint64_t)x[i];
        const uint64_t pv = (uint64_t)av * (uint64_t)y[i];
        int64_t acc = carry;

        acc = (u < 0) ? (acc - (int64_t)pu) : (acc + (int64_t)pu);
        acc = (v < 0) ? (acc - (int64_t)pv) : (acc + (int64_t)pv);
        {
            const int64_t sum = acc + bias;
            const uint64_t ua = (uint64_t)sum;
            const uint32_t w = (uint32_t)ua;
            const uint64_t hi_u = ua >> 32U;

            carry = (int64_t)hi_u - bias_hi;
            if(i > 0U) {
                out[i - 1U] = (prev >> 29U) | (w << 3U);
            }
            prev = w;
        }
    }
    {
        const int64_t acc = carry + ((int64_t)u * (int64_t)x_hi) + ((int64_t)v * (int64_t)y_hi);
        const int64_t top_s = acc + INT64_C(0x100000000);
        const uint64_t utop = (uint64_t)top_s;
        const uint32_t w = (uint32_t)utop;
        const uint64_t qtop = (utop >> 29U) - UINT64_C(8);

        out[P256F_LIMBS - 1U] = (prev >> 29U) | (w << 3U);
        return (int32_t)qtop;
    }
}

/**
 * @internal
 * @brief VARIABLE TIME: out = (u * x + v * y) * 2^-29 mod p, canonical in [0, p),
 *        for x, y in [0, p) and |u| + |v| <= 2^29. Exploits telescoping
 *        m * p256 = m * (2^256 - 2^224 + 2^192 + 2^96 - 1) with zero extra multiplies.
 * @param out Output buffer or value.
 * @param u U parameter.
 * @param v V parameter.
 * @param x X input.
 * @param y Y input.
 */
static void p256f_div29_lincomb_de(uint32_t out[P256F_LIMBS],
                                   int32_t u, int32_t v,
                                   const uint32_t x[P256F_LIMBS],
                                   const uint32_t y[P256F_LIMBS])
{
    const int64_t bias = INT64_C(0x4000000000000000);
    const int64_t bias_hi = INT64_C(0x40000000);
    const uint32_t au = (u < 0) ? (uint32_t)(-u) : (uint32_t)u;
    const uint32_t av = (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
    const uint32_t m = (((uint32_t)u * x[0]) + ((uint32_t)v * y[0])) & 0x1FFFFFFFU;
    const int64_t m64 = (int64_t)m;
    int64_t carry = 0;
    uint32_t prev = 0U;
    uint32_t i;
    int32_t hi;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        const uint64_t pu = (uint64_t)au * (uint64_t)x[i];
        const uint64_t pv = (uint64_t)av * (uint64_t)y[i];
        int64_t acc = carry;

        acc = (u < 0) ? (acc - (int64_t)pu) : (acc + (int64_t)pu);
        acc = (v < 0) ? (acc - (int64_t)pv) : (acc + (int64_t)pv);
        if((i == 0U) || (i == 7U)) {
            acc -= m64;
        } else if((i == 3U) || (i == 6U)) {
            acc += m64;
        } else {
            /* m * p256 telescoping term is 0 at limbs 1, 2, 4, 5 */
        }
        {
            const int64_t sum = acc + bias;
            const uint64_t ua = (uint64_t)sum;
            const uint32_t w = (uint32_t)ua;
            const uint64_t hi_u = ua >> 32U;

            carry = (int64_t)hi_u - bias_hi;
            if(i > 0U) {
                out[i - 1U] = (prev >> 29U) | (w << 3U);
            }
            prev = w;
        }
    }
    {
        const int64_t top_s = carry + m64 + INT64_C(0x100000000);
        const uint64_t utop = (uint64_t)top_s;
        const uint32_t w = (uint32_t)utop;
        const uint64_t qtop = (utop >> 29U) - UINT64_C(8);

        out[P256F_LIMBS - 1U] = (prev >> 29U) | (w << 3U);
        hi = (int32_t)qtop;
    }
    if(hi < 0) {
        uint64_t c = 0U;
        for(i = 0U; i < P256F_LIMBS; i += 1U) {
            c += (uint64_t)out[i] + (uint64_t)s_p256f_p[i];
            out[i] = (uint32_t)c;
            c >>= 32U;
        }
    } else if((hi > 0) || (p256f_lt_p(out) == 0U)) {
        p256f_sub_p_masked(out, 0xFFFFFFFFU);
    } else {
        /* already in [0, p) */
    }
}

/**
 * @internal
 * @brief VARIABLE TIME: r = a^-1 mod p via Bernstein-Yang 29-step batched divsteps
 *        (public inputs only). Returns 0 when a == 0. Never call with secret inputs.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
static void p256f_inv_vartime(p256f_ws_t *ws, uint32_t r[P256F_LIMBS], const uint32_t a[P256F_LIMBS])
{
    uint32_t f[P256F_LIMBS];
    uint32_t g[P256F_LIMBS];
    uint32_t d[P256F_LIMBS];
    uint32_t e[P256F_LIMBS];
    uint32_t nf[P256F_LIMBS];
    uint32_t ng[P256F_LIMBS];
    uint32_t nd[P256F_LIMBS];
    uint32_t ne[P256F_LIMBS];
    int32_t f_hi = 0;
    int32_t g_hi = 0;
    int32_t delta = 1;

#if !P256F_USE_MONT
    (void)ws;
#endif
    if(p256f_mask_is_zero(a) != 0U) {
        p256f_set_small(r, 0U);
        return;
    }
    p256f_copy(f, s_p256f_p);
    p256f_copy(g, a);
    p256f_set_small(d, 0U);
    p256f_set_small(e, 1U);

    while((g_hi != 0) || (p256f_mask_is_zero(g) == 0U)) {
        uint32_t f0 = f[0];
        uint32_t g0 = g[0];
        int32_t u = 1;
        int32_t v = 0;
        int32_t q = 0;
        int32_t rr = 1;
        uint32_t j;

        for(j = 0U; j < 29U; j += 1U) {
            if((g0 & 1U) == 0U) {
                delta += 1;
                g0 >>= 1U;
                u += u;
                v += v;
            } else if(delta > 0) {
                const uint32_t nf0 = g0;
                const int32_t nu = q + q;
                const int32_t nv = rr + rr;

                delta = 1 - delta;
                g0 = (g0 - f0) >> 1U;
                f0 = nf0;
                q -= u;
                rr -= v;
                u = nu;
                v = nv;
            } else {
                delta += 1;
                g0 = (g0 + f0) >> 1U;
                q += u;
                rr += v;
                u += u;
                v += v;
            }
        }
        {
            const int32_t nf_hi = p256f_div29_lincomb_fg(nf, u, v, f, f_hi, g, g_hi);
            const int32_t ng_hi = p256f_div29_lincomb_fg(ng, q, rr, f, f_hi, g, g_hi);

            f_hi = nf_hi;
            g_hi = ng_hi;
        }
        p256f_div29_lincomb_de(nd, u, v, d, e);
        p256f_copy(f, nf);
        p256f_copy(g, ng);
        if((g_hi != 0) || (p256f_mask_is_zero(g) == 0U)) {
            p256f_div29_lincomb_de(ne, q, rr, d, e);
            p256f_copy(d, nd);
            p256f_copy(e, ne);
        } else {
            p256f_copy(d, nd);
        }
    }
    if(f_hi < 0) {
        if(p256f_mask_is_zero(d) != 0U) {
            p256f_set_small(r, 0U);
        } else {
            (void)p256f_sub_n(r, s_p256f_p, d);
        }
    } else {
        p256f_copy(r, d);
    }
#if P256F_USE_MONT
    /* a was a_std * R, so divsteps produced a_std^-1 * R^-1; multiply by R^3 to get a_std^-1 * R. */
    p256f_mul(ws, r, r, s_p256f_r3);
#endif
}

/**
 * @internal
 * @brief VARIABLE TIME: affine (x, y) of a Jacobian point using divsteps inversion (public inputs only).
 * @param ws Scratch workspace buffer.
 * @param x X parameter.
 * @param y Y parameter.
 * @param P P input.
 */
static void p256f_jac_to_affine_vartime(p256f_ws_t *ws, uint32_t x[P256F_LIMBS], uint32_t y[P256F_LIMBS], const p256f_jac_t *P)
{
    uint32_t *zi = ws->t6;

    p256f_inv_vartime(ws, zi, P->Z);
    p256f_sqr(ws, ws->t0, zi);
    p256f_mul(ws, x, P->X, ws->t0);
    p256f_mul(ws, ws->t0, ws->t0, zi);
    p256f_mul(ws, y, P->Y, ws->t0);
}

/**
 * @internal
 * @brief VARIABLE TIME: R = P + Q for a finite affine Q. R may alias P.
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param P P input.
 * @param q Q input.
 */
static void p256f_jac_madd_aff_vartime(p256f_ws_t *ws, p256f_jac_t *R, const p256f_jac_t *P, const p256f_aff_t *q)
{
    if(p256f_mask_is_zero(P->Z) != 0U) {
        p256f_copy(R->X, q->x);
        p256f_copy(R->Y, q->y);
        p256f_copy(R->Z, s_p256f_one);
    } else if(p256f_jac_madd_raw_z(ws, P, P->Z, q) != 0U) {
        p256f_jac_dbl(ws, R, P);
    } else {
        *R = ws->sum;
    }
}

#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE && !P256F_USE_MONT
/**
 * @internal
 * @brief VARIABLE TIME: R = P + Q for a finite affine Q stored as 16 contiguous limbs. R may alias P.
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param P P input.
 * @param q_xy Q xy input.
 */
static void p256f_jac_madd_vartime(p256f_ws_t *ws, p256f_jac_t *R, const p256f_jac_t *P, const uint32_t *q_xy)
{
    p256f_aff_t *q = (p256f_aff_t *)(void *)&ws->sel;

    p256f_copy(q->x, q_xy);
    p256f_copy(q->y, &q_xy[P256F_LIMBS]);
    p256f_jac_madd_aff_vartime(ws, R, P, q);
}
#endif

/**
 * @internal
 * @brief VARIABLE TIME: width-@p width non-adjacent form of a 256-bit scalar
 *        (digits odd with |d| < 2^(width-1), or 0). No multi-limb shifts.
 * @param naf Naf parameter.
 * @param k K input.
 * @param width Width parameter.
 */
static void p256f_wnaf_vartime(int8_t naf[P256F_WNAF_LEN], const uint32_t k[P256F_LIMBS], uint32_t width)
{
    const uint32_t half = (uint32_t)1U << (width - 1U);
    const uint32_t mod = (uint32_t)1U << width;
    const uint32_t mask = mod - 1U;
    uint32_t carry = 0U;
    uint32_t i = 0U;

    while(i < P256F_WNAF_LEN) {
        const uint32_t bit = (i < P256F_BITS) ? ((k[i >> 5U] >> (i & 31U)) & 1U) : 0U;

        if((bit ^ carry) == 0U) {
            naf[i] = 0;
            i += 1U;
        } else {
            uint32_t w = carry;
            uint32_t zend;
            uint32_t j;

            if(i < P256F_BITS) {
                const uint32_t word = i >> 5U;
                const uint32_t shift = i & 31U;
                uint32_t raw = k[word] >> shift;

                if(((shift + width) > 32U) && ((word + 1U) < P256F_LIMBS)) {
                    raw |= k[word + 1U] << (32U - shift);
                }
                w += raw & mask;
            }
            if(w > half) {
                naf[i] = (int8_t)((int32_t)w - (int32_t)mod);
                carry = 1U;
            } else {
                naf[i] = (int8_t)w;
                carry = 0U;
            }
            zend = i + width;
            if(zend > P256F_WNAF_LEN) {
                zend = P256F_WNAF_LEN;
            }
            for(j = i + 1U; j < zend; j += 1U) {
                naf[j] = 0;
            }
            i = zend;
        }
    }
}

/**
 * @internal
 * @brief VARIABLE TIME: table[i] = (2 i + 1) P in affine coordinates via affine doubling,
 *        free Z2 rescaling of P, Meloni co-Z additions (4M + 2S each), and single chained inversion.
 * @param ws Scratch workspace buffer.
 * @param table Table parameter.
 * @param P P input.
 */
static void p256f_odd_table_vartime(p256f_ws_t *ws, p256f_aff_t table[P256F_WNAF_TABLE], const p256f_aff_t *P)
{
    uint32_t hs[P256F_WNAF_TABLE][P256F_LIMBS];
    uint32_t dx[P256F_LIMBS];
    uint32_t dy[P256F_LIMBS];
    uint32_t qx[P256F_LIMBS];
    uint32_t qy[P256F_LIMBS];
    uint32_t *inv = ws->t6;
    uint32_t *zprod = ws->t7;
    uint32_t i;

    p256f_copy(table[0].x, P->x);
    p256f_copy(table[0].y, P->y);

    /* 2P = (dx, dy, z2) from affine P (Z = 1): 2M + 4S.
     * As a free byproduct, S = 4*x*y^2 = x*z2^2 and 8*y^4 = y*z2^3 give 1P rescaled to Z = z2. */
    p256f_sqr(ws, ws->t0, P->x);               /* x^2 */
    p256f_sub(ws->t0, ws->t0, s_p256f_one);    /* x^2 - 1 */
    p256f_dbl2(ws->t1, ws->t0);
    p256f_add(ws->t2, ws->t0, ws->t1);         /* M = 3*(x^2 - 1) */
    p256f_dbl2(hs[0], P->y);                   /* z2 = 2*y */
    p256f_sqr(ws, ws->t0, hs[0]);              /* 4*y^2 */
    p256f_mul(ws, qx, P->x, ws->t0);           /* S = 4*x*y^2 = x * z2^2 */
    p256f_sqr(ws, ws->t0, ws->t0);             /* 16*y^4 */
    p256f_halve(qy, ws->t0);                   /* 8*y^4 = y * z2^3 */
    p256f_sqr(ws, dx, ws->t2);                 /* M^2 */
    p256f_dbl2(ws->t1, qx);                    /* 2*S */
    p256f_sub(dx, dx, ws->t1);                 /* X2 = M^2 - 2*S */
    p256f_sub(ws->t1, qx, dx);                 /* S - X2 */
    p256f_mul(ws, ws->t1, ws->t2, ws->t1);     /* M*(S - X2) */
    p256f_sub(dy, ws->t1, qy);                 /* Y2 = M*(S - X2) - 8*y^4 */

    /* Meloni co-Z addition: D = 2P and Q = (2i-1)P share Z_i; produces (2i+1)P and rescaled D at Z_i*H_i. */
    p256f_copy(zprod, hs[0]);
    for(i = 1U; i < P256F_WNAF_TABLE; i += 1U) {
        uint32_t *c = ws->t0;
        uint32_t *wa = ws->t1;
        uint32_t *wb = ws->t2;
        uint32_t *h3 = ws->t3;
        uint32_t *r = ws->t4;
        uint32_t *t = ws->t5;

        p256f_sub(hs[i], qx, dx);              /* H_i = Qx - Dx */
        p256f_mul(ws, zprod, zprod, hs[i]);    /* Z_i = z2 * H_1 * ... * H_i */
        p256f_sqr(ws, c, hs[i]);               /* C = H_i^2 */
        p256f_mul(ws, wa, dx, c);              /* Wa = Dx * C */
        p256f_mul(ws, wb, qx, c);              /* Wb = Qx * C */
        p256f_sub(h3, wb, wa);                 /* H_i^3 = Wb - Wa */
        p256f_sub(r, qy, dy);                  /* r = Qy - Dy */
        p256f_mul(ws, dy, dy, h3);             /* A = Dy * H_i^3 (rescaled Dy) */
        p256f_sqr(ws, qx, r);                  /* r^2 */
        p256f_sub(qx, qx, wa);
        p256f_sub(qx, qx, wb);                 /* X_{2i+1} = r^2 - Wa - Wb */
        p256f_sub(t, wa, qx);                  /* Wa - X_{2i+1} */
        p256f_mul(ws, qy, r, t);               /* r * (Wa - X_{2i+1}) */
        p256f_sub(qy, qy, dy);                 /* Y_{2i+1} = r * (Wa - X_{2i+1}) - A */
        p256f_copy(dx, wa);                    /* rescaled Dx */
        p256f_copy(table[i].x, qx);
        p256f_copy(table[i].y, qy);
    }
    /* Single inversion of Z_{last} = z2 * H_1 * ... * H_{last}, unwound backwards by H_i. */
    p256f_inv_vartime(ws, inv, zprod);
    for(i = P256F_WNAF_TABLE - 1U; i > 0U; i -= 1U) {
        p256f_sqr(ws, ws->t0, inv);
        p256f_mul(ws, table[i].x, table[i].x, ws->t0);
        p256f_mul(ws, ws->t0, ws->t0, inv);
        p256f_mul(ws, table[i].y, table[i].y, ws->t0);
        if(i > 1U) {
            p256f_mul(ws, inv, inv, hs[i]);
        }
    }
}

/**
 * @internal
 * @brief VARIABLE TIME: R += digit * P from an affine odd-multiple table (digit odd).
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param table Table input.
 * @param digit Digit parameter.
 */
static void p256f_add_wnaf_digit_vartime(p256f_ws_t *ws, p256f_jac_t *R, const p256f_aff_t *table, int8_t digit)
{
    if(digit > 0) {
        p256f_jac_madd_aff_vartime(ws, R, R, &table[(uint32_t)digit >> 1U]);
    } else {
        const uint32_t mag = (uint32_t)(-(int32_t)digit);
        const p256f_aff_t *src = &table[mag >> 1U];
        p256f_aff_t *q = (p256f_aff_t *)(void *)&ws->sel;

        p256f_copy(q->x, src->x);
        if(p256f_mask_is_zero(src->y) != 0U) {
            p256f_set_small(q->y, 0U);
        } else {
            (void)p256f_sub_n(q->y, s_p256f_p, src->y);
        }
        p256f_jac_madd_aff_vartime(ws, R, R, q);
    }
}

/**
 * @internal
 * @brief VARIABLE TIME: R = k1 * P1 + k2 * P2 for PUBLIC scalars and finite affine points.
 *
 * Interleaved wNAF over one doubling chain. With @p p1_is_g and the generator table,
 * k1 * G uses either the Montgomery width-7 odd-multiple table (zero per-hit conversions)
 * or the comb columns during the last D doublings. The running time depends on both
 * scalars: only for signature verification and other public inputs.
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param k1 K1 input.
 * @param P1 P1 input.
 * @param p1_is_g P1 is g parameter.
 * @param k2 K2 input.
 * @param P2 P2 input.
 * @param table1 Table1 parameter.
 * @param table2 Table2 parameter.
 * @param naf1 Naf1 parameter.
 * @param naf2 Naf2 parameter.
 */
static void p256f_muladd_vartime(p256f_ws_t *ws, p256f_jac_t *R,
                                 const uint32_t k1[P256F_LIMBS], const p256f_aff_t *P1, uint32_t p1_is_g,
                                 const uint32_t k2[P256F_LIMBS], const p256f_aff_t *P2,
                                 p256f_aff_t table1[P256F_WNAF_TABLE], p256f_aff_t table2[P256F_WNAF_TABLE],
                                 int8_t naf1[P256F_WNAF_LEN], int8_t naf2[P256F_WNAF_LEN])
{
    uint32_t use_precomp_g = 0U;
    uint32_t i;

#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE
    use_precomp_g = p1_is_g;
#else
    (void)p1_is_g;
#endif
    if(use_precomp_g == 0U) {
        p256f_wnaf_vartime(naf1, k1, P256F_WNAF_WIDTH);
        p256f_odd_table_vartime(ws, table1, P1);
    }
#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE && P256F_USE_MONT
    else {
        p256f_wnaf_vartime(naf1, k1, P256F_WNAF_G_WIDTH);
    }
#endif
    p256f_wnaf_vartime(naf2, k2, P256F_WNAF_WIDTH);
    p256f_odd_table_vartime(ws, table2, P2);

    p256f_set_small(R->X, 0U);
    p256f_set_small(R->Y, 0U);
    p256f_set_small(R->Z, 0U);
    for(i = P256F_WNAF_LEN; i > 0U; i -= 1U) {
        const uint32_t bit = i - 1U;

        if(p256f_mask_is_zero(R->Z) == 0U) {
            p256f_jac_dbl(ws, R, R);
        }
        if(naf2[bit] != 0) {
            p256f_add_wnaf_digit_vartime(ws, R, table2, naf2[bit]);
        }
        if(use_precomp_g == 0U) {
            if(naf1[bit] != 0) {
                p256f_add_wnaf_digit_vartime(ws, R, table1, naf1[bit]);
            }
        }
#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE && P256F_USE_MONT
        else {
            if(naf1[bit] != 0) {
                p256f_add_wnaf_digit_vartime(ws, R, s_p256f_wnaf_g_mont, naf1[bit]);
            }
        }
#elif NOXTLS_ECC_P256_FLASH_PRECOMPUTE
        else if(bit < P256F_COMB_D) {
            const uint32_t digit = p256f_comb_digit(k1, bit);

            if(digit != 0U) {
                p256f_jac_madd_vartime(ws, R, R, s_p256_comb_g[digit - 1U]);
            }
        } else {
            /* no generator column yet */
        }
#endif
        if((bit & 7U) == 0U) {
            noxtls_ecc_yield();
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Entry points (big-endian octets, library point types)                      */
/* ------------------------------------------------------------------------- */

/**
 * @internal
 * @brief Limbs of a 32-octet big-endian coordinate, reduced mod p (inputs below 2^256 < 2p).
 * @param r R parameter.
 * @param in Input buffer or value.
 */
static void p256f_fe_from_be(uint32_t r[P256F_LIMBS], const uint8_t *in)
{
    p256f_from_be(r, in);
    p256f_cond_sub_p(r, 0U);
}

/**
 * @internal
 * @brief 1 when (x, y) is the generator. Public data.
 * @param P P input.
 * @return Computed result or status value.
 */
static uint32_t p256f_is_generator(const p256f_aff_t *P)
{
    uint32_t diff = 0U;
    uint32_t i;

    for(i = 0U; i < P256F_LIMBS; i += 1U) {
        diff |= (P->x[i] ^ s_p256f_g.x[i]) | (P->y[i] ^ s_p256f_g.y[i]);
    }
    return (diff == 0U) ? 1U : 0U;
}

/** Everything one secret scalar multiplication keeps on the stack (wiped as one block). */
typedef struct {
    p256f_ws_t ws;
    p256f_jac_t table[P256F_TABLE_LEN];
    p256f_jac_t acc;
    p256f_aff_t pt;
    uint32_t k[P256F_LIMBS];
    uint32_t lambda[P256F_LIMBS];
} p256f_mul_ctx_t;

/**
 * @internal
 * @brief result = scalar * point on secp256r1, constant time in the scalar.
 *
 * @param result Affine result; (0, 0) for the identity
 * @param scalar 32 octets big-endian, any value below 2^256
 * @param point Finite affine point (coordinates below 2^256; the caller validates the curve equation)
 * @param lambda Optional 32 octets big-endian, non-zero mod p: projective coordinate
 *               randomization (NULL: none)
 */
static ECC_NOINLINE void p256f_point_multiply(ecc_point_t *result, const uint8_t *scalar, const ecc_point_t *point,
                                              const uint8_t *lambda)
{
    p256f_mul_ctx_t ctx;
    const uint32_t *lam = NULL;
    uint32_t is_g = 0U;

    p256f_from_be(ctx.k, scalar);
    p256f_fe_from_be(ctx.pt.x, point->x);
    p256f_fe_from_be(ctx.pt.y, point->y);
#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE
    is_g = p256f_is_generator(&ctx.pt);
#endif
    if(lambda != NULL) {
        p256f_fe_from_be(ctx.lambda, lambda);
#if P256F_USE_MONT
        p256f_to_mont(&ctx.ws, ctx.lambda, ctx.lambda);
#endif
        lam = ctx.lambda;
    }
#if NOXTLS_ECC_P256_FLASH_PRECOMPUTE
    if(is_g != 0U) {
        p256f_mul_base(&ctx.ws, &ctx.acc, ctx.k, lam);
    } else
#else
    (void)is_g;
#endif
    {
#if P256F_USE_MONT
        p256f_to_mont(&ctx.ws, ctx.pt.x, ctx.pt.x);
        p256f_to_mont(&ctx.ws, ctx.pt.y, ctx.pt.y);
#endif
        p256f_mul_var(&ctx.ws, &ctx.acc, ctx.k, &ctx.pt, ctx.table, lam);
    }
    p256f_jac_to_affine(&ctx.ws, ctx.pt.x, ctx.pt.y, &ctx.acc);
#if P256F_USE_MONT
    p256f_from_mont(&ctx.ws, ctx.pt.x, ctx.pt.x);
    p256f_from_mont(&ctx.ws, ctx.pt.y, ctx.pt.y);
#endif
    p256f_to_be(result->x, ctx.pt.x);
    p256f_to_be(result->y, ctx.pt.y);
    result->size = 32U;
    noxtls_secure_zero(&ctx, sizeof(ctx));
}

/** Everything one public double multiplication keeps on the stack. */
typedef struct {
    p256f_ws_t ws;
    p256f_aff_t table1[P256F_WNAF_TABLE];
    p256f_aff_t table2[P256F_WNAF_TABLE];
    p256f_jac_t acc;
    p256f_aff_t p1;
    p256f_aff_t p2;
    uint32_t k1[P256F_LIMBS];
    uint32_t k2[P256F_LIMBS];
    int8_t naf1[P256F_WNAF_LEN];
    int8_t naf2[P256F_WNAF_LEN];
} p256f_muladd_ctx_t;

/**
 * @internal
 * @brief VARIABLE TIME: result = scalar1 * point1 + scalar2 * point2 on secp256r1, public inputs only.
 *
 * Both points are finite affine points and both scalars are 32 octets big-endian
 * (the caller strips identity points and zero scalars). (0, 0) for the identity.
 * @param result Output result.
 * @param scalar1 First scalar value buffer.
 * @param point1 First elliptic curve point.
 * @param scalar2 Second scalar value buffer.
 * @param point2 Second elliptic curve point.
 */
static ECC_NOINLINE void p256f_point_muladd_vartime(ecc_point_t *result,
                                                    const uint8_t *scalar1, const ecc_point_t *point1,
                                                    const uint8_t *scalar2, const ecc_point_t *point2)
{
    p256f_muladd_ctx_t ctx;
    uint32_t p1_is_g;

    (void)memset(&ctx.ws, 0, sizeof(ctx.ws));
    p256f_from_be(ctx.k1, scalar1);
    p256f_from_be(ctx.k2, scalar2);
    p256f_fe_from_be(ctx.p1.x, point1->x);
    p256f_fe_from_be(ctx.p1.y, point1->y);
    p256f_fe_from_be(ctx.p2.x, point2->x);
    p256f_fe_from_be(ctx.p2.y, point2->y);
    p1_is_g = p256f_is_generator(&ctx.p1);
#if P256F_USE_MONT
    p256f_to_mont(&ctx.ws, ctx.p1.x, ctx.p1.x);
    p256f_to_mont(&ctx.ws, ctx.p1.y, ctx.p1.y);
    p256f_to_mont(&ctx.ws, ctx.p2.x, ctx.p2.x);
    p256f_to_mont(&ctx.ws, ctx.p2.y, ctx.p2.y);
#endif
    p256f_muladd_vartime(&ctx.ws, &ctx.acc, ctx.k1, &ctx.p1, p1_is_g, ctx.k2, &ctx.p2,
                         ctx.table1, ctx.table2, ctx.naf1, ctx.naf2);
    p256f_jac_to_affine_vartime(&ctx.ws, ctx.p1.x, ctx.p1.y, &ctx.acc);
#if P256F_USE_MONT
    p256f_from_mont(&ctx.ws, ctx.p1.x, ctx.p1.x);
    p256f_from_mont(&ctx.ws, ctx.p1.y, ctx.p1.y);
#endif
    p256f_to_be(result->x, ctx.p1.x);
    p256f_to_be(result->y, ctx.p1.y);
    result->size = 32U;
    noxtls_secure_zero(&ctx, sizeof(ctx));
}

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECC_P256_FAST_H_ */

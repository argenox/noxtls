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
* File:    noxtls_ecc_p384_fast.h
* Summary: secp384r1 scalar multiplication on 32-bit limbs
*
*
*****************************************************************************/

/*
 * Private implementation unit of noxtls_ecc.c (included once, there, after the
 * common ECC helpers; not a public header and not compiled on its own).
 *
 * Field elements are 12 little-endian 32-bit limbs, always fully reduced
 * (< p) between operations; big-endian octets are converted only at the API
 * boundary. Points are Jacobian (X/Z^2, Y/Z^3); Z == 0 is the identity.
 *
 * Secret scalars (noxtls_ecc_point_multiply: key generation, ECDH, ECDSA
 * nonces):
 *   - variable base: signed 5-bit Booth windows over a 16-entry table,
 *   - generator: fixed-base comb over a read-only affine table
 *     (NOXTLS_ECC_P384_FLASH_PRECOMPUTE),
 *   both with a fixed sequence of field operations, constant-time table
 *   selection (every entry is read) and no branch or memory index that
 *   depends on the scalar or on an intermediate value. The addition formulas
 *   are made exception-free by masked selection: an identity operand selects
 *   the other operand, and the one addition that can meet P + P for some
 *   scalar (the last one, see p384f_mul_var()) also computes the doubling and
 *   selects it.
 *
 * Public scalars (noxtls_ecc_point_muladd: ECDSA verification): interleaved
 * width-5 wNAF with the comb columns of the generator, VARIABLE TIME. Never
 * call the *_vartime functions with secret data.
 *
 * All field and point temporaries live in one workspace (p384f_ws_t) that the
 * entry points wipe once, on every path, instead of after every field
 * operation.
 */

#ifndef NOXTLS_ECC_P384_FAST_H_
#define NOXTLS_ECC_P384_FAST_H_

#ifdef __cplusplus
extern "C" {
#endif

#define P384F_LIMBS      12U
#define P384F_PROD_LIMBS 24U
#define P384F_BITS       384U

/* Signed 5-bit Booth windows: 77 windows cover 385 bits. */
#define P384F_WINDOW      5U
#define P384F_WINDOWS     77U
#define P384F_TABLE_LEN   16U

/* Public-scalar wNAF width: odd multiples 1, 3, ..., 15. */
#define P384F_WNAF_WIDTH  5U
#define P384F_WNAF_TABLE  8U
#define P384F_WNAF_LEN    (P384F_BITS + 1U)

#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE
#define P384F_COMB_W       ((uint32_t)NOXTLS_ECC_P384_COMB_WIDTH)
#define P384F_COMB_D       (P384F_BITS / P384F_COMB_W)
#define P384F_COMB_ENTRIES ((1U << P384F_COMB_W) - 1U)
#include "noxtls_p384_precomputed_g.h"
#endif

/* Bias that keeps the signed limb sums of the reduction non-negative. */
#define P384F_BIAS      INT64_C(0x10000000000)   /* 2^40 */
#define P384F_BIAS_HIGH ((int64_t)256)

/* 32-bit Arm (Thumb-2 or Arm state) with GCC or Clang: carry chains in assembly; with the
 * DSP extension also UMAAL for the limb products. */
#if NOXTLS_ECC_P384_ASM && defined(__GNUC__) && defined(__arm__) && \
    (defined(__thumb2__) || !defined(__thumb__))
#define P384F_USE_ARM_ASM 1
#else
#define P384F_USE_ARM_ASM 0
#endif
#if P384F_USE_ARM_ASM && defined(__ARM_FEATURE_DSP)
#define P384F_USE_UMAAL 1
#define P384F_USE_MONT  1
#else
#define P384F_USE_UMAAL 0
#define P384F_USE_MONT  0
#endif
#ifndef NOXTLS_ECC_P384_LIMB64
#if !P384F_USE_ARM_ASM && defined(__SIZEOF_INT128__)
#define NOXTLS_ECC_P384_LIMB64 1
#else
#define NOXTLS_ECC_P384_LIMB64 0
#endif
#endif
#if defined(__GNUC__) && !defined(__clang__)
#define P384F_UNROLL6  _Pragma("GCC unroll 6")
#define P384F_UNROLL12 _Pragma("GCC unroll 12")
#define P384F_UNROLL24 _Pragma("GCC unroll 24")
#else
#define P384F_UNROLL6
#define P384F_UNROLL12
#define P384F_UNROLL24
#endif
#if defined(__GNUC__)
#define P384F_INLINE static inline __attribute__((always_inline))
#else
#define P384F_INLINE static
#endif

typedef struct {
    uint32_t X[P384F_LIMBS];
    uint32_t Y[P384F_LIMBS];
    uint32_t Z[P384F_LIMBS];
} p384f_jac_t;

typedef struct {
    uint32_t x[P384F_LIMBS];
    uint32_t y[P384F_LIMBS];
} p384f_aff_t;

/* Every temporary of the field and point arithmetic. */
typedef struct {
    uint32_t prod[P384F_PROD_LIMBS];
    uint32_t t0[P384F_LIMBS];
    uint32_t t1[P384F_LIMBS];
    uint32_t t2[P384F_LIMBS];
    uint32_t t3[P384F_LIMBS];
    uint32_t t4[P384F_LIMBS];
    uint32_t t5[P384F_LIMBS];
    uint32_t t6[P384F_LIMBS];
    uint32_t t7[P384F_LIMBS];
    uint32_t t8[P384F_LIMBS];
    p384f_jac_t sum;    /* raw result of an addition */
    p384f_jac_t dbl;    /* doubling computed next to the last addition */
    p384f_jac_t sel;    /* selected table entry */
    uint32_t blind[3][P384F_LIMBS];   /* l, l^2, l^3 of the fixed-base randomization */
} p384f_ws_t;

static const uint32_t s_p384f_p[P384F_LIMBS] = {
    0xFFFFFFFFU, 0x00000000U, 0x00000000U, 0xFFFFFFFFU,
    0xFFFFFFFEU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
    0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU
};

#if P384F_USE_MONT
/* Field element 1 in Montgomery form: R = 2^384 mod p. */
static const uint32_t s_p384f_one[P384F_LIMBS] = {
    0x00000001U, 0xFFFFFFFFU, 0xFFFFFFFFU, 0x00000000U,
    0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U
};

/* R^2 mod p (to convert standard-domain limbs into Montgomery form). */
static const uint32_t s_p384f_r2[P384F_LIMBS] = {
    0x00000001U, 0xFFFFFFFEU, 0x00000000U, 0x00000002U,
    0x00000000U, 0xFFFFFFFEU, 0x00000000U, 0x00000002U,
    0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U
};

/* R^3 mod p (to re-enter Montgomery form after divsteps inversion). */
static const uint32_t s_p384f_r3[P384F_LIMBS] = {
    0x00000002U, 0xFFFFFFFCU, 0x00000002U, 0x00000003U,
    0xFFFFFFFEU, 0xFFFFFFFCU, 0x00000005U, 0x00000003U,
    0xFFFFFFFDU, 0xFFFFFFFDU, 0x00000002U, 0x00000003U
};

/* Standard integer 1 (to convert Montgomery limbs back to standard form). */
static const uint32_t s_p384f_std_one[P384F_LIMBS] = {
    0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U
};
#else
static const uint32_t s_p384f_one[P384F_LIMBS] = {
    0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U
};
#endif

/* The generator (also entry 1 of every comb table). */
static const p384f_aff_t s_p384f_g = {
    { 0x72760AB7U, 0x3A545E38U, 0xBF55296CU, 0x5502F25DU, 0x82542A38U, 0x59F741E0U,
      0x8BA79B98U, 0x6E1D3B62U, 0xF320AD74U, 0x8EB1C71EU, 0xBE8B0537U, 0xAA87CA22U },
    { 0x90EA0E5FU, 0x7A431D7CU, 0x1D7E819DU, 0x0A60B1CEU, 0xB5F0B8C0U, 0xE9DA3113U,
      0x289A147CU, 0xF8F41DBDU, 0x9292DC29U, 0x5D9E98BFU, 0x96262C6FU, 0x3617DE4AU }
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
P384F_INLINE uint32_t p384f_mask_is_zero_u32(uint32_t v)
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
static uint32_t p384f_mask_is_zero(const uint32_t a[P384F_LIMBS])
{
    uint32_t acc = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        acc |= a[i];
    }
    return p384f_mask_is_zero_u32(acc);
}

/**
 * @internal
 * @brief Fast P-384 copy.
 * @param r R parameter.
 * @param a A input.
 */
static void p384f_copy(uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        r[i] = a[i];
    }
}

/**
 * @internal
 * @brief Fast P-384 set small.
 * @param r R parameter.
 * @param v V parameter.
 */
static void p384f_set_small(uint32_t r[P384F_LIMBS], uint32_t v)
{
    uint32_t i;

    r[0] = v;
    for(i = 1U; i < P384F_LIMBS; i += 1U) {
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
static void p384f_cmov_words(uint32_t *r, const uint32_t *a, uint32_t count, uint32_t mask)
{
    uint32_t i;

    for(i = 0U; i < count; i += 1U) {
        r[i] ^= (r[i] ^ a[i]) & mask;
    }
}

/**
 * @internal
 * @brief Big-endian 48 octets to limbs (no reduction).
 * @param r R parameter.
 * @param in Input buffer or value.
 */
static void p384f_from_be(uint32_t r[P384F_LIMBS], const uint8_t *in)
{
    uint32_t k;

    for(k = 0U; k < P384F_LIMBS; k += 1U) {
        const uint32_t o = 48U - (4U * (k + 1U));
        r[k] = ((uint32_t)in[o] << 24U) | ((uint32_t)in[o + 1U] << 16U) |
               ((uint32_t)in[o + 2U] << 8U) | (uint32_t)in[o + 3U];
    }
}

/**
 * @internal
 * @brief Limbs to big-endian 48 octets.
 * @param out Output buffer or value.
 * @param a A input.
 */
static void p384f_to_be(uint8_t *out, const uint32_t a[P384F_LIMBS])
{
    uint32_t k;

    for(k = 0U; k < P384F_LIMBS; k += 1U) {
        const uint32_t o = 48U - (4U * (k + 1U));
        out[o] = (uint8_t)(a[k] >> 24U);
        out[o + 1U] = (uint8_t)((a[k] >> 16U) & 0xFFU);
        out[o + 2U] = (uint8_t)((a[k] >> 8U) & 0xFFU);
        out[o + 3U] = (uint8_t)(a[k] & 0xFFU);
    }
}

/* ------------------------------------------------------------------------- */
/* Field arithmetic mod p = 2^384 - 2^128 - 2^96 + 2^32 - 1                    */
/* ------------------------------------------------------------------------- */

#if P384F_USE_ARM_ASM
/* One limb of a carry chain: r[i] = a[i] op b[i], pointers post-incremented. */
#define P384F_ASM_LIMB3(op) \
    "ldr %[t0], [%[a]], #4\n\t" \
    "ldr %[t1], [%[b]], #4\n\t" \
    #op " %[t0], %[t0], %[t1]\n\t" \
    "str %[t0], [%[r]], #4\n\t"
/* One limb of r[i] = r[i] op reg. */
#define P384F_ASM_LIMB_REG(op, reg) \
    "ldr %[t0], [%[r]]\n\t" \
    #op " %[t0], %[t0], %[" #reg "]\n\t" \
    "str %[t0], [%[r]], #4\n\t"
/* One limb of a compare chain: flags of a[i] - reg - borrow. */
#define P384F_ASM_CMP_REG(op, reg) \
    "ldr %[t0], [%[a]], #4\n\t" \
    #op " %[t0], %[t0], %[" #reg "]\n\t"
#endif

#if NOXTLS_ECC_P384_LIMB64
typedef unsigned __int128 p384f_u128_t;
typedef __int128 p384f_i128_t;

static const uint64_t s_p384f_p64[6U] = {
    UINT64_C(0x00000000FFFFFFFF),
    UINT64_C(0xFFFFFFFF00000000),
    UINT64_C(0xFFFFFFFFFFFFFFFE),
    UINT64_C(0xFFFFFFFFFFFFFFFF),
    UINT64_C(0xFFFFFFFFFFFFFFFF),
    UINT64_C(0xFFFFFFFFFFFFFFFF)
};

/**
 * @internal
 * @brief Fast P-384 load 64-bit unsigned.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
P384F_INLINE void p384f_load_u64(uint64_t out[6U], const uint32_t *in)
{
    out[0U] = (uint64_t)in[0U]  | ((uint64_t)in[1U]  << 32U);
    out[1U] = (uint64_t)in[2U]  | ((uint64_t)in[3U]  << 32U);
    out[2U] = (uint64_t)in[4U]  | ((uint64_t)in[5U]  << 32U);
    out[3U] = (uint64_t)in[6U]  | ((uint64_t)in[7U]  << 32U);
    out[4U] = (uint64_t)in[8U]  | ((uint64_t)in[9U]  << 32U);
    out[5U] = (uint64_t)in[10U] | ((uint64_t)in[11U] << 32U);
}

/**
 * @internal
 * @brief Fast P-384 store 64-bit unsigned.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
P384F_INLINE void p384f_store_u64(uint32_t *out, const uint64_t in[6U])
{
    out[0U]  = (uint32_t)in[0U]; out[1U]  = (uint32_t)(in[0U] >> 32U);
    out[2U]  = (uint32_t)in[1U]; out[3U]  = (uint32_t)(in[1U] >> 32U);
    out[4U]  = (uint32_t)in[2U]; out[5U]  = (uint32_t)(in[2U] >> 32U);
    out[6U]  = (uint32_t)in[3U]; out[7U]  = (uint32_t)(in[3U] >> 32U);
    out[8U]  = (uint32_t)in[4U]; out[9U]  = (uint32_t)(in[4U] >> 32U);
    out[10U] = (uint32_t)in[5U]; out[11U] = (uint32_t)(in[5U] >> 32U);
}
#endif

#if !P384F_USE_ARM_ASM
/**
 * @internal
 * @brief r = a + b over 12 limbs; returns the carry (0 or 1). r may alias a or b.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @return Computed result or status value.
 */
P384F_INLINE uint32_t p384f_add_n(uint32_t *r, const uint32_t *a, const uint32_t *b)
{
#if NOXTLS_ECC_P384_LIMB64
    uint64_t a64[6U];
    uint64_t b64[6U];
    uint64_t r64[6U];
    p384f_u128_t carry = 0U;
    uint32_t i;

    p384f_load_u64(a64, a);
    p384f_load_u64(b64, b);
    P384F_UNROLL6
    for(i = 0U; i < 6U; i += 1U) {
        carry += (p384f_u128_t)a64[i] + (p384f_u128_t)b64[i];
        r64[i] = (uint64_t)carry;
        carry >>= 64U;
    }
    p384f_store_u64(r, r64);
    return (uint32_t)carry;
#else
    uint64_t carry = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        carry += (uint64_t)a[i] + (uint64_t)b[i];
        r[i] = (uint32_t)(carry & 0xFFFFFFFFU);
        carry >>= 32U;
    }
    return (uint32_t)carry;
#endif
}
#endif /* !P384F_USE_ARM_ASM */

/**
 * @internal
 * @brief r = a - b over 12 limbs; returns all-ones when it borrowed (a < b), else 0. r may alias a or b.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @return Computed result or status value.
 */
P384F_INLINE uint32_t p384f_sub_n(uint32_t *r, const uint32_t *a, const uint32_t *b)
{
#if P384F_USE_ARM_ASM
    uint32_t t0;
    uint32_t t1;
    uint32_t mask = 0U; /* written by the asm below; the init is for Rule 9.1 */
    const uint32_t zero = 0U;

    /* MISRA C:2025 Dir 4.3 deviation DEV-DIR4.3-P384-01 (misra/analysis-notes.md). */
    __asm__ volatile(
        P384F_ASM_LIMB3(subs)
        P384F_ASM_LIMB3(sbcs) P384F_ASM_LIMB3(sbcs) P384F_ASM_LIMB3(sbcs) P384F_ASM_LIMB3(sbcs)
        P384F_ASM_LIMB3(sbcs) P384F_ASM_LIMB3(sbcs) P384F_ASM_LIMB3(sbcs) P384F_ASM_LIMB3(sbcs)
        P384F_ASM_LIMB3(sbcs) P384F_ASM_LIMB3(sbcs) P384F_ASM_LIMB3(sbcs)
        "sbc %[c], %[z], %[z]\n\t"
        : [r] "+r" (r), [a] "+r" (a), [b] "+r" (b), [t0] "=&r" (t0), [t1] "=&r" (t1), [c] "=&r" (mask)
        : [z] "r" (zero)
        : "cc", "memory");
    return mask;
#elif NOXTLS_ECC_P384_LIMB64
    uint64_t a64[6U];
    uint64_t b64[6U];
    uint64_t r64[6U];
    p384f_u128_t borrow = 0U;
    uint32_t i;

    p384f_load_u64(a64, a);
    p384f_load_u64(b64, b);
    P384F_UNROLL6
    for(i = 0U; i < 6U; i += 1U) {
        const p384f_u128_t v = ((p384f_u128_t)a64[i] - (p384f_u128_t)b64[i]) - borrow;
        r64[i] = (uint64_t)v;
        borrow = (v >> 127U) & 1U;
    }
    p384f_store_u64(r, r64);
    return (uint32_t)0U - ecc_ct_barrier_u32((uint32_t)borrow);
#else
    uint64_t borrow = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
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
P384F_INLINE uint32_t p384f_lt_p(const uint32_t *a)
{
#if P384F_USE_ARM_ASM
    uint32_t t0;
    uint32_t mask = 0U; /* written by the asm below; the init is for Rule 9.1 */
    const uint32_t zero = 0U;
    const uint32_t ones = 0xFFFFFFFFU;
    const uint32_t ones_e = 0xFFFFFFFEU;

    /* MISRA C:2025 Dir 4.3 deviation DEV-DIR4.3-P384-01 (misra/analysis-notes.md). */
    __asm__ volatile(
        P384F_ASM_CMP_REG(subs, f)
        P384F_ASM_CMP_REG(sbcs, z) P384F_ASM_CMP_REG(sbcs, z) P384F_ASM_CMP_REG(sbcs, f)
        P384F_ASM_CMP_REG(sbcs, e)
        P384F_ASM_CMP_REG(sbcs, f) P384F_ASM_CMP_REG(sbcs, f) P384F_ASM_CMP_REG(sbcs, f)
        P384F_ASM_CMP_REG(sbcs, f) P384F_ASM_CMP_REG(sbcs, f) P384F_ASM_CMP_REG(sbcs, f)
        P384F_ASM_CMP_REG(sbcs, f)
        "sbc %[c], %[z], %[z]\n\t"
        : [a] "+r" (a), [t0] "=&r" (t0), [c] "=&r" (mask)
        : [z] "r" (zero), [f] "r" (ones), [e] "r" (ones_e)
        : "cc", "memory");   /* a[] is read: earlier stores to it must be done */
    return mask;
#elif NOXTLS_ECC_P384_LIMB64
    uint64_t a64[6U];
    p384f_u128_t borrow = 0U;
    uint32_t i;

    p384f_load_u64(a64, a);
    P384F_UNROLL6
    for(i = 0U; i < 6U; i += 1U) {
        const p384f_u128_t v = ((p384f_u128_t)a64[i] - (p384f_u128_t)s_p384f_p64[i]) - borrow;
        borrow = (v >> 127U) & 1U;
    }
    return (uint32_t)0U - ecc_ct_barrier_u32((uint32_t)borrow);
#else
    uint64_t borrow = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        const uint64_t v = ((uint64_t)a[i] - (uint64_t)s_p384f_p[i]) - borrow;
        borrow = (v >> 63U) & 1U;
    }
    return (uint32_t)0U - ecc_ct_barrier_u32((uint32_t)borrow);
#endif
}

/**
 * @internal
 * @brief r -= p & mask (mod 2^384); @p mask is all-ones or 0 (constant time).
 * @param r R parameter.
 * @param mask Mask parameter.
 */
P384F_INLINE void p384f_sub_p_masked(uint32_t *r, uint32_t mask)
{
#if P384F_USE_ARM_ASM
    uint32_t t0;
    const uint32_t zero = 0U;
    const uint32_t mask_e = mask << 1U;     /* p[4] = 0xFFFFFFFE */

    /* MISRA C:2025 Dir 4.3 deviation DEV-DIR4.3-P384-01 (misra/analysis-notes.md). */
    __asm__ volatile(
        P384F_ASM_LIMB_REG(subs, f)
        P384F_ASM_LIMB_REG(sbcs, z) P384F_ASM_LIMB_REG(sbcs, z) P384F_ASM_LIMB_REG(sbcs, f)
        P384F_ASM_LIMB_REG(sbcs, e)
        P384F_ASM_LIMB_REG(sbcs, f) P384F_ASM_LIMB_REG(sbcs, f) P384F_ASM_LIMB_REG(sbcs, f)
        P384F_ASM_LIMB_REG(sbcs, f) P384F_ASM_LIMB_REG(sbcs, f) P384F_ASM_LIMB_REG(sbcs, f)
        P384F_ASM_LIMB_REG(sbcs, f)
        : [r] "+r" (r), [t0] "=&r" (t0)
        : [z] "r" (zero), [f] "r" (mask), [e] "r" (mask_e)
        : "cc", "memory");
#elif NOXTLS_ECC_P384_LIMB64
    uint64_t r64[6U];
    const uint64_t m64 = (uint64_t)0U - (uint64_t)(mask & 1U);
    p384f_u128_t borrow = 0U;
    uint32_t i;

    p384f_load_u64(r64, r);
    P384F_UNROLL6
    for(i = 0U; i < 6U; i += 1U) {
        const p384f_u128_t v = ((p384f_u128_t)r64[i] - (p384f_u128_t)(s_p384f_p64[i] & m64)) - borrow;
        r64[i] = (uint64_t)v;
        borrow = (v >> 127U) & 1U;
    }
    p384f_store_u64(r, r64);
#else
    uint64_t borrow = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        const uint64_t v = ((uint64_t)r[i] - (uint64_t)(s_p384f_p[i] & mask)) - borrow;
        r[i] = (uint32_t)(v & 0xFFFFFFFFU);
        borrow = (v >> 63U) & 1U;
    }
#endif
}

#if !P384F_USE_ARM_ASM
/**
 * @internal
 * @brief r += p & mask (mod 2^384); @p mask is all-ones or 0 (constant time).
 * @param r R parameter.
 * @param mask Mask parameter.
 */
P384F_INLINE void p384f_add_p_masked(uint32_t *r, uint32_t mask)
{
#if NOXTLS_ECC_P384_LIMB64
    uint64_t r64[6U];
    const uint64_t m64 = (uint64_t)0U - (uint64_t)(mask & 1U);
    p384f_u128_t carry = 0U;
    uint32_t i;

    p384f_load_u64(r64, r);
    P384F_UNROLL6
    for(i = 0U; i < 6U; i += 1U) {
        carry += (p384f_u128_t)r64[i] + (p384f_u128_t)(s_p384f_p64[i] & m64);
        r64[i] = (uint64_t)carry;
        carry >>= 64U;
    }
    p384f_store_u64(r, r64);
#else
    uint64_t carry = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        carry += (uint64_t)r[i] + (uint64_t)(s_p384f_p[i] & mask);
        r[i] = (uint32_t)(carry & 0xFFFFFFFFU);
        carry >>= 32U;
    }
#endif
}
#endif /* !P384F_USE_ARM_ASM */

/**
 * @brief r = r - p when r >= p or @p carry is set (value carry * 2^384 + r < 2p), constant time.
 */
#if NOXTLS_ECC_P384_LIMB64
P384F_INLINE void p384f_cond_sub_p(uint32_t r[P384F_LIMBS], uint32_t carry)
#else
/**
 * @internal
 * @brief Fast P-384 cond sub p.
 * @param r R parameter.
 * @param carry Carry parameter.
 */
static void p384f_cond_sub_p(uint32_t r[P384F_LIMBS], uint32_t carry)
#endif
{
    const uint32_t lt = p384f_lt_p(r);
    const uint32_t mask = ((uint32_t)0U - ecc_ct_barrier_u32(carry)) | ~lt;

    p384f_sub_p_masked(r, mask);
}

#if P384F_USE_ARM_ASM
/* Constant-time reduction of ([r0, #0..20], r4..r9, r10) < 2p mod p384,
 * storing canonical 12-limb result to [r0, #0..44]. Clobbers r1-r3, r4-r12, r14, cc.
 * MISRA C:2025 Dir 4.3 deviation DEV-DIR4.3-P384-01 (misra/analysis-notes.md). */
#define P384F_ARM_COND_SUB_P_MEM6_R4_R9 \
    "mvn   r11, #0\n\t" \
    "mvn   r12, #1\n\t" \
    "ldmia r0, {r1, r2, r3}\n\t" \
    "subs  r1, r1, r11\n\t" \
    "sbcs  r2, r2, #0\n\t" \
    "sbcs  r3, r3, #0\n\t" \
    "stmia r0, {r1, r2, r3}\n\t" \
    "add   r14, r0, #12\n\t" \
    "ldmia r14, {r1, r2, r3}\n\t" \
    "sbcs  r1, r1, r11\n\t" \
    "sbcs  r2, r2, r12\n\t" \
    "sbcs  r3, r3, r11\n\t" \
    "stmia r14, {r1, r2, r3}\n\t" \
    "sbcs  r4, r4, r11\n\t" \
    "sbcs  r5, r5, r11\n\t" \
    "sbcs  r6, r6, r11\n\t" \
    "sbcs  r7, r7, r11\n\t" \
    "sbcs  r8, r8, r11\n\t" \
    "sbcs  r9, r9, r11\n\t" \
    "sbcs  r10, r10, #0\n\t" \
    "sbc   r11, r11, r11\n\t" \
    "lsl   r12, r11, #1\n\t" \
    "ldmia r0, {r1, r2, r3}\n\t" \
    "adds  r1, r1, r11\n\t" \
    "adcs  r2, r2, #0\n\t" \
    "adcs  r3, r3, #0\n\t" \
    "stmia r0, {r1, r2, r3}\n\t" \
    "ldmia r14, {r1, r2, r3}\n\t" \
    "adcs  r1, r1, r11\n\t" \
    "adcs  r2, r2, r12\n\t" \
    "adcs  r3, r3, r11\n\t" \
    "stmia r14, {r1, r2, r3}\n\t" \
    "adcs  r4, r4, r11\n\t" \
    "adcs  r5, r5, r11\n\t" \
    "adcs  r6, r6, r11\n\t" \
    "adcs  r7, r7, r11\n\t" \
    "adcs  r8, r8, r11\n\t" \
    "adc   r9, r9, r11\n\t" \
    "add   r14, r0, #24\n\t" \
    "stmia r14, {r4-r9}\n\t"

/** r = a + b mod p in Thumb-2 (r may alias a or b), constant time. */
static __attribute__((naked, noinline)) void p384f_add(uint32_t r[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                       const uint32_t a[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                       const uint32_t b[P384F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1!, {r4-r9}\n\t"
        "ldmia r2!, {r10, r11, r12}\n\t"
        "adds  r4, r4, r10\n\t"
        "adcs  r5, r5, r11\n\t"
        "adcs  r6, r6, r12\n\t"
        "ldmia r2!, {r10, r11, r12}\n\t"
        "adcs  r7, r7, r10\n\t"
        "adcs  r8, r8, r11\n\t"
        "adcs  r9, r9, r12\n\t"
        "stmia r0, {r4-r9}\n\t"
        "ldmia r1, {r4-r9}\n\t"
        "ldmia r2!, {r10, r11, r12}\n\t"
        "adcs  r4, r4, r10\n\t"
        "adcs  r5, r5, r11\n\t"
        "adcs  r6, r6, r12\n\t"
        "ldmia r2, {r10, r11, r12}\n\t"
        "adcs  r7, r7, r10\n\t"
        "adcs  r8, r8, r11\n\t"
        "adcs  r9, r9, r12\n\t"
        "mov.w r10, #0\n\t"
        "adc   r10, r10, #0\n\t"
        P384F_ARM_COND_SUB_P_MEM6_R4_R9
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = a - b mod p in Thumb-2 (r may alias a or b), constant time.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static __attribute__((naked, noinline)) void p384f_sub(uint32_t r[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                       const uint32_t a[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                       const uint32_t b[P384F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1!, {r4-r9}\n\t"
        "ldmia r2!, {r10, r11, r12}\n\t"
        "subs  r4, r4, r10\n\t"
        "sbcs  r5, r5, r11\n\t"
        "sbcs  r6, r6, r12\n\t"
        "ldmia r2!, {r10, r11, r12}\n\t"
        "sbcs  r7, r7, r10\n\t"
        "sbcs  r8, r8, r11\n\t"
        "sbcs  r9, r9, r12\n\t"
        "stmia r0, {r4-r9}\n\t"
        "ldmia r1, {r4-r9}\n\t"
        "ldmia r2!, {r10, r11, r12}\n\t"
        "sbcs  r4, r4, r10\n\t"
        "sbcs  r5, r5, r11\n\t"
        "sbcs  r6, r6, r12\n\t"
        "ldmia r2, {r10, r11, r12}\n\t"
        "sbcs  r7, r7, r10\n\t"
        "sbcs  r8, r8, r11\n\t"
        "sbcs  r9, r9, r12\n\t"
        "sbc   r11, r11, r11\n\t"
        "lsl   r12, r11, #1\n\t"
        "ldmia r0, {r1, r2, r3}\n\t"
        "adds  r1, r1, r11\n\t"
        "adcs  r2, r2, #0\n\t"
        "adcs  r3, r3, #0\n\t"
        "stmia r0, {r1, r2, r3}\n\t"
        "add   r14, r0, #12\n\t"
        "ldmia r14, {r1, r2, r3}\n\t"
        "adcs  r1, r1, r11\n\t"
        "adcs  r2, r2, r12\n\t"
        "adcs  r3, r3, r11\n\t"
        "stmia r14, {r1, r2, r3}\n\t"
        "adcs  r4, r4, r11\n\t"
        "adcs  r5, r5, r11\n\t"
        "adcs  r6, r6, r11\n\t"
        "adcs  r7, r7, r11\n\t"
        "adcs  r8, r8, r11\n\t"
        "adc   r9, r9, r11\n\t"
        "add   r14, r0, #24\n\t"
        "stmia r14, {r4-r9}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = 2 * a mod p in Thumb-2 (r may alias a), constant time.
 * @param r R parameter.
 * @param a A input.
 */
static __attribute__((naked, noinline)) void p384f_dbl2(uint32_t r[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                        const uint32_t a[P384F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1!, {r4-r9}\n\t"
        "adds  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adcs  r8, r8, r8\n\t"
        "adcs  r9, r9, r9\n\t"
        "stmia r0, {r4-r9}\n\t"
        "ldmia r1, {r4-r9}\n\t"
        "adcs  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adcs  r8, r8, r8\n\t"
        "adcs  r9, r9, r9\n\t"
        "mov.w r10, #0\n\t"
        "adc   r10, r10, #0\n\t"
        P384F_ARM_COND_SUB_P_MEM6_R4_R9
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = a / 2 mod p in Thumb-2 (r may alias a), constant time.
 * @param r R parameter.
 * @param a A input.
 */
static __attribute__((naked, noinline)) void p384f_halve(uint32_t r[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                         const uint32_t a[P384F_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r4-r11, lr}\n\t"
        "ldmia r1!, {r4-r9}\n\t"
        "sbfx  r11, r4, #0, #1\n\t"
        "lsl   r12, r11, #1\n\t"
        "adds  r4, r4, r11\n\t"
        "adcs  r5, r5, #0\n\t"
        "adcs  r6, r6, #0\n\t"
        "adcs  r7, r7, r11\n\t"
        "adcs  r8, r8, r12\n\t"
        "adcs  r9, r9, r11\n\t"
        "stmia r0, {r4-r9}\n\t"
        "ldmia r1, {r4-r9}\n\t"
        "adcs  r4, r4, r11\n\t"
        "adcs  r5, r5, r11\n\t"
        "adcs  r6, r6, r11\n\t"
        "adcs  r7, r7, r11\n\t"
        "adcs  r8, r8, r11\n\t"
        "adcs  r9, r9, r11\n\t"
        "mov.w r10, #0\n\t"
        "adc   r10, r10, #0\n\t"
        "lsrs  r10, r10, #1\n\t"
        "rrxs  r9, r9\n\t"
        "rrxs  r8, r8\n\t"
        "rrxs  r7, r7\n\t"
        "rrxs  r6, r6\n\t"
        "rrxs  r5, r5\n\t"
        "rrxs  r4, r4\n\t"
        "add   r14, r0, #24\n\t"
        "stmia r14, {r4-r9}\n\t"
        "ldmia r0, {r4-r9}\n\t"
        "rrxs  r9, r9\n\t"
        "rrxs  r8, r8\n\t"
        "rrxs  r7, r7\n\t"
        "rrxs  r6, r6\n\t"
        "rrxs  r5, r5\n\t"
        "rrx   r4, r4\n\t"
        "stmia r0, {r4-r9}\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}
#else
/** r = a + b mod p (operands reduced; r may alias a or b). */
#if NOXTLS_ECC_P384_LIMB64
P384F_INLINE void p384f_add(uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS], const uint32_t b[P384F_LIMBS])
#else
/**
 * @internal
 * @brief Fast P-384 add.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static void p384f_add(uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS], const uint32_t b[P384F_LIMBS])
#endif
{
    const uint32_t carry = p384f_add_n(r, a, b);

    p384f_cond_sub_p(r, carry);
}

/** r = a - b mod p (operands reduced; r may alias a or b). */
#if NOXTLS_ECC_P384_LIMB64
P384F_INLINE void p384f_sub(uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS], const uint32_t b[P384F_LIMBS])
#else
/**
 * @internal
 * @brief Fast P-384 sub.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static void p384f_sub(uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS], const uint32_t b[P384F_LIMBS])
#endif
{
    const uint32_t borrow_mask = p384f_sub_n(r, a, b);

    p384f_add_p_masked(r, borrow_mask);
}

/**
 * @internal
 * @brief Fast P-384 dbl2.
 * @param r R parameter.
 * @param a A input.
 */
P384F_INLINE void p384f_dbl2(uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    p384f_add(r, a, a);
}

/**
 * @internal
 * @brief r = a / 2 mod p (operand reduced; r may alias a), constant time.
 * @param r R parameter.
 * @param a A input.
 */
static void p384f_halve(uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    const uint32_t mask = (uint32_t)0U - (a[0] & 1U);
    uint64_t carry = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        carry += (uint64_t)a[i] + (uint64_t)(s_p384f_p[i] & mask);
        r[i] = (uint32_t)(carry & 0xFFFFFFFFU);
        carry >>= 32U;
    }
    for(i = 0U; i < (P384F_LIMBS - 1U); i += 1U) {
        r[i] = (r[i] >> 1U) | (r[i + 1U] << 31U);
    }
    r[P384F_LIMBS - 1U] = (r[P384F_LIMBS - 1U] >> 1U) | ((uint32_t)carry << 31U);
}
#endif /* P384F_USE_ARM_ASM */

#if NOXTLS_ECC_P384_LIMB64
/**
 * @internal
 * @brief 64-bit limb fold: r64 += c * (2^128 + 2^96 - 2^32 + 1) mod 2^384; returns signed carry.
 * @param r R parameter.
 * @param c C parameter.
 * @return Computed result or status value.
 */
P384F_INLINE int64_t p384f_fold_u64(uint64_t r[6U], int64_t c)
{
    const p384f_i128_t bias = ((p384f_i128_t)1 << 72U);
    const int64_t bias_high = (int64_t)256;
    const p384f_i128_t c128 = (p384f_i128_t)c;
    const p384f_i128_t c32 = c128 * ((p384f_i128_t)1 << 32U);
    p384f_i128_t carry = 0;
    p384f_i128_t v;
    p384f_u128_t u;
    uint32_t i;

    v = (p384f_i128_t)r[0U] + carry + bias + (c128 - c32);
    u = (p384f_u128_t)v; r[0U] = (uint64_t)u; carry = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    v = (p384f_i128_t)r[1U] + carry + bias + c32;
    u = (p384f_u128_t)v; r[1U] = (uint64_t)u; carry = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    v = (p384f_i128_t)r[2U] + carry + bias + c128;
    u = (p384f_u128_t)v; r[2U] = (uint64_t)u; carry = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    P384F_UNROLL6
    for(i = 3U; i < 6U; i += 1U) {
        v = (p384f_i128_t)r[i] + carry + bias;
        u = (p384f_u128_t)v; r[i] = (uint64_t)u; carry = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;
    }
    return (int64_t)carry;
}

/**
 * @internal
 * @brief 64-bit limb NIST FIPS 186-4 D.2.4 reduction of 768-bit product P[0..11] mod p, canonical CT.
 * @param out Output buffer or value.
 * @param P P input.
 */
P384F_INLINE void p384f_reduce_u64(uint32_t out[P384F_LIMBS], const uint64_t P[12U])
{
    const p384f_i128_t bias = ((p384f_i128_t)1 << 72U);
    const int64_t bias_high = (int64_t)256;
    const int64_t c0  = (int64_t)(uint32_t)P[0U];
    const int64_t c1  = (int64_t)(uint32_t)(P[0U] >> 32U);
    const int64_t c2  = (int64_t)(uint32_t)P[1U];
    const int64_t c3  = (int64_t)(uint32_t)(P[1U] >> 32U);
    const int64_t c4  = (int64_t)(uint32_t)P[2U];
    const int64_t c5  = (int64_t)(uint32_t)(P[2U] >> 32U);
    const int64_t c6  = (int64_t)(uint32_t)P[3U];
    const int64_t c7  = (int64_t)(uint32_t)(P[3U] >> 32U);
    const int64_t c8  = (int64_t)(uint32_t)P[4U];
    const int64_t c9  = (int64_t)(uint32_t)(P[4U] >> 32U);
    const int64_t c10 = (int64_t)(uint32_t)P[5U];
    const int64_t c11 = (int64_t)(uint32_t)(P[5U] >> 32U);
    const int64_t c12 = (int64_t)(uint32_t)P[6U];
    const int64_t c13 = (int64_t)(uint32_t)(P[6U] >> 32U);
    const int64_t c14 = (int64_t)(uint32_t)P[7U];
    const int64_t c15 = (int64_t)(uint32_t)(P[7U] >> 32U);
    const int64_t c16 = (int64_t)(uint32_t)P[8U];
    const int64_t c17 = (int64_t)(uint32_t)(P[8U] >> 32U);
    const int64_t c18 = (int64_t)(uint32_t)P[9U];
    const int64_t c19 = (int64_t)(uint32_t)(P[9U] >> 32U);
    const int64_t c20 = (int64_t)(uint32_t)P[10U];
    const int64_t c21 = (int64_t)(uint32_t)(P[10U] >> 32U);
    const int64_t c22 = (int64_t)(uint32_t)P[11U];
    const int64_t c23 = (int64_t)(uint32_t)(P[11U] >> 32U);
    const int64_t l0  = ((c0 + c12) + (c21 + c20)) - c23;
    const int64_t l1  = (((c1 + c13) + (c22 + c23)) - c12) - c20;
    const int64_t l2  = (((c2 + c14) + c23) - c13) - c21;
    const int64_t l3  = ((((c3 + c15) + (c12 + c20)) + c21) - (c14 + c22)) - c23;
    const int64_t l4  = ((((c4 + (2 * c21)) + c16) + ((c13 + c12) + (c20 + c22))) - c15) - (2 * c23);
    const int64_t l5  = ((((c5 + (2 * c22)) + c17) + ((c14 + c13) + (c21 + c23))) - c16);
    const int64_t l6  = ((((c6 + (2 * c23)) + c18) + ((c15 + c14) + c22)) - c17);
    const int64_t l7  = ((((c7 + c19) + (c16 + c15)) + c23) - c18);
    const int64_t l8  = (((c8 + c20) + (c17 + c16)) - c19);
    const int64_t l9  = (((c9 + c21) + (c18 + c17)) - c20);
    const int64_t l10 = (((c10 + c22) + (c19 + c18)) - c21);
    const int64_t l11 = (((c11 + c23) + (c20 + c19)) - c22);
    uint64_t r64[6U];
    p384f_i128_t acc = 0;
    p384f_u128_t u;
    int64_t carry;
    p384f_u128_t borrow = 0U;
    uint32_t i;

    acc += (p384f_i128_t)l0  + ((p384f_i128_t)l1  * ((p384f_i128_t)1 << 32U)) + bias;
    u = (p384f_u128_t)acc; r64[0U] = (uint64_t)u; acc = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    acc += (p384f_i128_t)l2  + ((p384f_i128_t)l3  * ((p384f_i128_t)1 << 32U)) + bias;
    u = (p384f_u128_t)acc; r64[1U] = (uint64_t)u; acc = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    acc += (p384f_i128_t)l4  + ((p384f_i128_t)l5  * ((p384f_i128_t)1 << 32U)) + bias;
    u = (p384f_u128_t)acc; r64[2U] = (uint64_t)u; acc = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    acc += (p384f_i128_t)l6  + ((p384f_i128_t)l7  * ((p384f_i128_t)1 << 32U)) + bias;
    u = (p384f_u128_t)acc; r64[3U] = (uint64_t)u; acc = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    acc += (p384f_i128_t)l8  + ((p384f_i128_t)l9  * ((p384f_i128_t)1 << 32U)) + bias;
    u = (p384f_u128_t)acc; r64[4U] = (uint64_t)u; acc = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    acc += (p384f_i128_t)l10 + ((p384f_i128_t)l11 * ((p384f_i128_t)1 << 32U)) + bias;
    u = (p384f_u128_t)acc; r64[5U] = (uint64_t)u; acc = (p384f_i128_t)(int64_t)(uint64_t)(u >> 64U) - bias_high;

    carry = p384f_fold_u64(r64, (int64_t)acc);
    P384F_UNROLL6
    for(i = 0U; i < 6U; i += 1U) {
        const p384f_u128_t v = ((p384f_u128_t)r64[i] - (p384f_u128_t)s_p384f_p64[i]) - borrow;
        borrow = (v >> 127U) & 1U;
    }
    {
        const uint32_t ge = (1U - ecc_ct_barrier_u32((uint32_t)borrow)) & 1U;
        const uint32_t c_is_zero = p384f_mask_is_zero_u32((uint32_t)(int32_t)carry) & 1U;
        const int64_t add_p = (int64_t)(ge & c_is_zero);

        (void)p384f_fold_u64(r64, carry + add_p);
    }
    p384f_store_u64(out, r64);
}

/**
 * @internal
 * @brief r = a * b mod p using unrolled 6x6 64-bit limbs (36 64x64->128 multiplies).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
static void p384f_mul(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS], const uint32_t b[P384F_LIMBS])
{
    uint64_t a64[6U];
    uint64_t b64[6U];
    uint64_t P[12U];
    p384f_u128_t t;
    uint64_t carry;
    uint32_t i;
    uint32_t j;

    (void)ws;
    p384f_load_u64(a64, a);
    p384f_load_u64(b64, b);

    carry = 0U;
    P384F_UNROLL6
    for(j = 0U; j < 6U; j += 1U) {
        t = ((p384f_u128_t)a64[0U] * (p384f_u128_t)b64[j]) + (p384f_u128_t)carry;
        P[j] = (uint64_t)t;
        carry = (uint64_t)(t >> 64U);
    }
    P[6U] = carry;
    P384F_UNROLL6
    for(i = 1U; i < 6U; i += 1U) {
        carry = 0U;
        P384F_UNROLL6
        for(j = 0U; j < 6U; j += 1U) {
            t = ((p384f_u128_t)a64[i] * (p384f_u128_t)b64[j]) + (p384f_u128_t)P[i + j] + (p384f_u128_t)carry;
            P[i + j] = (uint64_t)t;
            carry = (uint64_t)(t >> 64U);
        }
        P[i + 6U] = carry;
    }
    p384f_reduce_u64(r, P);
}

/**
 * @internal
 * @brief r = a^2 mod p using unrolled 6-limb 64-bit squaring (15 cross + 6 diagonal = 21 64x64->128 muls).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
static void p384f_sqr(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    uint64_t a64[6U];
    uint64_t P[12U];
    p384f_u128_t t;
    uint64_t carry;
    uint64_t top = 0U;
    uint32_t i;
    uint32_t j;

    (void)ws;
    p384f_load_u64(a64, a);

    P[0U] = 0U;
    carry = 0U;
    P384F_UNROLL6
    for(j = 1U; j < 6U; j += 1U) {
        t = ((p384f_u128_t)a64[0U] * (p384f_u128_t)a64[j]) + (p384f_u128_t)carry;
        P[j] = (uint64_t)t;
        carry = (uint64_t)(t >> 64U);
    }
    P[6U] = carry;
    P384F_UNROLL6
    for(i = 1U; i < 5U; i += 1U) {
        carry = 0U;
        P384F_UNROLL6
        for(j = i + 1U; j < 6U; j += 1U) {
            t = ((p384f_u128_t)a64[i] * (p384f_u128_t)a64[j]) + (p384f_u128_t)P[i + j] + (p384f_u128_t)carry;
            P[i + j] = (uint64_t)t;
            carry = (uint64_t)(t >> 64U);
        }
        P[i + 6U] = carry;
    }
    P[11U] = 0U;

    carry = 0U;
    P384F_UNROLL6
    for(i = 0U; i < 6U; i += 1U) {
        const p384f_u128_t sq = (p384f_u128_t)a64[i] * (p384f_u128_t)a64[i];
        const uint64_t lo = P[2U * i];
        const uint64_t hi = P[(2U * i) + 1U];
        const uint64_t lo2 = (lo << 1U) | top;
        const uint64_t hi2 = (hi << 1U) | (lo >> 63U);

        top = hi >> 63U;
        t = (p384f_u128_t)lo2 + (p384f_u128_t)(uint64_t)sq + (p384f_u128_t)carry;
        P[2U * i] = (uint64_t)t;
        t = (p384f_u128_t)hi2 + (sq >> 64U) + (t >> 64U);
        P[(2U * i) + 1U] = (uint64_t)t;
        carry = (uint64_t)(t >> 64U);
    }
    p384f_reduce_u64(r, P);
}
#elif P384F_USE_MONT
/* MISRA C:2025 Dir 4.3 deviation DEV-DIR4.3-P384-01 (misra/analysis-notes.md). */

/* Pass-1 row for 4+4+4 split 384-bit multiply: emits prod[idx] to [r1, #off]. */
#define P384F_ARM_M4_P1(off, w0, w1, w2, w3) \
    "ldr   r2, [r0, #" #off "]\n\t" \
    "mov.w r3, #0\n\t" \
    "umaal " #w0 ", r3, r2, r4\n\t" \
    "str   " #w0 ", [r1, #" #off "]\n\t" \
    "umaal " #w1 ", r3, r2, r5\n\t" \
    "umaal " #w2 ", r3, r2, r6\n\t" \
    "umaal " #w3 ", r3, r2, r7\n\t" \
    "mov   " #w0 ", r3\n\t"

/* Pass-2/3 row loading next prod word from [r1, #p_load_off] and folding APSR carry. */
#define P384F_ARM_M4_ADD_MEM(a_off, p_store_off, p_load_off, add_op, w0, w1, w2, w3) \
    "ldr   r2, [r0, #" #a_off "]\n\t" \
    "mov.w r3, #0\n\t" \
    "umaal " #w0 ", r3, r2, r4\n\t" \
    "str   " #w0 ", [r1, #" #p_store_off "]\n\t" \
    "umaal " #w1 ", r3, r2, r5\n\t" \
    "umaal " #w2 ", r3, r2, r6\n\t" \
    "umaal " #w3 ", r3, r2, r7\n\t" \
    "ldr   " #w0 ", [r1, #" #p_load_off "]\n\t" \
    #add_op " " #w0 ", " #w0 ", r3\n\t"

/* Pass-2/3 tail row where next prod word is initially zero, folding APSR carry. */
#define P384F_ARM_M4_ADD_ZERO(a_off, p_store_off, add_op, w0, w1, w2, w3) \
    "ldr   r2, [r0, #" #a_off "]\n\t" \
    "mov.w r3, #0\n\t" \
    "umaal " #w0 ", r3, r2, r4\n\t" \
    "str   " #w0 ", [r1, #" #p_store_off "]\n\t" \
    "umaal " #w1 ", r3, r2, r5\n\t" \
    "umaal " #w2 ", r3, r2, r6\n\t" \
    "umaal " #w3 ", r3, r2, r7\n\t" \
    #add_op " " #w0 ", r3, #0\n\t"

/* One 32-bit P-384 Montgomery reduction step with delayed borrow propagation.
 * Since p384 = 2^384 - 2^128 - 2^96 + 2^32 - 1 has -p^-1 mod 2^32 = 1, m = w0,
 * and (w0 + m * p384) / 2^32 = +m - m*2^64 - m*2^96 + m*2^352.
 * Saves m into freed [r8, #m_off], updates sliding window (w1..w4) and pending
 * borrow r5 (0..2), and loads prod[i + 5] into vacated w0. r12 = 0. */
#define P384F_ARM_MONT_STEP(m_off, load_off, w0, w1, w2, w3, w4) \
    "str   " #w0 ", [r8, #" #m_off "]\n\t" \
    "adds  " #w1 ", " #w1 ", " #w0 "\n\t" \
    "adcs  " #w2 ", " #w2 ", #0\n\t" \
    "adc   r6, r12, #0\n\t" \
    "sub   r6, " #w0 ", r6\n\t" \
    "subs  " #w3 ", " #w3 ", r6\n\t" \
    "sbcs  " #w4 ", " #w4 ", " #w0 "\n\t" \
    "sbc   r6, r6, r6\n\t" \
    "subs  " #w4 ", " #w4 ", r5\n\t" \
    "sbc   r6, r6, #0\n\t" \
    "rsb   r5, r6, #0\n\t" \
    "ldr   " #w0 ", [r8, #" #load_off "]\n\t"

/* Reduce 768-bit prod[0..23] at r8 by 2^-384 mod p384, canonical CT, and store
 * 12 limbs to [sp, #0] (original r0). Clobbers r0-r12, lr, cc. */
#define P384F_ARM_MONT_REDUCE_R8 \
    "ldmia r8, {r0-r4}\n\t" \
    "mov.w r5, #0\n\t" \
    "mov.w r12, #0\n\t" \
    P384F_ARM_MONT_STEP(0,  20, r0, r1, r2, r3, r4) \
    P384F_ARM_MONT_STEP(4,  24, r1, r2, r3, r4, r0) \
    P384F_ARM_MONT_STEP(8,  28, r2, r3, r4, r0, r1) \
    P384F_ARM_MONT_STEP(12, 32, r3, r4, r0, r1, r2) \
    P384F_ARM_MONT_STEP(16, 36, r4, r0, r1, r2, r3) \
    P384F_ARM_MONT_STEP(20, 40, r0, r1, r2, r3, r4) \
    P384F_ARM_MONT_STEP(24, 44, r1, r2, r3, r4, r0) \
    P384F_ARM_MONT_STEP(28, 48, r2, r3, r4, r0, r1) \
    P384F_ARM_MONT_STEP(32, 52, r3, r4, r0, r1, r2) \
    P384F_ARM_MONT_STEP(36, 56, r4, r0, r1, r2, r3) \
    P384F_ARM_MONT_STEP(40, 60, r0, r1, r2, r3, r4) \
    P384F_ARM_MONT_STEP(44, 64, r1, r2, r3, r4, r0) \
    /* (r2, r3, r4, r0, r1) = t[12..16], r5 = pending borrow b at t[16]. */ \
    "ldr   r14, [sp, #0]\n\t" \
    "ldr   r6,  [r8, #0]\n\t" \
    "adds  r2,  r2, r6\n\t" \
    "ldr   r6,  [r8, #4]\n\t" \
    "adcs  r3,  r3, r6\n\t" \
    "ldr   r6,  [r8, #8]\n\t" \
    "adcs  r4,  r4, r6\n\t" \
    "ldr   r6,  [r8, #12]\n\t" \
    "adcs  r0,  r0, r6\n\t" \
    "stmia r14, {r2, r3, r4}\n\t" \
    "str   r0,  [r14, #12]\n\t" \
    "ldr   r6,  [r8, #16]\n\t" \
    "adcs  r1,  r1, r6\n\t" \
    "str   r1,  [r14, #16]\n\t" \
    "ldr   r0,  [r8, #68]\n\t" \
    "ldr   r6,  [r8, #20]\n\t" \
    "adcs  r0,  r0, r6\n\t" \
    "str   r0,  [r14, #20]\n\t" \
    "mov   r11, r5\n\t" \
    "add   r10, r8, #24\n\t" \
    "add   r0,  r8, #72\n\t" \
    "ldmia r0,  {r4-r9}\n\t" \
    "ldmia r10!, {r1, r2, r3}\n\t" \
    "adcs  r4,  r4, r1\n\t" \
    "adcs  r5,  r5, r2\n\t" \
    "adcs  r6,  r6, r3\n\t" \
    "ldmia r10, {r1, r2, r3}\n\t" \
    "adcs  r7,  r7, r1\n\t" \
    "adcs  r8,  r8, r2\n\t" \
    "adcs  r9,  r9, r3\n\t" \
    "mov.w r10, #0\n\t" \
    "adc   r10, r10, #0\n\t" \
    "ldr   r1,  [r14, #16]\n\t" \
    "subs  r1,  r1, r11\n\t" \
    "str   r1,  [r14, #16]\n\t" \
    "ldr   r1,  [r14, #20]\n\t" \
    "sbcs  r1,  r1, #0\n\t" \
    "str   r1,  [r14, #20]\n\t" \
    "sbcs  r4,  r4, #0\n\t" \
    "sbcs  r5,  r5, #0\n\t" \
    "sbcs  r6,  r6, #0\n\t" \
    "sbcs  r7,  r7, #0\n\t" \
    "sbcs  r8,  r8, #0\n\t" \
    "sbcs  r9,  r9, #0\n\t" \
    "sbc   r10, r10, #0\n\t" \
    "mov   r0,  r14\n\t" \
    P384F_ARM_COND_SUB_P_MEM6_R4_R9

/**
 * @brief Fused 384x384->768 UMAAL 4+4+4 split multiply + P-384 Montgomery reduction:
 *        r = a * b * 2^-384 mod p, canonical, constant time. r may alias a or b.
 *        Uses caller-owned scratch prod[24] (wiped once with p384f_ws_t).
 */
static __attribute__((naked, noinline)) void p384f_mont_mul_arm(uint32_t r[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                const uint32_t a[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                const uint32_t b[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                uint32_t prod[P384F_PROD_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r0, r1, r2, r3, r4-r11, lr}\n\t"
        "mov   r0, r1\n\t"
        "mov   r1, r3\n\t"
        /* Pass 1: prod[0..15] = a[0..11] * b[0..3]. */
        "ldmia r2, {r4-r7}\n\t"
        "ldr   r2, [r0, #0]\n\t"
        "umull r8, r9, r2, r4\n\t"
        "str   r8, [r1, #0]\n\t"
        "mov.w r10, #0\n\t"
        "umlal r9, r10, r2, r5\n\t"
        "mov.w r11, #0\n\t"
        "umlal r10, r11, r2, r6\n\t"
        "mov.w r8, #0\n\t"
        "umlal r11, r8, r2, r7\n\t"
        P384F_ARM_M4_P1(4,  r9,  r10, r11, r8)
        P384F_ARM_M4_P1(8,  r10, r11, r8,  r9)
        P384F_ARM_M4_P1(12, r11, r8,  r9,  r10)
        P384F_ARM_M4_P1(16, r8,  r9,  r10, r11)
        P384F_ARM_M4_P1(20, r9,  r10, r11, r8)
        P384F_ARM_M4_P1(24, r10, r11, r8,  r9)
        P384F_ARM_M4_P1(28, r11, r8,  r9,  r10)
        P384F_ARM_M4_P1(32, r8,  r9,  r10, r11)
        P384F_ARM_M4_P1(36, r9,  r10, r11, r8)
        P384F_ARM_M4_P1(40, r10, r11, r8,  r9)
        P384F_ARM_M4_P1(44, r11, r8,  r9,  r10)
        "add   r2, r1, #48\n\t"
        "stmia r2, {r8-r11}\n\t"
        /* Pass 2: prod[4..19] += a[0..11] * b[4..7]. */
        "ldr   r2, [sp, #8]\n\t"
        "add   r2, r2, #16\n\t"
        "ldmia r2, {r4-r7}\n\t"
        "add   r2, r1, #16\n\t"
        "ldmia r2, {r8-r11}\n\t"
        P384F_ARM_M4_ADD_MEM(0,  16, 32, adds, r8,  r9,  r10, r11)
        P384F_ARM_M4_ADD_MEM(4,  20, 36, adcs, r9,  r10, r11, r8)
        P384F_ARM_M4_ADD_MEM(8,  24, 40, adcs, r10, r11, r8,  r9)
        P384F_ARM_M4_ADD_MEM(12, 28, 44, adcs, r11, r8,  r9,  r10)
        P384F_ARM_M4_ADD_MEM(16, 32, 48, adcs, r8,  r9,  r10, r11)
        P384F_ARM_M4_ADD_MEM(20, 36, 52, adcs, r9,  r10, r11, r8)
        P384F_ARM_M4_ADD_MEM(24, 40, 56, adcs, r10, r11, r8,  r9)
        P384F_ARM_M4_ADD_MEM(28, 44, 60, adcs, r11, r8,  r9,  r10)
        P384F_ARM_M4_ADD_ZERO(32, 48, adcs, r8,  r9,  r10, r11)
        P384F_ARM_M4_ADD_ZERO(36, 52, adcs, r9,  r10, r11, r8)
        P384F_ARM_M4_ADD_ZERO(40, 56, adcs, r10, r11, r8,  r9)
        P384F_ARM_M4_ADD_ZERO(44, 60, adc,  r11, r8,  r9,  r10)
        "add   r2, r1, #64\n\t"
        "stmia r2, {r8-r11}\n\t"
        /* Pass 3: prod[8..23] += a[0..11] * b[8..11]. */
        "ldr   r2, [sp, #8]\n\t"
        "add   r2, r2, #32\n\t"
        "ldmia r2, {r4-r7}\n\t"
        "add   r2, r1, #32\n\t"
        "ldmia r2, {r8-r11}\n\t"
        P384F_ARM_M4_ADD_MEM(0,  32, 48, adds, r8,  r9,  r10, r11)
        P384F_ARM_M4_ADD_MEM(4,  36, 52, adcs, r9,  r10, r11, r8)
        P384F_ARM_M4_ADD_MEM(8,  40, 56, adcs, r10, r11, r8,  r9)
        P384F_ARM_M4_ADD_MEM(12, 44, 60, adcs, r11, r8,  r9,  r10)
        P384F_ARM_M4_ADD_MEM(16, 48, 64, adcs, r8,  r9,  r10, r11)
        P384F_ARM_M4_ADD_MEM(20, 52, 68, adcs, r9,  r10, r11, r8)
        P384F_ARM_M4_ADD_MEM(24, 56, 72, adcs, r10, r11, r8,  r9)
        P384F_ARM_M4_ADD_MEM(28, 60, 76, adcs, r11, r8,  r9,  r10)
        P384F_ARM_M4_ADD_ZERO(32, 64, adcs, r8,  r9,  r10, r11)
        P384F_ARM_M4_ADD_ZERO(36, 68, adcs, r9,  r10, r11, r8)
        P384F_ARM_M4_ADD_ZERO(40, 72, adcs, r10, r11, r8,  r9)
        P384F_ARM_M4_ADD_ZERO(44, 76, adc,  r11, r8,  r9,  r10)
        "add   r2, r1, #80\n\t"
        "stmia r2, {r8-r11}\n\t"
        "mov   r8, r1\n\t"
        P384F_ARM_MONT_REDUCE_R8
        "add   sp, sp, #16\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief Fused 384-bit UMAAL squaring + P-384 Montgomery reduction:
 *        r = a^2 * 2^-384 mod p, canonical, constant time. r may alias a.
 *        Uses caller-owned scratch prod[24] (wiped once with p384f_ws_t).
 * @param r R parameter.
 * @param a A input.
 * @param prod Prod parameter.
 */
static __attribute__((naked, noinline)) void p384f_mont_sqr_arm(uint32_t r[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                const uint32_t a[P384F_LIMBS] NOXTLS_UNUSED_ATTR,
                                                                uint32_t prod[P384F_PROD_LIMBS] NOXTLS_UNUSED_ATTR)
{
    __asm__ volatile(
        ".syntax unified\n\t"
        "push  {r0, r1, r2, r4-r11, lr}\n\t"
        "mov   r0, r1\n\t"
        "mov   r1, r2\n\t"
        /* Cross products Strip 1: a[0..3] * a[j], j > i. */
        "ldmia r0, {r4-r7}\n\t"
        /* j = 1 */
        "umull r8, r9, r4, r5\n\t"
        "str   r8, [r1, #4]\n\t"
        /* j = 2 */
        "mov.w r10, #0\n\t"
        "umaal r9, r10, r4, r6\n\t"
        "str   r9, [r1, #8]\n\t"
        "mov.w r11, #0\n\t"
        "umaal r10, r11, r5, r6\n\t"
        /* j = 3 */
        "mov.w r8, #0\n\t"
        "umaal r10, r8, r4, r7\n\t"
        "str   r10, [r1, #12]\n\t"
        "umaal r11, r8, r5, r7\n\t"
        "mov.w r9, #0\n\t"
        "umaal r8, r9, r6, r7\n\t"
        /* j = 4 */
        "ldr   r2, [r0, #16]\n\t"
        "mov.w r10, #0\n\t"
        "umaal r11, r10, r2, r4\n\t"
        "str   r11, [r1, #16]\n\t"
        "umaal r8,  r10, r2, r5\n\t"
        "umaal r9,  r10, r2, r6\n\t"
        "mov.w r11, #0\n\t"
        "umaal r10, r11, r2, r7\n\t"
        /* j = 5..11 */
        P384F_ARM_M4_P1(20, r8,  r9,  r10, r11)
        P384F_ARM_M4_P1(24, r9,  r10, r11, r8)
        P384F_ARM_M4_P1(28, r10, r11, r8,  r9)
        P384F_ARM_M4_P1(32, r11, r8,  r9,  r10)
        P384F_ARM_M4_P1(36, r8,  r9,  r10, r11)
        P384F_ARM_M4_P1(40, r9,  r10, r11, r8)
        P384F_ARM_M4_P1(44, r10, r11, r8,  r9)
        "str   r11, [r1, #48]\n\t"
        "str   r8,  [r1, #52]\n\t"
        "str   r9,  [r1, #56]\n\t"
        "str   r10, [r1, #60]\n\t"
        /* Cross products Strip 2: a[4..7] * a[j], j > i. */
        "add   r2, r0, #16\n\t"
        "ldmia r2, {r4-r7}\n\t"
        "add   r2, r1, #36\n\t"
        "ldmia r2, {r8-r11}\n\t"
        /* j = 5 */
        "mov.w r3, #0\n\t"
        "umaal r8, r3, r4, r5\n\t"
        "str   r8, [r1, #36]\n\t"
        "adds  r9, r9, r3\n\t"
        "adcs  r10, r10, #0\n\t"
        "adcs  r11, r11, #0\n\t"
        "mov.w r12, #0\n\t"
        "adc   r12, r12, #0\n\t"
        /* j = 6 */
        "mov.w r3, #0\n\t"
        "umaal r9,  r3, r4, r6\n\t"
        "str   r9,  [r1, #40]\n\t"
        "umaal r10, r3, r5, r6\n\t"
        "adds  r11, r11, r3\n\t"
        "adc   r12, r12, #0\n\t"
        /* j = 7 */
        "ldr   r8,  [r1, #52]\n\t"
        "adds  r8,  r8, r12\n\t"
        "mov.w r3,  #0\n\t"
        "umaal r10, r3, r4, r7\n\t"
        "str   r10, [r1, #44]\n\t"
        "umaal r11, r3, r5, r7\n\t"
        "umaal r8,  r3, r6, r7\n\t"
        "ldr   r9,  [r1, #56]\n\t"
        "adcs  r9,  r9, r3\n\t"
        "ldr   r10, [r1, #60]\n\t"
        "adcs  r10, r10, #0\n\t"
        /* j = 8..11 */
        P384F_ARM_M4_ADD_ZERO(32, 48, adcs, r11, r8,  r9,  r10)
        P384F_ARM_M4_ADD_ZERO(36, 52, adcs, r8,  r9,  r10, r11)
        P384F_ARM_M4_ADD_ZERO(40, 56, adcs, r9,  r10, r11, r8)
        P384F_ARM_M4_ADD_ZERO(44, 60, adc,  r10, r11, r8,  r9)
        "str   r11, [r1, #64]\n\t"
        /* Cross products Strip 3: a[8..11] * a[j], j > i (cols 17..19 in r8, r9, r10). */
        "add   r2, r0, #32\n\t"
        "ldmia r2, {r4-r7}\n\t"
        /* j = 9 */
        "mov.w r3, #0\n\t"
        "umaal r8, r3, r4, r5\n\t"
        "str   r8, [r1, #68]\n\t"
        "adds  r9, r9, r3\n\t"
        "adcs  r10, r10, #0\n\t"
        "mov.w r11, #0\n\t"
        "adc   r11, r11, #0\n\t"
        /* j = 10 */
        "mov.w r3, #0\n\t"
        "umaal r9,  r3, r4, r6\n\t"
        "str   r9,  [r1, #72]\n\t"
        "umaal r10, r3, r5, r6\n\t"
        "adds  r11, r11, r3\n\t"
        "mov.w r12, #0\n\t"
        "adc   r12, r12, #0\n\t"
        /* j = 11 */
        "mov.w r3, #0\n\t"
        "umaal r10, r3, r4, r7\n\t"
        "str   r10, [r1, #76]\n\t"
        "umaal r11, r3, r5, r7\n\t"
        "str   r11, [r1, #80]\n\t"
        "umaal r12, r3, r6, r7\n\t"
        "str   r12, [r1, #84]\n\t"
        "str   r3,  [r1, #88]\n\t"
        /* Double cross products and add diagonal squares a[0..11]^2 in three 8-word chunks. */
        "mov   r11, r0\n\t"
        "mov   r12, r1\n\t"
        "mov.w r14, #0\n\t"
        /* Chunk 0: prod[0..7] + a[0..3]^2 */
        "add   r2, r12, #4\n\t"
        "ldmia r2, {r1-r7}\n\t"
        "adds  r1, r1, r1\n\t"
        "adcs  r2, r2, r2\n\t"
        "adcs  r3, r3, r3\n\t"
        "adcs  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adc   r10, r14, #0\n\t"
        "ldr   r8, [r11, #0]\n\t"
        "umull r0, r9, r8, r8\n\t"
        "umaal r1, r9, r14, r14\n\t"
        "ldr   r8, [r11, #4]\n\t"
        "umaal r2, r9, r8, r8\n\t"
        "umaal r3, r9, r14, r14\n\t"
        "ldr   r8, [r11, #8]\n\t"
        "umaal r4, r9, r8, r8\n\t"
        "umaal r5, r9, r14, r14\n\t"
        "ldr   r8, [r11, #12]\n\t"
        "umaal r6, r9, r8, r8\n\t"
        "umaal r7, r9, r14, r14\n\t"
        "stmia r12, {r0-r7}\n\t"
        /* Chunk 1: prod[8..15] + a[4..7]^2 */
        "add   r2, r12, #32\n\t"
        "ldmia r2, {r0-r7}\n\t"
        "lsrs  r10, r10, #1\n\t"
        "adcs  r0, r0, r0\n\t"
        "adcs  r1, r1, r1\n\t"
        "adcs  r2, r2, r2\n\t"
        "adcs  r3, r3, r3\n\t"
        "adcs  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adcs  r7, r7, r7\n\t"
        "adc   r10, r14, #0\n\t"
        "ldr   r8, [r11, #16]\n\t"
        "umaal r0, r9, r8, r8\n\t"
        "umaal r1, r9, r14, r14\n\t"
        "ldr   r8, [r11, #20]\n\t"
        "umaal r2, r9, r8, r8\n\t"
        "umaal r3, r9, r14, r14\n\t"
        "ldr   r8, [r11, #24]\n\t"
        "umaal r4, r9, r8, r8\n\t"
        "umaal r5, r9, r14, r14\n\t"
        "ldr   r8, [r11, #28]\n\t"
        "umaal r6, r9, r8, r8\n\t"
        "umaal r7, r9, r14, r14\n\t"
        "add   r8, r12, #32\n\t"
        "stmia r8, {r0-r7}\n\t"
        /* Chunk 2: prod[16..23] + a[8..11]^2 */
        "add   r2, r12, #64\n\t"
        "ldmia r2, {r0-r6}\n\t"
        "lsrs  r10, r10, #1\n\t"
        "adcs  r0, r0, r0\n\t"
        "adcs  r1, r1, r1\n\t"
        "adcs  r2, r2, r2\n\t"
        "adcs  r3, r3, r3\n\t"
        "adcs  r4, r4, r4\n\t"
        "adcs  r5, r5, r5\n\t"
        "adcs  r6, r6, r6\n\t"
        "adc   r7, r14, #0\n\t"
        "ldr   r8, [r11, #32]\n\t"
        "umaal r0, r9, r8, r8\n\t"
        "umaal r1, r9, r14, r14\n\t"
        "ldr   r8, [r11, #36]\n\t"
        "umaal r2, r9, r8, r8\n\t"
        "umaal r3, r9, r14, r14\n\t"
        "ldr   r8, [r11, #40]\n\t"
        "umaal r4, r9, r8, r8\n\t"
        "umaal r5, r9, r14, r14\n\t"
        "ldr   r8, [r11, #44]\n\t"
        "umaal r6, r9, r8, r8\n\t"
        "umaal r7, r9, r14, r14\n\t"
        "add   r8, r12, #64\n\t"
        "stmia r8, {r0-r7}\n\t"
        "mov   r8, r12\n\t"
        P384F_ARM_MONT_REDUCE_R8
        "add   sp, sp, #12\n\t"
        "pop   {r4-r11, pc}\n\t"
    );
}

/**
 * @internal
 * @brief r = a * b * 2^-384 mod p (Montgomery domain; r may alias a or b).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 */
P384F_INLINE void p384f_mul(p384f_ws_t *ws, uint32_t r[P384F_LIMBS],
                            const uint32_t a[P384F_LIMBS], const uint32_t b[P384F_LIMBS])
{
    p384f_mont_mul_arm(r, a, b, ws->prod);
}

/**
 * @internal
 * @brief r = a^2 * 2^-384 mod p (Montgomery domain; r may alias a).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
P384F_INLINE void p384f_sqr(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    p384f_mont_sqr_arm(r, a, ws->prod);
}

/**
 * @internal
 * @brief Convert standard-domain element a < p into Montgomery domain: r = a * R mod p.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
P384F_INLINE void p384f_to_mont(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    p384f_mont_mul_arm(r, a, s_p384f_r2, ws->prod);
}

/**
 * @internal
 * @brief Convert Montgomery-domain element a < p back to standard domain: r = a * R^-1 mod p.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
P384F_INLINE void p384f_from_mont(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    p384f_mont_mul_arm(r, a, s_p384f_std_one, ws->prod);
}
#else
/**
 * @internal
 * @brief r += c * (2^128 + 2^96 - 2^32 + 1) mod 2^384, that is c * 2^384 mod p; returns the
 *        signed carry out of limb 11.
 *
 * |c| is small (at most 16), so every biased limb sum is non-negative.
 * @param r R parameter.
 * @param c C parameter.
 * @return Computed result or status value.
 */
static int32_t p384f_fold(uint32_t r[P384F_LIMBS], int32_t c)
{
    const int64_t c64 = (int64_t)c;
    int64_t carry = 0;
    int64_t v;
    uint64_t u;
    uint64_t high;

#define P384F_FOLD_STEP(limb, term) \
    do { \
        v = ((int64_t)r[(limb)] + carry + P384F_BIAS) + (term); \
        u = (uint64_t)v; \
        high = u >> 32U; \
        r[(limb)] = (uint32_t)(u & 0xFFFFFFFFU); \
        carry = (int64_t)high - P384F_BIAS_HIGH; \
    } while(0 == 1)

    P384F_FOLD_STEP(0U, c64);
    P384F_FOLD_STEP(1U, -c64);
    P384F_FOLD_STEP(2U, (int64_t)0);
    P384F_FOLD_STEP(3U, c64);
    P384F_FOLD_STEP(4U, c64);
#if P384F_USE_ARM_ASM
    {
        /* Limbs 5..11 += the sign-extended carry (-1, 0 or 1). */
        const int64_t biased = carry + P384F_BIAS;
        const uint32_t lo = (uint32_t)((uint64_t)biased & 0xFFFFFFFFU);
        const uint32_t ext = (uint32_t)0U - (lo >> 31U);
        uint32_t *rp = &r[5];
        uint32_t t0;
        uint32_t cout = 0U; /* written by the asm below; the init is for Rule 9.1 */
        const uint32_t zero = 0U;
        uint32_t negative;

        /* MISRA C:2025 Dir 4.3 deviation DEV-DIR4.3-P384-01 (misra/analysis-notes.md). */
        __asm__ volatile(
            "ldr %[t0], [%[r]]\n\t"
            "adds %[t0], %[t0], %[lo]\n\t"
            "str %[t0], [%[r]], #4\n\t"
            P384F_ASM_LIMB_REG(adcs, x) P384F_ASM_LIMB_REG(adcs, x) P384F_ASM_LIMB_REG(adcs, x)
            P384F_ASM_LIMB_REG(adcs, x) P384F_ASM_LIMB_REG(adcs, x) P384F_ASM_LIMB_REG(adcs, x)
            "adc %[c], %[z], %[z]\n\t"
            : [r] "+r" (rp), [t0] "=&r" (t0), [c] "=&r" (cout)
            : [z] "r" (zero), [lo] "r" (lo), [x] "r" (ext)
            : "cc", "memory");
        /* carry out of the unsigned chain, minus 1 when a negative value was added */
        negative = ext & 1U;
        return (int32_t)cout - (int32_t)negative;
    }
#else
    for(uint32_t i = 5U; i < P384F_LIMBS; i += 1U) {
        P384F_FOLD_STEP(i, (int64_t)0);
    }
    return (int32_t)carry;
#endif
#undef P384F_FOLD_STEP
}

/**
 * @internal
 * @brief r = c mod p for a 768-bit value c (24 limbs), canonical, constant time.
 *
 * FIPS 186-4 D.2.4: r = T + 2 S1 + S2 + S3 + S4 + S5 + S6 - D1 - D2 - D3, summed per
 * limb with a signed carry. The value is then r + c * 2^384 with r < 2^384 and
 * -4 <= c <= 9. Folding c * 2^384 = c * (2^128 + 2^96 - 2^32 + 1) leaves r' + c' * 2^384
 * with c' in {-1, 0, 1} (c' = -1 means r' > 2^384 - 2^133, c' = +1 means r' < 2^133), a
 * value in (-p, 2p). The last fold adds -p, 0 or +p modulo 2^384, which is canonical.
 * @param r R parameter.
 * @param c C input.
 */
static void p384f_reduce(uint32_t r[P384F_LIMBS], const uint32_t c[P384F_PROD_LIMBS])
{
    int64_t acc;
    uint64_t u;
    uint64_t high;
    int32_t carry;

#define P384F_REDUCE_STEP(limb, expr) \
    do { \
        acc += (expr) + P384F_BIAS; \
        u = (uint64_t)acc; \
        high = u >> 32U; \
        r[(limb)] = (uint32_t)(u & 0xFFFFFFFFU); \
        acc = (int64_t)high - P384F_BIAS_HIGH; \
    } while(0 == 1)

    acc = 0;
    P384F_REDUCE_STEP(0U, (((int64_t)c[0] + (int64_t)c[12]) + ((int64_t)c[21] + (int64_t)c[20])) - (int64_t)c[23]);
    P384F_REDUCE_STEP(1U, ((((int64_t)c[1] + (int64_t)c[13]) + ((int64_t)c[22] + (int64_t)c[23])) - (int64_t)c[12]) - (int64_t)c[20]);
    P384F_REDUCE_STEP(2U, ((((int64_t)c[2] + (int64_t)c[14]) + (int64_t)c[23]) - (int64_t)c[13]) - (int64_t)c[21]);
    P384F_REDUCE_STEP(3U, (((((int64_t)c[3] + (int64_t)c[15]) + ((int64_t)c[12] + (int64_t)c[20])) + (int64_t)c[21]) -
                           ((int64_t)c[14] + (int64_t)c[22])) - (int64_t)c[23]);
    P384F_REDUCE_STEP(4U, ((((((int64_t)c[4] + (int64_t)c[21]) + ((int64_t)c[21] + (int64_t)c[16])) +
                             (((int64_t)c[13] + (int64_t)c[12]) + ((int64_t)c[20] + (int64_t)c[22]))) -
                            (int64_t)c[15]) - (int64_t)c[23]) - (int64_t)c[23]);
    P384F_REDUCE_STEP(5U, (((((int64_t)c[5] + (int64_t)c[22]) + ((int64_t)c[22] + (int64_t)c[17])) +
                            (((int64_t)c[14] + (int64_t)c[13]) + ((int64_t)c[21] + (int64_t)c[23]))) -
                           (int64_t)c[16]));
    P384F_REDUCE_STEP(6U, (((((int64_t)c[6] + (int64_t)c[23]) + ((int64_t)c[23] + (int64_t)c[18])) +
                            (((int64_t)c[15] + (int64_t)c[14]) + (int64_t)c[22])) -
                           (int64_t)c[17]));
    P384F_REDUCE_STEP(7U, ((((int64_t)c[7] + (int64_t)c[19]) + ((int64_t)c[16] + (int64_t)c[15])) + (int64_t)c[23]) - (int64_t)c[18]);
    P384F_REDUCE_STEP(8U, (((int64_t)c[8] + (int64_t)c[20]) + ((int64_t)c[17] + (int64_t)c[16])) - (int64_t)c[19]);
    P384F_REDUCE_STEP(9U, (((int64_t)c[9] + (int64_t)c[21]) + ((int64_t)c[18] + (int64_t)c[17])) - (int64_t)c[20]);
    P384F_REDUCE_STEP(10U, (((int64_t)c[10] + (int64_t)c[22]) + ((int64_t)c[19] + (int64_t)c[18])) - (int64_t)c[21]);
    P384F_REDUCE_STEP(11U, (((int64_t)c[11] + (int64_t)c[23]) + ((int64_t)c[20] + (int64_t)c[19])) - (int64_t)c[22]);
#undef P384F_REDUCE_STEP

    /* r + carry * 2^384 with carry in {-1, 0, 1}: add (carry + [carry == 0 and r >= p]) * 2^384
     * mod p, which is -p, 0 or +p modulo 2^384. */
    carry = p384f_fold(r, (int32_t)acc);
    {
        const uint32_t ge = (~p384f_lt_p(r)) & 1U;
        const uint32_t c_is_zero = p384f_mask_is_zero_u32((uint32_t)carry) & 1U;

        const uint32_t add_p = ge & c_is_zero;

        (void)p384f_fold(r, carry + (int32_t)add_p);
    }
}

#if P384F_USE_UMAAL
/* MISRA C:2025 Dir 4.3 deviation DEV-DIR4.3-P384-01 (misra/analysis-notes.md). */
/** (hi, lo) = a * b + lo + hi; cannot overflow 64 bits. */
#define P384F_UMAAL(lo, hi, a, b) \
    __asm__("umaal %0, %1, %2, %3" : "+r" (lo), "+r" (hi) : "r" (a), "r" (b))
#endif

/**
 * @internal
 * @brief prod = a * b (24 limbs); prod must not alias a or b.
 * @param prod Prod parameter.
 * @param a A input.
 * @param b B input.
 */
static void p384f_mul_wide(uint32_t prod[P384F_PROD_LIMBS], const uint32_t a[P384F_LIMBS], const uint32_t b[P384F_LIMBS])
{
    uint32_t i;
    uint32_t j;
#if P384F_USE_UMAAL
    uint32_t carry = 0U;
    const uint32_t b0 = b[0];

    P384F_UNROLL12
    for(j = 0U; j < P384F_LIMBS; j += 1U) {
        uint32_t lo = 0U;
        const uint32_t aj = a[j];

        P384F_UMAAL(lo, carry, aj, b0);
        prod[j] = lo;
    }
    prod[P384F_LIMBS] = carry;
    for(i = 1U; i < P384F_LIMBS; i += 1U) {
        const uint32_t bi = b[i];

        carry = 0U;
        P384F_UNROLL12
        for(j = 0U; j < P384F_LIMBS; j += 1U) {
            uint32_t lo = prod[i + j];
            const uint32_t aj = a[j];

            P384F_UMAAL(lo, carry, aj, bi);
            prod[i + j] = lo;
        }
        prod[i + P384F_LIMBS] = carry;
    }
#else
    uint64_t t;
    uint64_t carry = 0U;

    for(j = 0U; j < P384F_LIMBS; j += 1U) {
        t = ((uint64_t)a[0] * (uint64_t)b[j]) + carry;
        prod[j] = (uint32_t)(t & 0xFFFFFFFFU);
        carry = t >> 32U;
    }
    prod[P384F_LIMBS] = (uint32_t)carry;
    for(i = 1U; i < P384F_LIMBS; i += 1U) {
        carry = 0U;
        for(j = 0U; j < P384F_LIMBS; j += 1U) {
            t = ((uint64_t)a[i] * (uint64_t)b[j]) + (uint64_t)prod[i + j] + carry;
            prod[i + j] = (uint32_t)(t & 0xFFFFFFFFU);
            carry = t >> 32U;
        }
        prod[i + P384F_LIMBS] = (uint32_t)carry;
    }
#endif
}

/**
 * @internal
 * @brief prod = a * a (24 limbs): 66 cross products, doubled, plus the 12 squares.
 * @param prod Prod parameter.
 * @param a A input.
 */
static void p384f_sqr_wide(uint32_t prod[P384F_PROD_LIMBS], const uint32_t a[P384F_LIMBS])
{
    uint32_t i;
    uint32_t j;
#if P384F_USE_UMAAL
    uint32_t carry = 0U;
    const uint32_t a0 = a[0];
    const uint32_t zero = 0U;

    /* Cross products a[i] * a[j], i < j. */
    P384F_UNROLL12
    for(j = 1U; j < P384F_LIMBS; j += 1U) {
        uint32_t lo = 0U;
        const uint32_t aj = a[j];

        P384F_UMAAL(lo, carry, a0, aj);
        prod[j] = lo;
    }
    prod[P384F_LIMBS] = carry;
    P384F_UNROLL12
    for(i = 1U; i < (P384F_LIMBS - 1U); i += 1U) {
        const uint32_t ai = a[i];

        carry = 0U;
        P384F_UNROLL12
        for(j = i + 1U; j < P384F_LIMBS; j += 1U) {
            uint32_t lo = prod[i + j];
            const uint32_t aj = a[j];

            P384F_UMAAL(lo, carry, ai, aj);
            prod[i + j] = lo;
        }
        prod[i + P384F_LIMBS] = carry;
    }
    /* Double: shift the 22 cross-product limbs prod[1..22] left by one bit. */
    prod[P384F_PROD_LIMBS - 1U] = prod[P384F_PROD_LIMBS - 2U] >> 31U;
    P384F_UNROLL24
    for(i = P384F_PROD_LIMBS - 2U; i > 1U; i -= 1U) {
        prod[i] = (prod[i] << 1U) | (prod[i - 1U] >> 31U);
    }
    prod[1] <<= 1U;
    prod[0] = 0U;
    /* Add the squares a[i]^2 at limb 2 i. */
    carry = 0U;
    P384F_UNROLL12
    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        uint32_t lo = prod[2U * i];
        uint32_t hi = prod[(2U * i) + 1U];
        const uint32_t ai = a[i];

        P384F_UMAAL(lo, carry, ai, ai);
        P384F_UMAAL(hi, carry, zero, zero);    /* (carry, hi) = hi + carry */
        prod[2U * i] = lo;
        prod[(2U * i) + 1U] = hi;
    }
#else
    uint64_t t;
    uint64_t carry = 0U;
    uint32_t top = 0U;

    /* Cross products a[i] * a[j], i < j. */
    prod[0] = 0U;
    for(j = 1U; j < P384F_LIMBS; j += 1U) {
        t = ((uint64_t)a[0] * (uint64_t)a[j]) + carry;
        prod[j] = (uint32_t)(t & 0xFFFFFFFFU);
        carry = t >> 32U;
    }
    prod[P384F_LIMBS] = (uint32_t)carry;
    for(i = 1U; i < (P384F_LIMBS - 1U); i += 1U) {
        carry = 0U;
        for(j = i + 1U; j < P384F_LIMBS; j += 1U) {
            t = ((uint64_t)a[i] * (uint64_t)a[j]) + (uint64_t)prod[i + j] + carry;
            prod[i + j] = (uint32_t)(t & 0xFFFFFFFFU);
            carry = t >> 32U;
        }
        prod[i + P384F_LIMBS] = (uint32_t)carry;
    }
    prod[P384F_PROD_LIMBS - 1U] = 0U;

    /* prod = 2 * prod + sum of a[i]^2 * 2^(64 i). */
    carry = 0U;
    for(i = 0U; i < P384F_LIMBS; i += 1U) {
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
static void p384f_mul(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS], const uint32_t b[P384F_LIMBS])
{
    p384f_mul_wide(ws->prod, a, b);
    p384f_reduce(r, ws->prod);
}

/**
 * @internal
 * @brief r = a^2 mod p (r may alias a).
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
static void p384f_sqr(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    p384f_sqr_wide(ws->prod, a);
    p384f_reduce(r, ws->prod);
}
#endif /* NOXTLS_ECC_P384_LIMB64 */

/**
 * @internal
 * @brief r = a^(2^n) mod p, n >= 1.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 * @param n N parameter.
 */
static void p384f_sqr_n(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS], uint32_t n)
{
    uint32_t i;

    p384f_sqr(ws, r, a);
    for(i = 1U; i < n; i += 1U) {
        p384f_sqr(ws, r, r);
    }
}

/**
 * @internal
 * @brief r = a^(p - 2) mod p: the inverse of a, or 0 for a == 0. Fixed addition chain.
 *
 * p - 2 = (2^255 - 1) * 2^129 + (2^32 - 1) * 2^96 + (2^30 - 1) * 2^2 + 1.
 * Uses ws->t0..t5; r may alias a.
 * @param ws Scratch workspace buffer.
 * @param r R parameter.
 * @param a A input.
 */
static void p384f_inv(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    uint32_t *x1 = ws->t0;    /* a */
    uint32_t *x2 = ws->t1;    /* a^(2^2 - 1) */
    uint32_t *x3 = ws->t2;    /* a^(2^3 - 1) */
    uint32_t *x15 = ws->t3;   /* a^(2^15 - 1) */
    uint32_t *x30 = ws->t4;   /* a^(2^30 - 1) */
    uint32_t *acc = ws->t5;

    p384f_copy(x1, a);
    p384f_sqr(ws, x2, x1);
    p384f_mul(ws, x2, x2, x1);
    p384f_sqr(ws, x3, x2);
    p384f_mul(ws, x3, x3, x1);
    p384f_sqr_n(ws, acc, x3, 3U);
    p384f_mul(ws, acc, acc, x3);           /* 2^6 - 1 */
    p384f_sqr_n(ws, x15, acc, 6U);
    p384f_mul(ws, x15, x15, acc);          /* 2^12 - 1 */
    p384f_sqr_n(ws, x15, x15, 3U);
    p384f_mul(ws, x15, x15, x3);           /* 2^15 - 1 */
    p384f_sqr_n(ws, x30, x15, 15U);
    p384f_mul(ws, x30, x30, x15);          /* 2^30 - 1 */
    p384f_sqr_n(ws, acc, x30, 30U);
    p384f_mul(ws, acc, acc, x30);          /* 2^60 - 1 */
    p384f_sqr_n(ws, x3, acc, 60U);
    p384f_mul(ws, x3, x3, acc);            /* 2^120 - 1 (x3 reused) */
    p384f_sqr_n(ws, acc, x3, 120U);
    p384f_mul(ws, acc, acc, x3);           /* 2^240 - 1 */
    p384f_sqr_n(ws, acc, acc, 15U);
    p384f_mul(ws, acc, acc, x15);          /* 2^255 - 1 */
    p384f_sqr_n(ws, acc, acc, 33U);        /* bit 128 is clear */
    p384f_sqr_n(ws, x3, x30, 2U);
    p384f_mul(ws, x3, x3, x2);             /* 2^32 - 1 */
    p384f_mul(ws, acc, acc, x3);           /* exponent bits 383..96 */
    p384f_sqr_n(ws, acc, acc, 94U);        /* 64 clear bits, then 30 set bits */
    p384f_mul(ws, acc, acc, x30);
    p384f_sqr_n(ws, acc, acc, 2U);         /* bit 1 clear, bit 0 set */
    p384f_mul(ws, r, acc, x1);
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
static void p384f_jac_dbl(p384f_ws_t *ws, p384f_jac_t *R, const p384f_jac_t *P)
{
    uint32_t *t0 = ws->t0;
    uint32_t *t1 = ws->t1;
    uint32_t *alpha = ws->t2;
    uint32_t *beta = ws->t3;

    p384f_sqr(ws, t0, P->Z);                /* Z^2 */
    p384f_sub(t1, P->X, t0);                /* X - Z^2 */
    p384f_add(alpha, P->X, t0);             /* X + Z^2 */
    p384f_mul(ws, alpha, alpha, t1);        /* X^2 - Z^4 */
    p384f_dbl2(t1, alpha);
    p384f_add(alpha, alpha, t1);            /* M = 3 (X^2 - Z^4) */
    p384f_dbl2(t1, P->Y);                   /* 2 Y */
    p384f_mul(ws, R->Z, t1, P->Z);          /* Z3 = 2 Y Z */
    p384f_sqr(ws, t0, t1);                  /* 4 Y^2 */
    p384f_mul(ws, beta, P->X, t0);          /* S = 4 X Y^2 */
    p384f_sqr(ws, t0, t0);                  /* 16 Y^4 */
    p384f_halve(t0, t0);                    /* 8 Y^4 */
    p384f_sqr(ws, R->X, alpha);             /* M^2 */
    p384f_dbl2(t1, beta);                   /* 2 S */
    p384f_sub(R->X, R->X, t1);              /* X3 = M^2 - 2 S */
    p384f_sub(t1, beta, R->X);              /* S - X3 */
    p384f_mul(ws, t1, alpha, t1);           /* M (S - X3) */
    p384f_sub(R->Y, t1, t0);                /* Y3 = M (S - X3) - 8 Y^4 */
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
static uint32_t p384f_jac_add_raw(p384f_ws_t *ws, const p384f_jac_t *P, const p384f_jac_t *Q)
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
    p384f_jac_t *S = &ws->sum;
    uint32_t same;

    p384f_sqr(ws, z1z1, P->Z);
    p384f_sqr(ws, z2z2, Q->Z);
    p384f_mul(ws, u1, P->X, z2z2);
    p384f_mul(ws, u2, Q->X, z1z1);
    p384f_mul(ws, s1, Q->Z, z2z2);
    p384f_mul(ws, s1, s1, P->Y);
    p384f_mul(ws, s2, P->Z, z1z1);
    p384f_mul(ws, s2, s2, Q->Y);
    p384f_sub(h, u2, u1);
    p384f_sub(r, s2, s1);
    same = p384f_mask_is_zero(h) & p384f_mask_is_zero(r);
    p384f_dbl2(r, r);
    p384f_add(t, P->Z, Q->Z);
    p384f_sqr(ws, t, t);
    p384f_sub(t, t, z1z1);
    p384f_sub(t, t, z2z2);
    p384f_mul(ws, S->Z, t, h);
    p384f_dbl2(t, h);
    p384f_sqr(ws, t, t);                   /* I = (2H)^2 */
    p384f_mul(ws, h, h, t);                /* J = H I */
    p384f_mul(ws, u1, u1, t);              /* V = U1 I */
    p384f_sqr(ws, S->X, r);
    p384f_sub(S->X, S->X, h);
    p384f_sub(S->X, S->X, u1);
    p384f_sub(S->X, S->X, u1);
    p384f_sub(t, u1, S->X);
    p384f_mul(ws, S->Y, r, t);
    p384f_mul(ws, t, s1, h);
    p384f_dbl2(t, t);
    p384f_sub(S->Y, S->Y, t);
    return same;
}

/**
 * @internal
 * @brief ws->sum = P + Q for an affine Q (madd-2004-hmv, 8M + 3S, minimal add/sub), valid for P != +-Q, both finite.
 *
 * Uses @p pz as P's Z-coordinate (either P->Z, or ws->blind[0] when P is the identity and
 * blinding is active so ws->t1 = l^2 * Q->x and ws->t2 = l^3 * Q->y are computed for free).
 * Same return value and conventions as p384f_jac_add_raw(). Uses ws->t0..t6.
 * @param ws Scratch workspace buffer.
 * @param P P input.
 * @param pz Pz input.
 * @param Q Q input.
 * @return Computed result or status value.
 */
static uint32_t p384f_jac_madd_raw_z(p384f_ws_t *ws, const p384f_jac_t *P, const uint32_t *pz, const p384f_aff_t *Q)
{
    uint32_t *z1z1 = ws->t0;
    uint32_t *u2 = ws->t1;
    uint32_t *s2 = ws->t2;
    uint32_t *h = ws->t3;
    uint32_t *hh = ws->t4;
    uint32_t *r = ws->t5;
    uint32_t *v = ws->t6;
    p384f_jac_t *S = &ws->sum;
    uint32_t same;

    p384f_sqr(ws, z1z1, pz);
    p384f_mul(ws, u2, Q->x, z1z1);          /* ws->t1 = pz^2 * Q->x */
    p384f_mul(ws, s2, pz, z1z1);
    p384f_mul(ws, s2, s2, Q->y);            /* ws->t2 = pz^3 * Q->y */
    p384f_sub(h, u2, P->X);
    p384f_sub(r, s2, P->Y);
    same = p384f_mask_is_zero(h) & p384f_mask_is_zero(r);
    p384f_mul(ws, S->Z, pz, h);             /* Z3 = Z1 * H */
    p384f_sqr(ws, hh, h);                   /* HH = H^2 */
    p384f_mul(ws, h, hh, h);                /* HHH = H^3 */
    p384f_mul(ws, v, P->X, hh);             /* V = X1 * H^2 */
    p384f_dbl2(hh, v);                      /* 2 V */
    p384f_sqr(ws, S->X, r);                 /* r^2 */
    p384f_sub(S->X, S->X, hh);              /* r^2 - 2 V */
    p384f_sub(S->X, S->X, h);               /* X3 = r^2 - H^3 - 2 V */
    p384f_sub(v, v, S->X);                  /* V - X3 */
    p384f_mul(ws, S->Y, r, v);              /* r * (V - X3) */
    p384f_mul(ws, h, P->Y, h);              /* Y1 * H^3 */
    p384f_sub(S->Y, S->Y, h);               /* Y3 = r * (V - X3) - Y1 * H^3 */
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
static NOXTLS_UNUSED_ATTR void p384f_jac_add_ct(p384f_ws_t *ws, p384f_jac_t *R, const p384f_jac_t *P, const p384f_jac_t *Q, uint32_t complete)
{
    const uint32_t p_inf = p384f_mask_is_zero(P->Z);
    const uint32_t q_inf = p384f_mask_is_zero(Q->Z);
    const uint32_t same = p384f_jac_add_raw(ws, P, Q) & ~p_inf & ~q_inf;

    if(complete != 0U) {
        p384f_jac_dbl(ws, &ws->dbl, P);
        p384f_cmov_words(ws->sum.X, ws->dbl.X, 3U * P384F_LIMBS, same);
    }
    /* sum <- Q when P is the identity; R (== P or a copy of it) stays when Q is. */
    p384f_cmov_words(ws->sum.X, Q->X, 3U * P384F_LIMBS, p_inf);
    if((const p384f_jac_t *)R != P) {
        p384f_cmov_words(R->X, P->X, 3U * P384F_LIMBS, 0xFFFFFFFFU);
    }
    p384f_cmov_words(R->X, ws->sum.X, 3U * P384F_LIMBS, ~q_inf | p_inf);
}

/**
 * @internal
 * @brief Constant-time R = P + Q for an affine Q; @p q_inf (all-ones or 0) marks Q as the identity.
 *
 * Same conventions as p384f_jac_add_ct(). R may alias P. With @p blind != 0 an identity P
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
static void p384f_jac_madd_ct(p384f_ws_t *ws, p384f_jac_t *R, const p384f_jac_t *P, const p384f_aff_t *Q,
                              uint32_t q_inf, uint32_t complete, uint32_t blind)
{
    const uint32_t p_inf = p384f_mask_is_zero(P->Z);
    const uint32_t *pz = P->Z;
    uint32_t same;

    if(blind != 0U) {
        p384f_copy(ws->t8, P->Z);
        p384f_cmov_words(ws->t8, ws->blind[0], P384F_LIMBS, p_inf);
        pz = ws->t8;
    }
    same = p384f_jac_madd_raw_z(ws, P, pz, Q) & ~p_inf & ~q_inf;
    if(blind != 0U) {
        /* ws->t1 holds l^2 * Q->x and ws->t2 holds l^3 * Q->y when p_inf is set. */
        p384f_cmov_words(ws->sum.X, ws->t1, P384F_LIMBS, p_inf);
        p384f_cmov_words(ws->sum.Y, ws->t2, P384F_LIMBS, p_inf);
        p384f_cmov_words(ws->sum.Z, ws->blind[0], P384F_LIMBS, p_inf);
    } else {
        /* sum <- (x, y, 1) when P is the identity. */
        p384f_cmov_words(ws->sum.X, Q->x, P384F_LIMBS, p_inf);
        p384f_cmov_words(ws->sum.Y, Q->y, P384F_LIMBS, p_inf);
        p384f_cmov_words(ws->sum.Z, s_p384f_one, P384F_LIMBS, p_inf);
    }
    if(complete != 0U) {
        p384f_jac_dbl(ws, &ws->dbl, P);
        p384f_cmov_words(ws->sum.X, ws->dbl.X, 3U * P384F_LIMBS, same);
    }
    if((const p384f_jac_t *)R != P) {
        p384f_cmov_words(R->X, P->X, 3U * P384F_LIMBS, 0xFFFFFFFFU);
    }
    p384f_cmov_words(R->X, ws->sum.X, 3U * P384F_LIMBS, ~q_inf);
}

/**
 * @internal
 * @brief Y = sign ? -Y : Y (constant time; -0 = 0). Uses ws->t0.
 * @param ws Scratch workspace buffer.
 * @param y Y parameter.
 * @param sign_mask Sign mask parameter.
 */
static void p384f_cond_neg(p384f_ws_t *ws, uint32_t y[P384F_LIMBS], uint32_t sign_mask)
{
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        ws->t0[i] = 0U;
    }
    p384f_sub(ws->t0, ws->t0, y);
    p384f_cmov_words(y, ws->t0, P384F_LIMBS, sign_mask);
}

/**
 * @internal
 * @brief Affine (x, y) of a Jacobian point; the identity gives (0, 0). Uses ws->t0..t6.
 * @param ws Scratch workspace buffer.
 * @param x X parameter.
 * @param y Y parameter.
 * @param P P input.
 */
static void p384f_jac_to_affine(p384f_ws_t *ws, uint32_t x[P384F_LIMBS], uint32_t y[P384F_LIMBS], const p384f_jac_t *P)
{
    uint32_t *zi = ws->t6;

    p384f_inv(ws, zi, P->Z);
    p384f_sqr(ws, ws->t0, zi);
    p384f_mul(ws, x, P->X, ws->t0);
    p384f_mul(ws, ws->t0, ws->t0, zi);
    p384f_mul(ws, y, P->Y, ws->t0);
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
static void p384f_jac_rescale(p384f_ws_t *ws, p384f_jac_t *P, const uint32_t lambda[P384F_LIMBS])
{
    p384f_mul(ws, P->Z, P->Z, lambda);
    p384f_sqr(ws, ws->t0, lambda);
    p384f_mul(ws, P->X, P->X, ws->t0);
    p384f_mul(ws, ws->t0, ws->t0, lambda);
    p384f_mul(ws, P->Y, P->Y, ws->t0);
}

/* ------------------------------------------------------------------------- */
/* Secret-scalar multiplication                                               */
/* ------------------------------------------------------------------------- */

/**
 * @internal
 * @brief Bits [pos, pos + 6) of the 384-bit scalar; bits at or above 384 read as 0. pos < 384 is public.
 * @param k K input.
 * @param pos Pos parameter.
 * @return Computed result or status value.
 */
static uint32_t p384f_scalar_bits6(const uint32_t k[P384F_LIMBS], uint32_t pos)
{
    const uint32_t word = pos >> 5U;
    const uint32_t shift = pos & 31U;
    const uint32_t hi = ((word + 1U) < P384F_LIMBS) ? k[word + 1U] : 0U;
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
static void p384f_booth5(uint32_t in, uint32_t *digit, uint32_t *sign_mask)
{
    const uint32_t s = (uint32_t)0U - (in >> 5U);          /* all-ones when b5 is set */
    uint32_t d = (63U - in) & s;

    d |= in & ~s;
    *digit = (d >> 1U) + (d & 1U);
    *sign_mask = s;
}

/**
 * @internal
 * @brief out[0..5] = limbs off..off+5 of table[digit - 1].(is_y ? Y : X) (0 for digit == 0), register-accumulated CT.
 * @param out Output buffer or value.
 * @param table Table input.
 * @param is_y Is y parameter.
 * @param off Off parameter.
 * @param digit Digit parameter.
 */
static void p384f_table_select_aff6(uint32_t out[6], const p384f_jac_t table[P384F_TABLE_LEN], uint32_t is_y, uint32_t off, uint32_t digit)
{
    uint32_t a0 = 0U;
    uint32_t a1 = 0U;
    uint32_t a2 = 0U;
    uint32_t a3 = 0U;
    uint32_t a4 = 0U;
    uint32_t a5 = 0U;
    uint32_t i;

    if(is_y != 0U) {
        for(i = 0U; i < P384F_TABLE_LEN; i += 1U) {
            const uint32_t mask = p384f_mask_is_zero_u32(digit ^ (i + 1U));
            const uint32_t *t = &table[i].Y[off];

            a0 |= t[0] & mask;
            a1 |= t[1] & mask;
            a2 |= t[2] & mask;
            a3 |= t[3] & mask;
            a4 |= t[4] & mask;
            a5 |= t[5] & mask;
        }
    } else {
        for(i = 0U; i < P384F_TABLE_LEN; i += 1U) {
            const uint32_t mask = p384f_mask_is_zero_u32(digit ^ (i + 1U));
            const uint32_t *t = &table[i].X[off];

            a0 |= t[0] & mask;
            a1 |= t[1] & mask;
            a2 |= t[2] & mask;
            a3 |= t[3] & mask;
            a4 |= t[4] & mask;
            a5 |= t[5] & mask;
        }
    }
    out[0] = a0;
    out[1] = a1;
    out[2] = a2;
    out[3] = a3;
    out[4] = a4;
    out[5] = a5;
}

/**
 * @internal
 * @brief sel = aff_table[digit - 1], or (0, 0) for digit == 0; every entry is read (constant time).
 * @param sel Sel parameter.
 * @param table Table input.
 * @param digit Digit parameter.
 */
static void p384f_table_select_aff(p384f_aff_t *sel, const p384f_jac_t table[P384F_TABLE_LEN], uint32_t digit)
{
    p384f_table_select_aff6(&sel->x[0], table, 0U, 0U, digit);
    p384f_table_select_aff6(&sel->x[6], table, 0U, 6U, digit);
    p384f_table_select_aff6(&sel->y[0], table, 1U, 0U, digit);
    p384f_table_select_aff6(&sel->y[6], table, 1U, 6U, digit);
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
static void p384f_normalize_table_ct(p384f_ws_t *ws, p384f_jac_t *table, uint32_t count)
{
    uint32_t prefix[P384F_TABLE_LEN][P384F_LIMBS];
    uint32_t *inv = ws->t6;
    uint32_t *zi = ws->t7;
    uint32_t i;

    p384f_copy(prefix[1U], table[1U].Z);
    for(i = 2U; i < count; i += 1U) {
        p384f_mul(ws, prefix[i], prefix[i - 1U], table[i].Z);
    }
    p384f_inv(ws, inv, prefix[count - 1U]);
    for(i = count - 1U; i > 1U; i -= 1U) {
        p384f_mul(ws, zi, inv, prefix[i - 1U]);
        p384f_mul(ws, inv, inv, table[i].Z);
        p384f_sqr(ws, ws->t0, zi);
        p384f_mul(ws, table[i].X, table[i].X, ws->t0);
        p384f_mul(ws, ws->t0, ws->t0, zi);
        p384f_mul(ws, table[i].Y, table[i].Y, ws->t0);
    }
    p384f_sqr(ws, ws->t0, inv);
    p384f_mul(ws, table[1U].X, table[1U].X, ws->t0);
    p384f_mul(ws, ws->t0, ws->t0, inv);
    p384f_mul(ws, table[1U].Y, table[1U].Y, ws->t0);
    noxtls_secure_zero(prefix, sizeof(prefix));
}

/**
 * @internal
 * @brief R = k * P for a secret 384-bit scalar k and a finite affine point P (constant time).
 *
 * Builds the 16-entry table using affine P (mixed additions for odd entries), normalizes
 * all entries to affine via Montgomery's trick, then runs 76 signed 5-bit Booth windows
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
static void p384f_mul_var(p384f_ws_t *ws, p384f_jac_t *R, const uint32_t k[P384F_LIMBS], const p384f_aff_t *P,
                          p384f_jac_t table[P384F_TABLE_LEN], const uint32_t *lambda)
{
    p384f_aff_t *sel = (p384f_aff_t *)(void *)&ws->sel;
    uint32_t i;
    uint32_t w;
    uint32_t digit = 0U;
    uint32_t sign = 0U;
    uint32_t inf;

    /* table[i] = (i + 1) P; table[0] is affine P (Z = 1) so odd builds use madd. */
    p384f_copy(table[0].X, P->x);
    p384f_copy(table[0].Y, P->y);
    p384f_copy(table[0].Z, s_p384f_one);
    p384f_jac_dbl(ws, &table[1], &table[0]);
    for(i = 2U; i < P384F_TABLE_LEN; i += 1U) {
        if((i & 1U) != 0U) {
            p384f_jac_dbl(ws, &table[i], &table[i >> 1U]);
        } else {
            /* (i + 1) P = i P + P with affine P: never a doubling for a prime-order point. */
            (void)p384f_jac_madd_raw_z(ws, &table[i - 1U], table[i - 1U].Z, P);
            table[i] = ws->sum;
        }
        noxtls_ecc_yield();
    }
    p384f_normalize_table_ct(ws, table, P384F_TABLE_LEN);

    p384f_booth5(p384f_scalar_bits6(k, (P384F_WINDOW * (P384F_WINDOWS - 1U)) - 1U), &digit, &sign);
    inf = p384f_mask_is_zero_u32(digit);
    p384f_table_select_aff(sel, table, digit);
    p384f_cond_neg(ws, sel->y, sign);
    p384f_copy(R->X, sel->x);
    p384f_copy(R->Y, sel->y);
    p384f_copy(R->Z, s_p384f_one);
    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        R->Z[i] &= ~inf;
    }
    if(lambda != NULL) {
        p384f_copy(ws->blind[0], lambda);
        p384f_jac_rescale(ws, R, lambda);
    }

    for(w = P384F_WINDOWS - 1U; w > 0U; w -= 1U) {
        const uint32_t idx = w - 1U;
        const uint32_t in = (idx == 0U) ? ((k[0] << 1U) & 0x3FU)
                                        : p384f_scalar_bits6(k, (P384F_WINDOW * idx) - 1U);

        for(i = 0U; i < P384F_WINDOW; i += 1U) {
            p384f_jac_dbl(ws, R, R);
        }
        p384f_booth5(in, &digit, &sign);
        inf = p384f_mask_is_zero_u32(digit);
        p384f_table_select_aff(sel, table, digit);
        p384f_cond_neg(ws, sel->y, sign);
        p384f_jac_madd_ct(ws, R, R, sel, inf, (idx == 0U) ? 1U : 0U, (lambda != NULL) ? 1U : 0U);
        noxtls_ecc_yield();
    }
}

#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE
/**
 * @internal
 * @brief Comb digit of column @p col: bits col + D * b of the scalar, b = 0 .. W - 1.
 * @param k K input.
 * @param col Col parameter.
 * @return Computed result or status value.
 */
static uint32_t p384f_comb_digit(const uint32_t k[P384F_LIMBS], uint32_t col)
{
    uint32_t digit = 0U;
    uint32_t b;

    for(b = 0U; b < P384F_COMB_W; b += 1U) {
        const uint32_t pos = col + (P384F_COMB_D * b);
        digit |= ((k[pos >> 5U] >> (pos & 31U)) & 1U) << b;
    }
    return digit;
}

/**
 * @internal
 * @brief out[0..5] = limbs col .. col + 5 of comb entry @p digit (0 for digit == 0).
 *
 * Every entry is read and masked (constant time). Six limbs per pass keep the running
 * selection in registers.
 * @param out Output buffer or value.
 * @param col Col parameter.
 * @param digit Digit parameter.
 */
static void p384f_comb_select6(uint32_t out[6], uint32_t col, uint32_t digit)
{
    uint32_t a0 = 0U;
    uint32_t a1 = 0U;
    uint32_t a2 = 0U;
    uint32_t a3 = 0U;
    uint32_t a4 = 0U;
    uint32_t a5 = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_COMB_ENTRIES; i += 1U) {
        const uint32_t mask = p384f_mask_is_zero_u32(digit ^ (i + 1U));
        const uint32_t *t = &s_p384_comb_g[i][col];

        a0 |= t[0] & mask;
        a1 |= t[1] & mask;
        a2 |= t[2] & mask;
        a3 |= t[3] & mask;
        a4 |= t[4] & mask;
        a5 |= t[5] & mask;
    }
    out[0] = a0;
    out[1] = a1;
    out[2] = a2;
    out[3] = a3;
    out[4] = a4;
    out[5] = a5;
}

/**
 * @internal
 * @brief sel = comb entry @p digit, (0, 0) for digit == 0; every entry is read (constant time).
 * @param sel Sel parameter.
 * @param digit Digit parameter.
 */
static void p384f_comb_select(p384f_aff_t *sel, uint32_t digit)
{
    p384f_comb_select6(&sel->x[0], 0U, digit);
    p384f_comb_select6(&sel->x[6], 6U, digit);
    p384f_comb_select6(&sel->y[0], 12U, digit);
    p384f_comb_select6(&sel->y[6], 18U, digit);
}

/**
 * @internal
 * @brief R = k * G for a secret 384-bit scalar k (constant time), fixed-base comb.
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
static void p384f_mul_base(p384f_ws_t *ws, p384f_jac_t *R, const uint32_t k[P384F_LIMBS], const uint32_t *lambda)
{
    p384f_aff_t *sel = (p384f_aff_t *)(void *)&ws->sel;
    uint32_t digit = p384f_comb_digit(k, P384F_COMB_D - 1U);
    uint32_t inf = p384f_mask_is_zero_u32(digit);
    uint32_t col;
    uint32_t i;

    p384f_comb_select(sel, digit);
#if P384F_USE_MONT
    p384f_to_mont(ws, sel->x, sel->x);
    p384f_to_mont(ws, sel->y, sel->y);
#endif
    p384f_copy(R->X, sel->x);
    p384f_copy(R->Y, sel->y);
    p384f_copy(R->Z, s_p384f_one);
    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        R->Z[i] &= ~inf;
    }
    if(lambda != NULL) {
        p384f_copy(ws->blind[0], lambda);
        p384f_jac_rescale(ws, R, lambda);
    }
    for(col = P384F_COMB_D - 1U; col > 0U; col -= 1U) {
        const uint32_t c = col - 1U;

        p384f_jac_dbl(ws, R, R);
        digit = p384f_comb_digit(k, c);
        inf = p384f_mask_is_zero_u32(digit);
        p384f_comb_select(sel, digit);
#if P384F_USE_MONT
        p384f_to_mont(ws, sel->x, sel->x);
        p384f_to_mont(ws, sel->y, sel->y);
#endif
        p384f_jac_madd_ct(ws, R, R, sel, inf, (c == 0U) ? 1U : 0U, (lambda != NULL) ? 1U : 0U);
        noxtls_ecc_yield();
    }
}
#endif /* NOXTLS_ECC_P384_FLASH_PRECOMPUTE */

/* ------------------------------------------------------------------------- */
/* Public-scalar double multiplication (VARIABLE TIME)                        */
/* ------------------------------------------------------------------------- */

#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE && P384F_USE_MONT
/* Width-6 odd multiples of G in Montgomery form (1G, 3G, ..., 31G; 1536 B).
 * Used only by variable-time public verification (p384f_muladd_vartime) to
 * avoid per-hit Montgomery conversions and reduce generator mixed additions. */
#define P384F_WNAF_G_WIDTH 6U
static const p384f_aff_t s_p384f_wnaf_g_mont[16U] = {
    { { 0x49C0B528U, 0x3DD07566U, 0xA0D6CE38U, 0x20E378E2U, 0x541B4D6EU, 0x879C3AFCU, 0x59A30EFFU, 0x64548684U, 0x614EDE2BU, 0x812FF723U, 0x299E1513U, 0x4D3AADC2U },
      { 0x4B03A4FEU, 0x23043DADU, 0x7BB4A9ACU, 0xA1BFA8BFU, 0x2E83B050U, 0x8BADE756U, 0x68F4FFD9U, 0xC6C35219U, 0x3969A840U, 0xDD800226U, 0x5A15C5E9U, 0x2B78ABC2U } },
    { { 0xC1DC4073U, 0x05E4DBE6U, 0xF04F779CU, 0xC54EA9FFU, 0xA170CCF0U, 0x6B2034E9U, 0xD51C6C3EU, 0x3A48D732U, 0x263AA470U, 0xE36F7E2DU, 0xE7C1C3ACU, 0xD283FE68U },
      { 0xC04EE157U, 0x7E284821U, 0x7AE0E36DU, 0x92D789A7U, 0x4EF67446U, 0x132663C0U, 0xD2E1D0B4U, 0x68012D5AU, 0x5102B339U, 0xF6DB68B1U, 0x983292AFU, 0x465465FCU } },
    { { 0x68F1F0DFU, 0xBB595EBAU, 0xCC873466U, 0xC185C0CBU, 0x293C703BU, 0x7F1EB1B5U, 0xAACC05E6U, 0x60DB2CF5U, 0xE2E8E4C6U, 0xC676B987U, 0x1D178FFBU, 0xE1BB26B1U },
      { 0x7073FA21U, 0x2B694BA0U, 0x72F34566U, 0x22C16E2EU, 0x01C35B99U, 0x80B61B31U, 0x982C0411U, 0x4B237FAFU, 0x24DE236DU, 0xE6C59440U, 0xE209E4A3U, 0x4DB1C9D6U } },
    { { 0x7D69222BU, 0xDF13B9D1U, 0x874774B1U, 0x4CE6415FU, 0x211FAA95U, 0x731EDCF8U, 0x659753EDU, 0x5F4215D1U, 0x9DB2DF55U, 0xF893DB58U, 0x1C89025BU, 0x932C9F81U },
      { 0x7706A61EU, 0x0996B220U, 0xA8641C79U, 0x135349D5U, 0x50130844U, 0x65AAD76FU, 0x01FFF780U, 0x0FF37C04U, 0x693B0706U, 0xF57F238EU, 0xAF6C9B3EU, 0xD90A16B6U } },
    { { 0x2353B92FU, 0x2F5D200EU, 0x3FD7E4F9U, 0xE35D8729U, 0xA96D745DU, 0x26094833U, 0x3CBFFF3FU, 0xDC351DC1U, 0xDAD54D6AU, 0x26D464C6U, 0x53636C6AU, 0x5CAB1D1DU },
      { 0xB18EC0B0U, 0xF2813072U, 0xD742AA2FU, 0x3777E270U, 0x033CA7C2U, 0x27F061C7U, 0x68EAD0D8U, 0xA6ECACCCU, 0xEE69A754U, 0x7D9429F4U, 0x31E8F5C6U, 0xE7706334U } },
    { { 0xB68B8C7DU, 0xC7708B19U, 0x44377ABAU, 0x4532077CU, 0x6CDAD64FU, 0x0DCC6770U, 0x147B6602U, 0x01B8BF56U, 0xF0561D79U, 0xF8D89885U, 0x7BA9C437U, 0x9C19E9FCU },
      { 0xBDC4BA25U, 0x764EB146U, 0xAC144B83U, 0x604FE46BU, 0x8A77E780U, 0x3CE81329U, 0xFE9E682EU, 0x2E070F36U, 0x3A53287AU, 0x41821D0CU, 0x3533F918U, 0x9AA62F9FU } },
    { { 0x75CCBDFBU, 0x9B7AEB7EU, 0xF6749A95U, 0xB25E28C5U, 0x33B7D4AEU, 0x8A7A8E46U, 0xD9C1BD56U, 0xDB5203A8U, 0xED22DF97U, 0xD2657265U, 0x8CF23C94U, 0xB51C56E1U },
      { 0x6C3D812DU, 0xF4D39459U, 0x87CAE0C2U, 0xD8E88F1AU, 0xCF4D0FE3U, 0x789A2A48U, 0xFEC38D60U, 0xB7FEAC2DU, 0x3B490EC3U, 0x81FDBD1CU, 0xCC6979E1U, 0x4617ADB7U } },
    { { 0x4709F4A9U, 0x446AD888U, 0xEC3DABD8U, 0x2B7210E2U, 0x50E07B34U, 0x83CCF195U, 0x789B3075U, 0x59500917U, 0xEB085993U, 0x0FC01FD4U, 0x4903026BU, 0xFB62D26FU },
      { 0x6FE989BBU, 0x2309CC9DU, 0x144BD586U, 0x61609CBDU, 0xDE06610CU, 0x4B23D3A0U, 0xD898F470U, 0xDDDC2866U, 0x400C5797U, 0x8733FC41U, 0xD0BC2716U, 0x5A68C6FEU } },
    { { 0x4B4A3CD0U, 0x8903E130U, 0x8FF1F43EU, 0x3EA4EA4CU, 0xF655A10DU, 0xE6FC3F2AU, 0x524FFEFCU, 0x7BE3737DU, 0x5330455EU, 0x9F692855U, 0xE475CE70U, 0x524F166EU },
      { 0x6C12F055U, 0x3FCC69CDU, 0xD5B9C0DAU, 0x4E23B6FFU, 0x336BF183U, 0x49CE6993U, 0x4A54504AU, 0xF87D6D85U, 0xB3C2677AU, 0x25EB5DF1U, 0x55B164C9U, 0xAC37986FU } },
    { { 0xBAA84C08U, 0x82A2ED4AU, 0x41A8C912U, 0x22C4CC5FU, 0x154AAD5EU, 0xCA109C3BU, 0xFC38538EU, 0x23891298U, 0x539802AEU, 0xB3B6639CU, 0x0390D706U, 0xFA0F1F45U },
      { 0xB0DC21D0U, 0x46B78E5DU, 0xC3DA2EACU, 0xA8C72D3CU, 0x6FF2F643U, 0x9170B378U, 0xB67F30C3U, 0x3F5A799BU, 0x8264B672U, 0x15D1DC77U, 0xE9577764U, 0xA1D47B23U } },
    { { 0x0422CE2FU, 0x08265E51U, 0xDD2F9E21U, 0x88E0D496U, 0x6177F75DU, 0x30128AA0U, 0xBD9EBE69U, 0x2E59AB62U, 0x5DF0E537U, 0x1B1A0F6CU, 0xDAC012B5U, 0xAB16C626U },
      { 0x008C5DE7U, 0x8014214BU, 0x38F17BEAU, 0xAA740A9EU, 0x8A149098U, 0x262EBB49U, 0x8527CD59U, 0xB454111EU, 0xACEA5817U, 0x266AD15AU, 0x1353CCBAU, 0x21824F41U } },
    { { 0x12E3683BU, 0xD1B4E74DU, 0x569B8EF6U, 0x990ED20BU, 0x429C0A18U, 0xB9D3DD25U, 0x2A351783U, 0x1C75B8ABU, 0x905432F0U, 0x61E4CA2BU, 0xEEA8F224U, 0x80826A69U },
      { 0xEC52ABADU, 0x7FC33A6BU, 0xA65E4813U, 0x0BCCA3F0U, 0xA527CEBEU, 0x7AD8A132U, 0xEAF22C7EU, 0xF0138950U, 0x566718C1U, 0x282D2437U, 0xE2212559U, 0x9DFCCB0DU } },
    { { 0x58CE3B83U, 0x1E937227U, 0x3CB3FB36U, 0xBB280DFAU, 0xE2BE174AU, 0x57D0F3D2U, 0x208ABE1EU, 0x9BD51B99U, 0xDE248024U, 0x3809AB50U, 0xA5BB7331U, 0xC29C6E2CU },
      { 0x61124F05U, 0x9944FD2EU, 0x9009E391U, 0x83CCBC4EU, 0x9424A3CCU, 0x01628F05U, 0xEA8E4344U, 0xD6A2F51DU, 0x4CEBC96EU, 0xDA3E1A3DU, 0xE97809DCU, 0x1FE6FB42U } },
    { { 0x467D66E4U, 0xA04482D2U, 0x4D78291DU, 0xCF191293U, 0x482396F9U, 0x8E0D4168U, 0xD18F14D0U, 0x7228E2D5U, 0x9C6A58FEU, 0x2F7E8D50U, 0x373E5AECU, 0xE8CA780EU },
      { 0x1B68E9F8U, 0x42AAD1D6U, 0x69E2F8F4U, 0x58A6D7F5U, 0x31DA1BEAU, 0xD779ADFEU, 0x38C85A85U, 0x7D265406U, 0xD44D3CDFU, 0x67E67195U, 0xC5134ED7U, 0x17820A0BU } },
    { { 0xD3021470U, 0x019D6AC5U, 0x780443D6U, 0x25846B66U, 0x55C97647U, 0xCE3C15EDU, 0x0E3FEB0FU, 0x3DC22D49U, 0xA7DF26E4U, 0x2065B7CBU, 0x187CEA1FU, 0xC8B00AE8U },
      { 0x865DDED3U, 0x1A5284A0U, 0x20C83DE2U, 0x293C1649U, 0xCCE851B3U, 0xAB178D26U, 0x404505FBU, 0x8E6DB10BU, 0x90C82033U, 0xF6F57E71U, 0x5977F16CU, 0x1D2A1C01U } },
    { { 0x7C8906A4U, 0xA39C8931U, 0x9E821EE6U, 0xB6E7ECDDU, 0xF0DF4FE6U, 0x2ECF8340U, 0x53C14965U, 0xD42F7DC9U, 0xE3BA8285U, 0x1AFB51A3U, 0x0A3305D1U, 0x6C07C404U },
      { 0x127FC1DAU, 0xDAB83288U, 0x374C4B08U, 0xBC0A699BU, 0x42EB20DDU, 0x402A9BABU, 0x045A7A1CU, 0xD7DD464FU, 0x36BEECC4U, 0x5B3D0D6DU, 0x6398A19DU, 0x475A3E75U } }
};
#endif

/**
 * @internal
 * @brief VARIABLE TIME: out = (u * x + v * y) / 2^29 for signed 384+1-limb integers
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
static int32_t p384f_div29_lincomb_fg(uint32_t out[P384F_LIMBS],
                                      int32_t u, int32_t v,
                                      const uint32_t x[P384F_LIMBS], int32_t x_hi,
                                      const uint32_t y[P384F_LIMBS], int32_t y_hi)
{
    const int64_t bias = INT64_C(0x4000000000000000);
    const int64_t bias_hi = INT64_C(0x40000000);
    const uint32_t au = (u < 0) ? (uint32_t)(-u) : (uint32_t)u;
    const uint32_t av = (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
    int64_t carry = 0;
    uint32_t prev = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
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

        out[P384F_LIMBS - 1U] = (prev >> 29U) | (w << 3U);
        return (int32_t)qtop;
    }
}

/**
 * @internal
 * @brief VARIABLE TIME: out = (u * x + v * y) * 2^-29 mod p, canonical in [0, p),
 *        for x, y in [0, p) and |u| + |v| <= 2^29. Exploits telescoping
 *        m * p384 = m * (2^384 - 2^128 - 2^96 + 2^32 - 1) with zero extra multiplies.
 * @param out Output buffer or value.
 * @param u U parameter.
 * @param v V parameter.
 * @param x X input.
 * @param y Y input.
 */
static void p384f_div29_lincomb_de(uint32_t out[P384F_LIMBS],
                                   int32_t u, int32_t v,
                                   const uint32_t x[P384F_LIMBS],
                                   const uint32_t y[P384F_LIMBS])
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

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        const uint64_t pu = (uint64_t)au * (uint64_t)x[i];
        const uint64_t pv = (uint64_t)av * (uint64_t)y[i];
        int64_t acc = carry;

        acc = (u < 0) ? (acc - (int64_t)pu) : (acc + (int64_t)pu);
        acc = (v < 0) ? (acc - (int64_t)pv) : (acc + (int64_t)pv);
        if((i == 0U) || (i == 3U) || (i == 4U)) {
            acc -= m64;
        } else if(i == 1U) {
            acc += m64;
        } else {
            /* m * p384 telescoping term is 0 at limbs 2 and 5..11 */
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

        out[P384F_LIMBS - 1U] = (prev >> 29U) | (w << 3U);
        hi = (int32_t)qtop;
    }
    if(hi < 0) {
        uint64_t c = 0U;
        for(i = 0U; i < P384F_LIMBS; i += 1U) {
            c += (uint64_t)out[i] + (uint64_t)s_p384f_p[i];
            out[i] = (uint32_t)c;
            c >>= 32U;
        }
    } else if((hi > 0) || (p384f_lt_p(out) == 0U)) {
        p384f_sub_p_masked(out, 0xFFFFFFFFU);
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
static void p384f_inv_vartime(p384f_ws_t *ws, uint32_t r[P384F_LIMBS], const uint32_t a[P384F_LIMBS])
{
    uint32_t f[P384F_LIMBS];
    uint32_t g[P384F_LIMBS];
    uint32_t d[P384F_LIMBS];
    uint32_t e[P384F_LIMBS];
    uint32_t nf[P384F_LIMBS];
    uint32_t ng[P384F_LIMBS];
    uint32_t nd[P384F_LIMBS];
    uint32_t ne[P384F_LIMBS];
    int32_t f_hi = 0;
    int32_t g_hi = 0;
    int32_t delta = 1;

#if !P384F_USE_MONT
    (void)ws;
#endif
    if(p384f_mask_is_zero(a) != 0U) {
        p384f_set_small(r, 0U);
        return;
    }
    p384f_copy(f, s_p384f_p);
    p384f_copy(g, a);
    p384f_set_small(d, 0U);
    p384f_set_small(e, 1U);

    while((g_hi != 0) || (p384f_mask_is_zero(g) == 0U)) {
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
            const int32_t nf_hi = p384f_div29_lincomb_fg(nf, u, v, f, f_hi, g, g_hi);
            const int32_t ng_hi = p384f_div29_lincomb_fg(ng, q, rr, f, f_hi, g, g_hi);

            f_hi = nf_hi;
            g_hi = ng_hi;
        }
        p384f_div29_lincomb_de(nd, u, v, d, e);
        p384f_copy(f, nf);
        p384f_copy(g, ng);
        if((g_hi != 0) || (p384f_mask_is_zero(g) == 0U)) {
            p384f_div29_lincomb_de(ne, q, rr, d, e);
            p384f_copy(d, nd);
            p384f_copy(e, ne);
        } else {
            p384f_copy(d, nd);
        }
    }
    if(f_hi < 0) {
        if(p384f_mask_is_zero(d) != 0U) {
            p384f_set_small(r, 0U);
        } else {
            (void)p384f_sub_n(r, s_p384f_p, d);
        }
    } else {
        p384f_copy(r, d);
    }
#if P384F_USE_MONT
    /* a was a_std * R, so divsteps produced a_std^-1 * R^-1; multiply by R^3 to get a_std^-1 * R. */
    p384f_mul(ws, r, r, s_p384f_r3);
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
static void p384f_jac_to_affine_vartime(p384f_ws_t *ws, uint32_t x[P384F_LIMBS], uint32_t y[P384F_LIMBS], const p384f_jac_t *P)
{
    uint32_t *zi = ws->t6;

    p384f_inv_vartime(ws, zi, P->Z);
    p384f_sqr(ws, ws->t0, zi);
    p384f_mul(ws, x, P->X, ws->t0);
    p384f_mul(ws, ws->t0, ws->t0, zi);
    p384f_mul(ws, y, P->Y, ws->t0);
}

/**
 * @internal
 * @brief VARIABLE TIME: R = P + Q for a finite affine Q. R may alias P.
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param P P input.
 * @param q Q input.
 */
static void p384f_jac_madd_aff_vartime(p384f_ws_t *ws, p384f_jac_t *R, const p384f_jac_t *P, const p384f_aff_t *q)
{
    if(p384f_mask_is_zero(P->Z) != 0U) {
        p384f_copy(R->X, q->x);
        p384f_copy(R->Y, q->y);
        p384f_copy(R->Z, s_p384f_one);
    } else if(p384f_jac_madd_raw_z(ws, P, P->Z, q) != 0U) {
        p384f_jac_dbl(ws, R, P);
    } else {
        *R = ws->sum;
    }
}

#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE && !P384F_USE_MONT
/**
 * @internal
 * @brief VARIABLE TIME: R = P + Q for a finite affine Q stored as 24 contiguous limbs. R may alias P.
 * @param ws Scratch workspace buffer.
 * @param R R parameter.
 * @param P P input.
 * @param q_xy Q xy input.
 */
static void p384f_jac_madd_vartime(p384f_ws_t *ws, p384f_jac_t *R, const p384f_jac_t *P, const uint32_t *q_xy)
{
    p384f_aff_t *q = (p384f_aff_t *)(void *)&ws->sel;

    p384f_copy(q->x, q_xy);
    p384f_copy(q->y, &q_xy[P384F_LIMBS]);
    p384f_jac_madd_aff_vartime(ws, R, P, q);
}
#endif

/**
 * @internal
 * @brief VARIABLE TIME: width-@p width non-adjacent form of a 384-bit scalar
 *        (digits odd with |d| < 2^(width-1), or 0). No multi-limb shifts.
 * @param naf Naf parameter.
 * @param k K input.
 * @param width Width parameter.
 */
static void p384f_wnaf_vartime(int8_t naf[P384F_WNAF_LEN], const uint32_t k[P384F_LIMBS], uint32_t width)
{
    const uint32_t half = (uint32_t)1U << (width - 1U);
    const uint32_t mod = (uint32_t)1U << width;
    const uint32_t mask = mod - 1U;
    uint32_t carry = 0U;
    uint32_t i = 0U;

    while(i < P384F_WNAF_LEN) {
        const uint32_t bit = (i < P384F_BITS) ? ((k[i >> 5U] >> (i & 31U)) & 1U) : 0U;

        if((bit ^ carry) == 0U) {
            naf[i] = 0;
            i += 1U;
        } else {
            uint32_t w = carry;
            uint32_t zend;
            uint32_t j;

            if(i < P384F_BITS) {
                const uint32_t word = i >> 5U;
                const uint32_t shift = i & 31U;
                uint32_t raw = k[word] >> shift;

                if(((shift + width) > 32U) && ((word + 1U) < P384F_LIMBS)) {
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
            if(zend > P384F_WNAF_LEN) {
                zend = P384F_WNAF_LEN;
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
static void p384f_odd_table_vartime(p384f_ws_t *ws, p384f_aff_t table[P384F_WNAF_TABLE], const p384f_aff_t *P)
{
    uint32_t hs[P384F_WNAF_TABLE][P384F_LIMBS];
    uint32_t dx[P384F_LIMBS];
    uint32_t dy[P384F_LIMBS];
    uint32_t qx[P384F_LIMBS];
    uint32_t qy[P384F_LIMBS];
    uint32_t *inv = ws->t6;
    uint32_t *zprod = ws->t7;
    uint32_t i;

    p384f_copy(table[0].x, P->x);
    p384f_copy(table[0].y, P->y);

    /* 2P = (dx, dy, z2) from affine P (Z = 1): 2M + 4S; S = x*z2^2 and 8*y^4 = y*z2^3. */
    p384f_sqr(ws, ws->t0, P->x);
    p384f_sub(ws->t0, ws->t0, s_p384f_one);
    p384f_dbl2(ws->t1, ws->t0);
    p384f_add(ws->t2, ws->t0, ws->t1);         /* M = 3*(x^2 - 1) */
    p384f_dbl2(hs[0], P->y);                   /* z2 = 2*y */
    p384f_sqr(ws, ws->t0, hs[0]);              /* 4*y^2 */
    p384f_mul(ws, qx, P->x, ws->t0);           /* S = 4*x*y^2 = x * z2^2 */
    p384f_sqr(ws, ws->t0, ws->t0);             /* 16*y^4 */
    p384f_halve(qy, ws->t0);                   /* 8*y^4 = y * z2^3 */
    p384f_sqr(ws, dx, ws->t2);                 /* M^2 */
    p384f_dbl2(ws->t1, qx);                    /* 2*S */
    p384f_sub(dx, dx, ws->t1);                 /* X2 = M^2 - 2*S */
    p384f_sub(ws->t1, qx, dx);                 /* S - X2 */
    p384f_mul(ws, ws->t1, ws->t2, ws->t1);     /* M*(S - X2) */
    p384f_sub(dy, ws->t1, qy);                 /* Y2 = M*(S - X2) - 8*y^4 */

    p384f_copy(zprod, hs[0]);
    for(i = 1U; i < P384F_WNAF_TABLE; i += 1U) {
        uint32_t *c = ws->t0;
        uint32_t *wa = ws->t1;
        uint32_t *wb = ws->t2;
        uint32_t *h3 = ws->t3;
        uint32_t *r = ws->t4;
        uint32_t *t = ws->t5;

        p384f_sub(hs[i], qx, dx);              /* H_i = Qx - Dx */
        p384f_mul(ws, zprod, zprod, hs[i]);    /* Z_i = z2 * H_1 * ... * H_i */
        p384f_sqr(ws, c, hs[i]);               /* C = H_i^2 */
        p384f_mul(ws, wa, dx, c);              /* Wa = Dx * C */
        p384f_mul(ws, wb, qx, c);              /* Wb = Qx * C */
        p384f_sub(h3, wb, wa);                 /* H_i^3 = Wb - Wa */
        p384f_sub(r, qy, dy);                  /* r = Qy - Dy */
        p384f_mul(ws, dy, dy, h3);             /* A = Dy * H_i^3 */
        p384f_sqr(ws, qx, r);                  /* r^2 */
        p384f_sub(qx, qx, wa);
        p384f_sub(qx, qx, wb);                 /* X_{2i+1} = r^2 - Wa - Wb */
        p384f_sub(t, wa, qx);                  /* Wa - X_{2i+1} */
        p384f_mul(ws, qy, r, t);               /* r * (Wa - X_{2i+1}) */
        p384f_sub(qy, qy, dy);                 /* Y_{2i+1} = r * (Wa - X_{2i+1}) - A */
        p384f_copy(dx, wa);
        p384f_copy(table[i].x, qx);
        p384f_copy(table[i].y, qy);
    }
    p384f_inv_vartime(ws, inv, zprod);
    for(i = P384F_WNAF_TABLE - 1U; i > 0U; i -= 1U) {
        p384f_sqr(ws, ws->t0, inv);
        p384f_mul(ws, table[i].x, table[i].x, ws->t0);
        p384f_mul(ws, ws->t0, ws->t0, inv);
        p384f_mul(ws, table[i].y, table[i].y, ws->t0);
        if(i > 1U) {
            p384f_mul(ws, inv, inv, hs[i]);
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
static void p384f_add_wnaf_digit_vartime(p384f_ws_t *ws, p384f_jac_t *R, const p384f_aff_t *table, int8_t digit)
{
    if(digit > 0) {
        p384f_jac_madd_aff_vartime(ws, R, R, &table[(uint32_t)digit >> 1U]);
    } else {
        const uint32_t mag = (uint32_t)(-(int32_t)digit);
        const p384f_aff_t *src = &table[mag >> 1U];
        p384f_aff_t *q = (p384f_aff_t *)(void *)&ws->sel;

        p384f_copy(q->x, src->x);
        if(p384f_mask_is_zero(src->y) != 0U) {
            p384f_set_small(q->y, 0U);
        } else {
            (void)p384f_sub_n(q->y, s_p384f_p, src->y);
        }
        p384f_jac_madd_aff_vartime(ws, R, R, q);
    }
}

/**
 * @internal
 * @brief VARIABLE TIME: R = k1 * P1 + k2 * P2 for PUBLIC scalars and finite affine points.
 *
 * Interleaved wNAF over one doubling chain. With @p p1_is_g and the generator table,
 * k1 * G uses either the Montgomery width-6 odd-multiple table (zero per-hit conversions)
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
static void p384f_muladd_vartime(p384f_ws_t *ws, p384f_jac_t *R,
                                 const uint32_t k1[P384F_LIMBS], const p384f_aff_t *P1, uint32_t p1_is_g,
                                 const uint32_t k2[P384F_LIMBS], const p384f_aff_t *P2,
                                 p384f_aff_t table1[P384F_WNAF_TABLE], p384f_aff_t table2[P384F_WNAF_TABLE],
                                 int8_t naf1[P384F_WNAF_LEN], int8_t naf2[P384F_WNAF_LEN])
{
    uint32_t use_precomp_g = 0U;
    uint32_t i;

#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE
    use_precomp_g = p1_is_g;
#else
    (void)p1_is_g;
#endif
    if(use_precomp_g == 0U) {
        p384f_wnaf_vartime(naf1, k1, P384F_WNAF_WIDTH);
        p384f_odd_table_vartime(ws, table1, P1);
    }
#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE && P384F_USE_MONT
    else {
        p384f_wnaf_vartime(naf1, k1, P384F_WNAF_G_WIDTH);
    }
#endif
    p384f_wnaf_vartime(naf2, k2, P384F_WNAF_WIDTH);
    p384f_odd_table_vartime(ws, table2, P2);

    p384f_set_small(R->X, 0U);
    p384f_set_small(R->Y, 0U);
    p384f_set_small(R->Z, 0U);
    for(i = P384F_WNAF_LEN; i > 0U; i -= 1U) {
        const uint32_t bit = i - 1U;

        if(p384f_mask_is_zero(R->Z) == 0U) {
            p384f_jac_dbl(ws, R, R);
        }
        if(naf2[bit] != 0) {
            p384f_add_wnaf_digit_vartime(ws, R, table2, naf2[bit]);
        }
        if(use_precomp_g == 0U) {
            if(naf1[bit] != 0) {
                p384f_add_wnaf_digit_vartime(ws, R, table1, naf1[bit]);
            }
        }
#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE && P384F_USE_MONT
        else {
            if(naf1[bit] != 0) {
                p384f_add_wnaf_digit_vartime(ws, R, s_p384f_wnaf_g_mont, naf1[bit]);
            }
        }
#elif NOXTLS_ECC_P384_FLASH_PRECOMPUTE
        else if(bit < P384F_COMB_D) {
            const uint32_t digit = p384f_comb_digit(k1, bit);

            if(digit != 0U) {
                p384f_jac_madd_vartime(ws, R, R, s_p384_comb_g[digit - 1U]);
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
 * @brief Limbs of a 48-octet big-endian coordinate, reduced mod p (inputs below 2^384 < 2p).
 * @param r R parameter.
 * @param in Input buffer or value.
 */
static void p384f_fe_from_be(uint32_t r[P384F_LIMBS], const uint8_t *in)
{
    p384f_from_be(r, in);
    p384f_cond_sub_p(r, 0U);
}

/**
 * @internal
 * @brief 1 when (x, y) is the generator. Public data.
 * @param P P input.
 * @return Computed result or status value.
 */
static uint32_t p384f_is_generator(const p384f_aff_t *P)
{
    uint32_t diff = 0U;
    uint32_t i;

    for(i = 0U; i < P384F_LIMBS; i += 1U) {
        diff |= (P->x[i] ^ s_p384f_g.x[i]) | (P->y[i] ^ s_p384f_g.y[i]);
    }
    return (diff == 0U) ? 1U : 0U;
}

/** Everything one secret scalar multiplication keeps on the stack (wiped as one block). */
typedef struct {
    p384f_ws_t ws;
    p384f_jac_t table[P384F_TABLE_LEN];
    p384f_jac_t acc;
    p384f_aff_t pt;
    uint32_t k[P384F_LIMBS];
    uint32_t lambda[P384F_LIMBS];
} p384f_mul_ctx_t;

/**
 * @internal
 * @brief result = scalar * point on secp384r1, constant time in the scalar.
 *
 * @param result Affine result; (0, 0) for the identity
 * @param scalar 48 octets big-endian, any value below 2^384
 * @param point Finite affine point (coordinates below 2^384; the caller validates the curve equation)
 * @param lambda Optional 48 octets big-endian, non-zero mod p: projective coordinate
 *               randomization (NULL: none)
 */
static ECC_NOINLINE void p384f_point_multiply(ecc_point_t *result, const uint8_t *scalar, const ecc_point_t *point,
                                              const uint8_t *lambda)
{
    p384f_mul_ctx_t ctx;
    const uint32_t *lam = NULL;
    uint32_t is_g = 0U;

    p384f_from_be(ctx.k, scalar);
    p384f_fe_from_be(ctx.pt.x, point->x);
    p384f_fe_from_be(ctx.pt.y, point->y);
#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE
    is_g = p384f_is_generator(&ctx.pt);
#endif
    if(lambda != NULL) {
        p384f_fe_from_be(ctx.lambda, lambda);
#if P384F_USE_MONT
        p384f_to_mont(&ctx.ws, ctx.lambda, ctx.lambda);
#endif
        lam = ctx.lambda;
    }
#if NOXTLS_ECC_P384_FLASH_PRECOMPUTE
    if(is_g != 0U) {
        p384f_mul_base(&ctx.ws, &ctx.acc, ctx.k, lam);
    } else
#else
    (void)is_g;
#endif
    {
#if P384F_USE_MONT
        p384f_to_mont(&ctx.ws, ctx.pt.x, ctx.pt.x);
        p384f_to_mont(&ctx.ws, ctx.pt.y, ctx.pt.y);
#endif
        p384f_mul_var(&ctx.ws, &ctx.acc, ctx.k, &ctx.pt, ctx.table, lam);
    }
    p384f_jac_to_affine(&ctx.ws, ctx.pt.x, ctx.pt.y, &ctx.acc);
#if P384F_USE_MONT
    p384f_from_mont(&ctx.ws, ctx.pt.x, ctx.pt.x);
    p384f_from_mont(&ctx.ws, ctx.pt.y, ctx.pt.y);
#endif
    p384f_to_be(result->x, ctx.pt.x);
    p384f_to_be(result->y, ctx.pt.y);
    result->size = 48U;
    noxtls_secure_zero(&ctx, sizeof(ctx));
}

/** Everything one public double multiplication keeps on the stack. */
typedef struct {
    p384f_ws_t ws;
    p384f_aff_t table1[P384F_WNAF_TABLE];
    p384f_aff_t table2[P384F_WNAF_TABLE];
    p384f_jac_t acc;
    p384f_aff_t p1;
    p384f_aff_t p2;
    uint32_t k1[P384F_LIMBS];
    uint32_t k2[P384F_LIMBS];
    int8_t naf1[P384F_WNAF_LEN];
    int8_t naf2[P384F_WNAF_LEN];
} p384f_muladd_ctx_t;

/**
 * @internal
 * @brief VARIABLE TIME: result = scalar1 * point1 + scalar2 * point2 on secp384r1, public inputs only.
 *
 * Both points are finite affine points and both scalars are 48 octets big-endian
 * (the caller strips identity points and zero scalars). (0, 0) for the identity.
 * @param result Output result.
 * @param scalar1 First scalar value buffer.
 * @param point1 First elliptic curve point.
 * @param scalar2 Second scalar value buffer.
 * @param point2 Second elliptic curve point.
 */
static ECC_NOINLINE void p384f_point_muladd_vartime(ecc_point_t *result,
                                                    const uint8_t *scalar1, const ecc_point_t *point1,
                                                    const uint8_t *scalar2, const ecc_point_t *point2)
{
    p384f_muladd_ctx_t ctx;
    uint32_t p1_is_g;

    (void)memset(&ctx.ws, 0, sizeof(ctx.ws));
    p384f_from_be(ctx.k1, scalar1);
    p384f_from_be(ctx.k2, scalar2);
    p384f_fe_from_be(ctx.p1.x, point1->x);
    p384f_fe_from_be(ctx.p1.y, point1->y);
    p384f_fe_from_be(ctx.p2.x, point2->x);
    p384f_fe_from_be(ctx.p2.y, point2->y);
    p1_is_g = p384f_is_generator(&ctx.p1);
#if P384F_USE_MONT
    p384f_to_mont(&ctx.ws, ctx.p1.x, ctx.p1.x);
    p384f_to_mont(&ctx.ws, ctx.p1.y, ctx.p1.y);
    p384f_to_mont(&ctx.ws, ctx.p2.x, ctx.p2.x);
    p384f_to_mont(&ctx.ws, ctx.p2.y, ctx.p2.y);
#endif
    p384f_muladd_vartime(&ctx.ws, &ctx.acc, ctx.k1, &ctx.p1, p1_is_g, ctx.k2, &ctx.p2,
                         ctx.table1, ctx.table2, ctx.naf1, ctx.naf2);
    p384f_jac_to_affine_vartime(&ctx.ws, ctx.p1.x, ctx.p1.y, &ctx.acc);
#if P384F_USE_MONT
    p384f_from_mont(&ctx.ws, ctx.p1.x, ctx.p1.x);
    p384f_from_mont(&ctx.ws, ctx.p1.y, ctx.p1.y);
#endif
    p384f_to_be(result->x, ctx.p1.x);
    p384f_to_be(result->y, ctx.p1.y);
    result->size = 48U;
    noxtls_secure_zero(&ctx, sizeof(ctx));
}

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECC_P384_FAST_H_ */

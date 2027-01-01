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
* File:    noxtls_ed25519_ge.c
* Summary: Ed25519 group arithmetic with native field limbs (RFC 8032)
*
*
*****************************************************************************/

/**
 * @file noxtls_ed25519_ge.c
 * @brief Extended Edwards group ops, ref10 fixed-base, sliding double-scalar (RFC 8032).
 * @ingroup noxtls_ed25519
 */

#include "common/noxtls_ct.h"
#include <string.h>

#include "common/noxtls_memory.h"
#include "common/noxtls_threading.h"
#include "noxtls_ed25519_ge.h"
#include "noxtls_common.h"

/* Field / group / scalar code is used only by Ed25519 (X25519 has its own field
 * arithmetic), so the whole unit compiles to nothing when Ed25519 is disabled. */
#if NOXTLS_FEATURE_ED25519

/* p = 2^255 - 19, big-endian (RFC 8032). */
/**
 * @internal
 * @brief Ed25519 group element shift right.
 * @param value Value parameter.
 * @param count Count parameter.
 * @return Computed result or status value.
 */
static uint32_t ge25519_shift_right(uint32_t value, uint32_t count)
{
    uint32_t result = 0U;
    switch(count) {
    case 0U: result = value >> 0U; break;
    case 1U: result = value >> 1U; break;
    case 2U: result = value >> 2U; break;
    case 3U: result = value >> 3U; break;
    case 4U: result = value >> 4U; break;
    case 5U: result = value >> 5U; break;
    case 6U: result = value >> 6U; break;
    case 7U: result = value >> 7U; break;
    case 8U: result = value >> 8U; break;
    case 9U: result = value >> 9U; break;
    case 10U: result = value >> 10U; break;
    case 11U: result = value >> 11U; break;
    case 12U: result = value >> 12U; break;
    case 13U: result = value >> 13U; break;
    case 14U: result = value >> 14U; break;
    case 15U: result = value >> 15U; break;
    case 16U: result = value >> 16U; break;
    case 17U: result = value >> 17U; break;
    case 18U: result = value >> 18U; break;
    case 19U: result = value >> 19U; break;
    case 20U: result = value >> 20U; break;
    case 21U: result = value >> 21U; break;
    case 22U: result = value >> 22U; break;
    case 23U: result = value >> 23U; break;
    case 24U: result = value >> 24U; break;
    case 25U: result = value >> 25U; break;
    case 26U: result = value >> 26U; break;
    case 27U: result = value >> 27U; break;
    case 28U: result = value >> 28U; break;
    case 29U: result = value >> 29U; break;
    case 30U: result = value >> 30U; break;
    case 31U: result = value >> 31U; break;
    default: result = 0U; break;
    }
    return result;
}

static const uint8_t ed25519_p[NOXTLS_ED25519_FE25519_BYTES] = {
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xED
};

/*
 * Curve constants in native limbs, exactly as fe25519_native_from_be() produces
 * them from the RFC 8032 big-endian values (d2 = d + d without carry):
 *   d      = -121665/121666 mod p
 *            = 0x52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3
 *   sqrtm1 = sqrt(-1) mod p (RFC 8032 5.1.3 twist case)
 *            = 0x2B8324804FC1DF0B2B4D00993DFBD7A72F431806AD2FE478C4EE1B274A0EA0B0
 * Const data: no .bss and no lazy first-use initialization (re-entrant).
 * ut/ed25519_readonly checks them against fe25519_native_from_be().
 */
#if NOXTLS_ED25519_FE_USE_PACKED_ASM
static const fe25519_native_t g_ed25519_d = {{
    0x135978A3U, 0x75EB4DCAU, 0x4141D8ABU, 0x00700A4DU,
    0x7779E898U, 0x8CC74079U, 0x2B6FFE73U, 0x52036CEEU }};
static const fe25519_native_t g_ed25519_d2 = {{
    0x26B2F159U, 0xEBD69B94U, 0x8283B156U, 0x00E0149AU,
    0xEEF3D130U, 0x198E80F2U, 0x56DFFCE7U, 0x2406D9DCU }};
static const fe25519_native_t g_ed25519_sqrtm1 = {{
    0x4A0EA0B0U, 0xC4EE1B27U, 0xAD2FE478U, 0x2F431806U,
    0x3DFBD7A7U, 0x2B4D0099U, 0x4FC1DF0BU, 0x2B832480U }};
#elif NOXTLS_ED25519_USE_FE51
static const fe25519_native_t g_ed25519_d = {{
    UINT64_C(0x34DCA135978A3), UINT64_C(0x1A8283B156EBD),
    UINT64_C(0x5E7A26001C029), UINT64_C(0x739C663A03CBB),
    UINT64_C(0x52036CEE2B6FF) }};
static const fe25519_native_t g_ed25519_d2 = {{
    UINT64_C(0x69B9426B2F159), UINT64_C(0x35050762ADD7A),
    UINT64_C(0x3CF44C0038052), UINT64_C(0x6738CC7407977),
    UINT64_C(0x2406D9DC56DFF) }};
static const fe25519_native_t g_ed25519_sqrtm1 = {{
    UINT64_C(0x61B274A0EA0B0), UINT64_C(0x0D5A5FC8F189D),
    UINT64_C(0x7EF5E9CBD0C60), UINT64_C(0x78595A6804C9E),
    UINT64_C(0x2B8324804FC1D) }};
#else
static const fe25519_native_t g_ed25519_d = {{
    -10913610, 13857413, -15372611, 6949391, 114729,
    -8787816, -6275908, -3247719, -18696448, -12055116 }};
static const fe25519_native_t g_ed25519_d2 = {{
    -21827220, 27714826, -30745222, 13898782, 229458,
    -17575632, -12551816, -6495438, -37392896, -24110232 }};
static const fe25519_native_t g_ed25519_sqrtm1 = {{
    -32595792, -7943725, 9377950, 3500415, 12389472,
    -272473, -25146209, -2005654, 326686, 11406482 }};
#endif

#if !NOXTLS_ED25519_READONLY_TABLES
/* Base point B encoding (32 bytes LE) used by mutable-table initialization. */
static const uint8_t ed25519_B_encoded[NOXTLS_ED25519_FE25519_BYTES] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66
};
#endif

/** Completed (p1p1) intermediate: X:Y:Z:T before conversion to extended. */
typedef struct
{
    fe25519_native_t X;
    fe25519_native_t Y;
    fe25519_native_t Z;
    fe25519_native_t T;
} ge25519_p1p1_t;

/** Projective (p2) point: (X:Y:Z) with x=X/Z, y=Y/Z (ref10 ge_p2). */
typedef struct
{
    fe25519_native_t X;
    fe25519_native_t Y;
    fe25519_native_t Z;
} ge25519_p2_t;

static void ge25519_p2_dbl_p1p1(ge25519_p1p1_t *r, const ge25519_p2_t *p);

/**
 * @brief Double (X:Y:Z) into p1p1 (ref10 ge_p2_dbl); shared by p2 and extended points.
 * @internal
 *
 * Reads the coordinates in place, so extended points need no p2 copy.
 *
 * @param[out] r Completed double (must not alias the inputs).
 * @param[in] X Projective X.
 * @param[in] Y Projective Y.
 * @param[in] Z Projective Z.
 */
/* Fast inline ref10 field ops inside the group TU to avoid cross-TU call overhead on 32-bit targets. */
#if NOXTLS_ED25519_FE_IS_REF10
/**
 * @internal
 * @brief Ge fe add.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static inline void ge_fe_add(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    uint32_t i;
    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        out->v[i] = a->v[i] + b->v[i];
    }
}
/**
 * @internal
 * @brief Ge fe sub.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
static inline void ge_fe_sub(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    uint32_t i;
    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        out->v[i] = a->v[i] - b->v[i];
    }
}
/**
 * @internal
 * @brief Ge fe zero init.
 * @param a A parameter.
 */
static inline void ge_fe_zero_init(fe25519_native_t *a)
{
    uint32_t i;
    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        a->v[i] = 0;
    }
}
/**
 * @internal
 * @brief Ge fe one init.
 * @param a A parameter.
 */
static inline void ge_fe_one_init(fe25519_native_t *a)
{
    uint32_t i;
    a->v[0] = 1;
    for(i = 1U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        a->v[i] = 0;
    }
}
#else
#define ge_fe_add(out, a, b) fe25519_native_add((out), (a), (b))
#define ge_fe_sub(out, a, b) fe25519_native_sub((out), (a), (b))
#define ge_fe_zero_init(a)   fe25519_native_zero((a))
#define ge_fe_one_init(a)    fe25519_native_one((a))
#endif

/**
 * @internal
 * @brief Ed25519 group element dbl xyz p1p1.
 * @param r R parameter.
 * @param X X input.
 * @param Y Y input.
 * @param Z Z input.
 */
static void ge25519_dbl_xyz_p1p1(ge25519_p1p1_t *r,
                                 const fe25519_native_t *X,
                                 const fe25519_native_t *Y,
                                 const fe25519_native_t *Z)
{
    fe25519_native_t t0;

    fe25519_native_sq(&r->X, X);
    fe25519_native_sq(&r->Z, Y);
    fe25519_native_sq2(&r->T, Z);
    ge_fe_add(&r->Y, X, Y);
    fe25519_native_sq(&t0, &r->Y);
    ge_fe_add(&r->Y, &r->Z, &r->X);
    ge_fe_sub(&r->Z, &r->Z, &r->X);
    ge_fe_sub(&r->X, &t0, &r->Y);
    ge_fe_sub(&r->T, &r->T, &r->Z);
}
static void ge25519_p1p1_to_p2(ge25519_p2_t *r, const ge25519_p1p1_t *p);

/** Duif precomputed (affine-like): y+x, y-x, 2d*x*y (SUPERCOP/ref10 ge_precomp). */
typedef struct
{
    fe25519_native_t yplusx;
    fe25519_native_t yminusx;
    fe25519_native_t xy2d;
} ge25519_precomp_native_t;

/** Cached extended for variable-base add (ref10 ge_cached). */
typedef struct
{
    fe25519_native_t YplusX;
    fe25519_native_t YminusX;
    fe25519_native_t Z;
    fe25519_native_t T2d;
} ge25519_cached_t;

#if NOXTLS_ED25519_READONLY_TABLES && !NOXTLS_ED25519_FE_IS_REF10
/* Read-only flash tables are stored in ref10 10-limb format; unpack only the
 * selected entry to native limbs (FE51 or ARMv7E-M packed uint32_t[8]). */
typedef struct
{
    int32_t v[NOXTLS_ED25519_FE_LIMBS];
} fe25519_ref10_t;

typedef struct
{
    fe25519_ref10_t yplusx;
    fe25519_ref10_t yminusx;
    fe25519_ref10_t xy2d;
} ge25519_precomp_ref10_t;

typedef struct
{
    fe25519_ref10_t X;
    fe25519_ref10_t Y;
    fe25519_ref10_t Z;
    fe25519_ref10_t T;
} ge25519_n_ref10_t;

typedef ge25519_precomp_ref10_t ge25519_precomp_t;
#else
typedef ge25519_precomp_native_t ge25519_precomp_t;
#endif

#if defined(NOXTLS_ED25519_DUMP_BASE)
/* Mutable tables filled then dumped by host tool (NOXTLS_ED25519_DUMP_BASE). */
static ge25519_precomp_native_t g_base_bi[NOXTLS_ED25519_BASE_POS_COUNT][NOXTLS_ED25519_BASE_ODD_COUNT];
static uint8_t g_base_bi_ready;
static ge25519_precomp_native_t g_base_odd[NOXTLS_ED25519_SLIDE_ODD_COUNT];
static uint8_t g_base_odd_ready;
static ge25519_precomp_native_t g_base_comb[NOXTLS_ED25519_COMB_BLOCKS][NOXTLS_ED25519_COMB_POINTS];
static uint8_t g_base_comb_ready;
#elif NOXTLS_ED25519_READONLY_SMALL_BASE
#if NOXTLS_ED25519_FE_IS_REF10
#include "noxtls_ed25519_small_readonly.inc"
#else
#define ge25519_n_t ge25519_n_ref10_t
#define g_base_table_small g_base_table_small_ref10
#include "noxtls_ed25519_small_readonly.inc"
#undef g_base_table_small
#undef ge25519_n_t
#endif
#elif defined(NOXTLS_ED25519_SMALL_BASE)
static ge25519_n_t g_base_table_small[NOXTLS_ED25519_SCALAR_TABLE_ENTRIES];
static uint8_t g_base_table_small_ready;
static ge25519_precomp_native_t g_base_odd[NOXTLS_ED25519_SLIDE_ODD_COUNT];
static uint8_t g_base_odd_ready;
#elif NOXTLS_ED25519_READONLY_COMB
/* Default: const comb + verify odd-B tables generated offline (no .bss). */
#include "noxtls_ed25519_comb_readonly.inc"
#else
/* Legacy NOXTLS_ED25519_READONLY_COMB=0: comb + verify odd-B tables in lazily built BSS. */
static ge25519_precomp_native_t g_base_comb[NOXTLS_ED25519_COMB_BLOCKS][NOXTLS_ED25519_COMB_POINTS];
static uint8_t g_base_comb_ready;
static ge25519_precomp_native_t g_base_odd[NOXTLS_ED25519_SLIDE_ODD_COUNT];
static uint8_t g_base_odd_ready;
#endif

/**
 * @brief Compare two big-endian byte strings.
 * @internal
 *
 * @param[in] a First buffer.
 * @param[in] b Second buffer.
 * @param[in] len Length in bytes.
 *
 * @return Negative, zero, or positive as for memcmp-style ordering.
 */
static int ed25519_cmp_be(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t i;
    for(i = 0U; i < len; i++) {
        if(a[i] != b[i]) {
            return (a[i] > b[i]) ? 1 : -1;
        }
    }
    return 0;
}

/**
 * @brief Constant-time equality of unsigned indices (0 or 1 result).
 * @internal
 *
 * @param[in] x First index.
 * @param[in] y Second index.
 *
 * @return 1 if equal, else 0.
 */
static unsigned int ge25519_ct_eq_u32(uint32_t x, uint32_t y)
{
    uint32_t d = x ^ y;
    return (unsigned int)(((uint32_t)(d - 1U) & (uint32_t)(~d)) >> 31);
}

/**
 * @brief Constant-time equality of signed chars treated as bytes.
 * @internal
 *
 * @param[in] b First value.
 * @param[in] c Second value.
 *
 * @return 1 if equal, else 0.
 */
static NOXTLS_UNUSED_ATTR unsigned int ge25519_ct_equal_u8(uint8_t b, uint8_t c)
{
    return ge25519_ct_eq_u32((uint32_t)b, (uint32_t)c);
}

/**
 * @brief Constant-time conditional move of a native group element.
 * @internal
 *
 * @param[in,out] t Destination.
 * @param[in] u Source.
 * @param[in] b Selector (0 or 1).
 */
static void ge25519_n_cmov(ge25519_n_t *t, const ge25519_n_t *u, unsigned int b)
{
    fe25519_native_cmov(&t->X, &u->X, b);
    fe25519_native_cmov(&t->Y, &u->Y, b);
    fe25519_native_cmov(&t->Z, &u->Z, b);
    fe25519_native_cmov(&t->T, &u->T, b);
}

/**
 * @brief Constant-time conditional move of a precomp element.
 * @internal
 *
 * @param[in,out] t Destination.
 * @param[in] u Source.
 * @param[in] b Selector (0 or 1).
 */
static NOXTLS_UNUSED_ATTR void ge25519_precomp_cmov(ge25519_precomp_native_t *t,
                                 const ge25519_precomp_native_t *u,
                                 unsigned int b)
{
    fe25519_native_cmov(&t->yplusx, &u->yplusx, b);
    fe25519_native_cmov(&t->yminusx, &u->yminusx, b);
    fe25519_native_cmov(&t->xy2d, &u->xy2d, b);
}

/**
 * @brief Set precomp to identity (y+x=1, y-x=1, 2dxy=0).
 * @internal
 *
 * @param[out] t Precomp to clear.
 */
static NOXTLS_UNUSED_ATTR void ge25519_precomp_0(ge25519_precomp_native_t *t)
{
    fe25519_native_one(&t->yplusx);
    fe25519_native_one(&t->yminusx);
    fe25519_native_zero(&t->xy2d);
}

/**
 * @brief Convert extended Z=1 point to Duif precomp (ref10).
 * @internal
 *
 * @param[out] t Precomp (y+x, y-x, 2dxy).
 * @param[in] p Extended point with Z preferably 1 (affine).
 */
/* Table builders only (lazy RAM tables, offline generators, table tests). */
/**
 * @internal
 * @brief Ed25519 group element n to precomp.
 * @param t T parameter.
 * @param p P input.
 */
static NOXTLS_UNUSED_ATTR void ge25519_n_to_precomp(ge25519_precomp_native_t *t, const ge25519_n_t *p)
{
    fe25519_native_t x;
    fe25519_native_t y;
    fe25519_native_t xy;

    /* Assume projective with usable X,Y (caller uses Z=1 multiples of B). */
    fe25519_native_copy(&x, &p->X);
    fe25519_native_copy(&y, &p->Y);
    fe25519_native_add(&t->yplusx, &y, &x);
    fe25519_native_sub(&t->yminusx, &y, &x);
    fe25519_native_mul(&xy, &x, &y);
    fe25519_native_mul(&t->xy2d, &xy, &g_ed25519_d2);
}

/**
 * @brief Convert extended to cached form for ge_add/ge_sub.
 * @internal
 *
 * @param[out] r Cached point.
 * @param[in] p Extended point.
 */
static void ge25519_n_to_cached(ge25519_cached_t *r, const ge25519_n_t *p)
{
    ge_fe_add(&r->YplusX, &p->Y, &p->X);
    ge_fe_sub(&r->YminusX, &p->Y, &p->X);
    r->Z = p->Z;
    fe25519_native_mul(&r->T2d, &p->T, &g_ed25519_d2);
}

/**
 * @brief Convert p1p1 to extended p3 (ref10 ge_p1p1_to_p3).
 * @internal
 *
 * @param[out] r Extended point.
 * @param[in] p Completed intermediate.
 */
static void ge25519_p1p1_to_n(ge25519_n_t *r, const ge25519_p1p1_t *p)
{
    fe25519_native_mul(&r->X, &p->X, &p->T);
    fe25519_native_mul(&r->Y, &p->Y, &p->Z);
    fe25519_native_mul(&r->Z, &p->Z, &p->T);
    fe25519_native_mul(&r->T, &p->X, &p->Y);
}

/**
 * @brief Convert p1p1 to projective p2 (ref10 ge_p1p1_to_p2).
 * @internal
 *
 * @param[out] r Projective point.
 * @param[in] p Completed intermediate.
 */
static void ge25519_p1p1_to_p2(ge25519_p2_t *r, const ge25519_p1p1_t *p)
{
    fe25519_native_mul(&r->X, &p->X, &p->T);
    fe25519_native_mul(&r->Y, &p->Y, &p->Z);
    fe25519_native_mul(&r->Z, &p->Z, &p->T);
}

/**
 * @brief Set projective point to the identity.
 * @internal
 *
 * @param[out] h Point to clear.
 */
static void ge25519_p2_0(ge25519_p2_t *h)
{
    ge_fe_zero_init(&h->X);
    ge_fe_one_init(&h->Y);
    ge_fe_one_init(&h->Z);
}

/**
 * @brief Double a projective point into p1p1 (ref10 ge_p2_dbl).
 * @internal
 *
 * Uses @ref fe25519_native_sq and @ref fe25519_native_sq2. Extended T is unused.
 *
 * @param[out] r Completed double.
 * @param[in] p Projective input (X:Y:Z).
 */
static void ge25519_p2_dbl_p1p1(ge25519_p1p1_t *r, const ge25519_p2_t *p)
{
    ge25519_dbl_xyz_p1p1(r, &p->X, &p->Y, &p->Z);
}

/**
 * @brief Mixed addition: extended + precomp -> p1p1 (ref10 ge_madd).
 * @internal
 *
 * @param[out] r Completed sum.
 * @param[in] p Extended point.
 * @param[in] q Precomputed Duif point.
 */
static void ge25519_madd(ge25519_p1p1_t *r,
                         const ge25519_n_t *p,
                         const ge25519_precomp_native_t *q)
{
    fe25519_native_t t0;
    fe25519_native_t A;
    fe25519_native_t B;

    ge_fe_add(&A, &p->Y, &p->X);
    ge_fe_sub(&B, &p->Y, &p->X);
    fe25519_native_mul(&r->Z, &A, &q->yplusx);
    fe25519_native_mul(&r->Y, &B, &q->yminusx);
    fe25519_native_mul(&r->T, &q->xy2d, &p->T);
    ge_fe_add(&t0, &p->Z, &p->Z);
    ge_fe_sub(&r->X, &r->Z, &r->Y);
    ge_fe_add(&r->Y, &r->Z, &r->Y);
    ge_fe_add(&r->Z, &t0, &r->T);
    ge_fe_sub(&r->T, &t0, &r->T);
}

/**
 * @brief Mixed subtraction: extended - precomp -> p1p1 (ref10 ge_msub).
 * @internal
 *
 * @param[out] r Completed difference.
 * @param[in] p Extended point.
 * @param[in] q Precomputed Duif point.
 */
static NOXTLS_ED25519_NOINLINE void ge25519_msub(ge25519_p1p1_t *r,
                         const ge25519_n_t *p,
                         const ge25519_precomp_native_t *q)
{
    fe25519_native_t t0;
    fe25519_native_t A;
    fe25519_native_t B;

    ge_fe_add(&A, &p->Y, &p->X);
    ge_fe_sub(&B, &p->Y, &p->X);
    fe25519_native_mul(&r->Z, &A, &q->yminusx);
    fe25519_native_mul(&r->Y, &B, &q->yplusx);
    fe25519_native_mul(&r->T, &q->xy2d, &p->T);
    ge_fe_add(&t0, &p->Z, &p->Z);
    ge_fe_sub(&r->X, &r->Z, &r->Y);
    ge_fe_add(&r->Y, &r->Z, &r->Y);
    ge_fe_sub(&r->Z, &t0, &r->T);
    ge_fe_add(&r->T, &t0, &r->T);
}

/**
 * @brief Addition: extended + cached -> p1p1 (ref10 ge_add).
 * @internal
 *
 * @param[out] r Completed sum.
 * @param[in] p Extended point.
 * @param[in] q Cached point.
 */
static void ge25519_add_cached(ge25519_p1p1_t *r,
                               const ge25519_n_t *p,
                               const ge25519_cached_t *q)
{
    fe25519_native_t t0;
    fe25519_native_t A;
    fe25519_native_t B;

    ge_fe_add(&A, &p->Y, &p->X);
    ge_fe_sub(&B, &p->Y, &p->X);
    fe25519_native_mul(&r->Z, &A, &q->YplusX);
    fe25519_native_mul(&r->Y, &B, &q->YminusX);
    fe25519_native_mul(&r->T, &q->T2d, &p->T);
    fe25519_native_mul(&r->X, &p->Z, &q->Z);
    ge_fe_add(&t0, &r->X, &r->X);
    ge_fe_sub(&r->X, &r->Z, &r->Y);
    ge_fe_add(&r->Y, &r->Z, &r->Y);
    ge_fe_add(&r->Z, &t0, &r->T);
    ge_fe_sub(&r->T, &t0, &r->T);
}

/**
 * @brief Subtraction: extended - cached -> p1p1 (ref10 ge_sub).
 * @internal
 *
 * @param[out] r Completed difference.
 * @param[in] p Extended point.
 * @param[in] q Cached point.
 */
static NOXTLS_ED25519_NOINLINE void ge25519_sub_cached(ge25519_p1p1_t *r,
                               const ge25519_n_t *p,
                               const ge25519_cached_t *q)
{
    fe25519_native_t t0;
    fe25519_native_t A;
    fe25519_native_t B;

    ge_fe_add(&A, &p->Y, &p->X);
    ge_fe_sub(&B, &p->Y, &p->X);
    fe25519_native_mul(&r->Z, &A, &q->YminusX);
    fe25519_native_mul(&r->Y, &B, &q->YplusX);
    fe25519_native_mul(&r->T, &q->T2d, &p->T);
    fe25519_native_mul(&r->X, &p->Z, &q->Z);
    ge_fe_add(&t0, &r->X, &r->X);
    ge_fe_sub(&r->X, &r->Z, &r->Y);
    ge_fe_add(&r->Y, &r->Z, &r->Y);
    ge_fe_sub(&r->Z, &t0, &r->T);
    ge_fe_add(&r->T, &t0, &r->T);
}

/**
 * @brief Double extended point into p1p1 (ref10 ge_p3_dbl via ge_p2_dbl).
 * @internal
 *
 * Ignores extended T; matches wolfSSL/ref10 ge_p2_dbl using
 * @ref fe25519_native_sq / @ref fe25519_native_sq2.
 *
 * @param[out] r Completed double.
 * @param[in] p Extended input.
 */
static void ge25519_n_dbl_p1p1(ge25519_p1p1_t *r, const ge25519_n_t *p)
{
    ge25519_dbl_xyz_p1p1(r, &p->X, &p->Y, &p->Z);
}

/**
 * @brief Ed25519 group element n from pt.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void ge25519_n_from_pt(ge25519_n_t *out, const ge25519_pt_t *in)
{
    fe25519_native_from_be(&out->X, in->X);
    fe25519_native_from_be(&out->Y, in->Y);
    fe25519_native_from_be(&out->Z, in->Z);
    fe25519_native_from_be(&out->T, in->T);
}

/**
 * @brief Ed25519 group element n to pt.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void ge25519_n_to_pt(ge25519_pt_t *out, const ge25519_n_t *in)
{
    fe25519_native_to_be(out->X, &in->X);
    fe25519_native_to_be(out->Y, &in->Y);
    fe25519_native_to_be(out->Z, &in->Z);
    fe25519_native_to_be(out->T, &in->T);
}

/**
 * @brief Ed25519 group element n zero.
 * @param p P parameter.
 */
void ge25519_n_zero(ge25519_n_t *p)
{
    ge_fe_zero_init(&p->X);
    ge_fe_one_init(&p->Y);
    ge_fe_one_init(&p->Z);
    ge_fe_zero_init(&p->T);
}

/**
 * @brief Ed25519 group element n neg.
 * @param r R parameter.
 * @param p P input.
 */
void ge25519_n_neg(ge25519_n_t *r, const ge25519_n_t *p)
{
    fe25519_native_neg(&r->X, &p->X);
    fe25519_native_copy(&r->Y, &p->Y);
    fe25519_native_copy(&r->Z, &p->Z);
    fe25519_native_neg(&r->T, &p->T);
}

/**
 * @brief Ed25519 group element n add.
 * @param r R parameter.
 * @param p P input.
 * @param q Q input.
 */
void ge25519_n_add(ge25519_n_t *r, const ge25519_n_t *p, const ge25519_n_t *q)
{
    fe25519_native_t A;
    fe25519_native_t B;
    fe25519_native_t C;
    fe25519_native_t D;
    fe25519_native_t t0;
    fe25519_native_t t1;

    fe25519_native_sub(&t0, &p->Y, &p->X);
    fe25519_native_sub(&t1, &q->Y, &q->X);
    fe25519_native_mul(&A, &t0, &t1);

    fe25519_native_add(&t0, &p->Y, &p->X);
    fe25519_native_add(&t1, &q->Y, &q->X);
    fe25519_native_mul(&B, &t0, &t1);

    fe25519_native_mul(&C, &p->T, &q->T);
    fe25519_native_mul(&C, &C, &g_ed25519_d2);

    fe25519_native_mul(&D, &p->Z, &q->Z);
    fe25519_native_add(&D, &D, &D);

    /* E = t0, H = t1, F = A, G = B (temporaries reused; same arithmetic). */
    fe25519_native_sub(&t0, &B, &A);
    fe25519_native_add(&t1, &B, &A);
    fe25519_native_sub(&A, &D, &C);
    fe25519_native_add(&B, &D, &C);

    fe25519_native_mul(&r->X, &t0, &A);
    fe25519_native_mul(&r->Y, &B, &t1);
    fe25519_native_mul(&r->T, &t0, &t1);
    fe25519_native_mul(&r->Z, &A, &B);
}

/**
 * @brief Ed25519 group element n dbl.
 * @param r R parameter.
 * @param p P input.
 */
void ge25519_n_dbl(ge25519_n_t *r, const ge25519_n_t *p)
{
    ge25519_p1p1_t t;
    ge25519_n_dbl_p1p1(&t, p);
    ge25519_p1p1_to_n(r, &t);
}

/**
 * @brief Constant-time table lookup for unsigned window digit.
 * @internal
 * @param u U parameter.
 * @param table Table input.
 * @param digit Digit parameter.
 */
static void ge25519_n_select(ge25519_n_t *u,
                             const ge25519_n_t *table,
                             uint32_t digit)
{
    uint32_t i;
    ge25519_n_zero(u);
    for(i = 0U; i < NOXTLS_ED25519_SCALAR_TABLE_ENTRIES; i++) {
        ge25519_n_cmov(u, &table[i], ge25519_ct_eq_u32(i, digit));
    }
}

/**
 * @brief Extract an unsigned window digit from a little-endian scalar.
 * @internal
 * @param s_le S little-endian input.
 * @param window_index Window index.
 * @return Computed result or status value.
 */
static uint32_t ge25519_scalar_window_digit(const uint8_t *s_le,
                                           uint32_t window_index)
{
    static const uint32_t powers_of_two[9] = {1U, 2U, 4U, 8U, 16U, 32U, 64U, 128U, 256U};
    uint32_t bit_offset = window_index * NOXTLS_ED25519_SCALAR_WINDOW_BITS;
    uint32_t byte_index = bit_offset / 8U;
    uint32_t bit_in_byte = bit_offset % 8U;
    uint32_t value = ge25519_shift_right((uint32_t)s_le[byte_index], bit_in_byte);
    if((bit_in_byte + NOXTLS_ED25519_SCALAR_WINDOW_BITS) > 8U) {
        value |= ((uint32_t)s_le[byte_index + 1U] * powers_of_two[8U - bit_in_byte]);
    }
    return value & (uint32_t)NOXTLS_ED25519_SCALAR_WINDOW_MASK;
}

/**
 * @brief Build unsigned multiples {0P, P, 2P, ..., (RADIX-1)P}.
 * @internal
 * @param table Table parameter.
 * @param p P input.
 */
static void ge25519_n_precompute_table(ge25519_n_t *table,
                                       const ge25519_n_t *p)
{
    uint32_t i;
    ge25519_n_zero(&table[0]);
    table[1] = *p;
    for(i = 2U; i < NOXTLS_ED25519_SCALAR_TABLE_ENTRIES; i++) {
        ge25519_n_add(&table[i], &table[i - 1U], p);
    }
}

/**
 * @brief Windowed radix-16 scalar multiplication over native points.
 * @internal
 * @param r R parameter.
 * @param s_le S little-endian input.
 * @param table Table input.
 */
static void ge25519_n_scalarmult_windowed(ge25519_n_t *r,
                                         const uint8_t *s_le,
                                         const ge25519_n_t *table)
{
    ge25519_n_t t;
    ge25519_n_t selected;
    int32_t w;
    uint32_t d;

    ge25519_n_zero(r);
    for(w = (int32_t)NOXTLS_ED25519_SCALAR_WINDOW_COUNT - 1; w >= 0; w--) {
        for(d = 0U; d < NOXTLS_ED25519_SCALAR_WINDOW_BITS; d++) {
            ge25519_n_dbl(&t, r);
            *r = t;
        }
        ge25519_n_select(&selected, table, ge25519_scalar_window_digit(s_le, (uint32_t)w));
        ge25519_n_add(&t, r, &selected);
        *r = t;
    }
    noxtls_secure_zero(&t, sizeof(t));
    noxtls_secure_zero(&selected, sizeof(selected));
}

#if NOXTLS_ED25519_READONLY_TABLES && !NOXTLS_ED25519_FE_IS_REF10
/**
 * @internal
 * @brief Ed25519 group element precomp from ref10.
 * @param dst Dst output buffer.
 * @param src Src input.
 */
static void ge25519_precomp_from_ref10(ge25519_precomp_native_t *dst,
                                       const ge25519_precomp_ref10_t *src)
{
    fe25519_native_from_ref10(&dst->yplusx, src->yplusx.v);
    fe25519_native_from_ref10(&dst->yminusx, src->yminusx.v);
    fe25519_native_from_ref10(&dst->xy2d, src->xy2d.v);
}

/**
 * @internal
 * @brief Ed25519 group element ref10 cmov.
 * @param dst Dst output buffer.
 * @param src Src input.
 * @param b B parameter.
 */
static void ge25519_ref10_cmov(int32_t dst[NOXTLS_ED25519_FE_LIMBS],
                               const int32_t src[NOXTLS_ED25519_FE_LIMBS],
                               unsigned int b)
{
    uint32_t i;
    uint32_t mask = 0U - (uint32_t)(b & 1U);
    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        uint32_t d = (uint32_t)dst[i];
        uint32_t s = (uint32_t)src[i];
        uint32_t r = d ^ (mask & (d ^ s));
        dst[i] = (int32_t)r;
    }
}

#if NOXTLS_ED25519_READONLY_COMB
/**
 * @internal
 * @brief Ed25519 group element comb select ref10.
 * @param t T parameter.
 * @param table Table input.
 * @param abs_index Abs index.
 */
static void ge25519_comb_select_ref10(ge25519_precomp_native_t *t,
                                      const ge25519_precomp_ref10_t table[NOXTLS_ED25519_COMB_POINTS],
                                      unsigned int abs_index)
{
    ge25519_precomp_ref10_t sel;
    uint32_t j;

    noxtls_secure_zero(&sel, sizeof(sel));
    for(j = 0U; j < NOXTLS_ED25519_COMB_POINTS; j += 1U) {
        unsigned int eq = ge25519_ct_equal_u8((uint8_t)abs_index, (uint8_t)j);
        ge25519_ref10_cmov(sel.yplusx.v, table[j].yplusx.v, eq);
        ge25519_ref10_cmov(sel.yminusx.v, table[j].yminusx.v, eq);
        ge25519_ref10_cmov(sel.xy2d.v, table[j].xy2d.v, eq);
    }
    ge25519_precomp_from_ref10(t, &sel);
    noxtls_secure_zero(&sel, sizeof(sel));
}
#endif

#if NOXTLS_ED25519_READONLY_SMALL_BASE
/**
 * @internal
 * @brief Ed25519 group element n scalarmult windowed ref10.
 * @param r R parameter.
 * @param s_le S little-endian input.
 * @param table Table input.
 */
static void ge25519_n_scalarmult_windowed_ref10(ge25519_n_t *r,
                                                const uint8_t *s_le,
                                                const ge25519_n_ref10_t *table)
{
    ge25519_n_t t;
    ge25519_n_t selected;
    ge25519_n_ref10_t sel10;
    int32_t w;
    uint32_t d;
    uint32_t i;

    ge25519_n_zero(r);
    for(w = (int32_t)NOXTLS_ED25519_SCALAR_WINDOW_COUNT - 1; w >= 0; w--) {
        uint32_t digit;
        for(d = 0U; d < NOXTLS_ED25519_SCALAR_WINDOW_BITS; d++) {
            ge25519_n_dbl(&t, r);
            *r = t;
        }
        digit = ge25519_scalar_window_digit(s_le, (uint32_t)w);
        noxtls_secure_zero(&sel10, sizeof(sel10));
        for(i = 0U; i < NOXTLS_ED25519_SCALAR_TABLE_ENTRIES; i += 1U) {
            unsigned int eq = ge25519_ct_eq_u32(i, digit);
            ge25519_ref10_cmov(sel10.X.v, table[i].X.v, eq);
            ge25519_ref10_cmov(sel10.Y.v, table[i].Y.v, eq);
            ge25519_ref10_cmov(sel10.Z.v, table[i].Z.v, eq);
            ge25519_ref10_cmov(sel10.T.v, table[i].T.v, eq);
        }
        fe25519_native_from_ref10(&selected.X, sel10.X.v);
        fe25519_native_from_ref10(&selected.Y, sel10.Y.v);
        fe25519_native_from_ref10(&selected.Z, sel10.Z.v);
        fe25519_native_from_ref10(&selected.T, sel10.T.v);
        ge25519_n_add(&t, r, &selected);
        *r = t;
    }
    noxtls_secure_zero(&sel10, sizeof(sel10));
    noxtls_secure_zero(&t, sizeof(t));
    noxtls_secure_zero(&selected, sizeof(selected));
}
#endif
#endif /* NOXTLS_ED25519_READONLY_TABLES && !NOXTLS_ED25519_FE_IS_REF10 */

/**
 * @brief Convert little-endian scalar to signed radix-16 digits in [-8,8] (ref10).
 * @internal
 *
 * @param[out] e 64 signed digits.
 * @param[in] a_le Little-endian scalar.
 */
#if defined(NOXTLS_ED25519_DUMP_BASE)
static void ge25519_to_signed_radix16(int8_t e[NOXTLS_ED25519_BASE_DIGIT_COUNT],
                                      const uint8_t *a_le)
{
    int32_t i;
    int8_t carry;

    for(i = 0; i < 32; i++) {
        e[2 * i + 0] = (int8_t)(a_le[i] & 15U);
        e[2 * i + 1] = (int8_t)((a_le[i] >> 4) & 15U);
    }
    carry = 0;
    for(i = 0; i < 63; i++) {
        e[i] = (int8_t)(e[i] + carry);
        carry = (int8_t)((e[i] + 8) >> 4);
        e[i] = (int8_t)(e[i] - (carry << 4));
    }
    e[63] = (int8_t)(e[63] + carry);
}

/**
 * @brief Constant-time select of Bi[pos][|b|-1] with conditional negation (ref10).
 * @internal
 *
 * @param[out] t Selected precomp (identity if b==0).
 * @param[in] table Eight odd multiples for one 16^i position.
 * @param[in] b Signed digit in [-8,8].
 */
static void ge25519_base_select(ge25519_precomp_native_t *t,
                                const ge25519_precomp_native_t table[NOXTLS_ED25519_BASE_ODD_COUNT],
                                int8_t b)
{
    ge25519_precomp_native_t minust;
    uint8_t bnegative;
    uint8_t babs;
    uint32_t j;

    /* bnegative = 1 if b < 0 (ref10 negative()). */
    bnegative = (uint8_t)((uint8_t)b >> 7);
    babs = (uint8_t)(b - (((int8_t)((-bnegative) & b)) << 1));

    ge25519_precomp_0(t);
    for(j = 0U; j < NOXTLS_ED25519_BASE_ODD_COUNT; j++) {
        ge25519_precomp_cmov(t, &table[j], ge25519_ct_equal_u8(babs, (uint8_t)(j + 1U)));
    }

    fe25519_native_copy(&minust.yplusx, &t->yminusx);
    fe25519_native_copy(&minust.yminusx, &t->yplusx);
    fe25519_native_neg(&minust.xy2d, &t->xy2d);
    ge25519_precomp_cmov(t, &minust, (unsigned int)bnegative);
}
#endif /* NOXTLS_ED25519_DUMP_BASE */

/**
 * @brief Affine-normalize extended point (Z := 1) for precomp table build.
 * @internal
 *
 * @param[in,out] p Point to project to Z=1.
 */
/* Table builders only (comb / odd-B / dump / offline generators / table tests). */
/**
 * @internal
 * @brief Ed25519 group element n to affine.
 * @param p P parameter.
 */
static NOXTLS_UNUSED_ATTR void ge25519_n_to_affine(ge25519_n_t *p)
{
    fe25519_native_t zinv;
    fe25519_native_inv(&zinv, &p->Z);
    fe25519_native_mul(&p->X, &p->X, &zinv);
    fe25519_native_mul(&p->Y, &p->Y, &zinv);
    fe25519_native_one(&p->Z);
    fe25519_native_mul(&p->T, &p->X, &p->Y);
}

/**
 * @brief Lazy-init odd multiples of B used by sliding-window verify.
 * @internal
 *
 * Builds A,3A,...,(2*SLIDE_ODD_COUNT-1)A as Duif precomp.
 *
 * @return Success or failure.
 */
static noxtls_return_t ge25519_base_odd_init(void)
{
#if NOXTLS_ED25519_READONLY_TABLES
    return NOXTLS_RETURN_SUCCESS;
#else
    ge25519_pt_t B_pt;
    ge25519_n_t B;
    ge25519_n_t B2;
    ge25519_n_t odd;
    uint32_t j;

    if(NOXTLS_ONCE_DONE(&g_base_odd_ready)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_INIT);
    if(g_base_odd_ready != 0U) {
        NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ge25519_decode(&B_pt, ed25519_B_encoded) != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
        return NOXTLS_RETURN_FAILED;
    }
    ge25519_n_from_pt(&B, &B_pt);
    ge25519_n_to_affine(&B);
    ge25519_n_dbl(&B2, &B);
    ge25519_n_to_affine(&B2);

    odd = B;
    for(j = 0U; j < NOXTLS_ED25519_SLIDE_ODD_COUNT; j++) {
        ge25519_n_to_affine(&odd);
        ge25519_n_to_precomp(&g_base_odd[j], &odd);
        if(j + 1U < NOXTLS_ED25519_SLIDE_ODD_COUNT) {
            ge25519_n_add(&odd, &odd, &B2);
        }
    }
    NOXTLS_ONCE_SET(&g_base_odd_ready);
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
    return NOXTLS_RETURN_SUCCESS;
#endif
}

#if defined(NOXTLS_ED25519_DUMP_BASE)
/**
 * @brief Fill mutable Bi[32][8] for dump-tool / host regeneration.
 * @internal
 *
 * Bi[i][j] = (j+1) * 256^i * B as Duif precomp (SUPERCOP/ref10).
 *
 * @return Success or failure.
 */
static noxtls_return_t ge25519_base_bi_init(void)
{
    ge25519_pt_t B_pt;
    ge25519_n_t cur;
    ge25519_n_t multiple;
    uint32_t i;
    uint32_t j;
    uint32_t k;

    if(g_base_bi_ready != 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ge25519_decode(&B_pt, ed25519_B_encoded) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    ge25519_n_from_pt(&cur, &B_pt);

    for(i = 0U; i < NOXTLS_ED25519_BASE_POS_COUNT; i++) {
        ge25519_n_to_affine(&cur);
        multiple = cur;
        for(j = 0U; j < NOXTLS_ED25519_BASE_ODD_COUNT; j++) {
            ge25519_n_to_affine(&multiple);
            ge25519_n_to_precomp(&g_base_bi[i][j], &multiple);
            if(j + 1U < NOXTLS_ED25519_BASE_ODD_COUNT) {
                ge25519_n_add(&multiple, &multiple, &cur);
            }
        }

        if(i + 1U < NOXTLS_ED25519_BASE_POS_COUNT) {
            for(k = 0U; k < NOXTLS_ED25519_BASE_POS_DBL_COUNT; k++) {
                ge25519_n_dbl(&cur, &cur);
            }
        }
    }

    g_base_bi_ready = 1U;
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_ED25519_DUMP_BASE */

#if !defined(NOXTLS_ED25519_SMALL_BASE)
/** Ed25519 group order L as little-endian 32-bit limbs (for signed-digit recode). */
static const uint32_t g_ed25519_L_le[8] = {
    0x5CF5D3EDu, 0x5812631Au, 0xA2F79CD6u, 0x14DEF9DEu,
    0x00000000u, 0x00000000u, 0x00000000u, 0x10000000u
};

/**
 * @brief Read bit @p pos from a little-endian limb array.
 * @internal
 * @param n N input.
 * @param pos Pos parameter.
 * @return Computed result or status value.
 */
#if (NOXTLS_ED25519_COMB_TEETH * NOXTLS_ED25519_COMB_SPACING) != 32U
static unsigned int ge25519_limb_bit(const uint32_t *n, unsigned int pos)
{
    return (n[pos >> 5] >> (pos & 31U)) & 1U;
}
#endif

/**
 * @brief Recode scalar to signed binary digits of length COMB_RANGE.
 * @internal
 *
 * @param[out] n Nine LE limbs (supports RANGE up to 288).
 * @param[in] s_le Little-endian 32-byte scalar.
 */
static void ge25519_to_signed_digits_comb(uint32_t *n,
                                          const uint8_t *s_le)
{
    uint32_t i;
    uint32_t cond;
    uint32_t mask;
    uint64_t carry;
    uint32_t c;
    uint32_t next;

    for(i = 0U; i < 8U; i++) {
        n[i] = (uint32_t)s_le[4U * i] |
               ((uint32_t)s_le[4U * i + 1U] << 8) |
               ((uint32_t)s_le[4U * i + 2U] << 16) |
               ((uint32_t)s_le[4U * i + 3U] << 24);
    }
    n[8] = 0U;

    cond = (~n[0]) & 1U;
    mask = 0U - cond;
    carry = 0U;
    for(i = 0U; i < 8U; i++) {
        carry += (uint64_t)n[i] + ((uint64_t)g_ed25519_L_le[i] & (uint64_t)mask);
        n[i] = (uint32_t)carry;
        carry >>= 32;
    }
    n[8] = (uint32_t)carry;

#if NOXTLS_ED25519_COMB_RANGE > 256U
    n[8] += 1U << (NOXTLS_ED25519_COMB_RANGE - 256U);
    c = 0U;
    /* Arithmetic right-shift across 9 limbs (RANGE padding in n[8]). */
    i = 9U;
#else
    c = 1U;
    /* Arithmetic right-shift across 8 limbs with high carry-in 1. */
    i = 8U;
#endif
    while(i > 0U) {
        i--;
        next = n[i];
        n[i] = (c << 31) | (next >> 1);
        c = next;
    }
}

/**
 * @brief Bit-permute for 32-bit comb packing (gather teeth within a limb).
 * @internal
 * @param x X parameter.
 * @return Computed result or status value.
 */
#if (NOXTLS_ED25519_COMB_TEETH * NOXTLS_ED25519_COMB_SPACING) == 32U
static uint32_t ge25519_shuffle2(uint32_t x)
{
    uint32_t t;
    t = ((x >> 7) ^ x) & 0x00AA00AAu;
    x = (x ^ t) ^ (t << 7);
    t = ((x >> 14) ^ x) & 0x0000CCCCu;
    x = (x ^ t) ^ (t << 14);
    t = ((x >> 4) ^ x) & 0x00F000F0u;
    x = (x ^ t) ^ (t << 4);
    t = ((x >> 8) ^ x) & 0x0000FF00u;
    x = (x ^ t) ^ (t << 8);
    return x;
}

/**
 * @brief Group signed digits into comb teeth within each 32-bit block limb.
 * @internal
 * @param n N parameter.
 */
static void ge25519_group_comb_bits(uint32_t *n)
{
    uint32_t i;
    for(i = 0U; i < 8U; i++) {
        n[i] = ge25519_shuffle2(n[i]);
    }
}
#endif /* TEETH*SPACING == 32 */

/**
 * @brief Constant-time conditional negation of a Duif precomp entry.
 * @internal
 *
 * For @p neg = 1 replaces (y+x, y-x, 2dxy) by (y-x, y+x, -2dxy), i.e. -P;
 * for 0 leaves it unchanged. Same field operations for both values, with one
 * field temporary instead of a full negated copy.
 *
 * @param[in,out] t Entry to negate conditionally.
 * @param[in] neg Selector (0 or 1).
 */
static NOXTLS_UNUSED_ATTR void ge25519_precomp_cneg(ge25519_precomp_native_t *t, unsigned int neg)
{
#if NOXTLS_ED25519_FE_IS_REF10
    uint32_t mask = 0U - (uint32_t)(neg & 1U);
    uint32_t i;

    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        uint32_t yp = (uint32_t)t->yplusx.v[i];
        uint32_t ym = (uint32_t)t->yminusx.v[i];
        uint32_t diff = mask & (yp ^ ym);
        uint32_t xy = (uint32_t)t->xy2d.v[i];
        uint32_t nxy = (uint32_t)(-t->xy2d.v[i]);

        t->yplusx.v[i] = (int32_t)(yp ^ diff);
        t->yminusx.v[i] = (int32_t)(ym ^ diff);
        t->xy2d.v[i] = (int32_t)(xy ^ (mask & (xy ^ nxy)));
    }
#else
    fe25519_native_t tmp;

    fe25519_native_copy(&tmp, &t->yplusx);
    fe25519_native_cmov(&t->yplusx, &t->yminusx, neg);
    fe25519_native_cmov(&t->yminusx, &tmp, neg);
    fe25519_native_neg(&tmp, &t->xy2d);
    fe25519_native_cmov(&t->xy2d, &tmp, neg);
#endif
}

#if NOXTLS_ED25519_FE_IS_REF10 && (NOXTLS_ED25519_COMB_POINTS == 8U)
/**
 * @brief Fused single-pass constant-time comb select + conditional negation (ref10).
 * @internal
 * @param t T parameter.
 * @param table Table input.
 * @param abs_index Abs index.
 * @param neg Neg parameter.
 */
static void ge25519_comb_select_cneg(ge25519_precomp_t *t,
                                     const ge25519_precomp_t table[NOXTLS_ED25519_COMB_POINTS],
                                     unsigned int abs_index,
                                     unsigned int neg)
{
    uint32_t m0 = 0U - ge25519_ct_eq_u32(abs_index, 0U);
    uint32_t m1 = 0U - ge25519_ct_eq_u32(abs_index, 1U);
    uint32_t m2 = 0U - ge25519_ct_eq_u32(abs_index, 2U);
    uint32_t m3 = 0U - ge25519_ct_eq_u32(abs_index, 3U);
    uint32_t m4 = 0U - ge25519_ct_eq_u32(abs_index, 4U);
    uint32_t m5 = 0U - ge25519_ct_eq_u32(abs_index, 5U);
    uint32_t m6 = 0U - ge25519_ct_eq_u32(abs_index, 6U);
    uint32_t m7 = 0U - ge25519_ct_eq_u32(abs_index, 7U);
    uint32_t neg_bit = (uint32_t)(neg & 1U);
    uint32_t neg_mask = 0U - neg_bit;
    uint32_t i;

    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        uint32_t yp =
            (m0 & (uint32_t)table[0].yplusx.v[i]) | (m1 & (uint32_t)table[1].yplusx.v[i]) |
            (m2 & (uint32_t)table[2].yplusx.v[i]) | (m3 & (uint32_t)table[3].yplusx.v[i]) |
            (m4 & (uint32_t)table[4].yplusx.v[i]) | (m5 & (uint32_t)table[5].yplusx.v[i]) |
            (m6 & (uint32_t)table[6].yplusx.v[i]) | (m7 & (uint32_t)table[7].yplusx.v[i]);
        uint32_t ym =
            (m0 & (uint32_t)table[0].yminusx.v[i]) | (m1 & (uint32_t)table[1].yminusx.v[i]) |
            (m2 & (uint32_t)table[2].yminusx.v[i]) | (m3 & (uint32_t)table[3].yminusx.v[i]) |
            (m4 & (uint32_t)table[4].yminusx.v[i]) | (m5 & (uint32_t)table[5].yminusx.v[i]) |
            (m6 & (uint32_t)table[6].yminusx.v[i]) | (m7 & (uint32_t)table[7].yminusx.v[i]);
        uint32_t xy =
            (m0 & (uint32_t)table[0].xy2d.v[i]) | (m1 & (uint32_t)table[1].xy2d.v[i]) |
            (m2 & (uint32_t)table[2].xy2d.v[i]) | (m3 & (uint32_t)table[3].xy2d.v[i]) |
            (m4 & (uint32_t)table[4].xy2d.v[i]) | (m5 & (uint32_t)table[5].xy2d.v[i]) |
            (m6 & (uint32_t)table[6].xy2d.v[i]) | (m7 & (uint32_t)table[7].xy2d.v[i]);
        uint32_t diff = neg_mask & (yp ^ ym);

        t->yplusx.v[i] = (int32_t)(yp ^ diff);
        t->yminusx.v[i] = (int32_t)(ym ^ diff);
        t->xy2d.v[i] = (int32_t)((xy ^ neg_mask) + neg_bit);
    }
}
#endif

/**
 * @brief Constant-time select comb table entry by absolute index.
 * @internal
 * @param t T parameter.
 * @param table Table input.
 * @param abs_index Abs index.
 */
static NOXTLS_UNUSED_ATTR void ge25519_comb_select(ge25519_precomp_native_t *t,
                                const ge25519_precomp_native_t table[NOXTLS_ED25519_COMB_POINTS],
                                unsigned int abs_index)
{
#if NOXTLS_ED25519_FE_IS_REF10 && (NOXTLS_ED25519_COMB_POINTS == 8U)
    uint32_t m0 = 0U - ge25519_ct_eq_u32(abs_index, 0U);
    uint32_t m1 = 0U - ge25519_ct_eq_u32(abs_index, 1U);
    uint32_t m2 = 0U - ge25519_ct_eq_u32(abs_index, 2U);
    uint32_t m3 = 0U - ge25519_ct_eq_u32(abs_index, 3U);
    uint32_t m4 = 0U - ge25519_ct_eq_u32(abs_index, 4U);
    uint32_t m5 = 0U - ge25519_ct_eq_u32(abs_index, 5U);
    uint32_t m6 = 0U - ge25519_ct_eq_u32(abs_index, 6U);
    uint32_t m7 = 0U - ge25519_ct_eq_u32(abs_index, 7U);
    uint32_t i;

    /* Single-pass constant-time mask-OR across all 8 entries (30 stores vs 240). */
    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        t->yplusx.v[i] = (int32_t)(
            (m0 & (uint32_t)table[0].yplusx.v[i]) | (m1 & (uint32_t)table[1].yplusx.v[i]) |
            (m2 & (uint32_t)table[2].yplusx.v[i]) | (m3 & (uint32_t)table[3].yplusx.v[i]) |
            (m4 & (uint32_t)table[4].yplusx.v[i]) | (m5 & (uint32_t)table[5].yplusx.v[i]) |
            (m6 & (uint32_t)table[6].yplusx.v[i]) | (m7 & (uint32_t)table[7].yplusx.v[i]));
        t->yminusx.v[i] = (int32_t)(
            (m0 & (uint32_t)table[0].yminusx.v[i]) | (m1 & (uint32_t)table[1].yminusx.v[i]) |
            (m2 & (uint32_t)table[2].yminusx.v[i]) | (m3 & (uint32_t)table[3].yminusx.v[i]) |
            (m4 & (uint32_t)table[4].yminusx.v[i]) | (m5 & (uint32_t)table[5].yminusx.v[i]) |
            (m6 & (uint32_t)table[6].yminusx.v[i]) | (m7 & (uint32_t)table[7].yminusx.v[i]));
        t->xy2d.v[i] = (int32_t)(
            (m0 & (uint32_t)table[0].xy2d.v[i]) | (m1 & (uint32_t)table[1].xy2d.v[i]) |
            (m2 & (uint32_t)table[2].xy2d.v[i]) | (m3 & (uint32_t)table[3].xy2d.v[i]) |
            (m4 & (uint32_t)table[4].xy2d.v[i]) | (m5 & (uint32_t)table[5].xy2d.v[i]) |
            (m6 & (uint32_t)table[6].xy2d.v[i]) | (m7 & (uint32_t)table[7].xy2d.v[i]));
    }
#else
    uint32_t j;

    ge25519_precomp_0(t);
    for(j = 0U; j < NOXTLS_ED25519_COMB_POINTS; j++) {
        ge25519_precomp_cmov(t, &table[j],
                             ge25519_ct_equal_u8((uint8_t)abs_index, (uint8_t)j));
    }
#endif
}

#if !NOXTLS_ED25519_READONLY_COMB
/**
 * @brief Build Hamburg signed multi-comb tables for base point B.
 * @internal
 *
 * Builds Duif precomp entries for each comb block from tooth powers of B
 * (Mike Hamburg, ePrint 2012/309).
 *
 * @return Success or failure.
 */
static noxtls_return_t ge25519_comb_init(void)
{
    ge25519_pt_t B_pt;
    ge25519_n_t p;
    ge25519_n_t tooth_powers[NOXTLS_ED25519_COMB_TEETH];
    ge25519_n_t points[NOXTLS_ED25519_COMB_POINTS];
    ge25519_n_t sum;
    ge25519_n_t u;
    uint32_t block;
    uint32_t tooth;
    uint32_t spacing;
    uint32_t size;
    uint32_t j;
    uint32_t idx;

    if(NOXTLS_ONCE_DONE(&g_base_comb_ready)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_INIT);
    if(g_base_comb_ready != 0U) {
        NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
        return NOXTLS_RETURN_SUCCESS;
    }

    if(ge25519_decode(&B_pt, ed25519_B_encoded) != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
        return NOXTLS_RETURN_FAILED;
    }
    ge25519_n_from_pt(&p, &B_pt);

    for(block = 0U; block < NOXTLS_ED25519_COMB_BLOCKS; block++) {
        for(tooth = 0U; tooth < NOXTLS_ED25519_COMB_TEETH; tooth++) {
            if(tooth == 0U) {
                sum = p;
            } else {
                u = p;
                ge25519_n_add(&sum, &sum, &u);
            }

            ge25519_n_dbl(&p, &p);
            tooth_powers[tooth] = p;

            if((block + tooth) !=
               (NOXTLS_ED25519_COMB_BLOCKS + NOXTLS_ED25519_COMB_TEETH - 2U)) {
                for(spacing = 1U; spacing < NOXTLS_ED25519_COMB_SPACING; spacing++) {
                    ge25519_n_dbl(&p, &p);
                }
            }
        }

        ge25519_n_neg(&sum, &sum);
        points[0] = sum;

        static const uint32_t powers_of_two[8] = {1U, 2U, 4U, 8U, 16U, 32U, 64U, 128U};
        idx = 1U;
        for(tooth = 0U; tooth < (NOXTLS_ED25519_COMB_TEETH - 1U); tooth++) {
            size = powers_of_two[tooth];
            for(j = 0U; j < size; j++, idx++) {
                ge25519_n_add(&points[idx], &points[idx - size], &tooth_powers[tooth]);
            }
        }

        for(j = 0U; j < NOXTLS_ED25519_COMB_POINTS; j++) {
            ge25519_n_to_affine(&points[j]);
            ge25519_n_to_precomp(&g_base_comb[block][j], &points[j]);
        }
    }

    NOXTLS_ONCE_SET(&g_base_comb_ready);
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* !NOXTLS_ED25519_READONLY_COMB */

/**
 * @brief Fixed-base R = s*B using Hamburg signed multi-comb (ePrint 2012/309).
 * @internal
 *
 * Supports (8,4,8) with per-limb tooth shuffle, or general (B,T,S) via bit extract.
 * Sign is applied to the Duif precomp (swap y±x, negate 2dxy).
 *
 * @param[out] r Extended result.
 * @param[in] s_le Little-endian scalar.
 */
static void ge25519_n_scalarmult_base_comb(ge25519_n_t *r,
                                           const uint8_t *s_le)
{
    uint32_t n[9];
    ge25519_precomp_native_t t;
    ge25519_p1p1_t p1;
    uint32_t block;
    unsigned int sign;
    unsigned int abs_index;

    ge25519_to_signed_digits_comb(n, s_le);
#if (NOXTLS_ED25519_COMB_TEETH * NOXTLS_ED25519_COMB_SPACING) == 32U
    {
        int32_t c_off;
        uint32_t w;
        ge25519_p2_t p2;

        ge25519_group_comb_bits(n);
        ge25519_n_zero(r);

        c_off = (int32_t)((NOXTLS_ED25519_COMB_SPACING - 1U) * NOXTLS_ED25519_COMB_TEETH);
        for(;;) {
            for(block = 0U; block < NOXTLS_ED25519_COMB_BLOCKS; block++) {
                /* c_off is a public loop index (28, 24, ..., 0), not secret. */
                w = n[block] >> (uint32_t)c_off;
                sign = (w >> (NOXTLS_ED25519_COMB_TEETH - 1U)) & 1U;
                abs_index = (w ^ (0U - sign)) & NOXTLS_ED25519_COMB_MASK;

#if NOXTLS_ED25519_READONLY_COMB && !NOXTLS_ED25519_FE_IS_REF10
                ge25519_comb_select_ref10(&t, g_base_comb[block], abs_index);
                ge25519_precomp_cneg(&t, sign);
#elif NOXTLS_ED25519_FE_IS_REF10 && (NOXTLS_ED25519_COMB_POINTS == 8U)
                ge25519_comb_select_cneg(&t, g_base_comb[block], abs_index, sign);
#else
                ge25519_comb_select(&t, g_base_comb[block], abs_index);
                ge25519_precomp_cneg(&t, sign);
#endif

                ge25519_madd(&p1, r, &t);
                if((block + 1U < NOXTLS_ED25519_COMB_BLOCKS) || (c_off == 0)) {
                    ge25519_p1p1_to_n(r, &p1);
                }
            }

            c_off -= (int32_t)NOXTLS_ED25519_COMB_TEETH;
            if(c_off < 0) {
                break;
            }
            ge25519_p1p1_to_p2(&p2, &p1);
            ge25519_p2_dbl_p1p1(&p1, &p2);
            ge25519_p1p1_to_n(r, &p1);
        }
        noxtls_secure_zero(&p2, sizeof(p2));
    }
#else
    {
        int32_t spacing;
        uint32_t tooth;
        unsigned int teeth;
        unsigned int pos;

        ge25519_n_zero(r);
        for(spacing = (int32_t)NOXTLS_ED25519_COMB_SPACING - 1; spacing >= 0; spacing--) {
            for(block = 0U; block < NOXTLS_ED25519_COMB_BLOCKS; block++) {
                teeth = 0U;
                for(tooth = 0U; tooth < NOXTLS_ED25519_COMB_TEETH; tooth++) {
                    pos = (block * NOXTLS_ED25519_COMB_TEETH * NOXTLS_ED25519_COMB_SPACING) +
                          (tooth * NOXTLS_ED25519_COMB_SPACING) + (uint32_t)spacing;
                    teeth |= ge25519_limb_bit(n, pos) << tooth;
                }
                sign = (teeth >> (NOXTLS_ED25519_COMB_TEETH - 1U)) & 1U;
                abs_index = (teeth ^ (0U - sign)) & NOXTLS_ED25519_COMB_MASK;

#if NOXTLS_ED25519_READONLY_COMB && !NOXTLS_ED25519_FE_IS_REF10
                ge25519_comb_select_ref10(&t, g_base_comb[block], abs_index);
#else
                ge25519_comb_select(&t, g_base_comb[block], abs_index);
#endif
                ge25519_precomp_cneg(&t, sign);

                ge25519_madd(&p1, r, &t);
                ge25519_p1p1_to_n(r, &p1);
            }
            if(spacing > 0) {
                ge25519_n_dbl(r, r);
            }
        }
    }
#endif
    noxtls_secure_zero(n, sizeof(n));
    noxtls_secure_zero(&t, sizeof(t));
    noxtls_secure_zero(&p1, sizeof(p1));
}
#endif /* !SMALL_BASE */

#if defined(NOXTLS_ED25519_SMALL_BASE)
/**
 * @internal
 * @brief Ed25519 group element base table small init.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ge25519_base_table_small_init(void)
{
#if NOXTLS_ED25519_READONLY_SMALL_BASE
    return NOXTLS_RETURN_SUCCESS;
#else
    ge25519_pt_t B_pt;
    ge25519_n_t B_n;

    if(NOXTLS_ONCE_DONE(&g_base_table_small_ready)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_INIT);
    if(g_base_table_small_ready != 0U) {
        NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ge25519_decode(&B_pt, ed25519_B_encoded) != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
        return NOXTLS_RETURN_FAILED;
    }
    ge25519_n_from_pt(&B_n, &B_pt);
    ge25519_n_precompute_table(g_base_table_small, &B_n);
    NOXTLS_ONCE_SET(&g_base_table_small_ready);
    NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_INIT);
    return NOXTLS_RETURN_SUCCESS;
#endif
}
#endif /* NOXTLS_ED25519_SMALL_BASE */

/**
 * @brief Build ref10-style slide digits in [-max_abs,max_abs] (variable-time, for verify).
 * @internal
 *
 * @param[out] r 256 signed slide digits (zero or odd).
 * @param[in] a Little-endian scalar.
 * @param[in] max_abs Largest absolute digit (2 * table entries - 1).
 */
static void ge25519_slide(int8_t r[NOXTLS_ED25519_SCALAR_BIT_LENGTH],
                          const uint8_t *a,
                          int32_t max_abs)
{
    int32_t i;
    int32_t b;
    int32_t k;
    static const int32_t powers_of_two[7] = {1, 2, 4, 8, 16, 32, 64};

    for(i = 0; i < (int32_t)NOXTLS_ED25519_SCALAR_BIT_LENGTH; i++) {
        uint32_t i_u = (uint32_t)i;
        uint32_t bit = ge25519_shift_right((uint32_t)a[i_u >> 3U], i_u & 7U) & 1U;
        r[i] = (int8_t)bit;
    }

    for(i = 0; i < (int32_t)NOXTLS_ED25519_SCALAR_BIT_LENGTH; i++) {
        if(r[i] == 0) {
            continue;
        }
        for(b = 1; b <= 6 && (i + b) < (int32_t)NOXTLS_ED25519_SCALAR_BIT_LENGTH; b++) {
            if(r[i + b] == 0) {
                continue;
            }
            if(r[i] + ((int32_t)r[i + b] * powers_of_two[b]) <= max_abs) {
                r[i] = (int8_t)(r[i] + ((int32_t)r[i + b] * powers_of_two[b]));
                r[i + b] = 0;
            } else if(r[i] - ((int32_t)r[i + b] * powers_of_two[b]) >= -max_abs) {
                r[i] = (int8_t)(r[i] - ((int32_t)r[i + b] * powers_of_two[b]));
                for(k = i + b; k < (int32_t)NOXTLS_ED25519_SCALAR_BIT_LENGTH; k++) {
                    if(r[k] == 0) {
                        r[k] = 1;
                        break;
                    }
                    r[k] = 0;
                }
            } else {
                /* This digit cannot be combined within the slide range. */
                break;
            }
        }
    }
}

/**
 * @brief Ed25519 group element scalar mult.
 * @param R R parameter.
 * @param s_le S little-endian input.
 * @param P P input.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t ge25519_scalar_mult(ge25519_pt_t *R,
                                    const uint8_t *s_le,
                                    const ge25519_pt_t *P)
{
    ge25519_n_t p_n;
    ge25519_n_t r_n;
    ge25519_n_t *table;
    const size_t table_bytes =
        (size_t)NOXTLS_ED25519_SCALAR_TABLE_ENTRIES * sizeof(ge25519_n_t);

    table = (ge25519_n_t *)NOXTLS_MALLOC(table_bytes);
    if(table == NULL) {
        /* Report the failure: the identity written here is not s * P. */
        ge25519_n_zero(&r_n);
        ge25519_n_to_pt(R, &r_n);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    ge25519_n_from_pt(&p_n, P);
    ge25519_n_precompute_table(table, &p_n);
    ge25519_n_scalarmult_windowed(&r_n, s_le, table);
    ge25519_n_to_pt(R, &r_n);
    NOXTLS_SECURE_FREE(table, table_bytes);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Ed25519 group element scalarmult base.
 * @param R R parameter.
 * @param s_le S little-endian input.
 */
void ge25519_scalarmult_base(ge25519_pt_t *R,
                             const uint8_t *s_le)
{
    ge25519_n_t r_n;

    ge25519_scalarmult_base_n(&r_n, s_le);
    ge25519_n_to_pt(R, &r_n);
}

/**
 * @brief Convert p1p1 straight to cached form (p1p1_to_n then n_to_cached).
 * @internal
 *
 * Same field operations in the same order as the two-step conversion,
 * without an extended-point temporary.
 *
 * @param[out] r Cached point.
 * @param[in] p Completed intermediate.
 */
static NOXTLS_ED25519_NOINLINE void ge25519_p1p1_to_cached(ge25519_cached_t *r,
                                                           const ge25519_p1p1_t *p)
{
    fe25519_native_t x;
    fe25519_native_t y;
    fe25519_native_t t;

    fe25519_native_mul(&x, &p->X, &p->T);
    fe25519_native_mul(&y, &p->Y, &p->Z);
    fe25519_native_mul(&r->Z, &p->Z, &p->T);
    fe25519_native_mul(&t, &p->X, &p->Y);
    ge_fe_add(&r->YplusX, &y, &x);
    ge_fe_sub(&r->YminusX, &y, &x);
    fe25519_native_mul(&r->T2d, &t, &g_ed25519_d2);
}

/**
 * @brief Native double-scalar: R = [a]P + [b]B (ref10 ge_double_scalarmult_vartime).
 *
 * Uses a projective (p2) accumulator with p2_dbl + p1p1_to_p2 on the hot path.
 * Result X:Y:Z are projective; T is set to X*Y (valid once Z=1 after encode path).
 * The [a]P digits use the stack table of NOXTLS_ED25519_VERIFY_A_ODD_COUNT
 * odd multiples; the [b]B digits use the NOXTLS_ED25519_SLIDE_ODD_COUNT-entry
 * odd-B table. Variable time: verify-only, all inputs public.
 *
 * @param[out] R Native result (projective X,Y,Z sufficient for encode).
 * @param[in] a_le Little-endian scalar for @p P.
 * @param[in] P Native variable base.
 * @param[in] b_le Little-endian scalar for base point B.
 */
void ge25519_double_scalarmult_n(ge25519_n_t *R,
                                        const uint8_t *a_le,
                                        const ge25519_n_t *P,
                                        const uint8_t *b_le)
{
    int8_t aslide[NOXTLS_ED25519_SCALAR_BIT_LENGTH];
    int8_t bslide[NOXTLS_ED25519_SCALAR_BIT_LENGTH];
    ge25519_cached_t Ai[NOXTLS_ED25519_VERIFY_A_ODD_COUNT];
    ge25519_n_t u;
    ge25519_p2_t r;
    ge25519_p1p1_t t;
    int32_t i;
    uint32_t j;

    if(ge25519_base_odd_init() != NOXTLS_RETURN_SUCCESS) {
        ge25519_n_zero(R);
        return;
    }

    ge25519_slide(aslide, a_le, NOXTLS_ED25519_VERIFY_A_MAX_ABS);
    ge25519_slide(bslide, b_le, (int32_t)NOXTLS_ED25519_SLIDE_MAX_ABS);

    /* Ai[j] = (2j+1)P; u holds 2P while the table is built. */
    ge25519_n_to_cached(&Ai[0], P);
    ge25519_n_dbl_p1p1(&t, P);
    ge25519_p1p1_to_n(&u, &t);
    for(j = 1U; j < NOXTLS_ED25519_VERIFY_A_ODD_COUNT; j++) {
        ge25519_add_cached(&t, &u, &Ai[j - 1U]);
        ge25519_p1p1_to_cached(&Ai[j], &t);
    }

    ge25519_p2_0(&r);

    for(i = (int32_t)NOXTLS_ED25519_SCALAR_BIT_LENGTH - 1; i >= 0; i--) {
        if((aslide[i] != 0) || (bslide[i] != 0)) {
            break;
        }
    }

    for(; i >= 0; i--) {
        ge25519_p2_dbl_p1p1(&t, &r);

        if(aslide[i] > 0) {
            ge25519_p1p1_to_n(&u, &t);
            ge25519_add_cached(&t, &u, &Ai[aslide[i] / 2]);
        } else if(aslide[i] < 0) {
            ge25519_p1p1_to_n(&u, &t);
            ge25519_sub_cached(&t, &u, &Ai[(-aslide[i]) / 2]);
        } else {
            /* A zero digit contributes no point. */
        }

        if(bslide[i] > 0) {
            ge25519_p1p1_to_n(&u, &t);
#if NOXTLS_ED25519_READONLY_TABLES && !NOXTLS_ED25519_FE_IS_REF10
            {
                ge25519_precomp_native_t b_pre;
                ge25519_precomp_from_ref10(&b_pre, &g_base_odd[bslide[i] / 2]);
                ge25519_madd(&t, &u, &b_pre);
            }
#else
            ge25519_madd(&t, &u, &g_base_odd[bslide[i] / 2]);
#endif
        } else if(bslide[i] < 0) {
            ge25519_p1p1_to_n(&u, &t);
#if NOXTLS_ED25519_READONLY_TABLES && !NOXTLS_ED25519_FE_IS_REF10
            {
                ge25519_precomp_native_t b_pre;
                ge25519_precomp_from_ref10(&b_pre, &g_base_odd[(-bslide[i]) / 2]);
                ge25519_msub(&t, &u, &b_pre);
            }
#else
            ge25519_msub(&t, &u, &g_base_odd[(-bslide[i]) / 2]);
#endif
        } else {
            /* A zero digit contributes no point. */
        }

        ge25519_p1p1_to_p2(&r, &t);
    }

    /* Projective result; T=X*Y is unused by encode_n (uses X/Z, Y/Z only). */
    fe25519_native_copy(&R->X, &r.X);
    fe25519_native_copy(&R->Y, &r.Y);
    fe25519_native_copy(&R->Z, &r.Z);
    fe25519_native_mul(&R->T, &r.X, &r.Y);
}

/**
 * @brief Ed25519 group element double scalarmult.
 * @param R R parameter.
 * @param a_le A little-endian input.
 * @param P P input.
 * @param b_le B little-endian input.
 */
void ge25519_double_scalarmult(ge25519_pt_t *R,
                               const uint8_t *a_le,
                               const ge25519_pt_t *P,
                               const uint8_t *b_le)
{
    ge25519_n_t P_n;
    ge25519_n_t r_n;
    fe25519_native_t zinv;

    ge25519_n_from_pt(&P_n, P);
    ge25519_double_scalarmult_n(&r_n, a_le, &P_n, b_le);
    /* Affine for BE ABI so T = XY/Z holds. */
    fe25519_native_inv(&zinv, &r_n.Z);
    fe25519_native_mul(&r_n.X, &r_n.X, &zinv);
    fe25519_native_mul(&r_n.Y, &r_n.Y, &zinv);
    fe25519_native_one(&r_n.Z);
    fe25519_native_mul(&r_n.T, &r_n.X, &r_n.Y);
    ge25519_n_to_pt(R, &r_n);
}

/**
 * @brief Ed25519 group element decode n.
 * @param p P parameter.
 * @param enc Enc input.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t ge25519_decode_n(ge25519_n_t *p, const uint8_t *enc)
{
    /* RFC 8032 §5.1.3: recover x from compressed y and sign bit. */
    uint8_t y_le[NOXTLS_ED25519_FE25519_BYTES];
    uint8_t y_be[NOXTLS_ED25519_FE25519_BYTES];
    fe25519_native_t y;
    fe25519_native_t y2;
    fe25519_native_t u;
    fe25519_native_t v;
    fe25519_native_t v3;
    fe25519_native_t v7;
    fe25519_native_t uv7;
    fe25519_native_t x;
    fe25519_native_t x2;
    fe25519_native_t vx2;
    fe25519_native_t one;
    fe25519_native_t neg_u;
    unsigned int sign;

    if(p == NULL || enc == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    fe25519_native_one(&one);

    noxtls_copy_u8((uint8_t *)(void *)(y_le), (size_t)(NOXTLS_ED25519_FE25519_BYTES), (const uint8_t *)(const void *)(enc), (size_t)(NOXTLS_ED25519_FE25519_BYTES));
    sign = ((unsigned int)y_le[NOXTLS_ED25519_FE25519_BYTES - 1U] >> 7U);
    y_le[NOXTLS_ED25519_FE25519_BYTES - 1U] &= NOXTLS_ED25519_COMPRESSED_Y_SIGN_MASK;

    {
        uint32_t i;
        for(i = 0U; i < NOXTLS_ED25519_FE25519_BYTES; i++) {
            y_be[i] = y_le[NOXTLS_ED25519_FE25519_BYTES - 1U - i];
        }
    }
    if(ed25519_cmp_be(y_be, ed25519_p, NOXTLS_ED25519_FE25519_BYTES) >= 0) {
        return NOXTLS_RETURN_FAILED;
    }

    fe25519_native_from_le(&y, y_le);
    fe25519_native_sq(&y2, &y);
    fe25519_native_sub(&u, &y2, &one);
    fe25519_native_mul(&v, &y2, &g_ed25519_d);
    fe25519_native_add(&v, &v, &one);

    fe25519_native_sq(&v3, &v);
    fe25519_native_mul(&v3, &v3, &v);
    fe25519_native_sq(&v7, &v3);
    fe25519_native_mul(&v7, &v7, &v);
    fe25519_native_mul(&uv7, &u, &v7);
    fe25519_native_pow22523(&x, &uv7);
    fe25519_native_mul(&x, &x, &u);
    fe25519_native_mul(&x, &x, &v3);

    fe25519_native_sq(&x2, &x);
    fe25519_native_mul(&vx2, &v, &x2);
    if(fe25519_native_equal(&vx2, &u) == 0U) {
        fe25519_native_neg(&neg_u, &u);
        if(fe25519_native_equal(&vx2, &neg_u) == 0U) {
            return NOXTLS_RETURN_FAILED;
        }
        fe25519_native_mul(&x, &x, &g_ed25519_sqrtm1);
    }

    /* RFC 8032 5.1.3 step 4: x = 0 with x_0 = 1 is a non-canonical ("negative zero")
     * encoding and must be rejected. */
    if((fe25519_native_iszero(&x) != 0U) && (sign != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    if(fe25519_native_isnegative(&x) != sign) {
        fe25519_native_neg(&x, &x);
    }

    fe25519_native_copy(&p->X, &x);
    fe25519_native_copy(&p->Y, &y);
    fe25519_native_one(&p->Z);
    fe25519_native_mul(&p->T, &p->X, &p->Y);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Ed25519 group element decode.
 * @param p P parameter.
 * @param enc Enc input.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t ge25519_decode(ge25519_pt_t *p, const uint8_t *enc)
{
    ge25519_n_t pn;
    noxtls_return_t rc;

    if(p == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = ge25519_decode_n(&pn, enc);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ge25519_n_to_pt(p, &pn);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Ed25519 group element encode n.
 * @param enc Enc parameter.
 * @param p P input.
 */
void ge25519_encode_n(uint8_t *enc, const ge25519_n_t *p)
{
    /* RFC 8032 §5.1.2: compress (x,y) with sign(x) in high bit of y encoding. */
    fe25519_native_t zinv;
    fe25519_native_t x;
    fe25519_native_t y;

    fe25519_native_inv(&zinv, &p->Z);
    fe25519_native_mul(&x, &p->X, &zinv);
    fe25519_native_mul(&y, &p->Y, &zinv);
    fe25519_native_to_le(enc, &y);
    enc[NOXTLS_ED25519_FE25519_BYTES - 1U] |=
        (uint8_t)(fe25519_native_isnegative(&x) << 7);
    /* Z^-1 with the public encoding reveals the projective point. */
    noxtls_secure_zero(&zinv, sizeof(zinv));
    noxtls_secure_zero(&x, sizeof(x));
    noxtls_secure_zero(&y, sizeof(y));
}

/**
 * @brief Ed25519 group element encode.
 * @param enc Enc parameter.
 * @param p P input.
 */
void ge25519_encode(uint8_t *enc, const ge25519_pt_t *p)
{
    ge25519_n_t pn;

    ge25519_n_from_pt(&pn, p);
    ge25519_encode_n(enc, &pn);
}

/**
 * @brief Ed25519 group element scalarmult base n.
 * @param R R parameter.
 * @param s_le S little-endian input.
 */
void ge25519_scalarmult_base_n(ge25519_n_t *R,
                               const uint8_t *s_le)
{
#if defined(NOXTLS_ED25519_SMALL_BASE)
    if(ge25519_base_table_small_init() != NOXTLS_RETURN_SUCCESS) {
        ge25519_n_zero(R);
        return;
    }
#if NOXTLS_ED25519_READONLY_SMALL_BASE && !NOXTLS_ED25519_FE_IS_REF10
    ge25519_n_scalarmult_windowed_ref10(R, s_le, g_base_table_small_ref10);
#else
    ge25519_n_scalarmult_windowed(R, s_le, g_base_table_small);
#endif
#else
#if !NOXTLS_ED25519_READONLY_COMB
    if(ge25519_comb_init() != NOXTLS_RETURN_SUCCESS) {
        ge25519_n_zero(R);
        return;
    }
#endif
    ge25519_n_scalarmult_base_comb(R, s_le);
#endif
}

#if defined(NOXTLS_ED25519_DUMP_BASE)
#include <stdio.h>

/**
 * @brief Host-only helper: print one field element as a C initializer.
 * @internal
 * @param out Output buffer or value.
 * @param f F input.
 */
static void ge25519_dump_fe(FILE *out, const fe25519_native_t *f)
{
    uint32_t i;
    fputc('{', out);
    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i++) {
        if(i != 0U) {
            fputc(',', out);
        }
        fprintf(out, "%d", (int)f->v[i]);
    }
    fputc('}', out);
}

/**
 * @brief Host-only helper: print one Duif precomp as a C initializer.
 * @internal
 * @param out Output buffer or value.
 * @param p P input.
 */
static void ge25519_dump_precomp(FILE *out, const ge25519_precomp_native_t *p)
{
    fputs("    {\n      ", out);
    ge25519_dump_fe(out, &p->yplusx);
    fputs(",\n      ", out);
    ge25519_dump_fe(out, &p->yminusx);
    fputs(",\n      ", out);
    ge25519_dump_fe(out, &p->xy2d);
    fputs("\n    }", out);
}

/**
 * @brief Emit flash-resident Bi[32][8] and odd-B tables to stdout.
 * @return 0 on success.
 */
int main(void)
{
    uint32_t i;
    uint32_t j;

#ifndef NOXTLS_ED25519_SMALL_BASE
    if(ge25519_base_bi_init() != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
#endif
    if(ge25519_base_odd_init() != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }

    fputs("/* Generated by NOXTLS_ED25519_DUMP_BASE - Bi[i][j]=(j+1)*256^i*B */\n", stdout);
#ifndef NOXTLS_ED25519_SMALL_BASE
    fputs("static const ge25519_precomp_t g_base_bi"
          "[NOXTLS_ED25519_BASE_POS_COUNT][NOXTLS_ED25519_BASE_ODD_COUNT] = {\n",
          stdout);
    for(i = 0U; i < NOXTLS_ED25519_BASE_POS_COUNT; i++) {
        fputs("  {\n", stdout);
        for(j = 0U; j < NOXTLS_ED25519_BASE_ODD_COUNT; j++) {
            ge25519_dump_precomp(stdout, &g_base_bi[i][j]);
            fputs((j + 1U < NOXTLS_ED25519_BASE_ODD_COUNT) ? ",\n" : "\n", stdout);
        }
        fputs((i + 1U < NOXTLS_ED25519_BASE_POS_COUNT) ? "  },\n" : "  }\n", stdout);
    }
    fputs("};\n\n", stdout);
#endif
    fputs("static const ge25519_precomp_t g_base_odd"
          "[NOXTLS_ED25519_SLIDE_ODD_COUNT] = {\n",
          stdout);
    for(j = 0U; j < NOXTLS_ED25519_SLIDE_ODD_COUNT; j++) {
        ge25519_dump_precomp(stdout, &g_base_odd[j]);
        fputs((j + 1U < NOXTLS_ED25519_SLIDE_ODD_COUNT) ? ",\n" : "\n", stdout);
    }
    fputs("};\n", stdout);
    return 0;
}
#endif /* NOXTLS_ED25519_DUMP_BASE */

#endif /* NOXTLS_FEATURE_ED25519 */

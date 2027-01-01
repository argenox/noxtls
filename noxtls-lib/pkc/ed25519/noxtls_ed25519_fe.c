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
* File:    noxtls_ed25519_fe.c
* Summary: Native GF(2^255-19) field arithmetic for Ed25519
*
*
*****************************************************************************/

/**
 * @file noxtls_ed25519_fe.c
 * @brief Native limb field-element operations for Ed25519 (RFC 8032).
 * @ingroup noxtls_ed25519
 */

#include "common/noxtls_ct.h"
#include <string.h>

#include "noxtls_ed25519_config.h"
#include "noxtls_ed25519_fe.h"
#include "noxtls_common.h"

/* Field / group / scalar code is used only by Ed25519 (X25519 has its own field
 * arithmetic), so the whole unit compiles to nothing when Ed25519 is disabled. */
#if NOXTLS_FEATURE_ED25519

/**
 * @brief Swap endianness of a 32-byte field element (LE <-> BE).
 * @internal
 *
 * @param[out] dst Destination bytes.
 * @param[in] src Source bytes.
 */
static void fe25519_swap_endian32(uint8_t *dst,
                                  const uint8_t *src)
{
    uint32_t i;
    for(i = 0U; i < NOXTLS_ED25519_FE25519_BYTES; i++) {
        dst[i] = src[NOXTLS_ED25519_FE25519_BYTES - 1U - i];
    }
}

/**
 * @brief GF(2^255-19) field element native copy.
 * @param dst Dst output buffer.
 * @param src Src input.
 */
void fe25519_native_copy(fe25519_native_t *dst, const fe25519_native_t *src)
{
    *dst = *src;
}

/**
 * @brief GF(2^255-19) field element native zero.
 * @param a A parameter.
 */
void fe25519_native_zero(fe25519_native_t *a)
{
    noxtls_secure_zero(a, (size_t)(sizeof(*a)));
}

#if NOXTLS_ED25519_FE_USE_PACKED_ASM

#include "noxtls_fe25519_asm.h"

/**
 * @brief GF(2^255-19) field element native one.
 * @param a A parameter.
 */
void fe25519_native_one(fe25519_native_t *a)
{
    uint32_t i;
    a->v[0U] = 1U;
    for(i = 1U; i < 8U; i += 1U) {
        a->v[i] = 0U;
    }
}

/**
 * @brief GF(2^255-19) field element native from little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void fe25519_native_from_le(fe25519_native_t *out, const uint8_t *in)
{
    uint32_t i;
    for(i = 0U; i < 8U; i += 1U) {
        const uint32_t o = 4U * i;
        out->v[i] = ((uint32_t)in[o]) |
                    ((uint32_t)in[o + 1U] << 8U) |
                    ((uint32_t)in[o + 2U] << 16U) |
                    ((uint32_t)in[o + 3U] << 24U);
    }
    out->v[7U] &= 0x7FFFFFFFU;
}

/**
 * @brief GF(2^255-19) field element native to little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void fe25519_native_to_le(uint8_t *out, const fe25519_native_t *in)
{
    uint32_t t[8U];
    uint32_t tmp[8U];
    uint32_t pass;
    uint32_t i;
    uint64_t c;
    uint32_t q;
    uint32_t mask;

    for(i = 0U; i < 8U; i += 1U) {
        t[i] = in->v[i];
    }
    for(pass = 0U; pass < 2U; pass += 1U) {
        uint32_t top = t[7U] >> 31U;
        c = (uint64_t)top * 19ULL;
        t[7U] &= 0x7FFFFFFFU;
        for(i = 0U; i < 8U; i += 1U) {
            c += (uint64_t)t[i];
            t[i] = (uint32_t)c;
            c >>= 32U;
        }
    }
    c = 19ULL;
    for(i = 0U; i < 8U; i += 1U) {
        c += (uint64_t)t[i];
        tmp[i] = (uint32_t)c;
        c >>= 32U;
    }
    q = tmp[7U] >> 31U;
    mask = 0U - q;
    for(i = 0U; i < 8U; i += 1U) {
        t[i] = (t[i] & ~mask) | (tmp[i] & mask);
    }
    t[7U] &= 0x7FFFFFFFU;

    for(i = 0U; i < 8U; i += 1U) {
        const uint32_t o = 4U * i;
        out[o]      = (uint8_t)(t[i] & 0xFFU);
        out[o + 1U] = (uint8_t)((t[i] >> 8U) & 0xFFU);
        out[o + 2U] = (uint8_t)((t[i] >> 16U) & 0xFFU);
        out[o + 3U] = (uint8_t)((t[i] >> 24U) & 0xFFU);
    }
    noxtls_secure_zero(t, sizeof(t));
    noxtls_secure_zero(tmp, sizeof(tmp));
}

/**
 * @brief GF(2^255-19) field element native from ref10.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void fe25519_native_from_ref10(fe25519_native_t *out,
                               const int32_t in[NOXTLS_ED25519_FE_LIMBS])
{
    const uint64_t m51 = UINT64_C(0x7FFFFFFFFFFFF);
    const int64_t bias0 = INT64_C(0x1FFFFFFFFFFFB4); /* 4 * (2^51 - 19) */
    const int64_t bias1 = INT64_C(0x1FFFFFFFFFFFFC); /* 4 * (2^51 - 1)  */
    int64_t s0 = bias0 + (int64_t)in[0U] + ((int64_t)in[1U] * INT64_C(67108864));
    int64_t s1 = bias1 + (int64_t)in[2U] + ((int64_t)in[3U] * INT64_C(67108864));
    int64_t s2 = bias1 + (int64_t)in[4U] + ((int64_t)in[5U] * INT64_C(67108864));
    int64_t s3 = bias1 + (int64_t)in[6U] + ((int64_t)in[7U] * INT64_C(67108864));
    int64_t s4 = bias1 + (int64_t)in[8U] + ((int64_t)in[9U] * INT64_C(67108864));
    uint64_t l0 = (uint64_t)s0;
    uint64_t l1 = (uint64_t)s1;
    uint64_t l2 = (uint64_t)s2;
    uint64_t l3 = (uint64_t)s3;
    uint64_t l4 = (uint64_t)s4;
    uint64_t c;
    uint64_t x0;
    uint64_t x1;
    uint64_t x2;
    uint64_t x3;

    c = l0 >> 51U; l0 &= m51; l1 += c;
    c = l1 >> 51U; l1 &= m51; l2 += c;
    c = l2 >> 51U; l2 &= m51; l3 += c;
    c = l3 >> 51U; l3 &= m51; l4 += c;
    c = l4 >> 51U; l4 &= m51; l0 += c * 19U;
    c = l0 >> 51U; l0 &= m51; l1 += c;
    c = l1 >> 51U; l1 &= m51; l2 += c;
    c = l2 >> 51U; l2 &= m51; l3 += c;
    c = l3 >> 51U; l3 &= m51; l4 += c;
    c = l4 >> 51U; l4 &= m51; l0 += c * 19U;

    x0 = l0 | (l1 << 51U);
    x1 = (l1 >> 13U) | (l2 << 38U);
    x2 = (l2 >> 26U) | (l3 << 25U);
    x3 = (l3 >> 39U) | (l4 << 12U);

    out->v[0U] = (uint32_t)x0;
    out->v[1U] = (uint32_t)(x0 >> 32U);
    out->v[2U] = (uint32_t)x1;
    out->v[3U] = (uint32_t)(x1 >> 32U);
    out->v[4U] = (uint32_t)x2;
    out->v[5U] = (uint32_t)(x2 >> 32U);
    out->v[6U] = (uint32_t)x3;
    out->v[7U] = (uint32_t)(x3 >> 32U);
}

/**
 * @brief GF(2^255-19) field element native add.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
void fe25519_native_add(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    uint32_t *r = out->v;
    const uint32_t *ap = a->v;
    const uint32_t *bp = b->v;
    uint32_t t0;
    uint32_t t1;
    uint32_t carry = 0U;
    const uint32_t zero = 0U;
    uint32_t c38;

    __asm__ volatile(
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "adds %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "adcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "adcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "adcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "adcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "adcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "adcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "adcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "adc %[c], %[z], %[z]\n\t"
        : [r] "+r"(r), [a] "+r"(ap), [b] "+r"(bp), [t0] "=&r"(t0), [t1] "=&r"(t1), [c] "=&r"(carry)
        : [z] "r"(zero)
        : "cc", "memory");
    c38 = carry * 38U;
    r = out->v;
    __asm__ volatile(
        "ldr %[t0], [%[r]]\n\t" "adds %[t0], %[t0], %[c38]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "adcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "adcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "adcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "adcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "adcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "adcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "adcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "adc %[c], %[z], %[z]\n\t"
        : [r] "+r"(r), [t0] "=&r"(t0), [c] "=&r"(carry)
        : [z] "r"(zero), [c38] "r"(c38)
        : "cc", "memory");
    out->v[0U] += carry * 38U;
}

/**
 * @brief GF(2^255-19) field element native sub.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
void fe25519_native_sub(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    uint32_t *r = out->v;
    const uint32_t *ap = a->v;
    const uint32_t *bp = b->v;
    uint32_t t0;
    uint32_t t1;
    uint32_t mask = 0U;
    const uint32_t zero = 0U;
    uint32_t b38;

    __asm__ volatile(
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "subs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "sbcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "sbcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "sbcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "sbcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "sbcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "sbcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[a]], #4\n\t" "ldr %[t1], [%[b]], #4\n\t" "sbcs %[t0], %[t0], %[t1]\n\t" "str %[t0], [%[r]], #4\n\t"
        "sbc %[m], %[z], %[z]\n\t"
        : [r] "+r"(r), [a] "+r"(ap), [b] "+r"(bp), [t0] "=&r"(t0), [t1] "=&r"(t1), [m] "=&r"(mask)
        : [z] "r"(zero)
        : "cc", "memory");
    b38 = mask & 38U;
    r = out->v;
    __asm__ volatile(
        "ldr %[t0], [%[r]]\n\t" "subs %[t0], %[t0], %[b38]\n\t" "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "sbcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "sbcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "sbcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "sbcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "sbcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "sbcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "ldr %[t0], [%[r]]\n\t" "sbcs %[t0], %[t0], %[z]\n\t"   "str %[t0], [%[r]], #4\n\t"
        "sbc %[m], %[z], %[z]\n\t"
        : [r] "+r"(r), [t0] "=&r"(t0), [m] "=&r"(mask)
        : [z] "r"(zero), [b38] "r"(b38)
        : "cc", "memory");
    out->v[0U] -= (mask & 38U);
}

/**
 * @brief GF(2^255-19) field element native neg.
 * @param out Output buffer or value.
 * @param a A input.
 */
void fe25519_native_neg(fe25519_native_t *out, const fe25519_native_t *a)
{
    static const fe25519_native_t zero_fe = {{ 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U }};
    fe25519_native_sub(out, &zero_fe, a);
}

/**
 * @brief GF(2^255-19) field element native mul.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
void fe25519_native_mul(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    fe25519_mul_asm(out->v, a->v, b->v);
}

/**
 * @brief GF(2^255-19) field element native sq.
 * @param out Output buffer or value.
 * @param a A input.
 */
void fe25519_native_sq(fe25519_native_t *out, const fe25519_native_t *a)
{
    fe25519_square_asm(out->v, a->v);
}

/**
 * @brief GF(2^255-19) field element native sq2.
 * @param out Output buffer or value.
 * @param a A input.
 */
void fe25519_native_sq2(fe25519_native_t *out, const fe25519_native_t *a)
{
    fe25519_square_asm(out->v, a->v);
    fe25519_native_add(out, out, out);
}

/**
 * @brief GF(2^255-19) field element native cmov.
 * @param f F parameter.
 * @param g G input.
 * @param b B parameter.
 */
void fe25519_native_cmov(fe25519_native_t *f, const fe25519_native_t *g, unsigned int b)
{
    uint32_t i;
    uint32_t mask = 0U - (uint32_t)(b & 1U);
    for(i = 0U; i < 8U; i += 1U) {
        f->v[i] ^= mask & (f->v[i] ^ g->v[i]);
    }
}

#elif NOXTLS_ED25519_USE_FE51

#define ED25519_FE51_MASK UINT64_C(0x7FFFFFFFFFFFF)
typedef unsigned __int128 ed25519_u128_t;

static const uint64_t s_ed25519_fe51_4p[5U] = {
    (ED25519_FE51_MASK - 18U) << 2U,
    ED25519_FE51_MASK << 2U,
    ED25519_FE51_MASK << 2U,
    ED25519_FE51_MASK << 2U,
    ED25519_FE51_MASK << 2U
};

/**
 * @internal
 * @brief GF(2^255-19) field element load64 little-endian.
 * @param src Src input.
 * @return Computed result or status value.
 */
static uint64_t fe25519_load64_le(const uint8_t *src)
{
    uint64_t v = 0U;
    uint32_t i;
    for(i = 0U; i < 8U; i += 1U) {
        v |= ((uint64_t)src[i]) << (8U * i);
    }
    return v;
}

/**
 * @internal
 * @brief GF(2^255-19) field element store64 little-endian.
 * @param dst Dst output buffer.
 * @param v V parameter.
 */
static void fe25519_store64_le(uint8_t *dst, uint64_t v)
{
    uint32_t i;
    for(i = 0U; i < 8U; i += 1U) {
        dst[i] = (uint8_t)(v >> (8U * i));
    }
}

/**
 * @internal
 * @brief GF(2^255-19) field element fe51 carry.
 * @param a A parameter.
 */
static inline void fe25519_fe51_carry(fe25519_native_t *a)
{
    uint64_t c;
    c = a->v[0U] >> 51U; a->v[0U] &= ED25519_FE51_MASK; a->v[1U] += c;
    c = a->v[1U] >> 51U; a->v[1U] &= ED25519_FE51_MASK; a->v[2U] += c;
    c = a->v[2U] >> 51U; a->v[2U] &= ED25519_FE51_MASK; a->v[3U] += c;
    c = a->v[3U] >> 51U; a->v[3U] &= ED25519_FE51_MASK; a->v[4U] += c;
    c = a->v[4U] >> 51U; a->v[4U] &= ED25519_FE51_MASK; a->v[0U] += c * 19U;
    c = a->v[0U] >> 51U; a->v[0U] &= ED25519_FE51_MASK; a->v[1U] += c;
}

/**
 * @brief GF(2^255-19) field element native one.
 * @param a A parameter.
 */
void fe25519_native_one(fe25519_native_t *a)
{
    a->v[0U] = 1U;
    a->v[1U] = 0U;
    a->v[2U] = 0U;
    a->v[3U] = 0U;
    a->v[4U] = 0U;
}

/**
 * @brief GF(2^255-19) field element native from little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void fe25519_native_from_le(fe25519_native_t *out, const uint8_t *in)
{
    uint64_t x0 = fe25519_load64_le(in);
    uint64_t x1 = fe25519_load64_le(&in[8U]);
    uint64_t x2 = fe25519_load64_le(&in[16U]);
    uint64_t x3 = fe25519_load64_le(&in[24U]);

    out->v[0U] = x0 & ED25519_FE51_MASK;
    out->v[1U] = ((x0 >> 51U) | (x1 << 13U)) & ED25519_FE51_MASK;
    out->v[2U] = ((x1 >> 38U) | (x2 << 26U)) & ED25519_FE51_MASK;
    out->v[3U] = ((x2 >> 25U) | (x3 << 39U)) & ED25519_FE51_MASK;
    out->v[4U] = (x3 >> 12U) & ED25519_FE51_MASK;
}

/**
 * @brief GF(2^255-19) field element native to little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void fe25519_native_to_le(uint8_t *out, const fe25519_native_t *in)
{
    fe25519_native_t t = *in;
    uint64_t q;
    uint64_t c;
    uint64_t x0;
    uint64_t x1;
    uint64_t x2;
    uint64_t x3;

    fe25519_fe51_carry(&t);
    fe25519_fe51_carry(&t);

    q = (t.v[0U] + 19U) >> 51U;
    q = (t.v[1U] + q) >> 51U;
    q = (t.v[2U] + q) >> 51U;
    q = (t.v[3U] + q) >> 51U;
    q = (t.v[4U] + q) >> 51U;

    t.v[0U] += 19U * q;
    c = t.v[0U] >> 51U; t.v[0U] &= ED25519_FE51_MASK;
    t.v[1U] += c; c = t.v[1U] >> 51U; t.v[1U] &= ED25519_FE51_MASK;
    t.v[2U] += c; c = t.v[2U] >> 51U; t.v[2U] &= ED25519_FE51_MASK;
    t.v[3U] += c; c = t.v[3U] >> 51U; t.v[3U] &= ED25519_FE51_MASK;
    t.v[4U] = (t.v[4U] + c) & ED25519_FE51_MASK;

    x0 = t.v[0U] | (t.v[1U] << 51U);
    x1 = (t.v[1U] >> 13U) | (t.v[2U] << 38U);
    x2 = (t.v[2U] >> 26U) | (t.v[3U] << 25U);
    x3 = (t.v[3U] >> 39U) | (t.v[4U] << 12U);

    fe25519_store64_le(out, x0);
    fe25519_store64_le(&out[8U], x1);
    fe25519_store64_le(&out[16U], x2);
    fe25519_store64_le(&out[24U], x3);
    noxtls_secure_zero(&t, sizeof(t));
}

/**
 * @brief GF(2^255-19) field element native from ref10.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void fe25519_native_from_ref10(fe25519_native_t *out,
                               const int32_t in[NOXTLS_ED25519_FE_LIMBS])
{
    const int64_t bias0 = (int64_t)s_ed25519_fe51_4p[0U];
    const int64_t bias1 = (int64_t)s_ed25519_fe51_4p[1U];

    out->v[0U] = (uint64_t)(bias0 + (int64_t)in[0U] + ((int64_t)in[1U] * INT64_C(67108864)));
    out->v[1U] = (uint64_t)(bias1 + (int64_t)in[2U] + ((int64_t)in[3U] * INT64_C(67108864)));
    out->v[2U] = (uint64_t)(bias1 + (int64_t)in[4U] + ((int64_t)in[5U] * INT64_C(67108864)));
    out->v[3U] = (uint64_t)(bias1 + (int64_t)in[6U] + ((int64_t)in[7U] * INT64_C(67108864)));
    out->v[4U] = (uint64_t)(bias1 + (int64_t)in[8U] + ((int64_t)in[9U] * INT64_C(67108864)));
    fe25519_fe51_carry(out);
}

/**
 * @brief GF(2^255-19) field element native add.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
void fe25519_native_add(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    out->v[0U] = a->v[0U] + b->v[0U];
    out->v[1U] = a->v[1U] + b->v[1U];
    out->v[2U] = a->v[2U] + b->v[2U];
    out->v[3U] = a->v[3U] + b->v[3U];
    out->v[4U] = a->v[4U] + b->v[4U];
    fe25519_fe51_carry(out);
}

/**
 * @brief GF(2^255-19) field element native sub.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
void fe25519_native_sub(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    out->v[0U] = (a->v[0U] + s_ed25519_fe51_4p[0U]) - b->v[0U];
    out->v[1U] = (a->v[1U] + s_ed25519_fe51_4p[1U]) - b->v[1U];
    out->v[2U] = (a->v[2U] + s_ed25519_fe51_4p[2U]) - b->v[2U];
    out->v[3U] = (a->v[3U] + s_ed25519_fe51_4p[3U]) - b->v[3U];
    out->v[4U] = (a->v[4U] + s_ed25519_fe51_4p[4U]) - b->v[4U];
    fe25519_fe51_carry(out);
}

/**
 * @brief GF(2^255-19) field element native neg.
 * @param out Output buffer or value.
 * @param a A input.
 */
void fe25519_native_neg(fe25519_native_t *out, const fe25519_native_t *a)
{
    out->v[0U] = s_ed25519_fe51_4p[0U] - a->v[0U];
    out->v[1U] = s_ed25519_fe51_4p[1U] - a->v[1U];
    out->v[2U] = s_ed25519_fe51_4p[2U] - a->v[2U];
    out->v[3U] = s_ed25519_fe51_4p[3U] - a->v[3U];
    out->v[4U] = s_ed25519_fe51_4p[4U] - a->v[4U];
    fe25519_fe51_carry(out);
}

/**
 * @brief GF(2^255-19) field element native mul.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
void fe25519_native_mul(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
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
    ed25519_u128_t h0 = ((ed25519_u128_t)f0 * g0) + ((ed25519_u128_t)f1 * g4_19) + ((ed25519_u128_t)f2 * g3_19) + ((ed25519_u128_t)f3 * g2_19) + ((ed25519_u128_t)f4 * g1_19);
    ed25519_u128_t h1 = ((ed25519_u128_t)f0 * g1) + ((ed25519_u128_t)f1 * g0) + ((ed25519_u128_t)f2 * g4_19) + ((ed25519_u128_t)f3 * g3_19) + ((ed25519_u128_t)f4 * g2_19);
    ed25519_u128_t h2 = ((ed25519_u128_t)f0 * g2) + ((ed25519_u128_t)f1 * g1) + ((ed25519_u128_t)f2 * g0) + ((ed25519_u128_t)f3 * g4_19) + ((ed25519_u128_t)f4 * g3_19);
    ed25519_u128_t h3 = ((ed25519_u128_t)f0 * g3) + ((ed25519_u128_t)f1 * g2) + ((ed25519_u128_t)f2 * g1) + ((ed25519_u128_t)f3 * g0) + ((ed25519_u128_t)f4 * g4_19);
    ed25519_u128_t h4 = ((ed25519_u128_t)f0 * g4) + ((ed25519_u128_t)f1 * g3) + ((ed25519_u128_t)f2 * g2) + ((ed25519_u128_t)f3 * g1) + ((ed25519_u128_t)f4 * g0);
    uint64_t c;

    c = (uint64_t)(h0 >> 51U); h1 += c; out->v[0U] = (uint64_t)h0 & ED25519_FE51_MASK;
    c = (uint64_t)(h1 >> 51U); h2 += c; out->v[1U] = (uint64_t)h1 & ED25519_FE51_MASK;
    c = (uint64_t)(h2 >> 51U); h3 += c; out->v[2U] = (uint64_t)h2 & ED25519_FE51_MASK;
    c = (uint64_t)(h3 >> 51U); h4 += c; out->v[3U] = (uint64_t)h3 & ED25519_FE51_MASK;
    c = (uint64_t)(h4 >> 51U);          out->v[4U] = (uint64_t)h4 & ED25519_FE51_MASK;
    out->v[0U] += c * 19U;
    c = out->v[0U] >> 51U; out->v[0U] &= ED25519_FE51_MASK;
    out->v[1U] += c;
}

/**
 * @brief GF(2^255-19) field element native sq.
 * @param out Output buffer or value.
 * @param a A input.
 */
void fe25519_native_sq(fe25519_native_t *out, const fe25519_native_t *a)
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
    ed25519_u128_t h0 = ((ed25519_u128_t)f0 * f0) + ((ed25519_u128_t)f1_38 * f4) + ((ed25519_u128_t)f2_38 * f3);
    ed25519_u128_t h1 = ((ed25519_u128_t)f0_2 * f1) + ((ed25519_u128_t)f2_38 * f4) + ((ed25519_u128_t)f3 * f3_19);
    ed25519_u128_t h2 = ((ed25519_u128_t)f0_2 * f2) + ((ed25519_u128_t)f1 * f1) + ((ed25519_u128_t)f3_38 * f4);
    ed25519_u128_t h3 = ((ed25519_u128_t)f0_2 * f3) + ((ed25519_u128_t)f1_2 * f2) + ((ed25519_u128_t)f4_19 * f4);
    ed25519_u128_t h4 = ((ed25519_u128_t)f0_2 * f4) + ((ed25519_u128_t)f1_2 * f3) + ((ed25519_u128_t)f2 * f2);
    uint64_t c;

    c = (uint64_t)(h0 >> 51U); h1 += c; out->v[0U] = (uint64_t)h0 & ED25519_FE51_MASK;
    c = (uint64_t)(h1 >> 51U); h2 += c; out->v[1U] = (uint64_t)h1 & ED25519_FE51_MASK;
    c = (uint64_t)(h2 >> 51U); h3 += c; out->v[2U] = (uint64_t)h2 & ED25519_FE51_MASK;
    c = (uint64_t)(h3 >> 51U); h4 += c; out->v[3U] = (uint64_t)h3 & ED25519_FE51_MASK;
    c = (uint64_t)(h4 >> 51U);          out->v[4U] = (uint64_t)h4 & ED25519_FE51_MASK;
    out->v[0U] += c * 19U;
    c = out->v[0U] >> 51U; out->v[0U] &= ED25519_FE51_MASK;
    out->v[1U] += c;
}

/**
 * @brief GF(2^255-19) field element native sq2.
 * @param out Output buffer or value.
 * @param a A input.
 */
void fe25519_native_sq2(fe25519_native_t *out, const fe25519_native_t *a)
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
    ed25519_u128_t h0 = ((ed25519_u128_t)f0 * f0) + ((ed25519_u128_t)f1_38 * f4) + ((ed25519_u128_t)f2_38 * f3);
    ed25519_u128_t h1 = ((ed25519_u128_t)f0_2 * f1) + ((ed25519_u128_t)f2_38 * f4) + ((ed25519_u128_t)f3 * f3_19);
    ed25519_u128_t h2 = ((ed25519_u128_t)f0_2 * f2) + ((ed25519_u128_t)f1 * f1) + ((ed25519_u128_t)f3_38 * f4);
    ed25519_u128_t h3 = ((ed25519_u128_t)f0_2 * f3) + ((ed25519_u128_t)f1_2 * f2) + ((ed25519_u128_t)f4_19 * f4);
    ed25519_u128_t h4 = ((ed25519_u128_t)f0_2 * f4) + ((ed25519_u128_t)f1_2 * f3) + ((ed25519_u128_t)f2 * f2);
    uint64_t c;

    h0 += h0;
    h1 += h1;
    h2 += h2;
    h3 += h3;
    h4 += h4;

    c = (uint64_t)(h0 >> 51U); h1 += c; out->v[0U] = (uint64_t)h0 & ED25519_FE51_MASK;
    c = (uint64_t)(h1 >> 51U); h2 += c; out->v[1U] = (uint64_t)h1 & ED25519_FE51_MASK;
    c = (uint64_t)(h2 >> 51U); h3 += c; out->v[2U] = (uint64_t)h2 & ED25519_FE51_MASK;
    c = (uint64_t)(h3 >> 51U); h4 += c; out->v[3U] = (uint64_t)h3 & ED25519_FE51_MASK;
    c = (uint64_t)(h4 >> 51U);          out->v[4U] = (uint64_t)h4 & ED25519_FE51_MASK;
    out->v[0U] += c * 19U;
    c = out->v[0U] >> 51U; out->v[0U] &= ED25519_FE51_MASK;
    out->v[1U] += c;
}

/**
 * @brief GF(2^255-19) field element native cmov.
 * @param f F parameter.
 * @param g G input.
 * @param b B parameter.
 */
void fe25519_native_cmov(fe25519_native_t *f, const fe25519_native_t *g, unsigned int b)
{
    uint32_t i;
    uint64_t mask = (uint64_t)0U - (uint64_t)(b & 1U);
    for(i = 0U; i < 5U; i += 1U) {
        f->v[i] ^= mask & (f->v[i] ^ g->v[i]);
    }
}

#else /* Portable 10-limb signed radix 2^25.5 (ref10) */

/* Arithmetic floor shifts used by the radix 2^25/2^26 carry schedule.
 * Secret values use only unsigned shifts and representable signed arithmetic. */
/**
 * @internal
 * @brief GF(2^255-19) field element asr25.
 * @param value Value parameter.
 * @return Computed result or status value.
 */
static inline int64_t fe25519_asr25(int64_t value)
{
    uint64_t bits = (uint64_t)value;
    uint64_t sign_mask = (uint64_t)0U - (bits >> 63U);
    return (int64_t)((bits >> 25U) | (sign_mask << 39U));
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
    uint64_t sign_mask = (uint64_t)0U - (bits >> 63U);
    return (int64_t)((bits >> 26U) | (sign_mask << 38U));
}

#if (defined(__ARM_ARCH_7EM__) || defined(__ARM_ARCH_8M_MAIN__)) && !defined(__clang__)
#define FE25519_HOT __attribute__((optimize("O3")))
#else
#define FE25519_HOT
#endif

/**
 * @internal
 * @brief GF(2^255-19) field element load32 little-endian.
 * @param src Src input.
 * @return Computed result or status value.
 */
static uint32_t fe25519_load32_le(const uint8_t *src)
{
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

/**
 * @internal
 * @brief Load 24 bits from a little-endian source.
 * @param src Src input.
 * @return Computed result or status value.
 */
static uint32_t fe25519_load24_le(const uint8_t *src)
{
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16);
}

/**
 * @brief GF(2^255-19) field element native from little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void fe25519_native_from_le(fe25519_native_t *out, const uint8_t *in)
{
    int64_t h0 = (int64_t)fe25519_load32_le(in);
    int64_t h1 = (int64_t)fe25519_load24_le(&in[4U]) * INT64_C(64);
    int64_t h2 = (int64_t)fe25519_load24_le(&in[7U]) * INT64_C(32);
    int64_t h3 = (int64_t)fe25519_load24_le(&in[10U]) * INT64_C(8);
    int64_t h4 = (int64_t)fe25519_load24_le(&in[13U]) * INT64_C(4);
    int64_t h5 = (int64_t)fe25519_load32_le(&in[16U]);
    int64_t h6 = (int64_t)fe25519_load24_le(&in[20U]) * INT64_C(128);
    int64_t h7 = (int64_t)fe25519_load24_le(&in[23U]) * INT64_C(32);
    int64_t h8 = (int64_t)fe25519_load24_le(&in[26U]) * INT64_C(16);
    uint32_t h9_raw = fe25519_load24_le(&in[29U]) & 0x7FFFFFU;
    int64_t h9 = (int64_t)h9_raw * INT64_C(4);
    int64_t carry;

    carry = fe25519_asr25((h9 + INT64_C(16777216)));
    h0 += carry * 19;
    h9 -= carry * INT64_C(33554432);
    carry = fe25519_asr25((h1 + INT64_C(16777216)));
    h2 += carry;
    h1 -= carry * INT64_C(33554432);
    carry = fe25519_asr25((h3 + INT64_C(16777216)));
    h4 += carry;
    h3 -= carry * INT64_C(33554432);
    carry = fe25519_asr25((h5 + INT64_C(16777216)));
    h6 += carry;
    h5 -= carry * INT64_C(33554432);
    carry = fe25519_asr25((h7 + INT64_C(16777216)));
    h8 += carry;
    h7 -= carry * INT64_C(33554432);

    carry = fe25519_asr26((h0 + INT64_C(33554432)));
    h1 += carry;
    h0 -= carry * INT64_C(67108864);
    carry = fe25519_asr26((h2 + INT64_C(33554432)));
    h3 += carry;
    h2 -= carry * INT64_C(67108864);
    carry = fe25519_asr26((h4 + INT64_C(33554432)));
    h5 += carry;
    h4 -= carry * INT64_C(67108864);
    carry = fe25519_asr26((h6 + INT64_C(33554432)));
    h7 += carry;
    h6 -= carry * INT64_C(67108864);
    carry = fe25519_asr26((h8 + INT64_C(33554432)));
    h9 += carry;
    h8 -= carry * INT64_C(67108864);

    out->v[0] = (int32_t)h0;
    out->v[1] = (int32_t)h1;
    out->v[2] = (int32_t)h2;
    out->v[3] = (int32_t)h3;
    out->v[4] = (int32_t)h4;
    out->v[5] = (int32_t)h5;
    out->v[6] = (int32_t)h6;
    out->v[7] = (int32_t)h7;
    out->v[8] = (int32_t)h8;
    out->v[9] = (int32_t)h9;
}

/**
 * @brief GF(2^255-19) field element native to little-endian.
 * @param out Output buffer or value.
 * @param in Input buffer or value.
 */
void fe25519_native_to_le(uint8_t *out, const fe25519_native_t *in)
{
    int64_t h0 = in->v[0];
    int64_t h1 = in->v[1];
    int64_t h2 = in->v[2];
    int64_t h3 = in->v[3];
    int64_t h4 = in->v[4];
    int64_t h5 = in->v[5];
    int64_t h6 = in->v[6];
    int64_t h7 = in->v[7];
    int64_t h8 = in->v[8];
    int64_t h9 = in->v[9];
    int64_t q;
    int64_t carry;

    q = fe25519_asr25(((19 * h9) + INT64_C(16777216)));
    q = fe25519_asr26((h0 + q));
    q = fe25519_asr25((h1 + q));
    q = fe25519_asr26((h2 + q));
    q = fe25519_asr25((h3 + q));
    q = fe25519_asr26((h4 + q));
    q = fe25519_asr25((h5 + q));
    q = fe25519_asr26((h6 + q));
    q = fe25519_asr25((h7 + q));
    q = fe25519_asr26((h8 + q));
    q = fe25519_asr25((h9 + q));

    h0 += 19 * q;

    carry = fe25519_asr26(h0);
    h1 += carry;
    h0 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h1);
    h2 += carry;
    h1 -= carry * INT64_C(33554432);
    carry = fe25519_asr26(h2);
    h3 += carry;
    h2 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h3);
    h4 += carry;
    h3 -= carry * INT64_C(33554432);
    carry = fe25519_asr26(h4);
    h5 += carry;
    h4 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h5);
    h6 += carry;
    h5 -= carry * INT64_C(33554432);
    carry = fe25519_asr26(h6);
    h7 += carry;
    h6 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h7);
    h8 += carry;
    h7 -= carry * INT64_C(33554432);
    carry = fe25519_asr26(h8);
    h9 += carry;
    h8 -= carry * INT64_C(67108864);
    carry = fe25519_asr25(h9);
    h9 -= carry * INT64_C(33554432);

    out[0] = (uint8_t)(((uint64_t)h0) >> 0);
    out[1] = (uint8_t)(((uint64_t)h0) >> 8);
    out[2] = (uint8_t)(((uint64_t)h0) >> 16);
    out[3] = (uint8_t)((((uint64_t)h0) >> 24) | (((uint64_t)h1) << 2));
    out[4] = (uint8_t)(((uint64_t)h1) >> 6);
    out[5] = (uint8_t)(((uint64_t)h1) >> 14);
    out[6] = (uint8_t)((((uint64_t)h1) >> 22) | (((uint64_t)h2) << 3));
    out[7] = (uint8_t)(((uint64_t)h2) >> 5);
    out[8] = (uint8_t)(((uint64_t)h2) >> 13);
    out[9] = (uint8_t)((((uint64_t)h2) >> 21) | (((uint64_t)h3) << 5));
    out[10] = (uint8_t)(((uint64_t)h3) >> 3);
    out[11] = (uint8_t)(((uint64_t)h3) >> 11);
    out[12] = (uint8_t)((((uint64_t)h3) >> 19) | (((uint64_t)h4) << 6));
    out[13] = (uint8_t)(((uint64_t)h4) >> 2);
    out[14] = (uint8_t)(((uint64_t)h4) >> 10);
    out[15] = (uint8_t)(((uint64_t)h4) >> 18);
    out[16] = (uint8_t)(((uint64_t)h5) >> 0);
    out[17] = (uint8_t)(((uint64_t)h5) >> 8);
    out[18] = (uint8_t)(((uint64_t)h5) >> 16);
    out[19] = (uint8_t)((((uint64_t)h5) >> 24) | (((uint64_t)h6) << 1));
    out[20] = (uint8_t)(((uint64_t)h6) >> 7);
    out[21] = (uint8_t)(((uint64_t)h6) >> 15);
    out[22] = (uint8_t)((((uint64_t)h6) >> 23) | (((uint64_t)h7) << 3));
    out[23] = (uint8_t)(((uint64_t)h7) >> 5);
    out[24] = (uint8_t)(((uint64_t)h7) >> 13);
    out[25] = (uint8_t)((((uint64_t)h7) >> 21) | (((uint64_t)h8) << 4));
    out[26] = (uint8_t)(((uint64_t)h8) >> 4);
    out[27] = (uint8_t)(((uint64_t)h8) >> 12);
    out[28] = (uint8_t)((((uint64_t)h8) >> 20) | (((uint64_t)h9) << 6));
    out[29] = (uint8_t)(((uint64_t)h9) >> 2);
    out[30] = (uint8_t)(((uint64_t)h9) >> 10);
    out[31] = (uint8_t)(((uint64_t)h9) >> 18);
}

/**
 * @brief GF(2^255-19) field element native add.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
void fe25519_native_add(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    uint32_t i;
    for(i = 0; i < 10U; i++) {
        out->v[i] = a->v[i] + b->v[i];
    }
}

/**
 * @brief GF(2^255-19) field element native sub.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
void fe25519_native_sub(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    uint32_t i;
    for(i = 0; i < 10U; i++) {
        out->v[i] = a->v[i] - b->v[i];
    }
}

/**
 * @brief Reduce 64-bit accumulator h to a signed 26-bit limb r; carry remains in c.
 * @internal
 */
#define FE25519_CARRY_26(h, r, c) \
    do { \
        (c) = fe25519_asr26(((h) + INT64_C(33554432))); \
        (r) = (int32_t)((uint32_t)(h) - ((uint32_t)(c) << 26U)); \
    } while(0 == 1)

/**
 * @brief Reduce 64-bit accumulator h to a signed 25-bit limb r; carry remains in c.
 * @internal
 */
#define FE25519_CARRY_25(h, r, c) \
    do { \
        (c) = fe25519_asr25(((h) + INT64_C(16777216))); \
        (r) = (int32_t)((uint32_t)(h) - ((uint32_t)(c) << 25U)); \
    } while(0 == 1)

/**
 * @brief GF(2^255-19) field element native mul.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 */
FE25519_HOT void fe25519_native_mul(fe25519_native_t *out, const fe25519_native_t *a, const fe25519_native_t *b)
{
    /*
     * Sequential single-accumulator ref10 multiplication: computes one 64-bit
     * limb sum h at a time and immediately carries into the next limb so only
     * one 64-bit accumulator is live (cutting 32-bit RV32/ARM stack spills).
     */
    const int32_t f0 = a->v[0];
    const int32_t f1 = a->v[1];
    const int32_t f2 = a->v[2];
    const int32_t f3 = a->v[3];
    const int32_t f4 = a->v[4];
    const int32_t f5 = a->v[5];
    const int32_t f6 = a->v[6];
    const int32_t f7 = a->v[7];
    const int32_t f8 = a->v[8];
    const int32_t f9 = a->v[9];
    const int32_t g0 = b->v[0];
    const int32_t g1 = b->v[1];
    const int32_t g2 = b->v[2];
    const int32_t g3 = b->v[3];
    const int32_t g4 = b->v[4];
    const int32_t g5 = b->v[5];
    const int32_t g6 = b->v[6];
    const int32_t g7 = b->v[7];
    const int32_t g8 = b->v[8];
    const int32_t g9 = b->v[9];
    const int32_t g1_19 = 19 * g1;
    const int32_t g2_19 = 19 * g2;
    const int32_t g3_19 = 19 * g3;
    const int32_t g4_19 = 19 * g4;
    const int32_t g5_19 = 19 * g5;
    const int32_t g6_19 = 19 * g6;
    const int32_t g7_19 = 19 * g7;
    const int32_t g8_19 = 19 * g8;
    const int32_t g9_19 = 19 * g9;
    int32_t r0, r1, r2, r3, r4, r5, r6, r7, r8, r9;
    int64_t h;
    int64_t t;
    int64_t carry;

    t = (f1 * (int64_t)g9_19) + (f3 * (int64_t)g7_19) + (f5 * (int64_t)g5_19) +
        (f7 * (int64_t)g3_19) + (f9 * (int64_t)g1_19);
    h = (f0 * (int64_t)g0) + (f2 * (int64_t)g8_19) + (f4 * (int64_t)g6_19) +
        (f6 * (int64_t)g4_19) + (f8 * (int64_t)g2_19) + t + t;
    FE25519_CARRY_26(h, r0, carry);

    h = carry + (f0 * (int64_t)g1) + (f1 * (int64_t)g0) + (f2 * (int64_t)g9_19) + (f3 * (int64_t)g8_19) +
        (f4 * (int64_t)g7_19) + (f5 * (int64_t)g6_19) + (f6 * (int64_t)g5_19) + (f7 * (int64_t)g4_19) +
        (f8 * (int64_t)g3_19) + (f9 * (int64_t)g2_19);
    FE25519_CARRY_25(h, r1, carry);

    t = (f1 * (int64_t)g1) + (f3 * (int64_t)g9_19) + (f5 * (int64_t)g7_19) +
        (f7 * (int64_t)g5_19) + (f9 * (int64_t)g3_19);
    h = carry + (f0 * (int64_t)g2) + (f2 * (int64_t)g0) + (f4 * (int64_t)g8_19) +
        (f6 * (int64_t)g6_19) + (f8 * (int64_t)g4_19) + t + t;
    FE25519_CARRY_26(h, r2, carry);

    h = carry + (f0 * (int64_t)g3) + (f1 * (int64_t)g2) + (f2 * (int64_t)g1) + (f3 * (int64_t)g0) +
        (f4 * (int64_t)g9_19) + (f5 * (int64_t)g8_19) + (f6 * (int64_t)g7_19) + (f7 * (int64_t)g6_19) +
        (f8 * (int64_t)g5_19) + (f9 * (int64_t)g4_19);
    FE25519_CARRY_25(h, r3, carry);

    t = (f1 * (int64_t)g3) + (f3 * (int64_t)g1) + (f5 * (int64_t)g9_19) +
        (f7 * (int64_t)g7_19) + (f9 * (int64_t)g5_19);
    h = carry + (f0 * (int64_t)g4) + (f2 * (int64_t)g2) + (f4 * (int64_t)g0) +
        (f6 * (int64_t)g8_19) + (f8 * (int64_t)g6_19) + t + t;
    FE25519_CARRY_26(h, r4, carry);

    h = carry + (f0 * (int64_t)g5) + (f1 * (int64_t)g4) + (f2 * (int64_t)g3) + (f3 * (int64_t)g2) +
        (f4 * (int64_t)g1) + (f5 * (int64_t)g0) + (f6 * (int64_t)g9_19) + (f7 * (int64_t)g8_19) +
        (f8 * (int64_t)g7_19) + (f9 * (int64_t)g6_19);
    FE25519_CARRY_25(h, r5, carry);

    t = (f1 * (int64_t)g5) + (f3 * (int64_t)g3) + (f5 * (int64_t)g1) +
        (f7 * (int64_t)g9_19) + (f9 * (int64_t)g7_19);
    h = carry + (f0 * (int64_t)g6) + (f2 * (int64_t)g4) + (f4 * (int64_t)g2) +
        (f6 * (int64_t)g0) + (f8 * (int64_t)g8_19) + t + t;
    FE25519_CARRY_26(h, r6, carry);

    h = carry + (f0 * (int64_t)g7) + (f1 * (int64_t)g6) + (f2 * (int64_t)g5) + (f3 * (int64_t)g4) +
        (f4 * (int64_t)g3) + (f5 * (int64_t)g2) + (f6 * (int64_t)g1) + (f7 * (int64_t)g0) +
        (f8 * (int64_t)g9_19) + (f9 * (int64_t)g8_19);
    FE25519_CARRY_25(h, r7, carry);

    t = (f1 * (int64_t)g7) + (f3 * (int64_t)g5) + (f5 * (int64_t)g3) +
        (f7 * (int64_t)g1) + (f9 * (int64_t)g9_19);
    h = carry + (f0 * (int64_t)g8) + (f2 * (int64_t)g6) + (f4 * (int64_t)g4) +
        (f6 * (int64_t)g2) + (f8 * (int64_t)g0) + t + t;
    FE25519_CARRY_26(h, r8, carry);

    h = carry + (f0 * (int64_t)g9) + (f1 * (int64_t)g8) + (f2 * (int64_t)g7) + (f3 * (int64_t)g6) +
        (f4 * (int64_t)g5) + (f5 * (int64_t)g4) + (f6 * (int64_t)g3) + (f7 * (int64_t)g2) +
        (f8 * (int64_t)g1) + (f9 * (int64_t)g0);
    FE25519_CARRY_25(h, r9, carry);

    h = (int64_t)r0 + (carry * 19);
    FE25519_CARRY_26(h, r0, carry);
    r1 += (int32_t)carry;

    out->v[0] = r0;
    out->v[1] = r1;
    out->v[2] = r2;
    out->v[3] = r3;
    out->v[4] = r4;
    out->v[5] = r5;
    out->v[6] = r6;
    out->v[7] = r7;
    out->v[8] = r8;
    out->v[9] = r9;
}

/**
 * @brief GF(2^255-19) field element native sq.
 * @param out Output buffer or value.
 * @param a A input.
 */
FE25519_HOT void fe25519_native_sq(fe25519_native_t *out, const fe25519_native_t *a)
{
    /* Dedicated sequential single-accumulator ref10 fe_sq (55 products, minimal spills). */
    const int32_t f0 = a->v[0];
    const int32_t f1 = a->v[1];
    const int32_t f2 = a->v[2];
    const int32_t f3 = a->v[3];
    const int32_t f4 = a->v[4];
    const int32_t f5 = a->v[5];
    const int32_t f6 = a->v[6];
    const int32_t f7 = a->v[7];
    const int32_t f8 = a->v[8];
    const int32_t f9 = a->v[9];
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
    int32_t r0, r1, r2, r3, r4, r5, r6, r7, r8, r9;
    int64_t h;
    int64_t carry;

    h = (f0 * (int64_t)f0) + (f1_2 * (int64_t)f9_38) + (f2_2 * (int64_t)f8_19) +
        (f3_2 * (int64_t)f7_38) + (f4_2 * (int64_t)f6_19) + (f5 * (int64_t)f5_38);
    FE25519_CARRY_26(h, r0, carry);

    h = carry + (f0_2 * (int64_t)f1) + (f2 * (int64_t)f9_38) + (f3_2 * (int64_t)f8_19) +
        (f4 * (int64_t)f7_38) + (f5_2 * (int64_t)f6_19);
    FE25519_CARRY_25(h, r1, carry);

    h = carry + (f0_2 * (int64_t)f2) + (f1_2 * (int64_t)f1) + (f3_2 * (int64_t)f9_38) +
        (f4_2 * (int64_t)f8_19) + (f5_2 * (int64_t)f7_38) + (f6 * (int64_t)f6_19);
    FE25519_CARRY_26(h, r2, carry);

    h = carry + (f0_2 * (int64_t)f3) + (f1_2 * (int64_t)f2) + (f4 * (int64_t)f9_38) +
        (f5_2 * (int64_t)f8_19) + (f6 * (int64_t)f7_38);
    FE25519_CARRY_25(h, r3, carry);

    h = carry + (f0_2 * (int64_t)f4) + (f1_2 * (int64_t)f3_2) + (f2 * (int64_t)f2) +
        (f5_2 * (int64_t)f9_38) + (f6_2 * (int64_t)f8_19) + (f7 * (int64_t)f7_38);
    FE25519_CARRY_26(h, r4, carry);

    h = carry + (f0_2 * (int64_t)f5) + (f1_2 * (int64_t)f4) + (f2_2 * (int64_t)f3) +
        (f6 * (int64_t)f9_38) + (f7_2 * (int64_t)f8_19);
    FE25519_CARRY_25(h, r5, carry);

    h = carry + (f0_2 * (int64_t)f6) + (f1_2 * (int64_t)f5_2) + (f2_2 * (int64_t)f4) +
        (f3_2 * (int64_t)f3) + (f7_2 * (int64_t)f9_38) + (f8 * (int64_t)f8_19);
    FE25519_CARRY_26(h, r6, carry);

    h = carry + (f0_2 * (int64_t)f7) + (f1_2 * (int64_t)f6) + (f2_2 * (int64_t)f5) +
        (f3_2 * (int64_t)f4) + (f8 * (int64_t)f9_38);
    FE25519_CARRY_25(h, r7, carry);

    h = carry + (f0_2 * (int64_t)f8) + (f1_2 * (int64_t)f7_2) + (f2_2 * (int64_t)f6) +
        (f3_2 * (int64_t)f5_2) + (f4 * (int64_t)f4) + (f9 * (int64_t)f9_38);
    FE25519_CARRY_26(h, r8, carry);

    h = carry + (f0_2 * (int64_t)f9) + (f1_2 * (int64_t)f8) + (f2_2 * (int64_t)f7) +
        (f3_2 * (int64_t)f6) + (f4_2 * (int64_t)f5);
    FE25519_CARRY_25(h, r9, carry);

    h = (int64_t)r0 + (carry * 19);
    FE25519_CARRY_26(h, r0, carry);
    r1 += (int32_t)carry;

    out->v[0] = r0;
    out->v[1] = r1;
    out->v[2] = r2;
    out->v[3] = r3;
    out->v[4] = r4;
    out->v[5] = r5;
    out->v[6] = r6;
    out->v[7] = r7;
    out->v[8] = r8;
    out->v[9] = r9;
}

/**
 * @brief GF(2^255-19) field element native sq2.
 * @param out Output buffer or value.
 * @param a A input.
 */
FE25519_HOT void fe25519_native_sq2(fe25519_native_t *out, const fe25519_native_t *a)
{
    /* Dedicated sequential single-accumulator ref10 fe_sq2 (2 * a^2). */
    const int32_t f0 = a->v[0];
    const int32_t f1 = a->v[1];
    const int32_t f2 = a->v[2];
    const int32_t f3 = a->v[3];
    const int32_t f4 = a->v[4];
    const int32_t f5 = a->v[5];
    const int32_t f6 = a->v[6];
    const int32_t f7 = a->v[7];
    const int32_t f8 = a->v[8];
    const int32_t f9 = a->v[9];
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
    int32_t r0, r1, r2, r3, r4, r5, r6, r7, r8, r9;
    int64_t h;
    int64_t carry;

    h = (f0 * (int64_t)f0) + (f1_2 * (int64_t)f9_38) + (f2_2 * (int64_t)f8_19) +
        (f3_2 * (int64_t)f7_38) + (f4_2 * (int64_t)f6_19) + (f5 * (int64_t)f5_38);
    h += h;
    FE25519_CARRY_26(h, r0, carry);

    h = (f0_2 * (int64_t)f1) + (f2 * (int64_t)f9_38) + (f3_2 * (int64_t)f8_19) +
        (f4 * (int64_t)f7_38) + (f5_2 * (int64_t)f6_19);
    h = (h + h) + carry;
    FE25519_CARRY_25(h, r1, carry);

    h = (f0_2 * (int64_t)f2) + (f1_2 * (int64_t)f1) + (f3_2 * (int64_t)f9_38) +
        (f4_2 * (int64_t)f8_19) + (f5_2 * (int64_t)f7_38) + (f6 * (int64_t)f6_19);
    h = (h + h) + carry;
    FE25519_CARRY_26(h, r2, carry);

    h = (f0_2 * (int64_t)f3) + (f1_2 * (int64_t)f2) + (f4 * (int64_t)f9_38) +
        (f5_2 * (int64_t)f8_19) + (f6 * (int64_t)f7_38);
    h = (h + h) + carry;
    FE25519_CARRY_25(h, r3, carry);

    h = (f0_2 * (int64_t)f4) + (f1_2 * (int64_t)f3_2) + (f2 * (int64_t)f2) +
        (f5_2 * (int64_t)f9_38) + (f6_2 * (int64_t)f8_19) + (f7 * (int64_t)f7_38);
    h = (h + h) + carry;
    FE25519_CARRY_26(h, r4, carry);

    h = (f0_2 * (int64_t)f5) + (f1_2 * (int64_t)f4) + (f2_2 * (int64_t)f3) +
        (f6 * (int64_t)f9_38) + (f7_2 * (int64_t)f8_19);
    h = (h + h) + carry;
    FE25519_CARRY_25(h, r5, carry);

    h = (f0_2 * (int64_t)f6) + (f1_2 * (int64_t)f5_2) + (f2_2 * (int64_t)f4) +
        (f3_2 * (int64_t)f3) + (f7_2 * (int64_t)f9_38) + (f8 * (int64_t)f8_19);
    h = (h + h) + carry;
    FE25519_CARRY_26(h, r6, carry);

    h = (f0_2 * (int64_t)f7) + (f1_2 * (int64_t)f6) + (f2_2 * (int64_t)f5) +
        (f3_2 * (int64_t)f4) + (f8 * (int64_t)f9_38);
    h = (h + h) + carry;
    FE25519_CARRY_25(h, r7, carry);

    h = (f0_2 * (int64_t)f8) + (f1_2 * (int64_t)f7_2) + (f2_2 * (int64_t)f6) +
        (f3_2 * (int64_t)f5_2) + (f4 * (int64_t)f4) + (f9 * (int64_t)f9_38);
    h = (h + h) + carry;
    FE25519_CARRY_26(h, r8, carry);

    h = (f0_2 * (int64_t)f9) + (f1_2 * (int64_t)f8) + (f2_2 * (int64_t)f7) +
        (f3_2 * (int64_t)f6) + (f4_2 * (int64_t)f5);
    h = (h + h) + carry;
    FE25519_CARRY_25(h, r9, carry);

    h = (int64_t)r0 + (carry * 19);
    FE25519_CARRY_26(h, r0, carry);
    r1 += (int32_t)carry;

    out->v[0] = r0;
    out->v[1] = r1;
    out->v[2] = r2;
    out->v[3] = r3;
    out->v[4] = r4;
    out->v[5] = r5;
    out->v[6] = r6;
    out->v[7] = r7;
    out->v[8] = r8;
    out->v[9] = r9;
}

/**
 * @brief GF(2^255-19) field element native one.
 * @param a A parameter.
 */
void fe25519_native_one(fe25519_native_t *a)
{
    uint32_t i;
    a->v[0] = 1;
    for(i = 1U; i < NOXTLS_ED25519_FE_LIMBS; i += 1U) {
        a->v[i] = 0;
    }
}

/**
 * @brief GF(2^255-19) field element native neg.
 * @param out Output buffer or value.
 * @param a A input.
 */
void fe25519_native_neg(fe25519_native_t *out, const fe25519_native_t *a)
{
    uint32_t i;
    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i++) {
        out->v[i] = -a->v[i];
    }
}

/**
 * @brief GF(2^255-19) field element native cmov.
 * @param f F parameter.
 * @param g G input.
 * @param b B parameter.
 */
void fe25519_native_cmov(fe25519_native_t *f, const fe25519_native_t *g, unsigned int b)
{
    uint32_t i;
    uint32_t mask = 0U - (b & 1U);
    for(i = 0U; i < NOXTLS_ED25519_FE_LIMBS; i++) {
        uint32_t value = (uint32_t)f->v[i] ^ (mask & ((uint32_t)f->v[i] ^ (uint32_t)g->v[i]));
        uint32_t high_bit = value >> 31U;
        int64_t signed_value = (int64_t)value - ((int64_t)high_bit * INT64_C(4294967296));
        f->v[i] = (int32_t)signed_value;
    }
}

#endif /* Ed25519 field backend */

/**
 * @internal
 * @brief GF(2^255-19) field element native sq times.
 * @param out Output buffer or value.
 * @param z Z input.
 * @param count Count parameter.
 */
static void fe25519_native_sq_times(fe25519_native_t *out, const fe25519_native_t *z, uint32_t count)
{
    uint32_t i;
    fe25519_native_copy(out, z);
    for(i = 0; i < count; i++) {
        fe25519_native_sq(out, out);
    }
}

/**
 * @brief GF(2^255-19) field element native inv.
 * @param out Output buffer or value.
 * @param z Z input.
 */
void fe25519_native_inv(fe25519_native_t *out, const fe25519_native_t *z)
{
    fe25519_native_t z2;
    fe25519_native_t z9;
    fe25519_native_t z11;
    fe25519_native_t z2_5_0;
    fe25519_native_t z2_10_0;
    fe25519_native_t z2_20_0;
    fe25519_native_t z2_50_0;
    fe25519_native_t z2_100_0;
    fe25519_native_t t0;
    fe25519_native_t t1;

    fe25519_native_sq(&z2, z);
    fe25519_native_sq(&t0, &z2);
    fe25519_native_sq(&t0, &t0);
    fe25519_native_mul(&z9, &t0, z);
    fe25519_native_mul(&z11, &z9, &z2);
    fe25519_native_sq(&t0, &z11);
    fe25519_native_mul(&z2_5_0, &t0, &z9);

    fe25519_native_sq_times(&t0, &z2_5_0, 5U);
    fe25519_native_mul(&z2_10_0, &t0, &z2_5_0);

    fe25519_native_sq_times(&t0, &z2_10_0, 10U);
    fe25519_native_mul(&z2_20_0, &t0, &z2_10_0);

    fe25519_native_sq_times(&t0, &z2_20_0, 20U);
    fe25519_native_mul(&t0, &t0, &z2_20_0);

    fe25519_native_sq_times(&t0, &t0, 10U);
    fe25519_native_mul(&z2_50_0, &t0, &z2_10_0);

    fe25519_native_sq_times(&t0, &z2_50_0, 50U);
    fe25519_native_mul(&z2_100_0, &t0, &z2_50_0);

    fe25519_native_sq_times(&t1, &z2_100_0, 100U);
    fe25519_native_mul(&t1, &t1, &z2_100_0);

    fe25519_native_sq_times(&t1, &t1, 50U);
    fe25519_native_mul(&t1, &t1, &z2_50_0);

    fe25519_native_sq_times(&t1, &t1, 5U);
    fe25519_native_mul(out, &t1, &z11);

    /* The chain holds powers of a possibly secret-derived Z (signing nonce point). */
    noxtls_secure_zero(&z2, sizeof(z2));
    noxtls_secure_zero(&z9, sizeof(z9));
    noxtls_secure_zero(&z11, sizeof(z11));
    noxtls_secure_zero(&z2_5_0, sizeof(z2_5_0));
    noxtls_secure_zero(&z2_10_0, sizeof(z2_10_0));
    noxtls_secure_zero(&z2_20_0, sizeof(z2_20_0));
    noxtls_secure_zero(&z2_50_0, sizeof(z2_50_0));
    noxtls_secure_zero(&z2_100_0, sizeof(z2_100_0));
    noxtls_secure_zero(&t0, sizeof(t0));
    noxtls_secure_zero(&t1, sizeof(t1));
}

/**
 * @brief GF(2^255-19) field element native from big-endian.
 * @param out Output buffer or value.
 * @param be Big-endian input.
 */
void fe25519_native_from_be(fe25519_native_t *out, const uint8_t *be)
{
    uint8_t le[NOXTLS_ED25519_FE25519_BYTES];
    fe25519_swap_endian32(le, be);
    fe25519_native_from_le(out, le);
    noxtls_secure_zero(le, sizeof(le));
}

/**
 * @brief GF(2^255-19) field element native to big-endian.
 * @param be Big-endian parameter.
 * @param in Input buffer or value.
 */
void fe25519_native_to_be(uint8_t *be, const fe25519_native_t *in)
{
    uint8_t le[NOXTLS_ED25519_FE25519_BYTES];
    fe25519_native_to_le(le, in);
    fe25519_swap_endian32(be, le);
    noxtls_secure_zero(le, sizeof(le));
}

/**
 * @brief Compute out = z^((p-5)/8) via ref10-style addition chain (RFC 8032 §5.1.3).
 *
 * @param[out] out Power.
 * @param[in] z Input.
 */
void fe25519_native_pow22523(fe25519_native_t *out, const fe25519_native_t *z)
{
    fe25519_native_t t0;
    fe25519_native_t t1;
    fe25519_native_t t2;
    uint32_t i;

    /* Addition chain from SUPERCOP/ref10 fe_pow22523. */
    fe25519_native_sq(&t0, z);
    fe25519_native_sq(&t1, &t0);
    fe25519_native_sq(&t1, &t1);
    fe25519_native_mul(&t1, z, &t1);
    fe25519_native_mul(&t0, &t0, &t1);
    fe25519_native_sq(&t0, &t0);
    fe25519_native_mul(&t0, &t1, &t0);
    fe25519_native_sq(&t1, &t0);
    for(i = 1U; i < 5U; i++) {
        fe25519_native_sq(&t1, &t1);
    }
    fe25519_native_mul(&t0, &t1, &t0);
    fe25519_native_sq(&t1, &t0);
    for(i = 1U; i < 10U; i++) {
        fe25519_native_sq(&t1, &t1);
    }
    fe25519_native_mul(&t1, &t1, &t0);
    fe25519_native_sq(&t2, &t1);
    for(i = 1U; i < 20U; i++) {
        fe25519_native_sq(&t2, &t2);
    }
    fe25519_native_mul(&t1, &t2, &t1);
    fe25519_native_sq(&t1, &t1);
    for(i = 1U; i < 10U; i++) {
        fe25519_native_sq(&t1, &t1);
    }
    fe25519_native_mul(&t0, &t1, &t0);
    fe25519_native_sq(&t1, &t0);
    for(i = 1U; i < 50U; i++) {
        fe25519_native_sq(&t1, &t1);
    }
    fe25519_native_mul(&t1, &t1, &t0);
    fe25519_native_sq(&t2, &t1);
    for(i = 1U; i < 100U; i++) {
        fe25519_native_sq(&t2, &t2);
    }
    fe25519_native_mul(&t1, &t2, &t1);
    fe25519_native_sq(&t1, &t1);
    for(i = 1U; i < 50U; i++) {
        fe25519_native_sq(&t1, &t1);
    }
    fe25519_native_mul(&t0, &t1, &t0);
    fe25519_native_sq(&t0, &t0);
    fe25519_native_sq(&t0, &t0);
    fe25519_native_mul(out, &t0, z);
    noxtls_secure_zero(&t0, sizeof(t0));
    noxtls_secure_zero(&t1, sizeof(t1));
    noxtls_secure_zero(&t2, sizeof(t2));
}

/**
 * @brief Return the least significant bit of the canonical representative.
 *
 * @param[in] f Field element.
 *
 * @return 0 or 1.
 */
unsigned int fe25519_native_isnegative(const fe25519_native_t *f)
{
    uint8_t s[NOXTLS_ED25519_FE25519_BYTES];
    unsigned int bit;
    fe25519_native_to_le(s, f);
    bit = (unsigned int)s[0] & 1U;
    noxtls_secure_zero(s, sizeof(s));
    return bit;
}

/**
 * @brief Constant-time zero test after canonicalization.
 *
 * @param[in] f Field element.
 *
 * @return 1 if zero, else 0.
 */
unsigned int fe25519_native_iszero(const fe25519_native_t *f)
{
    uint8_t s[NOXTLS_ED25519_FE25519_BYTES];
    uint8_t acc = 0U;
    uint32_t i;
    fe25519_native_to_le(s, f);
    for(i = 0U; i < NOXTLS_ED25519_FE25519_BYTES; i++) {
        acc |= s[i];
    }
    noxtls_secure_zero(s, sizeof(s));
    return (unsigned int)(((uint32_t)acc - 1U) >> 31);
}

/**
 * @brief Compare two field elements for equality after canonicalization.
 *
 * @param[in] a First element.
 * @param[in] b Second element.
 *
 * @return 1 if equal, else 0.
 */
unsigned int fe25519_native_equal(const fe25519_native_t *a, const fe25519_native_t *b)
{
    uint8_t sa[NOXTLS_ED25519_FE25519_BYTES];
    uint8_t sb[NOXTLS_ED25519_FE25519_BYTES];
    uint8_t acc = 0U;
    uint32_t i;
    fe25519_native_to_le(sa, a);
    fe25519_native_to_le(sb, b);
    for(i = 0U; i < NOXTLS_ED25519_FE25519_BYTES; i++) {
        acc |= (uint8_t)(sa[i] ^ sb[i]);
    }
    noxtls_secure_zero(sa, sizeof(sa));
    noxtls_secure_zero(sb, sizeof(sb));
    return (unsigned int)(((uint32_t)acc - 1U) >> 31);
}

#endif /* NOXTLS_FEATURE_ED25519 */

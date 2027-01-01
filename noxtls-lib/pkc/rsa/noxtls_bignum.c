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
* File:    noxtls_bignum.c
* Summary: Big Number Arithmetic Operations Implementation
*
*
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/noxtls_memory.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_debug_printf.h"
#include "noxtls_bignum.h"
#include "noxtls_bn_platform.h"
#include "noxtls_ct.h"

#if NOXTLS_BIGNUM_ENABLED

/* Operand values are never traced: they include secret exponents, CRT residues and
 * private scalars (the former g_bn_debug_* trace switches were compile-time dead code). */

/* ---- limb-based division removed; use in-house bn_div_remainder ---- */

/**
 * @brief Compare two big integers (byte arrays, big-endian)
 * @internal
 * @param a First big integer
 * @param b Second big integer
 * @param len Length of the big integers
 * @return int 1 if a > b, -1 if a < b, 0 if a == b
 */
int32_t noxtls_bn_cmp(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t i = 0U;

    if((a == NULL) || (b == NULL)) {
        return 0; /* treat as equal on invalid params */
    }
    if(len == 0U) {
        return 0;
    }
    for(i = 0U; i < len; i += 1U) {
        if(a[i] != b[i]) {
            return (a[i] > b[i]) ? 1 : -1;
        }
    }
    return 0;
}

/* Check if big integer is zero */
/**
 * @brief Check if big integer is zero
 *
 * @param a Big integer
 * @param len Length of the big integer
 * @return int 1 if the big integer is zero, 0 otherwise
 */
int32_t noxtls_bn_is_zero(const uint8_t *a, uint32_t len)
{
    uint32_t i = 0U;
    uint32_t acc = 0U;

    if((a == NULL) || (len == 0U)) {
        return 0; /* not zero on invalid params */
    }
    for(i = 0U; i < len; i += 1U) {
        acc |= (uint32_t)a[i];
    }
    return (int32_t)((((acc | (0U - acc)) >> 31U) ^ 1U) & 1U);
}

/* Check if big integer is one */
/**
 * @brief Check if big integer is one
 * @internal
 * @param a Big integer
 * @param len Length of the big integer
 * @return int 1 if the big integer is one, 0 otherwise
 */
int32_t noxtls_bn_is_one(const uint8_t *a, uint32_t len)
{
    uint32_t i = 0U;
    uint32_t diff = 0U;

    if((a == NULL) || (len == 0U)) {
        return 0;
    }
    diff = (uint32_t)a[len - 1U] ^ 1U;
    for(i = 0U; i < (len - 1U); i += 1U) {
        diff |= (uint32_t)a[i];
    }
    return (int32_t)((((diff | (0U - diff)) >> 31U) ^ 1U) & 1U);
}

/* Set big integer to zero */
/**
 * @brief Set big integer to zero
 * @internal
 * @param a Big integer
 * @param len Length of the big integer
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_zero(uint8_t *a, uint32_t len)
{
    if(a == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero((a), (size_t)(len));
    return NOXTLS_RETURN_SUCCESS;
}

/* Set big integer to one */
/**
 * @brief Set big integer to one
 * @internal
 * @param a Big integer
 * @param len Length of the big integer
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_one(uint8_t *a, uint32_t len)
{
    if(a == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero((a), (size_t)(len));
    a[len - 1U] = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/* Copy big integer */
/**
 * @brief Copy big integer
 * @internal
 * @param dst Destination big integer
 * @param src Source big integer
 * @param len Length of the big integer
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_copy(uint8_t *dst, const uint8_t *src, uint32_t len)
{
    uint32_t i = 0U;

    if((dst == NULL) || (src == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    for(i = 0U; i < len; i += 1U) {
        dst[i] = src[i];
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Add two big integers: result = a + b
 * @internal
 * @param result Result big integer
 * @param a First big integer
 * @param b Second big integer
 * @param len Length of the big integers
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_add(uint8_t *result, const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t i = 0U;
    uint16_t carry = 0U;

    if((result == NULL) || (a == NULL) || (b == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    for(i = len; i > 0U; i -= 1U) {
        uint16_t sum = (uint16_t)a[i - 1U] + (uint16_t)b[i - 1U] + carry;
        result[i - 1U] = (uint8_t)(sum & 0xFFU);
        {
            uint32_t next_carry = (uint32_t)sum;
            next_carry >>= 8U;
            carry = (uint16_t)next_carry;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}


/**
 * @brief Subtract two big integers: result = a - b (assumes a >= b)
 * @internal
 * @param result Result big integer
 * @param a First big integer
 * @param b Second big integer
 * @param len Length of the big integers
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_sub(uint8_t *result, const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t i = 0U;
    int borrow = 0;

    if((result == NULL) || (a == NULL) || (b == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    for(i = len; i > 0U; i -= 1U) {
        int diff = (int)a[i - 1U] - (int)b[i - 1U] - borrow;
        if(diff < 0) {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        result[i - 1U] = (uint8_t)diff;
    }
    return NOXTLS_RETURN_SUCCESS;
}

#if defined(__GNUC__) || defined(__clang__)
#define BN_NOINLINE __attribute__((noinline))
#else
#define BN_NOINLINE
#endif

#if (!defined(NOXTLS_BN_MONT_LIMB64) || (NOXTLS_BN_MONT_LIMB64 == 0)) && \
    (!defined(NOXTLS_BN_UMAAL) || (NOXTLS_BN_UMAAL != 0)) && \
    (defined(__GNUC__) || defined(__clang__)) && \
    defined(__arm__) && defined(__thumb2__) && defined(__ARM_FEATURE_DSP)
static BN_NOINLINE void bn_umaal_mul4_arm(uint32_t *t, const uint32_t *a,
                                          const uint32_t *b, uint32_t n);
static BN_NOINLINE void bn_umaal_addmul4_arm(uint32_t *t, const uint32_t *a,
                                             const uint32_t *b, uint32_t n);
#define BN_MUL_HAS_ARM_UMAAL 1
#else
#define BN_MUL_HAS_ARM_UMAAL 0
#endif

/**
 * @brief Multiply-add with carry: r[0..n-1] += s[0..n-1] * d + carry_in.
 * @internal
 *
 * Output carry is stored in @p c. Uses UMAAL on Arm DSP cores and 64-bit intermediates elsewhere.
 *
 * @param[in] s Source limb array
 * @param[in] n Number of limbs
 * @param[in] d Multiplier limb
 * @param[in,out] r Destination limb array
 * @param[in,out] c Carry in/out
 */
/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): legacy limb helper signature mirrors mbedTLS-style call sites. */
static void bn_muladd_hlp(const uint32_t *s, uint32_t n, uint32_t d, uint32_t *r, uint32_t *c)
{
    uint32_t i = 0U;
#if BN_MUL_HAS_ARM_UMAAL
    uint32_t carry = *c;
    for(i = 0U; i < n; i += 1U) {
        uint32_t w = r[i];
        __asm__("umaal %0, %1, %2, %3" : "+r"(w), "+r"(carry) : "r"(s[i]), "r"(d));
        r[i] = w;
    }
    *c = carry;
#else
    uint64_t carry = (uint64_t)*c;
    for(i = 0U; i < n; i += 1U) {
        uint64_t t = ((uint64_t)s[i] * (uint64_t)d) + (uint64_t)r[i] + carry;
        r[i] = (uint32_t)(t & 0xFFFFFFFFU);
        carry = (uint32_t)(t >> 32U);
    }
    *c = (uint32_t)carry;
#endif
}

/* Forward declarations for limb/byte conversion (defined in "32-bit limb helpers" below). */
static void bn_bytes_to_limbs_le(uint32_t *limbs, uint32_t limb_len, const uint8_t *bytes, uint32_t byte_len);
static void bn_limbs_to_bytes_be(uint8_t *out, uint32_t out_len, const uint32_t *limbs, uint32_t limb_len);
static noxtls_return_t bn_sub_inplace(uint8_t *a, const uint8_t *b, uint32_t len);

/* Largest operand (in 32-bit limbs) multiplied without heap scratch: 17 limbs = 68 bytes. */
#define BN_MUL_STACK_LIMBS 17U

/**
 * @brief Multiply two big integers: result = a * b (limb-based schoolbook)
 * @internal
 * Uses 32-bit limbs and 64-bit multiply-accumulate (MULADDC-style). Converts BE bytes
 * to LE limbs, runs one pass per limb of b (multiply a by b[i], add into result at offset i),
 * then converts result limbs back to BE bytes.
 *
 * @param result Result big integer (a_len + b_len bytes, big-endian)
 * @param a First big integer (big-endian)
 * @param a_len Length of the first big integer
 * @param b Second big integer (big-endian)
 * @param b_len Length of the second big integer
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mul(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len)
{
    uint32_t n_limbs_a = 0U;
    uint32_t n_limbs_b = 0U;
    uint32_t n_limbs_r = 0U;
    uint32_t result_len = 0U;
    uint32_t *a_limbs = NULL;
    uint32_t *b_limbs = NULL;
    uint32_t *r_limbs = NULL;
    uint32_t i = 0U;
    uint32_t carry = 0U;

    if((result == NULL) || (a == NULL) || (b == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((a_len == 0U) || (b_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((a_len > (uint32_t)(UINT32_MAX - b_len)) ||
       (a_len > (uint32_t)(UINT32_MAX - 3U)) ||
       (b_len > (uint32_t)(UINT32_MAX - 3U))) {
        return NOXTLS_RETURN_FAILED;
    }

    result_len = a_len + b_len;
    n_limbs_a = (a_len + 3U) / 4U;
    n_limbs_b = (b_len + 3U) / 4U;
    if(n_limbs_a > (uint32_t)(UINT32_MAX - n_limbs_b)) {
        return NOXTLS_RETURN_FAILED;
    }
    n_limbs_r = n_limbs_a + n_limbs_b;

    /* Operands up to BN_MUL_STACK_LIMBS limbs (68 bytes: every ECC field/scalar size up to
     * P-521, X448, small RSA/DSA helpers) are multiplied in stack limb buffers: no heap
     * allocation per multiplication (P-384 arithmetic used to do three per call). The frame
     * stays below the bn_mod path that ecc_mul_mod calls next. */
    if((n_limbs_a <= BN_MUL_STACK_LIMBS) && (n_limbs_b <= BN_MUL_STACK_LIMBS)) {
        uint32_t a_st[BN_MUL_STACK_LIMBS];
        uint32_t b_st[BN_MUL_STACK_LIMBS];
        uint32_t r_st[2U * BN_MUL_STACK_LIMBS];

        bn_bytes_to_limbs_le(a_st, n_limbs_a, a, a_len);
        bn_bytes_to_limbs_le(b_st, n_limbs_b, b, b_len);
        noxtls_secure_zero((r_st), (size_t)n_limbs_r * sizeof(uint32_t));
        if((n_limbs_a == 8U) && (n_limbs_b == 8U)) {
            /* This exact width is hit heavily by X25519 and P-256 scalar arithmetic. */
            for(i = 0U; i < 8U; i += 1U) {
                carry = 0U;
                bn_muladd_hlp(a_st, 8U, b_st[i], &r_st[i], &carry);
                r_st[i + 8U] = carry;
            }
        } else {
            for(i = 0U; i < n_limbs_b; i += 1U) {
                carry = 0U;
                bn_muladd_hlp(a_st, n_limbs_a, b_st[i], &r_st[i], &carry);
                r_st[i + n_limbs_a] = carry;
            }
        }
        bn_limbs_to_bytes_be(result, result_len, r_st, n_limbs_r);
        /* Operands may be secret (private scalars, nonces, CRT values). */
        noxtls_secure_zero((a_st), sizeof(a_st));
        noxtls_secure_zero((b_st), sizeof(b_st));
        noxtls_secure_zero((r_st), sizeof(r_st));
        return NOXTLS_RETURN_SUCCESS;
    }

    a_limbs = (uint32_t*)NOXTLS_CALLOC(n_limbs_a, sizeof(uint32_t));
    b_limbs = (uint32_t*)NOXTLS_CALLOC(n_limbs_b, sizeof(uint32_t));
    r_limbs = (uint32_t*)NOXTLS_CALLOC(n_limbs_r, sizeof(uint32_t));
    if((a_limbs == NULL) || (b_limbs == NULL) || (r_limbs == NULL)) {
        (void)noxtls_debug_printf((const uint8_t *)"ERROR: noxtls_bn_mul: Memory allocation failed!\n");
        if(a_limbs != NULL) {
            (void)noxtls_free(a_limbs);
        }
        if(b_limbs != NULL) {
            (void)noxtls_free(b_limbs);
        }
        if(r_limbs != NULL) {
            (void)noxtls_free(r_limbs);
        }
        noxtls_secure_zero((result), (size_t)(result_len));
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    bn_bytes_to_limbs_le(a_limbs, n_limbs_a, a, a_len);
    bn_bytes_to_limbs_le(b_limbs, n_limbs_b, b, b_len);

    /* For each limb of b: r[i..] += a[0..] * b[i]. */
#if BN_MUL_HAS_ARM_UMAAL
    if(n_limbs_b >= 4U) {
        bn_umaal_mul4_arm(r_limbs, a_limbs, b_limbs, n_limbs_a);
        for(i = 4U; (i + 3U) < n_limbs_b; i += 4U) {
            bn_umaal_addmul4_arm(&r_limbs[i], a_limbs, &b_limbs[i], n_limbs_a);
        }
        while(i < n_limbs_b) {
            carry = 0U;
            bn_muladd_hlp(a_limbs, n_limbs_a, b_limbs[i], &r_limbs[i], &carry);
            r_limbs[i + n_limbs_a] = carry;
            i += 1U;
        }
    } else {
        for(i = 0U; i < n_limbs_b; i += 1U) {
            carry = 0U;
            bn_muladd_hlp(a_limbs, n_limbs_a, b_limbs[i], &r_limbs[i], &carry);
            r_limbs[i + n_limbs_a] = carry;
        }
    }
#else
    for(i = 0U; i < n_limbs_b; i += 1U) {
        carry = 0U;
        bn_muladd_hlp(a_limbs, n_limbs_a, b_limbs[i], &r_limbs[i], &carry);
        r_limbs[i + n_limbs_a] = carry;
    }
#endif

    bn_limbs_to_bytes_be(result, result_len, r_limbs, n_limbs_r);

    /* Wipe before freeing: the operands may be secret (blinded RSA values, private keys). */
    NOXTLS_SECURE_FREE(a_limbs, (size_t)n_limbs_a * sizeof(uint32_t));
    NOXTLS_SECURE_FREE(b_limbs, (size_t)n_limbs_b * sizeof(uint32_t));
    NOXTLS_SECURE_FREE(r_limbs, (size_t)n_limbs_r * sizeof(uint32_t));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Right shift big integer by one bit (divide by 2)
 *
 * @param a Big integer
 * @param len Length of the big integer
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_rshift1(uint8_t *a, uint32_t len)
{
    int32_t i = 0;
    uint8_t carry = 0U;

    if(a == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* Iterate from MSB to LSB for big-endian representation */
    for(i = 0; i < (int32_t)len; i += 1) {
        uint8_t byte = a[i];
        uint8_t lsb = (uint8_t)(byte & 1U);
        a[i] = (uint8_t)(((uint32_t)byte >> 1U) | (uint32_t)carry);
        carry = (lsb != 0U) ? 0x80U : 0U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* ---- Modular reduction helpers (big-endian) ---- */
/**
 * @internal
 * @brief Strip leading zeros from a big integer
 *
 * @param a Big integer
 * @param len Length of the big integer
 * @return const uint8_t* Pointer to the big integer
 */
static const uint8_t *bn_strip_leading_zeros(const uint8_t *a, uint32_t *len)
{
    const uint8_t *ptr = a;
    if((ptr == NULL) || (len == NULL)) {
        return ptr;
    }
    while((*len > 0U) && (ptr[0] == 0U)) {
        ptr = &ptr[1];
        (*len)--;
    }
    return ptr;
}

/**
 * @internal
 * @brief Copy a big integer
 *
 * @param dst Destination big integer
 * @param dst_len Length of the destination big integer
 * @param src Source big integer
 * @param src_len Length of the source big integer
 * @return NOXTLS_RETURN_SUCCESS on success, error code on null/invalid parameters
 */
static noxtls_return_t bn_copy_aligned(uint8_t *dst, uint32_t dst_len, const uint8_t *src, uint32_t src_len)
{
    if(dst == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(src == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(dst_len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    noxtls_secure_zero((dst), (size_t)(dst_len));
    if(src_len >= dst_len) {
        noxtls_copy_u8(dst, (size_t)dst_len, &src[(src_len - dst_len)], (size_t)dst_len);
    } else {
        /* MISRA 15.7: final else path */
        noxtls_copy_u8(&dst[(dst_len - src_len)], (size_t)dst_len, src, (size_t)src_len);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* ---- 32-bit limb helpers (little-endian limbs) ---- */

/**
 * @brief Convert big-endian bytes to little-endian 32-bit limbs.
 * @internal
 *
 * @param[out] limbs Output limb array
 * @param[in] limb_len Capacity of @p limbs in 32-bit words
 * @param[in] bytes Input byte array (big-endian)
 * @param[in] byte_len Input length in bytes
 */
static void bn_bytes_to_limbs_le(uint32_t *limbs, uint32_t limb_len, const uint8_t *bytes, uint32_t byte_len)
{
    uint32_t i = 0U;
    if((limbs == NULL) || (limb_len == 0U)) {
        return;
    }
    noxtls_secure_zero((limbs), ((size_t)(limb_len * sizeof(uint32_t))));
    if((bytes == NULL) || (byte_len == 0U)) {
        return;
    }
    for(i = 0U; i < byte_len; i += 1U) {
        uint32_t limb_idx = (uint32_t)(i >> 2U);
        uint32_t b = (uint32_t)bytes[byte_len - 1U - i];
        if(limb_idx >= limb_len) {
            break;
        }
        switch(i & 3U) {
        case 0U: limbs[limb_idx] |= b; break;
        case 1U: limbs[limb_idx] |= (b << 8U); break;
        case 2U: limbs[limb_idx] |= (b << 16U); break;
        default: limbs[limb_idx] |= (b << 24U); break;
        }
    }
}

/**
 * @brief Convert little-endian 32-bit limbs to big-endian bytes.
 * @internal
 *
 * @param[out] out Output byte buffer (big-endian)
 * @param[in] out_len Output buffer length in bytes
 * @param[in] limbs Input limb array (little-endian)
 * @param[in] limb_len Number of input limbs
 */
static void bn_limbs_to_bytes_be(uint8_t *out, uint32_t out_len, const uint32_t *limbs, uint32_t limb_len)
{
    uint32_t i = 0U;
    if((out == NULL) || (out_len == 0U)) {
        return;
    }
    noxtls_secure_zero((out), (size_t)(out_len));
    if((limbs == NULL) || (limb_len == 0U)) {
        return;
    }
    for(i = 0U; i < out_len; i += 1U) {
        uint32_t limb_idx = (uint32_t)(i >> 2U);
        uint8_t v = 0U;
        if(limb_idx < limb_len) {
            uint32_t limb = limbs[limb_idx];
            switch(i & 3U) {
            case 0U: v = (uint8_t)limb; break;
            case 1U: v = (uint8_t)(limb >> 8U); break;
            case 2U: v = (uint8_t)(limb >> 16U); break;
            default: v = (uint8_t)(limb >> 24U); break;
            }
        }
        out[out_len - 1U - i] = v;
    }
}

/**
 * @brief Compare two limb arrays: return 1 if a >= b, else 0.
 * @internal
 *
 * @param[in] a First limb array
 * @param[in] b Second limb array
 * @param[in] limb_len Number of limbs
 * @return 1 if @p a >= @p b, 0 otherwise
 */
static int bn_ge_limbs(const uint32_t *a, const uint32_t *b, uint32_t limb_len)
{
    int32_t i = 0;
    if((a == NULL) || (b == NULL) || (limb_len == 0U)) {
        return 0;
    }
    for(i = (int32_t)limb_len - 1; i >= 0; i -= 1) {
        if(a[i] != b[i]) {
            return (a[i] > b[i]) ? 1 : 0;
        }
    }
    return 1;
}

/**
 * @brief In-place limb subtraction: a -= b.
 * @internal
 *
 * @param[in,out] a Minuend limb array (updated in place)
 * @param[in] b Subtrahend limb array
 * @param[in] limb_len Number of limbs
 */
static void bn_sub_limbs(uint32_t *a, const uint32_t *b, uint32_t limb_len)
{
    uint64_t borrow = 0;
    uint32_t i = 0U;
    if((a == NULL) || (b == NULL) || (limb_len == 0U)) {
        return;
    }
    for(i = 0U; i < limb_len; i += 1U) {
        uint64_t av = (uint64_t)a[i];
        uint64_t bv = (uint64_t)b[i] + borrow;
        if(av < bv) {
            a[i] = (uint32_t)((av + (1ULL << 32U)) - bv);
            borrow = 1;
        } else {
            a[i] = (uint32_t)(av - bv);
            borrow = 0;
        }
    }
}

/**
 * @brief Subtract @p b from @p a over @p n limbs.
 * @internal
 *
 * @param[in,out] a Minuend limb array (updated in place)
 * @param[in] b Subtrahend limb array
 * @param[in] n Number of limbs
 * @return 1 if borrow out, 0 otherwise
 */
static int bn_sub_limbs_borrow(uint32_t *a, const uint32_t *b, uint32_t n)
{
    uint64_t borrow = 0;
    uint32_t i = 0U;
    if((a == NULL) || (b == NULL) || (n == 0U)) {
        return 0;
    }
    for(i = 0U; i < n; i += 1U) {
        uint64_t av = (uint64_t)a[i];
        uint64_t bv = (uint64_t)b[i] + borrow;
        if(av < bv) {
            a[i] = (uint32_t)((av + (1ULL << 32U)) - bv);
            borrow = 1;
        } else {
            a[i] = (uint32_t)(av - bv);
            borrow = 0;
        }
    }
    return (int)borrow;
}

/**
 * @brief Left-shift a limb array by one bit in place.
 * @internal
 *
 * @param[in,out] a Limb array
 * @param[in] limb_len Number of limbs
 */
static void bn_lshift1_limbs(uint32_t *a, uint32_t limb_len)
{
    uint32_t i = 0U;
    uint32_t carry = 0U;
    if((a == NULL) || (limb_len == 0U)) {
        return;
    }
    for(i = 0U; i < limb_len; i += 1U) {
        uint32_t new_carry = (uint32_t)((a[(uint32_t)i] >> 31U) & 1U);
        a[i] = (a[i] << 1U) | carry;
        carry = new_carry;
    }
}

/**
 * @brief Count leading zero bits in a 32-bit word.
 * @internal
 *
 * @param[in] x Input value
 * @return Number of leading zero bits (32 if @p x is zero)
 */
static uint32_t bn_clz(uint32_t x)
{
    uint32_t v = x;
    uint32_t c = 0U;
    if(v == 0U) {
        return 32U;
    }
    while((v & 0x80000000U) == 0U) {
        c += 1U;
        v <<= 1U;
    }
    return c;
}

/**
 * @brief Left-shift limbs by @p k bits (0 <= k <= 31).
 * @internal
 *
 * @param[in,out] a Limb array
 * @param[in] len Number of limbs
 * @param[in] k Shift count in bits
 */
static void bn_limbs_shl(uint32_t *a, uint32_t len, uint32_t k)
{
    uint32_t step = 0U;
    if((a == NULL) || (len == 0U) || (k == 0U)) {
        return;
    }
    if(k > 31U) {
        return;
    }
    /* Repeat 1-bit shifts: avoids variable shift counts (12.2) and large switches (16.3). */
    for(step = 0U; step < k; step += 1U) {
        uint32_t i = 0U;
        uint32_t carry = 0U;
        for(i = 0U; i < len; i += 1U) {
            uint32_t v = a[i];
            a[i] = (uint32_t)((v << 1U) | carry);
            carry = (uint32_t)(v >> 31U);
        }
    }
}

/**
 * @brief Right-shift limbs by @p k bits (0 <= k <= 31).
 * @internal
 *
 * @param[in,out] a Limb array
 * @param[in] len Number of limbs
 * @param[in] k Shift count in bits
 */
static void bn_limbs_shr(uint32_t *a, uint32_t len, uint32_t k)
{
    uint32_t step = 0U;
    if((a == NULL) || (len == 0U) || (k == 0U)) {
        return;
    }
    if(k > 31U) {
        return;
    }
    for(step = 0U; step < k; step += 1U) {
        int32_t i = 0;
        uint32_t carry = 0U;
        for(i = (int32_t)len - 1; i >= 0; i -= 1) {
            uint32_t v = a[i];
            a[i] = (uint32_t)((v >> 1U) | carry);
            carry = (uint32_t)(v << 31U);
        }
    }
}

/**
 * @brief Knuth division step: subtract q*mod from rem[start..start+n].
 * @internal
 *
 * @param[in,out] rem Remainder limb buffer
 * @param[in] start Starting limb index
 * @param[in] q Quotient digit
 * @param[in] mod Divisor limbs
 * @param[in] n Divisor limb count
 * @return 1 if borrow out, 0 otherwise
 */
/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): subtraction kernel keeps Knuth D-layout (start,q,mod,n). */
static int bn_limb_mul_sub(uint32_t *rem, uint32_t start, uint32_t q,
                          const uint32_t *mod, uint32_t n)
{
    uint64_t carry = 0U;
    uint64_t borrow = 0;
    uint32_t i = 0U;
    for(i = 0U; i < n; i += 1U) {
        const uint64_t prod = ((uint64_t)mod[i] * (uint64_t)q) + carry;
        const uint64_t sub = (uint64_t)(uint32_t)prod + borrow;
        const uint64_t rem_i = (uint64_t)rem[start + i];

        carry = (uint32_t)(prod >> 32U);
        if(rem_i < sub) {
            rem[start + i] = (uint32_t)(rem_i + (1ULL << 32U) - sub);
            borrow = 1;
        } else {
            rem[start + i] = (uint32_t)(rem_i - sub);
            borrow = 0;
        }
    }
    {
        const uint64_t k = (uint64_t)(carry + borrow);
        uint64_t rem_hi = (uint64_t)rem[start + n];
        uint64_t diff = (uint64_t)(rem_hi - k);
        rem[start + n] = (uint32_t)diff;
        return (rem_hi < k) ? 1 : 0;
    }
}

/**
 * @brief Add mod to rem[start..start+n]; return high carry.
 * @internal
 *
 * @param[in,out] rem Remainder limb buffer
 * @param[in] start Starting limb index
 * @param[in] mod Addend limbs (modulus)
 * @param[in] n Limb count
 * @return Carry out (0 or 1)
 */
static uint32_t bn_limb_add_at(uint32_t *rem, uint32_t start, const uint32_t *mod, uint32_t n)
{
    uint64_t carry = 0U;
    uint32_t i = 0U;
    for(i = 0U; i < n; i += 1U) {
        uint64_t sum = (uint64_t)rem[start + i] + (uint64_t)mod[i] + carry;
        rem[start + i] = (uint32_t)sum;
        carry = (uint32_t)(sum >> 32U);
    }
    {
        uint64_t sum_hi = (uint64_t)rem[start + n] + carry;
        rem[start + n] = (uint32_t)sum_hi;
        return (uint32_t)(sum_hi >> 32U);
    }
}

/**
 * @brief Wipe (and free when heap-allocated) the bn_mod_2n_by_n_limb work buffers.
 * @internal
 *
 * @param[in,out] u         Dividend/remainder limbs (2 * n + 1).
 * @param[in,out] v         Modulus limbs (n).
 * @param[in]     n         Modulus limb count.
 * @param[in]     use_stack Non-zero when @p u and @p v live in the caller's frame.
 */
static void bn_mod_2n_release(uint32_t *u, uint32_t *v, uint32_t n, int use_stack)
{
    const size_t u_bytes = ((size_t)(2U * n) + 1U) * sizeof(uint32_t);
    const size_t v_bytes = (size_t)n * sizeof(uint32_t);
    if(use_stack != 0) {
        noxtls_secure_zero(u, u_bytes);
        noxtls_secure_zero(v, v_bytes);
    } else {
        NOXTLS_SECURE_FREE(u, u_bytes);
        NOXTLS_SECURE_FREE(v, v_bytes);
    }
}

/**
 * @brief Fast modular reduction when dividend length is exactly 2 * modulus length.
 * @internal
 *
 * Uses Knuth limb-digit division (O(n) steps). Typical ECDSA sizes: 64/32, 96/48, 132/66.
 *
 * @param[out] rem_out Remainder buffer (@p mod_len bytes, big-endian)
 * @param[in] mod_len Modulus length in bytes
 * @param[in] a Dividend (big-endian)
 * @param[in] a_len Dividend length in bytes
 * @param[in] mod Modulus (big-endian)
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
static noxtls_return_t bn_mod_2n_by_n_limb(uint8_t *rem_out, uint32_t mod_len,
                                           const uint8_t *a, uint32_t a_len, const uint8_t *mod)
{
    /* Stack path threshold for typical ECDSA moduli (P-521 -> 66B * 2). The dividend is
     * converted straight into the limb buffer (no byte staging copy), so the frame holds
     * only the limb arrays. */
    const uint32_t bn_mod_2n_stack_max_mod_len = 132U;
    const uint32_t n = (uint32_t)((mod_len + 3U) >> 2U);  /* modulus limbs */
    const uint32_t m = (uint32_t)(n * 2U);               /* dividend limbs for 2n-byte input */
    uint32_t *u = NULL;                      /* dividend/remainder, n*2 + 1 limbs */
    uint32_t *v = NULL;                      /* modulus limbs */
    uint32_t v_stack[(132U + 3U) >> 2U];
    uint32_t u_stack[(((132U + 3U) >> 2U) * 2U) + 1U];
    int use_stack = 0;
    const uint8_t *a_sig = a;
    uint32_t norm_shift = 0;
    uint32_t j = 0U;
    uint32_t a_nbytes = a_len;

    if((rem_out == NULL) || (a == NULL) || (mod == NULL) || (mod_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }

    a_sig = bn_strip_leading_zeros(a_sig, &a_nbytes);
    if(a_nbytes == 0U) {
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        return NOXTLS_RETURN_SUCCESS;
    }

    {
        int32_t a_lt_mod = 0;
        if(a_nbytes < mod_len) {
            a_lt_mod = 1;
        } else if(a_nbytes == mod_len) {
            if(noxtls_bn_cmp(a_sig, mod, mod_len) < 0) {
                a_lt_mod = 1;
            }
        } else {
             /* MISRA 15.7: no remaining alternative */
         }
        if(a_lt_mod != 0) {
            if(bn_copy_aligned(rem_out, mod_len, a_sig, a_nbytes) != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero((rem_out), (size_t)(mod_len));
                return NOXTLS_RETURN_FAILED;
            }
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    if(a_nbytes > (mod_len * 2U)) {
        return NOXTLS_RETURN_FAILED; /* caller should use general path */
    }
    if(mod_len > (uint32_t)(UINT32_MAX / 2U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(n > (uint32_t)(UINT32_MAX / 2U)) {
        return NOXTLS_RETURN_FAILED;
    }

    use_stack = (mod_len <= bn_mod_2n_stack_max_mod_len) ? 1 : 0;
    if(use_stack != 0) {
        v = v_stack;
        u = u_stack;
    } else {
        v = (uint32_t*)NOXTLS_CALLOC(n, sizeof(uint32_t));
        u = (uint32_t*)NOXTLS_CALLOC(m + 1U, sizeof(uint32_t));
        if((v == NULL) || (u == NULL)) {
            if(v != NULL) {
                (void)noxtls_free(v);
            }
            if(u != NULL) {
                (void)noxtls_free(u);
            }
            noxtls_secure_zero((rem_out), (size_t)(mod_len));
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }

    /* bn_bytes_to_limbs_le zero-fills the limbs above a_nbytes (a_nbytes <= 2 * mod_len <= 4 * m). */
    bn_bytes_to_limbs_le(v, n, mod, mod_len);
    bn_bytes_to_limbs_le(u, m, a_sig, a_nbytes);
    u[m] = 0U; /* extra high limb used by normalization/subtraction */

    if(v[n - 1U] == 0U) {
        bn_mod_2n_release(u, v, n, use_stack);
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        return NOXTLS_RETURN_FAILED;
    }

    /* Knuth D1 normalization: ensure top divisor limb has MSB set. */
    norm_shift = bn_clz(v[n - 1U]);
    if(norm_shift > 0U) {
        /* Shift u[0..m] left by norm_shift using 1-bit steps (Rule 12.2). */
        uint32_t step = 0U;
        for(step = 0U; step < norm_shift; step += 1U) {
            uint32_t carry = 0U;
            for(j = 0U; j <= m; j += 1U) {
                uint32_t vj = u[j];
                u[j] = (uint32_t)((vj << 1U) | carry);
                carry = (uint32_t)(vj >> 31U);
            }
        }
        bn_limbs_shl(v, n, norm_shift);
    }

    /* Knuth D2..D6 for m=2n, divisor length n. */
    for(j = m - n; (int32_t)j >= 0; j -= 1U) {
        uint64_t num = ((uint64_t)u[j + n] << 32U) | (uint64_t)u[j + n - 1U];
        uint64_t den = (uint64_t)v[n - 1U];
        uint64_t qhat64 = (uint64_t)(num / den);
        uint64_t rhat = (uint64_t)(num - (qhat64 * den));
        uint32_t qhat = 0U;

        if(qhat64 > 0xFFFFFFFFULL) {
            qhat = 0xFFFFFFFFU;
            /* Keep rhat consistent with clamped qhat. */
            rhat = num - ((uint64_t)qhat * den);
        } else {
            qhat = (uint32_t)qhat64;
        }

        if(n > 1U) {
            {
                uint8_t qhat_adj_done = 0U;
                while(qhat_adj_done == 0U) {
                    uint64_t lhs = (uint64_t)qhat * (uint64_t)v[n - 2U];
                    /* rhs = (rhat << 32U) + u[j+n-2] can exceed 64 bits if rhat>=2^32.
                     * Compare safely without overflowing 64-bit intermediates. */
                    if((rhat >> 32U) != 0U) {
                        qhat_adj_done = 1U;
                    } else {
                        uint64_t rhs = (uint64_t)((rhat << 32U) + (uint64_t)u[j + n - 2U]);
                        if(lhs <= rhs) {
                            qhat_adj_done = 1U;
                        } else {
                            qhat -= 1U;
                            rhat += den;
                        }
                    }
                }
            }
        }

        if(qhat != 0U) {
            int borrow = 0;
            borrow = bn_limb_mul_sub(u, j, qhat, v, n);
            if(borrow != 0) {
                /* qhat was one too large: add divisor back (Knuth D6). */
                uint32_t carry_out = bn_limb_add_at(u, j, v, n);
                if((carry_out != 0U) && ((j + n + 1U) <= m)) {
                    u[j + n + 1U] += carry_out;
                }
            }
        }
    }

    /* Remainder is in u[0..n-1], possibly with u[n] > 0 or u[0..n-1] >= v if qhat was too small.
     * Reduce to u[0..n-1] < v (normalized) so unnormalization yields remainder < mod. */
    while((u[n] != 0U) || (bn_ge_limbs(u, v, n) != 0)) {
        if(bn_sub_limbs_borrow(u, v, n) != 0) {
            if(u[n] != 0U) {
                u[n]--;
            } else {
                /* MISRA 15.7: final else path */
                break;
            }
        }
    }

    /* D8 unnormalize remainder. */
    if(norm_shift > 0U) {
        bn_limbs_shr(u, n, norm_shift);
    }

    bn_limbs_to_bytes_be(rem_out, mod_len, u, n);

    /* u holds the (possibly secret) dividend/remainder and v the modulus (a secret prime in
     * RSA CRT): wipe both, on the stack and on the heap. */
    bn_mod_2n_release(u, v, n, use_stack);

    /* Final canonicalization to [0, mod). */
    if(noxtls_bn_cmp(rem_out, mod, mod_len) >= 0) {
        if(bn_sub_inplace(rem_out, mod, mod_len) != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero((rem_out), (size_t)(mod_len));
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Modular reduction via bitwise long division on 32-bit limbs.
 * @internal
 *
 * Computes rem = a mod b without byte-digit quotient estimation loops.
 *
 * @param byte Byte parameter.
 * @param bit_index Bit index.
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
static uint32_t bn_u8_bit(uint8_t byte, uint32_t bit_index)
{
    static const uint8_t s_bit8[8] = {
        0x01U, 0x02U, 0x04U, 0x08U, 0x10U, 0x20U, 0x40U, 0x80U
    };
    return ((byte & s_bit8[bit_index & 7U]) != 0U) ? 1U : 0U;
}

/* Kept out of line: its stack scratch must not be merged into noxtls_bn_mod(), whose frame
 * sits on the deep ECC reduction chains (noxtls_bn_mod -> bn_mod_2n_by_n_limb). */
/**
 * @internal
 * @brief Bignum div remainder limb.
 * @param rem_out Rem out output buffer.
 * @param mod_len Mod len in bytes.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param b B input.
 * @param b_len B len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
BN_NOINLINE static noxtls_return_t bn_div_remainder_limb(uint8_t *rem_out, uint32_t mod_len,
                                             const uint8_t *a, uint32_t a_len,
                                             const uint8_t *b, uint32_t b_len)
{
    uint32_t limb_len = 0U;
    uint32_t *mod_limbs = NULL;
    uint32_t *rem_limbs = NULL;
    /* Divisors up to BN_MUL_STACK_LIMBS limbs (68 bytes, every ECC size) use stack scratch. */
    uint32_t mod_stack[BN_MUL_STACK_LIMBS];
    uint32_t rem_stack[BN_MUL_STACK_LIMBS + 1U];
    int use_stack = 0;
    const uint8_t *a_sig = a;
    const uint8_t *b_sig = b;
    uint32_t a_sig_len = a_len;
    uint32_t b_sig_len = b_len;

    if((rem_out == NULL) || (mod_len == 0U) || (a == NULL) || (b == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    a_sig = bn_strip_leading_zeros(a_sig, &a_sig_len);
    b_sig = bn_strip_leading_zeros(b_sig, &b_sig_len);

    if(b_sig_len == 0U) {
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(a_sig_len == 0U) {
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        return NOXTLS_RETURN_SUCCESS;
    }
    {
        int32_t a_lt_b = 0;
        if(a_sig_len < b_sig_len) {
            a_lt_b = 1;
        } else if(a_sig_len == b_sig_len) {
            if(noxtls_bn_cmp(a_sig, b_sig, b_sig_len) < 0) {
                a_lt_b = 1;
            }
        } else {
             /* MISRA 15.7: no remaining alternative */
         }
        if(a_lt_b != 0) {
            noxtls_secure_zero((rem_out), (size_t)(mod_len));
            noxtls_copy_u8(&rem_out[(mod_len - a_sig_len)], (size_t)mod_len, a_sig, (size_t)a_sig_len);
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    limb_len = (b_sig_len + 3U) >> 2U;
    use_stack = (limb_len <= BN_MUL_STACK_LIMBS) ? 1 : 0;
    if(use_stack != 0) {
        mod_limbs = mod_stack;
        rem_limbs = rem_stack;
        noxtls_secure_zero(rem_limbs, ((size_t)limb_len + 1U) * sizeof(uint32_t));
    } else {
        mod_limbs = (uint32_t*)NOXTLS_CALLOC(limb_len, sizeof(uint32_t));
        rem_limbs = (uint32_t*)NOXTLS_CALLOC(limb_len + 1U, sizeof(uint32_t));
        if((mod_limbs == NULL) || (rem_limbs == NULL)) {
            if(mod_limbs != NULL) {
                (void)noxtls_free(mod_limbs);
            }
            if(rem_limbs != NULL) {
                (void)noxtls_free(rem_limbs);
            }
            noxtls_secure_zero((rem_out), (size_t)(mod_len));
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }

    bn_bytes_to_limbs_le(mod_limbs, limb_len, b_sig, b_sig_len);

    for(uint32_t byte_idx = 0U; byte_idx < a_sig_len; byte_idx += 1U) {
        uint8_t byte = a_sig[byte_idx];
        for(int bit = 7; bit >= 0; bit -= 1) {
            uint32_t in_bit = bn_u8_bit(byte, (uint32_t)bit);
            bn_lshift1_limbs(rem_limbs, limb_len + 1U);
            rem_limbs[0] |= in_bit;
            if((rem_limbs[limb_len] != 0U) || (bn_ge_limbs(rem_limbs, mod_limbs, limb_len) != 0)) {
                uint64_t hi = (uint64_t)rem_limbs[limb_len];
                bn_sub_limbs(rem_limbs, mod_limbs, limb_len);
                if(hi > 0U) {
                    rem_limbs[limb_len] = (uint32_t)(hi - 1U);
                }
            }
        }
    }

    bn_limbs_to_bytes_be(rem_out, mod_len, rem_limbs, limb_len);
    /* The remainder (and the divisor, e.g. a secret prime) are wiped on both paths. */
    if(use_stack != 0) {
        noxtls_secure_zero(mod_stack, sizeof(mod_stack));
        noxtls_secure_zero(rem_stack, sizeof(rem_stack));
    } else {
        NOXTLS_SECURE_FREE(mod_limbs, (size_t)limb_len * sizeof(uint32_t));
        NOXTLS_SECURE_FREE(rem_limbs, ((size_t)limb_len + 1U) * sizeof(uint32_t));
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Left-shift a big-endian byte buffer by one bit; LSB becomes @p bit.
 * @internal
 *
 * Processes from LSB (buf[len - 1U]) toward MSB (buf[0]).
 *
 * @param[in,out] buf Big-endian integer buffer
 * @param[in] len Buffer length in bytes
 * @param[in] bit New least significant bit (0 or 1)
 */
NOXTLS_UNUSED_ATTR
/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): bit-shift helper uses canonical (buf,len,bit) ordering. */
static void bn_shift_l_one(uint8_t *buf, uint32_t len, uint8_t bit)
{
    uint8_t carry = bit;
    uint32_t i = len;

    if((buf == NULL) || (len == 0U)) {
        return;
    }
    while(i > 0U) {
        uint8_t byte = (uint8_t)(buf[i - 1U]);
        uint8_t new_carry = (uint8_t)(((uint32_t)byte >> 7U) & 1U);
        buf[i - 1U] = (uint8_t)(((uint32_t)byte << 1U) | (uint32_t)carry);
        carry = new_carry;
        i -= 1U;
    }
}

/* Unsigned compare: 1 if a >= b, 0 else. */
/**
 * @internal
 * @brief Unsigned compare: 1 if a >= b, 0 else.
 *
 * @param a First big integer
 * @param b Second big integer
 * @param len Length of the big integers
 * @return int 1 if a >= b, 0 otherwise
 */
static int bn_ge(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t i = 0U;

    if((a == NULL) || (b == NULL) || (len == 0U)) {
        return 0;
    }
    for(i = 0U; i < len; i += 1U) {
        if(a[i] != b[i]) {
            return (a[i] > b[i]) ? 1 : 0;
        }
    }
    return 1;
}

/* In-place a -= b (a,b same length). Borrow LSB to MSB. */
/**
 * @internal
 * @brief In-place a -= b (a,b same length). Borrow LSB to MSB.
 *
 * @param a First big integer
 * @param b Second big integer
 * @param len Length of the big integers
 * @return NOXTLS_RETURN_SUCCESS on success, error code on null/invalid parameters
 */
static noxtls_return_t bn_sub_inplace(uint8_t *a, const uint8_t *b, uint32_t len)
{
    int borrow = 0;
    int i = 0;

    if(a == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(b == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    i = (int)len - 1;
    for(; i >= 0; i -= 1) {
        int diff = (int)a[i] - (int)b[i] - borrow;
        if(diff < 0) {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        a[i] = (uint8_t)diff;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* Overlap-safe byte move (memmove semantics) without <string.h>. */

/**
 * @internal
 * @brief Overlap-safe byte move (memmove semantics) without <string.h>.
 * @param[out] dst Destination buffer.
 * @param[in] src Source buffer.
 * @param[in] n Number of bytes to move.
 */
static void bn_u8_move(uint8_t *dst, const uint8_t *src, uint32_t n)
{
    uint32_t i = 0U;

    if((dst == NULL) || (src == NULL) || (n == 0U) || ((uintptr_t)dst == (uintptr_t)src)) {
        return;
    }
    if((uintptr_t)dst < (uintptr_t)src) {
        for(i = 0U; i < n; i += 1U) {
            dst[i] = src[i];
        }
    } else {
        i = n;
        while(i > 0U) {
            i -= 1U;
            dst[i] = src[i];
        }
    }
}


/**
 * @internal
 * @brief Left-shift one byte by a fixed 1..7 bit count (MISRA 12.2-safe).
 * @param byte Byte parameter.
 * @param shift Shift parameter.
 * @param carry_out Carry out output buffer.
 * @param carry_in Carry in parameter.
 * @return Computed result or status value.
 */
static uint8_t bn_shl_byte(uint8_t byte, uint32_t shift, uint8_t *carry_out, uint8_t carry_in)
{
    uint8_t out = 0U;
    uint8_t carry = 0U;
    switch(shift) {
    case 1U: out = (uint8_t)(((uint32_t)byte << 1U) | (uint32_t)carry_in); carry = (uint8_t)((uint32_t)byte >> 7U); break;
    case 2U: out = (uint8_t)(((uint32_t)byte << 2U) | (uint32_t)carry_in); carry = (uint8_t)((uint32_t)byte >> 6U); break;
    case 3U: out = (uint8_t)(((uint32_t)byte << 3U) | (uint32_t)carry_in); carry = (uint8_t)((uint32_t)byte >> 5U); break;
    case 4U: out = (uint8_t)(((uint32_t)byte << 4U) | (uint32_t)carry_in); carry = (uint8_t)((uint32_t)byte >> 4U); break;
    case 5U: out = (uint8_t)(((uint32_t)byte << 5U) | (uint32_t)carry_in); carry = (uint8_t)((uint32_t)byte >> 3U); break;
    case 6U: out = (uint8_t)(((uint32_t)byte << 6U) | (uint32_t)carry_in); carry = (uint8_t)((uint32_t)byte >> 2U); break;
    case 7U: out = (uint8_t)(((uint32_t)byte << 7U) | (uint32_t)carry_in); carry = (uint8_t)((uint32_t)byte >> 1U); break;
    default: out = byte; carry = 0U; break;
    }
    *carry_out = carry;
    return out;
}

/**
 * @internal
 * @brief Right-shift one byte by a fixed 1..7 bit count (MISRA 12.2-safe).
 * @param byte Byte parameter.
 * @param shift Shift parameter.
 * @param carry_out Carry out output buffer.
 * @param carry_in Carry in parameter.
 * @return Computed result or status value.
 */
static uint8_t bn_shr_byte(uint8_t byte, uint32_t shift, uint8_t *carry_out, uint8_t carry_in)
{
    uint8_t out = 0U;
    uint8_t carry = 0U;
    switch(shift) {
    case 1U: out = (uint8_t)(((uint32_t)byte >> 1U) | (uint32_t)carry_in); carry = (uint8_t)(((uint32_t)byte & 0x01U) << 7U); break;
    case 2U: out = (uint8_t)(((uint32_t)byte >> 2U) | (uint32_t)carry_in); carry = (uint8_t)(((uint32_t)byte & 0x03U) << 6U); break;
    case 3U: out = (uint8_t)(((uint32_t)byte >> 3U) | (uint32_t)carry_in); carry = (uint8_t)(((uint32_t)byte & 0x07U) << 5U); break;
    case 4U: out = (uint8_t)(((uint32_t)byte >> 4U) | (uint32_t)carry_in); carry = (uint8_t)(((uint32_t)byte & 0x0FU) << 4U); break;
    case 5U: out = (uint8_t)(((uint32_t)byte >> 5U) | (uint32_t)carry_in); carry = (uint8_t)(((uint32_t)byte & 0x1FU) << 3U); break;
    case 6U: out = (uint8_t)(((uint32_t)byte >> 6U) | (uint32_t)carry_in); carry = (uint8_t)(((uint32_t)byte & 0x3FU) << 2U); break;
    case 7U: out = (uint8_t)(((uint32_t)byte >> 7U) | (uint32_t)carry_in); carry = (uint8_t)(((uint32_t)byte & 0x7FU) << 1U); break;
    default: out = byte; carry = 0U; break;
    }
    *carry_out = carry;
    return out;
}


/**
 * @internal
 * @brief Bignum strip leading zeros inplace.
 * @param buf Buf parameter.
 * @param len Length in bytes or elements.
 */
static void bn_strip_leading_zeros_inplace(uint8_t *buf, uint32_t *len)
{
    uint32_t start = 0U;

    if((buf == NULL) || (len == NULL)) {
        return;
    }
    while((start < *len) && (buf[start] == 0U)) {
        start += 1U;
    }
    if(start > 0U) {
        if(start >= *len) {
            *len = 0;
            return;
        }
        bn_u8_move(buf, &buf[start], (uint32_t)(*len - start));
        *len -= start;
    }
}

/* Return number of bits (position of top 1, 1..len*8; 0 if buf is zero). Big-endian. */
/**
 * @internal
 * @brief Return number of bits (position of top 1, 1..len*8; 0 if buf is zero). Big-endian.
 *
 * @param buf Big integer
 * @param len Length of the big integer
 * @return uint32_t Number of bits
 */
static uint32_t bn_bitlen(const uint8_t *buf, uint32_t len)
{
    uint32_t i = 0U;
    uint8_t top = 0U;
    uint32_t bits = 0U;

    if((buf == NULL) || (len == 0U)) {
        return 0U;
    }
    while((i < len) && (buf[i] == 0U)) {
        i += 1U;
    }
    if(i >= len) {
        return 0U;
    }
    top = buf[i];
    bits = (len - i) << 3U;
    while(((top & 0x80U) == 0U) && (bits > 0U)) {
        top = (uint8_t)(top << 1U);
        bits -= 1U;
    }
    return bits;
}

/* Shift buf (big-endian, length *len) left by k bits (0 <= k <= 8). May grow *len by 1. */
/**
 * @internal
 * @brief Shift buf (big-endian, length *len) left by k bits (0 <= k <= 8). May grow *len by 1.
 *
 * @param buf Big integer
 * @param len Length of the big integer
 * @param k Number of bits to shift
 */
static void bn_shift_l_bits(uint8_t *buf, uint32_t *len, uint32_t k)
{
    uint32_t n = 0U;
    uint8_t carry = 0U;
    uint32_t i = 0U;

    if((buf == NULL) || (len == NULL)) {
        return;
    }
    n = *len;
    if((n == 0U) || (k == 0U)) {
        return;
    }
    if(k >= 8U) {
        /* Left shift by 8 or more: shift by full bytes first, then remaining bits */
        uint32_t byte_shift = (uint32_t)k >> 3U;
        uint32_t bit_shift = k & 7U;
        /* Append zero bytes for full byte shifts */
        for(i = 0U; i < byte_shift; i += 1U) {
            buf[n + i] = 0;
        }
        *len = n + byte_shift;
        /* If there are remaining bits to shift, do a bit shift */
        if(bit_shift > 0U) {
            const uint32_t shift = bit_shift; /* 1..7 */
            carry = 0U;
            i = *len;
            while(i > 0U) {
                uint8_t byte = (uint8_t)(buf[i - 1U]);
                uint8_t next_carry = 0U;
                buf[i - 1U] = bn_shl_byte(byte, shift, &next_carry, carry);
                carry = next_carry;
                i -= 1U;
            }
            if(carry != 0U) {
                /* grow by one byte at the front */
                bn_u8_move(&buf[1], buf, *len);
                buf[0] = carry;
                *len = *len + 1U;
            }
        }
        return;
    }
    carry = 0U;
    i = n;
    {
        const uint32_t shift = k; /* 1..7 */
        while(i > 0U) {
            uint8_t byte = (uint8_t)(buf[i - 1U]);
            uint8_t next_carry = 0U;
            buf[i - 1U] = bn_shl_byte(byte, shift, &next_carry, carry);
            carry = next_carry;
            i -= 1U;
        }
    }
    if(carry != 0U) {
        /* grow by one byte at the front */
        bn_u8_move(&buf[1], buf, n);
        buf[0] = carry;
        *len = n + 1U;
    }
}

/* Shift buf (big-endian, length len) right by k bits (0 <= k <= 8). */
/**
 * @internal
 * @brief Shift buf (big-endian, length len) right by k bits (0 <= k <= 8).
 *
 * @param buf Big integer
 * @param len Length of the big integer
 * @param k Number of bits to shift
 */
static void bn_shift_r_bits(uint8_t *buf, uint32_t len, uint32_t k)
{
    if((buf == NULL) || (len == 0U) || (k == 0U)) {
        return;
    }
    if(k >= 8U) {
        /* Right shift by 8 or more: shift by full bytes first, then remaining bits */
        uint32_t byte_shift = (uint32_t)k >> 3U;
        uint32_t bit_shift = k & 7U;
        /* For byte shifts: move bytes left (toward MSB), zero the LSB positions */
        if(byte_shift > 0U) {
            if(byte_shift >= len) {
                /* Shift by more bytes than we have - result is zero */
                noxtls_secure_zero((buf), (size_t)(len));
                return;
            }
            /* For right shift by byte_shift bytes: drop the LSB bytes, shift remaining bytes left, zero MSB positions.
             * byte_shift < len here, so new_len = len - byte_shift > 0U */
            uint32_t new_len = (uint32_t)(len - byte_shift);
            bn_u8_move(&buf[byte_shift], buf, new_len);
            noxtls_secure_zero((buf), (size_t)(byte_shift));
        }
        /* If there are remaining bits to shift, do a bit shift */
        if(bit_shift > 0U) {
            uint8_t carry = 0U;
            uint32_t j = 0U;
            const uint32_t shift = bit_shift; /* 1..7 */
            for(j = 0U; j < len; j += 1U) {
                uint8_t byte = buf[j];
                uint8_t next_carry = 0U;
                buf[j] = bn_shr_byte(byte, shift, &next_carry, carry);
                carry = next_carry;
            }
        }
        return;
    }
    /* Propagate from MSB to LSB: low k bits of each byte become high k bits of next. */
    {
        uint8_t carry = 0U;
        uint32_t i = 0U;
        const uint32_t shift = k; /* 1..7 */
        for(i = 0U; i < len; i += 1U) {
            uint8_t byte = buf[i];
            uint8_t next_carry = 0U;
            buf[i] = bn_shr_byte(byte, shift, &next_carry, carry);
            carry = next_carry;
        }
    }
}

#ifdef NOXTLS_BIGNUM_TEST_INTERNAL

/**
 * @brief Test-only wrapper for bn_shift_r_bits.
 * @internal
 *
 * @param[in,out] buf Big-endian buffer
 * @param[in] len Buffer length in bytes
 * @param[in] k Right shift count in bits
 */
void noxtls_bn_test_shift_r_bits(uint8_t *buf, uint32_t len, uint32_t k)
{
    if(buf == NULL) {
        return;
    }
    bn_shift_r_bits(buf, len, k);
}

/**
 * @brief Test-only wrapper for bn_shift_l_bits.
 * @internal
 *
 * @param[in,out] buf Big-endian buffer
 * @param[in,out] len Buffer length in bytes (may grow)
 * @param[in] k Left shift count in bits
 */
void noxtls_bn_test_shift_l_bits(uint8_t *buf, uint32_t *len, uint32_t k)
{
    if((buf == NULL) || (len == NULL)) {
        return;
    }
    bn_shift_l_bits(buf, len, k);
}

/**
 * @brief Test-only wrapper for bn_bytes_to_limbs_le.
 * @internal
 *
 * @param[out] limbs Output limb array
 * @param[in] limb_len Limb array capacity
 * @param[in] bytes Input bytes (big-endian)
 * @param[in] byte_len Input length in bytes
 */
void noxtls_bn_test_bytes_to_limbs_le(uint32_t *limbs, uint32_t limb_len, const uint8_t *bytes, uint32_t byte_len)
{
    bn_bytes_to_limbs_le(limbs, limb_len, bytes, byte_len);
}

/**
 * @brief Test-only wrapper for bn_limbs_to_bytes_be.
 * @internal
 *
 * @param[out] out Output bytes (big-endian)
 * @param[in] out_len Output length in bytes
 * @param[in] limbs Input limbs (little-endian)
 * @param[in] limb_len Number of input limbs
 */
void noxtls_bn_test_limbs_to_bytes_be(uint8_t *out, uint32_t out_len, const uint32_t *limbs, uint32_t limb_len)
{
    bn_limbs_to_bytes_be(out, out_len, limbs, limb_len);
}

/**
 * @brief Test-only wrapper for bn_ge_limbs.
 * @internal
 *
 * @param[in] a First limb array
 * @param[in] b Second limb array
 * @param[in] limb_len Number of limbs
 * @return 1 if @p a >= @p b, 0 otherwise
 */
int noxtls_bn_test_ge_limbs(const uint32_t *a, const uint32_t *b, uint32_t limb_len)
{
    return bn_ge_limbs(a, b, limb_len);
}

/**
 * @brief Test-only wrapper for bn_sub_limbs.
 * @internal
 *
 * @param[in,out] a Minuend limbs
 * @param[in] b Subtrahend limbs
 * @param[in] limb_len Number of limbs
 */
void noxtls_bn_test_sub_limbs(uint32_t *a, const uint32_t *b, uint32_t limb_len)
{
    bn_sub_limbs(a, b, limb_len);
}

/**
 * @brief Test-only wrapper for bn_sub_limbs_borrow.
 * @internal
 *
 * @param[in,out] a Minuend limbs
 * @param[in] b Subtrahend limbs
 * @param[in] n Number of limbs
 * @return 1 if borrow out, 0 otherwise
 */
int noxtls_bn_test_sub_limbs_borrow(uint32_t *a, const uint32_t *b, uint32_t n)
{
    return bn_sub_limbs_borrow(a, b, n);
}

/**
 * @brief Test-only wrapper for bn_limb_mul_sub.
 * @internal
 *
 * @param[in,out] rem Remainder limbs
 * @param[in] start Start index
 * @param[in] q Quotient digit
 * @param[in] mod Modulus limbs
 * @param[in] n Limb count
 * @return 1 if borrow out, 0 otherwise
 */
int noxtls_bn_test_limb_mul_sub(uint32_t *rem, uint32_t start, uint32_t q, const uint32_t *mod, uint32_t n)
{
    return bn_limb_mul_sub(rem, start, q, mod, n);
}

/**
 * @brief Test-only wrapper for bn_limb_add_at.
 * @internal
 *
 * @param[in,out] rem Remainder limbs
 * @param[in] start Start index
 * @param[in] mod Modulus limbs
 * @param[in] n Limb count
 * @return Carry out (0 or 1)
 */
uint32_t noxtls_bn_test_limb_add_at(uint32_t *rem, uint32_t start, const uint32_t *mod, uint32_t n)
{
    return bn_limb_add_at(rem, start, mod, n);
}

/**
 * @brief Test-only wrapper for bn_clz.
 * @internal
 *
 * @param[in] x Input value
 * @return Number of leading zero bits (32 if zero)
 */
uint32_t noxtls_bn_test_clz(uint32_t x)
{
    return bn_clz(x);
}

/**
 * @brief Test-only wrapper for bn_limbs_shl.
 * @internal
 *
 * @param[in,out] a Limb array
 * @param[in] len Number of limbs
 * @param[in] k Left shift in bits
 */
void noxtls_bn_test_limbs_shl(uint32_t *a, uint32_t len, uint32_t k)
{
    bn_limbs_shl(a, len, k);
}

/**
 * @brief Test-only wrapper for bn_limbs_shr.
 * @internal
 *
 * @param[in,out] a Limb array
 * @param[in] len Number of limbs
 * @param[in] k Right shift in bits
 */
void noxtls_bn_test_limbs_shr(uint32_t *a, uint32_t len, uint32_t k)
{
    bn_limbs_shr(a, len, k);
}

/**
 * @brief Run only the Knuth D2..D6 division loop on limb arrays (unit tests).
 * @internal
 *
 * @param[in,out] rem_limbs Dividend/remainder limbs (updated in place)
 * @param[in] mod_limbs Divisor/modulus limbs
 * @param[in] n Modulus limb count
 * @param[in] rem_limb_count Dividend limb count (0 = use 2*n)
 */
void noxtls_bn_test_division_loop_only(uint32_t *rem_limbs, const uint32_t *mod_limbs, uint32_t n, uint32_t rem_limb_count)
{
    uint32_t j = 0U;
    uint32_t in_count = 0U;
    uint32_t work_count = 0U;
    uint32_t *work = NULL;
    int used_temp = 0;
    const uint32_t two_n = (uint32_t)(n * 2U);

    if((rem_limbs == NULL) || (mod_limbs == NULL) || (n == 0U)) {
        return;
    }
    if(mod_limbs[n - 1U] == 0U) {
        return;
    }

    in_count = (rem_limb_count != 0U) ? rem_limb_count : two_n;
    if(in_count <= n) {
        return;
    }

    /*
     * Production bn_mod_2n_by_n_limb runs D2..D7 with a 2n+1 limb dividend buffer (u[m] overflow limb).
     * For tests that pass exactly 2n limbs, emulate that by using a temporary 2n+1 workspace.
     */
    if(in_count == two_n) {
        work = (uint32_t*)NOXTLS_CALLOC(two_n + 1U, sizeof(uint32_t));
        if(work == NULL) {
            return;
        }
        noxtls_copy_u8((uint8_t *)(void *)(work), (size_t)(two_n * sizeof(uint32_t)), (const uint8_t *)(const void *)(rem_limbs), (size_t)(two_n * sizeof(uint32_t)));
        work[two_n] = 0U;
        work_count = two_n + 1U;
        used_temp = 1;
    } else {
        work = rem_limbs;
        work_count = in_count;
    }

    {
        const uint32_t m = (uint32_t)(work_count - 1U);  /* dividend limbs before overflow; work_count is m + 1 */
        for(j = m - n; (int32_t)j >= 0; j -= 1U) {
            uint64_t num = ((uint64_t)work[j + n] << 32U) | (uint64_t)work[j + n - 1U];
            uint64_t den = (uint64_t)mod_limbs[n - 1U];
            uint64_t qhat64 = (uint64_t)(num / den);
            uint64_t rhat = (uint64_t)(num - qhat64 * den);
            uint32_t q_est = 0U;
            if(qhat64 > 0xFFFFFFFFU) {
                q_est = 0xFFFFFFFFU;
                /* Keep rhat consistent with clamped q_est. */
                rhat = num - (uint64_t)q_est * den;
            } else {
                q_est = (uint32_t)qhat64;
            }
            /* Knuth D3: correction step (n>=2) */
            while(n >= 2U) {
                uint64_t lhs = (uint64_t)q_est * (uint64_t)mod_limbs[n - 2U];
                if((rhat >> 32U) != 0U) {
                    break;
                }
                {
                    uint64_t rhs = (uint64_t)((rhat << 32U) + (uint64_t)work[j + n - 2U]);
                    if(lhs <= rhs) {
                        break;
                    }
                }
                q_est -= 1U;
                rhat += (uint64_t)mod_limbs[n - 1U];
            }
            if(q_est == 0U) {
                continue;
            }
            if(bn_limb_mul_sub(work, j, q_est, mod_limbs, n) != 0) {
                uint32_t carry_out = bn_limb_add_at(work, j, mod_limbs, n);
                if(carry_out != 0U && (j + n + 1U) < work_count) {
                    work[j + n + 1U] += carry_out;
                }
            }
        }
    }

    if(used_temp != 0) {
        noxtls_copy_u8((uint8_t *)(void *)(rem_limbs), (size_t)(two_n * sizeof(uint32_t)), (const uint8_t *)(const void *)(work), (size_t)(two_n * sizeof(uint32_t)));
        (void)noxtls_free(work);
    }
}

/**
 * @brief Normalize a limb remainder into [0, mod) by repeated subtraction (unit tests).
 * @internal
 *
 * @param[in,out] rem_limbs Remainder limbs
 * @param[in] mod_limbs Modulus limbs
 * @param[in] n Modulus limb count
 * @param[in] rem_limb_count Total remainder limb count (0 = use 2*n)
 */
void noxtls_bn_test_normalize_only(uint32_t *rem_limbs, const uint32_t *mod_limbs, uint32_t n, uint32_t rem_limb_count)
{
    uint32_t i = 0U;
    const uint32_t max_norm = (uint32_t)((n * 2U) + 8U);
    const uint32_t rem_high_end = (uint32_t)((rem_limb_count != 0U) ? rem_limb_count : (n * 2U));
    uint32_t k = 0U;
    if((rem_limbs == NULL) || (mod_limbs == NULL) || (n == 0U)) {
        return;
    }
    for(k = 0U; k < max_norm; k += 1U) {
        int high_nonzero = 0;
        for(i = n; i < rem_high_end; i += 1U) {
            if(rem_limbs[i] != 0U) {
                high_nonzero = 1;
                break;
            }
        }
        if((high_nonzero == 0) && (bn_ge_limbs(rem_limbs, mod_limbs, n) == 0)) {
            break;
        }
        if(bn_sub_limbs_borrow(rem_limbs, mod_limbs, n) != 0) {
            if(high_nonzero != 0) {
                for(i = n; i < rem_high_end; i += 1U) {
                    if(rem_limbs[i] != 0U) {
                        rem_limbs[i]--;
                        break;
                    }
                    rem_limbs[i] = 0xFFFFFFFFU;
                }
            } else {
                /* MISRA 15.7: final else path */
                (void)bn_limb_add_at(rem_limbs, 0, mod_limbs, n);
                break;
            }
        }
    }
}

/**
 * @brief Test-only wrapper for bn_mod_2n_by_n_limb.
 * @internal
 *
 * @param[out] rem_out Remainder output
 * @param[in] mod_len Modulus length in bytes
 * @param[in] a Dividend
 * @param[in] a_len Dividend length in bytes
 * @param[in] mod Modulus
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_bn_test_mod_2n_by_n_limb(uint8_t *rem_out, uint32_t mod_len,
                                                const uint8_t *a, uint32_t a_len, const uint8_t *mod)
{
    return bn_mod_2n_by_n_limb(rem_out, mod_len, a, a_len, mod);
}

/**
 * @brief Test-only wrapper for bn_div_remainder_limb.
 * @internal
 *
 * @param[out] rem_out Remainder output
 * @param[in] mod_len Output modulus length in bytes
 * @param[in] a Dividend
 * @param[in] a_len Dividend length in bytes
 * @param[in] b Divisor
 * @param[in] b_len Divisor length in bytes
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_bn_test_div_remainder_limb(uint8_t *rem_out, uint32_t mod_len,
                                                  const uint8_t *a, uint32_t a_len,
                                                  const uint8_t *b, uint32_t b_len)
{
    return bn_div_remainder_limb(rem_out, mod_len, a, a_len, b, b_len);
}
#endif


/**
 * @internal
 * @brief In-place a -= b where b is placed with its LSB at a[n-1-lsb_offset]. Returns 1 if borrow out.
 *
 * @param a First big integer
 * @param n Length of the first big integer
 * @param lsb_offset Offset of the least significant bit
 * @param b Second big integer
 * @param m Length of the second big integer
 * @return int 1 if borrow out, 0 otherwise
 */
static int bn_sub_at(uint8_t *a, uint32_t n, uint32_t lsb_offset, const uint8_t *b, uint32_t m)
{
    int borrow = 0;
    int32_t j = 0;
    int32_t ai = 0;

    if((a == NULL) || (b == NULL) || (n == 0U) || (m == 0U)) {
        return 1; /* assume borrow on invalid params */
    }
    j = (int32_t)m - 1;
    ai = (int32_t)n - 1 - (int32_t)lsb_offset;
    for(; (j >= 0) && (ai >= 0); ) {
        int diff = (int)a[ai] - (int)b[j] - borrow;
        if(diff < 0) {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        a[ai] = (uint8_t)diff;
        j -= 1;
        ai -= 1;
    }
    while((borrow != 0) && (ai >= 0)) {
        int diff = (int)a[ai] - borrow;
        if(diff < 0) {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        a[ai] = (uint8_t)diff;
        ai -= 1;
    }
    return borrow;
}

/**
 * @internal
 * @brief Multiply byte q by big-endian bignum src (len bytes), result in dest (len+1 bytes).
 *
 * @param dest Destination big integer
 * @param q Byte to multiply
 * @param src Source big integer
 * @param len Length of the big integer
 */
static void bn_mul_byte(uint8_t *dest, uint8_t q, const uint8_t *src, uint32_t len)
{
    uint16_t carry = 0U;
    uint32_t j = len;

    if((dest == NULL) || (src == NULL) || (len == 0U)) {
        return;
    }
    while(j > 0U) {
        j -= 1U;
        uint16_t prod = (uint16_t)(((uint16_t)src[j] * (uint16_t)q) + carry);
        dest[j + 1U] = (uint8_t)(prod & 0xFFU);
        {
            uint32_t next_carry = (uint32_t)prod;
            next_carry >>= 8U;
            carry = (uint16_t)next_carry;
        }
    }
    dest[0] = (uint8_t)(carry & 0xFFU);
}


/**
 * @internal
 * @brief In-place a += b where b is placed with its LSB at a[lsb_offset]. a length n, b length m.
 *
 * @param a First big integer
 * @param n Length of the first big integer
 * @param lsb_offset Offset of the least significant bit
 * @param b Second big integer
 * @param m Length of the second big integer
 */
static void bn_add_at(uint8_t *a, uint32_t n, uint32_t lsb_offset, const uint8_t *b, uint32_t m)
{
    int carry = 0;
    int32_t j = 0;
    int32_t ai = 0;
    uint32_t carry_iter = 0U;
    uint32_t max_carry_iter = n;

    if((a == NULL) || (b == NULL) || (n == 0U) || (m == 0U)) {
        return;
    }
    j = ((int32_t)m - 1);
    ai = (((int32_t)n - 1) - (int32_t)lsb_offset);
    for(; (j >= 0) && (ai >= 0); ) {
        uint32_t usum = (uint32_t)a[ai];
        usum += (uint32_t)b[j];
        usum += (uint32_t)carry;
        a[ai] = (uint8_t)(usum & 0xFFU);
        {
            uint32_t usum_hi = (uint32_t)usum >> 8U;
            carry = (int)usum_hi;
        }
        j -= 1;
        ai -= 1;
    }
    /* Safety: limit iterations to prevent infinite loops */
    while((carry != 0) && (ai >= 0) && (carry_iter < max_carry_iter)) {
        uint32_t usum = (uint32_t)a[ai];
        usum += (uint32_t)carry;
        a[ai] = (uint8_t)(usum & 0xFFU);
        {
            uint32_t usum_hi = (uint32_t)usum >> 8U;
            carry = (int)usum_hi;
        }
        ai -= 1;
        carry_iter += 1U;
    }
    if((carry_iter >= max_carry_iter) && (carry != 0)) {
        (void)noxtls_debug_printf((const uint8_t *)"ERROR: bn_add_at: Carry propagation timeout\n");
    }
}

/**
 * @brief Division with remainder: rem_out = a mod b (byte-wise long division).
 * @internal
 *
 * Requires @p a_len >= @p b_len for the main algorithm path.
 *
 * @param[out] rem_out Remainder buffer (@p mod_len bytes, big-endian)
 * @param[in] mod_len Output modulus length in bytes
 * @param[in] a Dividend (big-endian)
 * @param[in] a_len Dividend length in bytes
 * @param[in] b Divisor (big-endian)
 * @param[in] b_len Divisor length in bytes
 * @return NOXTLS_RETURN_SUCCESS on success; NOXTLS_RETURN_NOT_ENOUGH_MEMORY when scratch
 *         allocation fails; NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or
 *         NOXTLS_RETURN_FAILED otherwise. @p rem_out is zeroed on every failure.
 */
static noxtls_return_t bn_div_remainder(uint8_t *rem_out, uint32_t mod_len,
                                        const uint8_t *a, uint32_t a_len,
                                        const uint8_t *b, uint32_t b_len)
{
    if((rem_out == NULL) || (a == NULL) || (b == NULL) || (mod_len == 0U)) {
        if((rem_out != NULL) && (mod_len > 0U)) {
            noxtls_secure_zero((rem_out), (size_t)(mod_len));
        }
        return NOXTLS_RETURN_NULL;
    }

    if(a_len < b_len) {
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        if(a_len > 0U) {
            noxtls_copy_u8(&rem_out[(mod_len - a_len)], (size_t)mod_len, a, (size_t)a_len);
        }
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Compare |A| < |B| -> R = A */
    if(a_len == b_len) {
        if(noxtls_bn_cmp(a, b, b_len) < 0) {
            noxtls_secure_zero((rem_out), (size_t)(mod_len));
            noxtls_copy_u8(&rem_out[(mod_len - a_len)], (size_t)mod_len, a, (size_t)a_len);
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    /* Working buffers: X = copy of A, Y = copy of B; may grow by 1 byte after bit-shift. */
    uint32_t x_cap = 0U;
    uint32_t y_cap = 0U;
    if((a_len == UINT32_MAX) || (b_len == UINT32_MAX)) {
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    x_cap = a_len + 1U;
    y_cap = b_len + 1U;
    uint8_t *X = (uint8_t*)NOXTLS_CALLOC(x_cap, 1);
    uint8_t *Y = (uint8_t*)NOXTLS_CALLOC(y_cap, 1);
    uint8_t *Y_shifted = (uint8_t*)NOXTLS_CALLOC(x_cap, 1);
    if((X == NULL) || (Y == NULL) || (Y_shifted == NULL)) {
        NOXTLS_SECURE_FREE(X, (size_t)x_cap);
        NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
        NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    noxtls_copy_u8(X, (size_t)x_cap, a, (size_t)(a_len));
    noxtls_copy_u8(Y, (size_t)y_cap, b, (size_t)(b_len));
    uint32_t x_len = a_len;
    uint32_t y_len = b_len;

    /* Strip leading zeros so quotient estimate uses significant bytes (fixes 64/32-style case) */
    bn_strip_leading_zeros_inplace(X, &x_len);
    bn_strip_leading_zeros_inplace(Y, &y_len);
    if(x_len == 0U) {
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        NOXTLS_SECURE_FREE(X, (size_t)x_cap);
        NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
        NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
        return NOXTLS_RETURN_SUCCESS;
    }
    if(x_len < y_len) {
        /* Dividend < divisor: remainder is dividend, aligned to mod_len (x_len > 0U when x_len < y_len and y_len > 0U) */
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        noxtls_copy_u8(&rem_out[(mod_len - x_len)], (size_t)mod_len, X, (size_t)x_len);
        NOXTLS_SECURE_FREE(X, (size_t)x_cap);
        NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
        NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Normalize so Y has high bit set (k = bitlen(Y)%8, then k = 7-k, shift X,Y left by k). */
    uint32_t bitlen_y = bn_bitlen(Y, y_len);
    uint32_t k = 0U;
    if(bitlen_y > 0U) {
        k = (uint32_t)(bitlen_y & 7U);
        if(k < 7U) {
            k = 7U - k;
            bn_shift_l_bits(X, &x_len, k);
            bn_shift_l_bits(Y, &y_len, k);
                                    } else {
            k = 0U;
        }
    }

    uint32_t n = (uint32_t)(x_len - 1U);
    uint32_t t = (uint32_t)(y_len - 1U);

    /* Y_shifted = Y << (8U * (n-t)), same length as X for subtract.  */
    noxtls_secure_zero((Y_shifted), (size_t)(x_cap));
    noxtls_copy_u8(Y_shifted, (size_t)x_cap, Y, (size_t)(y_len));

    /*
     * Initial reduction: bring X below Y_shifted by subtracting multiples of Y_shifted.
     * The quotient digit at this position can be large (up to 255 when x_len==y_len+1).
     * Do not subtract one-at-a-time (would need up to 2^256 iterations for 64/32 byte).
     * Instead: estimate q0 = X / Y_shifted, subtract q0*Y_shifted in one step, repeat.
     */
    uint8_t *qY = (uint8_t*)NOXTLS_CALLOC(x_len + 1U, 1U);
    if(qY == NULL) {
        NOXTLS_SECURE_FREE(X, (size_t)x_cap);
        NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
        NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    uint32_t reduce_rounds = 0U;
    /* One quotient digit is 0..255, so we need at most 256 rounds when subtracting 1*Y_shifted each time */
    uint32_t max_reduce_rounds = 0U;
    if(x_len > (uint32_t)((UINT32_MAX / 32U) - 1U)) {
        NOXTLS_SECURE_FREE(X, (size_t)x_cap);
        NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
        NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
        NOXTLS_SECURE_FREE(qY, (size_t)x_len + 1U);
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    max_reduce_rounds = (x_len + 1U) * 32U;
    if(max_reduce_rounds < 256U) {
        max_reduce_rounds = 256U;
    }
    while((bn_ge(X, Y_shifted, x_len) != 0) && (reduce_rounds < max_reduce_rounds)) {
        /* Estimate quotient digit: use top 2-3 bytes when both have same length */
        uint32_t q0 = 0U;
        if(Y_shifted[0] != 0U) {
            uint32_t num = ((uint32_t)X[0] << 8U) | (uint32_t)X[1];
            if(x_len > 2U) {
                num = (num << 8U) | (uint32_t)X[2];
            }
            uint32_t den = (uint32_t)Y_shifted[0] + 1U;
            if((y_len > 1U) && (Y_shifted[1] != 0U)) {
                den = (((uint32_t)Y_shifted[0] << 8U) | (uint32_t)Y_shifted[1]) + 1U;
            }
            q0 = (den > 0U) ? (num / den) : 255U;
        } else {
            /* Y_shifted has leading zero byte(s): use first non-zero byte for denominator so q0 is not always 255 */
            uint32_t j = 1U;
            while((j < x_len) && (Y_shifted[j] == 0U)) {
                j += 1U;
            }
            uint32_t num = ((uint32_t)X[0] << 8U) | (uint32_t)X[1];
            if(x_len > 2U) {
                num = (num << 8U) | (uint32_t)X[2];
            }
            uint32_t den = (uint32_t)((j < x_len) ? ((uint32_t)Y_shifted[j] + 1U) : 1U);
            q0 = (den > 0U) ? (num / den) : 255U;
        }
        if(q0 > 255U) {
            q0 = 255U;
        }
        if(q0 == 0U) {
            q0 = 1U;
        }

        bn_mul_byte(qY, (uint8_t)q0, Y_shifted, x_len);
        /* Refine: if qY > X, reduce q0 until qY <= X */
        while(q0 > 0U) {
            int32_t qy_gt_x = 0;
            if(qY[0] != 0U) {
                qy_gt_x = 1;
            } else if(noxtls_bn_cmp(&qY[1], X, x_len) > 0) {
                qy_gt_x = 1;
            } else {
                 /* MISRA 15.7: no remaining alternative */
             }
            if(qy_gt_x == 0) {
                break;
            }
            q0 -= 1U;
            bn_mul_byte(qY, (uint8_t)q0, Y_shifted, x_len);
        }
        if(q0 == 0U) {
            break;
        }
        (void)bn_sub_inplace(X, &qY[1], x_len);
        reduce_rounds += 1U;
    }
    NOXTLS_SECURE_FREE(qY, (size_t)x_len + 1U);
    /* If we hit the round limit before X < Y_shifted, do bounded fallback (single subtracts) so we never return wrong remainder */
    if((reduce_rounds >= max_reduce_rounds) && (bn_ge(X, Y_shifted, x_len) != 0)) {
        uint32_t fallback = 0U;
        const uint32_t max_fallback = 256U; /* one digit max */
        while((fallback < max_fallback) && (bn_ge(X, Y_shifted, x_len) != 0)) {
            (void)bn_sub_inplace(X, Y_shifted, x_len);
            fallback += 1U;
        }
        if((fallback >= max_fallback) && (bn_ge(X, Y_shifted, x_len) != 0)) {
            (void)noxtls_debug_printf((const uint8_t *)"ERROR: bn_div_remainder: Initial reduction did not converge\n");
            NOXTLS_SECURE_FREE(X, (size_t)x_cap);
            NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
            NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
            noxtls_secure_zero((rem_out), (size_t)(mod_len));
            return NOXTLS_RETURN_FAILED;
        }
    }

    /* For-loop: same n,t as after normalization. Use i > t (no x_len check). */
    for(uint32_t i = n; i > t; i -= 1U) {
        uint32_t idx = (uint32_t)(n - i);   /* our MSB index for "limb i" */
        uint8_t xi = (uint8_t)((idx < x_len) ? X[idx] : 0U);
        uint8_t xi1 = (uint8_t)(((idx + 1U) < x_len) ? X[idx + 1U] : 0U);
        uint8_t yt = Y[0];

        uint32_t q = 0U;
        if(xi >= yt) {
            q = 255U;
        } else {
            uint32_t num = ((uint32_t)xi << 8U) | (uint32_t)xi1;
            q = (yt != 0U) ? (num / (uint32_t)yt) : 0U;
            if(q > 255U) {
                q = 255U;
            }
        }

        /* Refine q: match (Z.p[i-t-1]++, then do { Z--; T1 = (Y[t-1],Y[t])*q } while T1 > T2) */
        {
            uint8_t xi2 = (uint8_t)(((idx + 2U) < x_len) ? X[idx + 2U] : 0U);
            uint32_t T2 = ((uint32_t)xi << 16U) | ((uint32_t)xi1 << 8U) | (uint32_t)xi2;
            uint32_t yt1 = (uint32_t)((y_len >= 2U) ? (uint32_t)Y[1] : 0U);
            uint32_t T1_base = ((uint32_t)yt << 8U) | yt1;
            q += 1U;
            if(q > 255U) {
                q = 255U;
            }
            {
                uint32_t T1_val = (uint32_t)(T1_base * q);
                uint32_t refine_iter = 0U;
                uint32_t max_refine_iter = 256U; /* q is at most 255, so this is safe */
                while((q > 0U) && (T1_val > T2) && (refine_iter < max_refine_iter)) {
                    q -= 1U;
                    T1_val -= T1_base;
                    refine_iter += 1U;
                }
                if(refine_iter >= max_refine_iter) {
                    (void)noxtls_debug_printf((const uint8_t *)"ERROR: bn_div_remainder: Refinement loop timeout\n");
                    NOXTLS_SECURE_FREE(X, (size_t)x_cap);
                    NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
                    NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
                    noxtls_secure_zero((rem_out), (size_t)(mod_len));
                    return NOXTLS_RETURN_FAILED;
                }
            }
        }

        /* X -= q * (Y << (i-t-1)) */
        /* (Y * q) in at most y_len+1 bytes, placed with LSB at byte offset off */
        {
            uint32_t off = (uint32_t)(i - t - 1U);
            uint16_t carry = 0U;
            uint32_t tw = (uint32_t)(y_len + 1U);
            const uint32_t tmp_cap = tw;   /* tw shrinks when stripped below */
            uint8_t *tmp = (uint8_t*)NOXTLS_CALLOC(tw, 1);
            if(tmp == NULL) {
                NOXTLS_SECURE_FREE(X, (size_t)x_cap);
                NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
                NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
                noxtls_secure_zero((rem_out), (size_t)(mod_len));
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            for(int32_t j = (int32_t)y_len - 1; j >= 0; j -= 1) {
                uint16_t prod = (uint16_t)(((uint16_t)Y[j] * (uint16_t)(uint8_t)q) + carry);
                tmp[(uint32_t)j + 1U] = (uint8_t)(prod & (uint16_t)0x00FFU);
                {
                    uint32_t next_carry = (uint32_t)prod;
                    next_carry >>= 8U;
                    carry = (uint16_t)next_carry;
                }
            }
            tmp[0] = (uint8_t)(carry & 0xFFU);
            bn_strip_leading_zeros_inplace(tmp, &tw);
            if((tw > 0U) && ((off + tw) <= x_len)) {
                if(bn_sub_at(X, x_len, off, tmp, tw) != 0) {
                    bn_add_at(X, x_len, off, Y, y_len);
                }
            }
            NOXTLS_SECURE_FREE(tmp, (size_t)tmp_cap);
        }

    }

    /* Remainder = X >> k */
    if(x_len > 0U) {
        bn_shift_r_bits(X, x_len, k);
        bn_strip_leading_zeros_inplace(X, &x_len);
        if(x_len >= mod_len) {
            noxtls_copy_u8(rem_out, (size_t)mod_len, &X[(x_len - mod_len)], (size_t)mod_len);
                                        } else {
            noxtls_secure_zero((rem_out), (size_t)(mod_len));
            noxtls_copy_u8(&rem_out[(mod_len - x_len)], (size_t)mod_len, X, (size_t)x_len);
        }
                                            } else {
        noxtls_secure_zero((rem_out), (size_t)(mod_len));
    }

    NOXTLS_SECURE_FREE(X, (size_t)x_cap);
    NOXTLS_SECURE_FREE(Y, (size_t)y_cap);
    NOXTLS_SECURE_FREE(Y_shifted, (size_t)x_cap);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Classify a platform accelerator return code.
 * @internal
 *
 * The software implementation is used only when the accelerator declined the
 * request (NOXTLS_RETURN_NOT_SUPPORTED, or NOXTLS_RETURN_FAILED for an operand
 * shape/state the hardware rejects); the software path recomputes the whole
 * result. Allocation failures and argument errors are never masked.
 *
 * @param[in] rc Return code from noxtls_bn_platform_try_mod / _mod_exp.
 * @return 1U when the portable implementation may be used, 0U otherwise.
 */
static uint32_t bn_platform_declined(noxtls_return_t rc)
{
    return ((rc == NOXTLS_RETURN_NOT_SUPPORTED) || (rc == NOXTLS_RETURN_FAILED)) ? 1U : 0U;
}

/**
 * @brief Modulus operation: result = a mod mod
 * @internal
 * @param result Result big integer
 * @param a First big integer
 * @param a_len Length of the first big integer
 * @param mod Modulus big integer
 * @param mod_len Length of the modulus big integer
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod(uint8_t *result, const uint8_t *a, uint32_t a_len,
                               const uint8_t *mod, uint32_t mod_len)
{
    const uint8_t *a_src = a;
    uint32_t a_nbytes = a_len;
    uint8_t *a_copy = NULL;
    uint32_t a_copy_len = 0U;   /* allocated size of a_copy (a_nbytes changes when stripped) */

    if((result == NULL) || (a == NULL) || (mod == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(mod_len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    {
        int32_t mod_is_zero = noxtls_bn_is_zero(mod, mod_len);
        if((a_nbytes == 0U) || (mod_is_zero != 0)) {
            noxtls_secure_zero((result), (size_t)(mod_len));
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    {
        uintptr_t a_start = (uintptr_t)a;
        uintptr_t a_end;
        uintptr_t result_addr = (uintptr_t)result;
        if(a_nbytes > (uint32_t)(UINTPTR_MAX - a_start)) {
            return NOXTLS_RETURN_FAILED;
        }
        a_end = a_start + (uintptr_t)a_nbytes;
        if((result_addr >= a_start) && (result_addr < a_end)) {
            a_copy = (uint8_t*)NOXTLS_CALLOC(a_nbytes, 1);
            if(a_copy == NULL) {
                (void)noxtls_debug_printf((const uint8_t *)"[noxtls_bn_mod] a_copy alloc failed (a_nbytes=%u)\n", a_nbytes);
                noxtls_secure_zero((result), (size_t)(mod_len));
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            a_copy_len = a_nbytes;
            noxtls_copy_u8(a_copy, (size_t)a_nbytes, a, (size_t)(a_nbytes));
            a_src = a_copy;
        }
    }

    a_src = bn_strip_leading_zeros(a_src, &a_nbytes);
    if(a_nbytes == 0U) {
        noxtls_secure_zero((result), (size_t)(mod_len));
        NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
        return NOXTLS_RETURN_SUCCESS;
    }

    if(a_nbytes < mod_len) {
        if(bn_copy_aligned(result, mod_len, a_src, a_nbytes) != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero((result), (size_t)(mod_len));
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return NOXTLS_RETURN_FAILED;
        }
        /* Fixup: result may still be >= mod (e.g. 10 mod 10, 20 mod 10) */
        if(noxtls_bn_cmp(result, mod, mod_len) >= 0) {
            noxtls_return_t fix_rc = bn_div_remainder(result, mod_len, result, mod_len, mod, mod_len);
            if(fix_rc != NOXTLS_RETURN_SUCCESS) {
                /* Never report SUCCESS with an unreduced/zeroed value (e.g. on OOM). */
                noxtls_secure_zero((result), (size_t)(mod_len));
                NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
                return fix_rc;
            }
        }
        NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
        return NOXTLS_RETURN_SUCCESS;
    }

    if(a_nbytes == mod_len) {
        if(noxtls_bn_cmp(a_src, mod, mod_len) < 0) {
            noxtls_copy_u8(result, (size_t)mod_len, a_src, (size_t)mod_len);
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return NOXTLS_RETURN_SUCCESS;
        }
    }

    if((a_nbytes <= 8U) && (mod_len <= 4U)) {
        uint64_t va = 0U;
        uint64_t vm = 0U;
        for(uint32_t i = 0U; i < a_nbytes; i += 1U) {
            va = (va << 8U) | (uint64_t)a_src[i];
        }
        for(uint32_t i = 0U; i < mod_len; i += 1U) {
            vm = (vm << 8U) | (uint64_t)mod[i];
        }
        if(vm == 0U) {
            noxtls_secure_zero((result), (size_t)(mod_len));
        } else {
            va %= vm;
            for(uint32_t i = mod_len; i > 0U; i -= 1U) {
                result[i - 1U] = (uint8_t)(va & 0xFFU);
                va >>= 8;
            }
        }
        NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
        return NOXTLS_RETURN_SUCCESS;
    }

    /*
     * On platforms with a 32-byte modular accelerator (ESP P-256 MPI), try it
     * first for the dominant ECC field/scalar products. This keeps the generic
     * 2n/n reducer as the fallback while allowing hardware-backed builds to
     * accelerate the exact 64-bytes mod 32-bytes shape used throughout P-256.
     */
    if((mod_len == 32U) && (a_nbytes == 64U)) {
        noxtls_return_t hw_rc = noxtls_bn_platform_try_mod(result, a_src, a_nbytes, mod, mod_len);
        if(hw_rc == NOXTLS_RETURN_SUCCESS) {
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return NOXTLS_RETURN_SUCCESS;
        }
        if(bn_platform_declined(hw_rc) == 0U) {
            noxtls_secure_zero((result), (size_t)(mod_len));
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return hw_rc;
        }
    }

    /* Fast path: 2n-by-n limb reducer for ECDSA (P-256/P-384), RSA, and RFC 7919 FFDHE moduli.
     * NOXTLS_RETURN_FAILED from the reducer means "shape not handled" (e.g. padded modulus):
     * only then is the general path used; any other error is propagated. */
    if((mod_len == 32U || mod_len == 48U || mod_len == 64U || mod_len == 128U || mod_len == 256U ||
        mod_len == 384U || mod_len == 512U || mod_len == 768U || mod_len == 1024U) &&
       a_nbytes == mod_len * 2U) {
        noxtls_return_t fast_rc = bn_mod_2n_by_n_limb(result, mod_len, a_src, a_nbytes, mod);
        if(fast_rc == NOXTLS_RETURN_SUCCESS) {
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return NOXTLS_RETURN_SUCCESS;
        }
        if(fast_rc != NOXTLS_RETURN_FAILED) {
            noxtls_secure_zero((result), (size_t)(mod_len));
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return fast_rc;
        }
    }

    /* HW mod after fast paths: ECDSA uses many 2n reductions; mbedtls_mpi init per call is slower than limb code. */
    {
        noxtls_return_t hw_rc = noxtls_bn_platform_try_mod(result, a_src, a_nbytes, mod, mod_len);
        if(hw_rc == NOXTLS_RETURN_SUCCESS) {
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return NOXTLS_RETURN_SUCCESS;
        }
        if(bn_platform_declined(hw_rc) == 0U) {
            noxtls_secure_zero((result), (size_t)(mod_len));
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return hw_rc;
        }
    }

    /* General limb path (bit-by-bit) handles every remaining operand shape. Its errors
     * (allocation failure in particular) are propagated: there is no further fallback,
     * so a failure can never be reported as SUCCESS with a zeroed/wrong remainder. */
    {
        noxtls_return_t limb_rc = bn_div_remainder_limb(result, mod_len, a_src, a_nbytes, mod, mod_len);
        if(limb_rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero((result), (size_t)(mod_len));
            NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
            return limb_rc;
        }
    }

    NOXTLS_SECURE_FREE(a_copy, (size_t)a_copy_len);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Modular exponentiation: result = base ^ exp mod mod
 * @internal
 * @param result Result big integer
 * @param base Base big integer
 * @param exp Exponent big integer
 * @param exp_len Length of the exponent big integer
 * @param mod Modulus big integer
 * @param mod_len Length of the modulus big integer
 */
/**
 * @internal
 * @brief Constant-time conditional swap of two equal-length big-endian buffers.
 *
 * Swaps @p a and @p b byte-for-byte when @p swap is 1 and leaves them unchanged when
 * @p swap is 0, without a data-dependent branch. Used by the Montgomery powering ladder
 * so the secret exponent bit never selects a code path (NX-15).
 *
 * @param[in,out] a   First buffer.
 * @param[in,out] b   Second buffer.
 * @param[in]     len Length of both buffers in bytes.
 * @param[in]     swap 1 to swap, 0 to leave unchanged (only bit 0 is significant).
 */
static void bn_ct_cswap(uint8_t *a, uint8_t *b, uint32_t len, uint8_t swap)
{
    uint8_t mask = (uint8_t)(0U - (uint8_t)(swap & 1U));
    uint32_t i = 0U;
    for(i = 0U; i < len; i += 1U) {
        uint8_t d = (uint8_t)((a[i] ^ b[i]) & mask);
        a[i] ^= d;
        b[i] ^= d;
    }
}

/* ===================================================================== *
 *  Fast constant-time modular exponentiation (Montgomery + fixed window)
 *
 *  This is the preferred path for an ODD modulus (RSA n/p/q, DH prime p).
 *  It is both faster and constant-time:
 *    - Montgomery multiplication (CIOS) replaces the per-step long-division
 *      reduction with a fixed-count multiply-accumulate pass.
 *    - 32-bit limbs do 4x fewer iterations than the byte-wise fallback.
 *    - A fixed 4-bit window does w squarings + 1 multiply per w exponent
 *      bits, and the window's table entry is read by scanning ALL entries
 *      with arithmetic masks, so neither the branch nor the memory-access
 *      pattern depends on the secret exponent.
 *
 *  Timing depends only on mod_len and exp_len (both public), never on the
 *  secret exponent or base values.
 * ===================================================================== */

#ifndef NOXTLS_BN_MONT_LIMB64
#if defined(__SIZEOF_INT128__)
#define NOXTLS_BN_MONT_LIMB64 1
#else
#define NOXTLS_BN_MONT_LIMB64 0
#endif
#endif

#if NOXTLS_BN_MONT_LIMB64
typedef uint64_t bn_limb_t;
typedef unsigned __int128 bn_dlimb_t;
#define BN_LIMB_BITS       64U
#define BN_LIMB_BYTES      8U
#define BN_LIMB_SHIFT      3U
#define BN_LIMB_TOP_SHIFT  63U
#define BN_DLIMB_TOP_SHIFT 127U
#define BN_N0INV_ITERS     5U
#define BN_MONT_RR_SQRS    6U
#else
typedef uint32_t bn_limb_t;
typedef uint64_t bn_dlimb_t;
#define BN_LIMB_BITS       32U
#define BN_LIMB_BYTES      4U
#define BN_LIMB_SHIFT      2U
#define BN_LIMB_TOP_SHIFT  31U
#define BN_DLIMB_TOP_SHIFT 63U
#define BN_N0INV_ITERS     4U
#define BN_MONT_RR_SQRS    5U
#endif

/* Convert big-endian bytes to little-endian limbs (out[0] = least significant). */
/**
 * @internal
 * @brief Bignum big-endian to limbs.
 * @param out Output buffer or value.
 * @param nlimbs Nlimbs parameter.
 * @param be Big-endian input.
 * @param be_len Big-endian len in bytes.
 */
static void bn_be_to_limbs(bn_limb_t *out, uint32_t nlimbs, const uint8_t *be, uint32_t be_len)
{
    uint32_t i = 0U;
    noxtls_secure_zero((out), ((size_t)nlimbs * sizeof(bn_limb_t)));
    /* Bytes that do not fit in nlimbs limbs are dropped rather than written out of bounds. */
    for(i = 0U; (i < be_len) && ((i >> BN_LIMB_SHIFT) < nlimbs); i += 1U) {
        bn_limb_t byte = (bn_limb_t)(be[be_len - 1U - i]);
        uint32_t shift = (i & (BN_LIMB_BYTES - 1U)) << 3U;
        out[i >> BN_LIMB_SHIFT] |= (byte << shift);
    }
}

/* Convert little-endian limbs back to big-endian bytes. */
/**
 * @internal
 * @brief Bignum limbs to big-endian.
 * @param be Big-endian parameter.
 * @param be_len Big-endian len in bytes.
 * @param in Input buffer or value.
 * @param nlimbs Nlimbs parameter.
 */
static void bn_limbs_to_be(uint8_t *be, uint32_t be_len, const bn_limb_t *in, uint32_t nlimbs)
{
    uint32_t i = 0U;
    for(i = 0U; i < be_len; i += 1U) {
        /* Bytes beyond the limb array are zero (never read past in[nlimbs - 1]). */
        bn_limb_t limb = ((i >> BN_LIMB_SHIFT) < nlimbs) ? in[i >> BN_LIMB_SHIFT] : (bn_limb_t)0U;
        uint32_t shift = (i & (BN_LIMB_BYTES - 1U)) << 3U;
        be[be_len - 1U - i] = (uint8_t)(limb >> shift);
    }
}

/*
 * BN_MULADD2(lo, hi, x, y): (hi:lo) = x * y + lo + hi, all bn_limb_t limbs. The sum
 * cannot overflow 2*BN_LIMB_BITS ((B - 1)^2 + 2*(B - 1) = B^2 - 1).
 *
 * On 32-bit Arm cores with the DSP extension (Armv7E-M, Armv8-M Mainline with DSP:
 * Cortex-M4, M7, M33, M55 ...) this is one single-cycle constant-time instruction, UMAAL.
 */
#ifndef NOXTLS_BN_UMAAL
#if !NOXTLS_BN_MONT_LIMB64 && (defined(__GNUC__) || defined(__clang__)) && \
    defined(__arm__) && defined(__thumb2__) && defined(__ARM_FEATURE_DSP)
#define NOXTLS_BN_UMAAL 1
#else
#define NOXTLS_BN_UMAAL 0
#endif
#endif
#if NOXTLS_BN_UMAAL
#define BN_MULADD2(lo, hi, x, y) \
    __asm__("umaal %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(x), "r"(y))
#else
#define BN_MULADD2(lo, hi, x, y) \
    do { \
        bn_dlimb_t bn_muladd2_s = ((bn_dlimb_t)(x) * (bn_dlimb_t)(y)) + (bn_dlimb_t)(lo) + (bn_dlimb_t)(hi); \
        (lo) = (bn_limb_t)bn_muladd2_s; \
        (hi) = (bn_limb_t)(bn_muladd2_s >> BN_LIMB_BITS); \
    } while (0 == 1)
#endif

#if NOXTLS_BN_UMAAL
/*
 * Thumb-2 Armv7E-M / Armv8-M DSP (UMAAL) multi-row limb kernels.
 *
 * Processing 4 multiplier limbs in registers (r4..r7) with 4 rolling carry limbs
 * (r8..r11) amortizes memory loads/stores across 4 single-cycle UMAAL instructions
 * (~2.2 cycles/UMAAL vs ~6.5-7.8 cycles/UMAAL for 1-row FIOS/SOS in C). All loops
 * depend solely on public limb count n and are strictly constant-time.
 */

/* r[0..n-1] = a[0..n-1] - b[0..n-1]; returns final borrow (1 if a < b, 0 otherwise). */
/**
 * @internal
 * @brief Bignum limbs sub arm.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @param n N parameter.
 * @return Computed result or status value.
 */
static BN_NOINLINE uint32_t bn_limbs_sub_arm(uint32_t *r, const uint32_t *a,
                                             const uint32_t *b, uint32_t n)
{
    register uint32_t r_r __asm__("r0") = (uint32_t)(uintptr_t)r;
    register uint32_t r_a __asm__("r1") = (uint32_t)(uintptr_t)a;
    register uint32_t r_b __asm__("r2") = (uint32_t)(uintptr_t)b;
    register uint32_t r_n __asm__("r3") = n;

    __asm__ volatile (
        "push   {r4-r11, lr}\n\t"
        "bic    r12, r3, #3\n\t"
        "add    lr, r1, r12, lsl #2\n\t"
        "add    r12, r1, r3, lsl #2\n\t"
        "cmp    r0, r0\n\t"                 /* C = 1 (no initial borrow) */
        "teq    r1, lr\n\t"                 /* TEQ preserves C */
        "beq    2f\n\t"
        "1:\n\t"
        "ldmia  r1!, {r4, r5, r6, r7}\n\t"
        "ldmia  r2!, {r8, r9, r10, r11}\n\t"
        "sbcs   r4, r4, r8\n\t"
        "sbcs   r5, r5, r9\n\t"
        "sbcs   r6, r6, r10\n\t"
        "sbcs   r7, r7, r11\n\t"
        "stmia  r0!, {r4, r5, r6, r7}\n\t"
        "teq    r1, lr\n\t"
        "bne    1b\n\t"
        "2:\n\t"
        "teq    r1, r12\n\t"
        "beq    4f\n\t"
        "3:\n\t"
        "ldr    r4, [r1], #4\n\t"
        "ldr    r5, [r2], #4\n\t"
        "sbcs   r4, r4, r5\n\t"
        "str    r4, [r0], #4\n\t"
        "teq    r1, r12\n\t"
        "bne    3b\n\t"
        "4:\n\t"
        "sbc    r0, r0, r0\n\t"             /* 0 if C==1 (no borrow), -1 if C==0 (borrow) */
        "and    r0, r0, #1\n\t"
        "pop    {r4-r11, lr}\n\t"
        : "+r"(r_r), "+r"(r_a), "+r"(r_b), "+r"(r_n)
        :
        : "r12", "cc", "memory"
    );
    return r_r;
}

/* t[0..n+3] = a[0..n-1] * (b[0] + b[1]*B + b[2]*B^2 + b[3]*B^3), overwriting t[0..n+3]. */
/**
 * @internal
 * @brief Bignum umaal mul4 arm.
 * @param t T parameter.
 * @param a A input.
 * @param b B input.
 * @param n N parameter.
 */
static BN_NOINLINE void bn_umaal_mul4_arm(uint32_t *t, const uint32_t *a,
                                          const uint32_t *b, uint32_t n)
{
    register uint32_t r_t __asm__("r0") = (uint32_t)(uintptr_t)t;
    register uint32_t r_a __asm__("r1") = (uint32_t)(uintptr_t)a;
    register uint32_t r_b __asm__("r2") = (uint32_t)(uintptr_t)b;
    register uint32_t r_n __asm__("r3") = n;

    __asm__ volatile (
        "push   {r4-r11, lr}\n\t"
        "ldmia  r2, {r4, r5, r6, r7}\n\t"
        "mov    r8, #0\n\t"
        "mov    r9, #0\n\t"
        "mov    r10, #0\n\t"
        "mov    r11, #0\n\t"
        "bics   r2, r3, #3\n\t"
        "beq    2f\n\t"
        "add    lr, r1, r2, lsl #2\n\t"
        "push   {r3}\n\t"
        "1:\n\t"
        "ldrd   r2, r3, [r1], #8\n\t"
        "mov    r12, #0\n\t"
        "umaal  r12, r8,  r2, r4\n\t"
        "umaal  r8,  r9,  r2, r5\n\t"
        "umaal  r9,  r10, r2, r6\n\t"
        "umaal  r10, r11, r2, r7\n\t"
        "mov    r2, #0\n\t"
        "umaal  r2,  r8,  r3, r4\n\t"
        "umaal  r8,  r9,  r3, r5\n\t"
        "umaal  r9,  r10, r3, r6\n\t"
        "umaal  r10, r11, r3, r7\n\t"
        "strd   r12, r2, [r0], #8\n\t"

        "ldrd   r2, r3, [r1], #8\n\t"
        "mov    r12, #0\n\t"
        "umaal  r12, r8,  r2, r4\n\t"
        "umaal  r8,  r9,  r2, r5\n\t"
        "umaal  r9,  r10, r2, r6\n\t"
        "umaal  r10, r11, r2, r7\n\t"
        "mov    r2, #0\n\t"
        "umaal  r2,  r8,  r3, r4\n\t"
        "umaal  r8,  r9,  r3, r5\n\t"
        "umaal  r9,  r10, r3, r6\n\t"
        "umaal  r10, r11, r3, r7\n\t"
        "strd   r12, r2, [r0], #8\n\t"

        "cmp    r1, lr\n\t"
        "bne    1b\n\t"
        "pop    {r3}\n\t"
        "2:\n\t"
        "ands   r3, r3, #3\n\t"
        "beq    4f\n\t"
        "3:\n\t"
        "ldr    r2, [r1], #4\n\t"
        "mov    r12, #0\n\t"
        "umaal  r12, r8,  r2, r4\n\t"
        "umaal  r8,  r9,  r2, r5\n\t"
        "umaal  r9,  r10, r2, r6\n\t"
        "umaal  r10, r11, r2, r7\n\t"
        "str    r12, [r0], #4\n\t"
        "subs   r3, r3, #1\n\t"
        "bne    3b\n\t"
        "4:\n\t"
        "stmia  r0, {r8, r9, r10, r11}\n\t"
        "pop    {r4-r11, lr}\n\t"
        : "+r"(r_t), "+r"(r_a), "+r"(r_b), "+r"(r_n)
        :
        : "r12", "cc", "memory"
    );
}

/* t[0..n+3] = t[0..n-1] + a[0..n-1] * (b[0..3]), writing carries into t[n..n+3]. */
/**
 * @internal
 * @brief Bignum umaal addmul4 arm.
 * @param t T parameter.
 * @param a A input.
 * @param b B input.
 * @param n N parameter.
 */
static BN_NOINLINE void bn_umaal_addmul4_arm(uint32_t *t, const uint32_t *a,
                                             const uint32_t *b, uint32_t n)
{
    register uint32_t r_t __asm__("r0") = (uint32_t)(uintptr_t)t;
    register uint32_t r_a __asm__("r1") = (uint32_t)(uintptr_t)a;
    register uint32_t r_b __asm__("r2") = (uint32_t)(uintptr_t)b;
    register uint32_t r_n __asm__("r3") = n;

    __asm__ volatile (
        "push   {r4-r11, lr}\n\t"
        "ldmia  r2, {r4, r5, r6, r7}\n\t"
        "mov    r8, #0\n\t"
        "mov    r9, #0\n\t"
        "mov    r10, #0\n\t"
        "mov    r11, #0\n\t"
        "bics   r2, r3, #3\n\t"
        "beq    2f\n\t"
        "add    lr, r1, r2, lsl #2\n\t"
        "push   {r3}\n\t"
        "1:\n\t"
        "ldrd   r2, r3, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r3,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "strd   r2, r3, [r0], #8\n\t"

        "ldrd   r2, r3, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r3,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "strd   r2, r3, [r0], #8\n\t"

        "cmp    r1, lr\n\t"
        "bne    1b\n\t"
        "pop    {r3}\n\t"
        "2:\n\t"
        "ands   r3, r3, #3\n\t"
        "beq    4f\n\t"
        "3:\n\t"
        "ldr    r2, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "str    r2, [r0], #4\n\t"
        "subs   r3, r3, #1\n\t"
        "bne    3b\n\t"
        "4:\n\t"
        "stmia  r0, {r8, r9, r10, r11}\n\t"
        "pop    {r4-r11, lr}\n\t"
        : "+r"(r_t), "+r"(r_a), "+r"(r_b), "+r"(r_n)
        :
        : "r12", "cc", "memory"
    );
}

/* Off-diagonal half of a^2 for all 4-limb strips i = 0, 4, ..., (n & ~3) - 4 (requires n >= 4). */
/**
 * @internal
 * @brief Bignum umaal sqr offdiag4 arm.
 * @param wide Wide parameter.
 * @param a A input.
 * @param n N parameter.
 */
static BN_NOINLINE void bn_umaal_sqr_offdiag4_arm(uint32_t *wide, const uint32_t *a, uint32_t n)
{
    register uint32_t r_w __asm__("r0") = (uint32_t)(uintptr_t)wide;
    register uint32_t r_a __asm__("r1") = (uint32_t)(uintptr_t)a;
    register uint32_t r_n __asm__("r2") = n;

    __asm__ volatile (
        "push   {r4-r11, lr}\n\t"
        "sub    sp, sp, #12\n\t"
        "mov    r3, #0\n\t"
        "str    r3, [r0], #4\n\t"           /* wide[0] = 0; r0 = &wide[1] */
        "sub    r2, r2, #4\n\t"             /* rem = n - 4 (>= 0) */
        "str    r0, [sp, #0]\n\t"
        "str    r1, [sp, #4]\n\t"
        "str    r2, [sp, #8]\n\t"
        "ldmia  r1!, {r4, r5, r6, r7}\n\t"  /* a[0..3]; r1 = &a[4] */
        "mov    r8, #0\n\t"
        "mov    r9, #0\n\t"
        "mov    r10, #0\n\t"
        "mov    r11, #0\n\t"
        "mov    r2, #0\n\t"
        "mov    r3, #0\n\t"
        "mov    r12, #0\n\t"
        "umaal  r2,  r8,  r4, r5\n\t"
        "umaal  r3,  r8,  r4, r6\n\t"
        "umaal  r12, r8,  r4, r7\n\t"
        "umaal  r12, r9,  r5, r6\n\t"
        "umaal  r8,  r9,  r5, r7\n\t"
        "umaal  r9,  r10, r6, r7\n\t"
        "stmia  r0!, {r2, r3, r12}\n\t"     /* wide[1..3]; r0 = &wide[4] */

        "ldr    r3, [sp, #8]\n\t"
        "bics   r2, r3, #3\n\t"
        "beq    2f\n\t"
        "add    lr, r1, r2, lsl #2\n\t"
        "1:\n\t"
        "ldrd   r2, r3, [r1], #8\n\t"
        "mov    r12, #0\n\t"
        "umaal  r12, r8,  r2, r4\n\t"
        "umaal  r8,  r9,  r2, r5\n\t"
        "umaal  r9,  r10, r2, r6\n\t"
        "umaal  r10, r11, r2, r7\n\t"
        "mov    r2, #0\n\t"
        "umaal  r2,  r8,  r3, r4\n\t"
        "umaal  r8,  r9,  r3, r5\n\t"
        "umaal  r9,  r10, r3, r6\n\t"
        "umaal  r10, r11, r3, r7\n\t"
        "strd   r12, r2, [r0], #8\n\t"

        "ldrd   r2, r3, [r1], #8\n\t"
        "mov    r12, #0\n\t"
        "umaal  r12, r8,  r2, r4\n\t"
        "umaal  r8,  r9,  r2, r5\n\t"
        "umaal  r9,  r10, r2, r6\n\t"
        "umaal  r10, r11, r2, r7\n\t"
        "mov    r2, #0\n\t"
        "umaal  r2,  r8,  r3, r4\n\t"
        "umaal  r8,  r9,  r3, r5\n\t"
        "umaal  r9,  r10, r3, r6\n\t"
        "umaal  r10, r11, r3, r7\n\t"
        "strd   r12, r2, [r0], #8\n\t"

        "cmp    r1, lr\n\t"
        "bne    1b\n\t"
        "ldr    r3, [sp, #8]\n\t"
        "2:\n\t"
        "ands   r3, r3, #3\n\t"
        "beq    4f\n\t"
        "3:\n\t"
        "ldr    r2, [r1], #4\n\t"
        "mov    r12, #0\n\t"
        "umaal  r12, r8,  r2, r4\n\t"
        "umaal  r8,  r9,  r2, r5\n\t"
        "umaal  r9,  r10, r2, r6\n\t"
        "umaal  r10, r11, r2, r7\n\t"
        "str    r12, [r0], #4\n\t"
        "subs   r3, r3, #1\n\t"
        "bne    3b\n\t"
        "4:\n\t"
        "stmia  r0, {r8, r9, r10, r11}\n\t"

        "5:\n\t"
        "ldr    r3, [sp, #8]\n\t"
        "cmp    r3, #4\n\t"
        "blo    9f\n\t"
        "sub    r3, r3, #4\n\t"
        "str    r3, [sp, #8]\n\t"
        "ldr    r0, [sp, #0]\n\t"
        "ldr    r1, [sp, #4]\n\t"
        "adds   r0, r0, #32\n\t"
        "adds   r1, r1, #16\n\t"
        "str    r0, [sp, #0]\n\t"
        "str    r1, [sp, #4]\n\t"
        "ldmia  r1!, {r4, r5, r6, r7}\n\t"
        "ldmia  r0, {r2, r3, r12}\n\t"
        "mov    r8, #0\n\t"
        "mov    r9, #0\n\t"
        "mov    r10, #0\n\t"
        "mov    r11, #0\n\t"
        "umaal  r2,  r8,  r4, r5\n\t"
        "umaal  r3,  r8,  r4, r6\n\t"
        "umaal  r12, r8,  r4, r7\n\t"
        "umaal  r12, r9,  r5, r6\n\t"
        "umaal  r8,  r9,  r5, r7\n\t"
        "umaal  r9,  r10, r6, r7\n\t"
        "stmia  r0!, {r2, r3, r12}\n\t"

        "ldr    r3, [sp, #8]\n\t"
        "bics   r2, r3, #3\n\t"
        "beq    7f\n\t"
        "add    lr, r1, r2, lsl #2\n\t"
        "6:\n\t"
        "ldrd   r2, r3, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r3,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "strd   r2, r3, [r0], #8\n\t"

        "ldrd   r2, r3, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r3,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "strd   r2, r3, [r0], #8\n\t"

        "cmp    r1, lr\n\t"
        "bne    6b\n\t"
        "ldr    r3, [sp, #8]\n\t"
        "7:\n\t"
        "ands   r3, r3, #3\n\t"
        "beq    8f\n\t"
        "10:\n\t"
        "ldr    r2, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "str    r2, [r0], #4\n\t"
        "subs   r3, r3, #1\n\t"
        "bne    10b\n\t"
        "8:\n\t"
        "stmia  r0, {r8, r9, r10, r11}\n\t"
        "b      5b\n\t"
        "9:\n\t"
        "add    sp, sp, #12\n\t"
        "pop    {r4-r11, lr}\n\t"
        : "+r"(r_w), "+r"(r_a), "+r"(r_n)
        :
        : "r3", "r12", "cc", "memory"
    );
}

/* wide[0..2n-1] = 2 * wide[0..2n-1] + sum_{i=0}^{n-1} a[i]^2 * B^(2i). */
/**
 * @internal
 * @brief Bignum umaal sqr dbl diag arm.
 * @param wide Wide parameter.
 * @param a A input.
 * @param n N parameter.
 */
static BN_NOINLINE void bn_umaal_sqr_dbl_diag_arm(uint32_t *wide, const uint32_t *a, uint32_t n)
{
    register uint32_t r_w __asm__("r0") = (uint32_t)(uintptr_t)wide;
    register uint32_t r_a __asm__("r1") = (uint32_t)(uintptr_t)a;
    register uint32_t r_n __asm__("r2") = n;

    __asm__ volatile (
        "push   {r4-r8}\n\t"
        "add    r2, r1, r2, lsl #2\n\t"     /* a_end = a + n */
        "mov    r3, #0\n\t"                 /* carry = 0 */
        "mov    r4, #0\n\t"                 /* shift_in = 0 */
        "mov    r5, #0\n\t"                 /* zero = 0 */
        "1:\n\t"
        "ldrd   r6, r7, [r0, #0]\n\t"
        "ldr    r8, [r1], #4\n\t"
        "orr    r4, r4, r6, lsl #1\n\t"
        "lsrs   r6, r6, #31\n\t"
        "orr    r6, r6, r7, lsl #1\n\t"
        "umaal  r4, r3, r8, r8\n\t"
        "umaal  r6, r3, r5, r5\n\t"
        "strd   r4, r6, [r0], #8\n\t"
        "lsrs   r4, r7, #31\n\t"
        "cmp    r1, r2\n\t"
        "bne    1b\n\t"
        "pop    {r4-r8}\n\t"
        : "+r"(r_w), "+r"(r_a), "+r"(r_n)
        :
        : "r3", "cc", "memory"
    );
}

/*
 * 4-limb block Montgomery reduction over i = 0, 4, ..., (n & ~3) - 4 (requires n >= 4).
 * Returns carry top in {0, 1} at column (n & ~3) + n.
 */
/**
 * @internal
 * @brief Bignum umaal Montgomery red4 arm.
 * @param wide Wide parameter.
 * @param m M input.
 * @param n N parameter.
 * @param n0inv N0inv parameter.
 * @return Computed result or status value.
 */
static BN_NOINLINE uint32_t bn_umaal_mont_red4_arm(uint32_t *wide, const uint32_t *m,
                                                   uint32_t n, uint32_t n0inv)
{
    register uint32_t r_w __asm__("r0") = (uint32_t)(uintptr_t)wide;
    register uint32_t r_m __asm__("r1") = (uint32_t)(uintptr_t)m;
    register uint32_t r_n __asm__("r2") = n;
    register uint32_t r_inv __asm__("r3") = n0inv;

    __asm__ volatile (
        "push   {r4-r11, lr}\n\t"
        "sub    sp, sp, #28\n\t"
        "bic    r4, r2, #3\n\t"             /* n_aligned = n & ~3 */
        "and    r5, r2, #3\n\t"             /* n_tail = n & 3 */
        "add    r6, r1, r4, lsl #2\n\t"     /* m_end_aligned = m + n_aligned */
        "add    r7, r0, r4, lsl #2\n\t"     /* row_end = wide + n_aligned */
        "mov    r8, #0\n\t"                 /* top = 0 */
        "str    r0, [sp, #0]\n\t"           /* [sp,#0]  = row */
        "str    r1, [sp, #4]\n\t"           /* [sp,#4]  = m */
        "str    r6, [sp, #8]\n\t"           /* [sp,#8]  = m_end_aligned */
        "str    r5, [sp, #12]\n\t"          /* [sp,#12] = n_tail */
        "str    r3, [sp, #16]\n\t"          /* [sp,#16] = n0inv */
        "str    r8, [sp, #20]\n\t"          /* [sp,#20] = top */
        "str    r7, [sp, #24]\n\t"          /* [sp,#24] = row_end */
        "1:\n\t"
        "ldr    lr, [sp, #0]\n\t"
        "ldr    r12, [sp, #4]\n\t"
        "ldmia  r12, {r4, r5, r6, r7}\n\t"  /* m0..m3 */
        "ldmia  lr, {r0, r1, r2, r3}\n\t"   /* w0..w3 */
        "ldr    r12, [sp, #16]\n\t"         /* n0inv */
        "mov    r8, #0\n\t"
        "mov    r9, #0\n\t"
        "mov    r10, #0\n\t"
        "mov    r11, #0\n\t"

        "mul    lr, r0, r12\n\t"            /* q0 = w0 * n0inv */
        "umaal  r0, r8, lr, r4\n\t"
        "umaal  r1, r8, lr, r5\n\t"
        "umaal  r2, r8, lr, r6\n\t"
        "umaal  r3, r8, lr, r7\n\t"
        "mov    r0, lr\n\t"

        "mul    lr, r1, r12\n\t"            /* q1 = w1 * n0inv */
        "umaal  r1, r9, lr, r4\n\t"
        "umaal  r2, r9, lr, r5\n\t"
        "umaal  r3, r9, lr, r6\n\t"
        "umaal  r8, r9, lr, r7\n\t"
        "mov    r1, lr\n\t"

        "mul    lr, r2, r12\n\t"            /* q2 = w2 * n0inv */
        "umaal  r2, r10, lr, r4\n\t"
        "umaal  r3, r10, lr, r5\n\t"
        "umaal  r8, r10, lr, r6\n\t"
        "umaal  r9, r10, lr, r7\n\t"
        "mov    r2, lr\n\t"

        "mul    lr, r3, r12\n\t"            /* q3 = w3 * n0inv */
        "umaal  r3,  r11, lr, r4\n\t"
        "umaal  r8,  r11, lr, r5\n\t"
        "umaal  r9,  r11, lr, r6\n\t"
        "umaal  r10, r11, lr, r7\n\t"
        "mov    r7, lr\n\t"                 /* r4..r7 = q0..q3 */
        "mov    r4, r0\n\t"
        "mov    r5, r1\n\t"
        "mov    r6, r2\n\t"

        "ldr    r0, [sp, #0]\n\t"
        "ldr    r1, [sp, #4]\n\t"
        "adds   r0, r0, #16\n\t"            /* &row[4] */
        "adds   r1, r1, #16\n\t"            /* &m[4] */
        "ldr    lr, [sp, #8]\n\t"           /* m_end_aligned */
        "cmp    r1, lr\n\t"
        "beq    3f\n\t"
        "2:\n\t"
        "ldrd   r2, r3, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r3,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "strd   r2, r3, [r0], #8\n\t"

        "ldrd   r2, r3, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r3,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "strd   r2, r3, [r0], #8\n\t"

        "cmp    r1, lr\n\t"
        "bne    2b\n\t"
        "3:\n\t"
        "ldr    r3, [sp, #12]\n\t"          /* n_tail */
        "cbz    r3, 5f\n\t"
        "4:\n\t"
        "ldr    r2, [r0, #0]\n\t"
        "ldr    r12, [r1], #4\n\t"
        "umaal  r2,  r8,  r12, r4\n\t"
        "umaal  r8,  r9,  r12, r5\n\t"
        "umaal  r9,  r10, r12, r6\n\t"
        "umaal  r10, r11, r12, r7\n\t"
        "str    r2, [r0], #4\n\t"
        "subs   r3, r3, #1\n\t"
        "bne    4b\n\t"
        "5:\n\t"
        "ldr    r12, [sp, #20]\n\t"         /* top (0 or 1) */
        "ldmia  r0, {r2, r3, r4, r5}\n\t"   /* row[n .. n+3] */
        "lsrs   r12, r12, #1\n\t"           /* C = top, r12 = 0 */
        "adcs   r2, r2, r8\n\t"
        "adcs   r3, r3, r9\n\t"
        "adcs   r4, r4, r10\n\t"
        "adcs   r5, r5, r11\n\t"
        "adc    r12, r12, #0\n\t"           /* new_top = C */
        "stmia  r0, {r2, r3, r4, r5}\n\t"
        "str    r12, [sp, #20]\n\t"

        "ldr    r0, [sp, #0]\n\t"
        "ldr    r1, [sp, #24]\n\t"
        "adds   r0, r0, #16\n\t"
        "str    r0, [sp, #0]\n\t"
        "cmp    r0, r1\n\t"
        "bne    1b\n\t"

        "ldr    r0, [sp, #20]\n\t"          /* return top */
        "add    sp, sp, #28\n\t"
        "pop    {r4-r11, lr}\n\t"
        : "+r"(r_w), "+r"(r_m), "+r"(r_n), "+r"(r_inv)
        :
        : "r12", "cc", "memory"
    );
    return r_w;
}
#endif /* NOXTLS_BN_UMAAL */

/* r = a - b over n limbs; returns the final borrow (1 if a < b). Constant-time. */
/**
 * @internal
 * @brief Bignum limbs sub.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @param n N parameter.
 * @return Result value.
 */
static bn_limb_t bn_limbs_sub(bn_limb_t *r, const bn_limb_t *a, const bn_limb_t *b, uint32_t n)
{
#if NOXTLS_BN_UMAAL
    return bn_limbs_sub_arm(r, a, b, n);
#else
    uint32_t i = 0U;
    bn_dlimb_t borrow = 0U;
    for(i = 0U; i < n; i += 1U) {
        bn_dlimb_t d = (bn_dlimb_t)a[i] - (bn_dlimb_t)b[i] - borrow;
        r[i] = (bn_limb_t)d;
        borrow = (d >> BN_DLIMB_TOP_SHIFT) & (bn_dlimb_t)1U;  /* 1 when the subtraction underflowed */
    }
    return (bn_limb_t)borrow;
#endif
}

/* Constant-time final reduction: out = (top != 0 || src >= m) ? (src - m) : src. */
/**
 * @internal
 * @brief Bignum Montgomery cond sub.
 * @param out Output buffer or value.
 * @param src Src input.
 * @param m M input.
 * @param n N parameter.
 * @param top Top parameter.
 * @param tmp Tmp parameter.
 */
static void bn_mont_cond_sub(bn_limb_t *out, const bn_limb_t *src, const bn_limb_t *m,
                             uint32_t n, bn_limb_t top, bn_limb_t *tmp)
{
    const bn_limb_t borrow = bn_limbs_sub(tmp, src, m, n);
    const bn_limb_t mask = (bn_limb_t)((bn_limb_t)0U - (((top | ((bn_limb_t)0U - top)) >> BN_LIMB_TOP_SHIFT) | ((bn_limb_t)1U - borrow)));
    uint32_t j = 0U;

    while((j + 3U) < n) {
        out[j]      = src[j]      ^ ((src[j]      ^ tmp[j])      & mask);
        out[j + 1U] = src[j + 1U] ^ ((src[j + 1U] ^ tmp[j + 1U]) & mask);
        out[j + 2U] = src[j + 2U] ^ ((src[j + 2U] ^ tmp[j + 2U]) & mask);
        out[j + 3U] = src[j + 3U] ^ ((src[j + 3U] ^ tmp[j + 3U]) & mask);
        j += 4U;
    }
    while(j < n) {
        out[j] = src[j] ^ ((src[j] ^ tmp[j]) & mask);
        j += 1U;
    }
}

/* n0inv = -m[0]^{-1} mod 2^BN_LIMB_BITS (m must be odd). Newton iteration on a 3-bit seed. */
/**
 * @internal
 * @brief Bignum Montgomery n0inv.
 * @param m0 M0 parameter.
 * @return Result value.
 */
static bn_limb_t bn_mont_n0inv(bn_limb_t m0)
{
    bn_limb_t inv = m0;            /* correct mod 2^3 for odd m0 */
    uint32_t k = 0U;
    for(k = 0U; k < BN_N0INV_ITERS; k += 1U) {  /* 3 -> 6 -> 12 -> 24 -> 48 -> 96 bits */
        inv *= (bn_limb_t)2U - (m0 * inv);
    }
    return (bn_limb_t)((bn_limb_t)0U - inv);
}

/*
 * Montgomery reduction of a 2n-limb value in wide[0..2n-1] (< m * R) modulo m.
 * Writes the reduced n-limb result into out (may alias anything outside wide).
 * Constant-time in n.
 */
/**
 * @internal
 * @brief Bignum Montgomery reduce wide.
 * @param out Output buffer or value.
 * @param wide Wide parameter.
 * @param m M input.
 * @param n N parameter.
 * @param n0inv N0inv parameter.
 */
static void bn_mont_reduce_wide(bn_limb_t *out, bn_limb_t *wide, const bn_limb_t *m,
                                uint32_t n, bn_limb_t n0inv)
{
    uint32_t i = 0U;
    uint32_t j = 0U;
    bn_limb_t top = 0U;

#if NOXTLS_BN_UMAAL
    if(n >= 4U) {
        top = bn_umaal_mont_red4_arm(wide, m, n, n0inv);
        i = n & ~(uint32_t)3U;
    }
#endif
    while(i < n) {
        const bn_limb_t mi = wide[i] * n0inv;
        bn_limb_t c = 0U;
        bn_limb_t *row = &wide[i];
        bn_dlimb_t sum;

        j = 0U;
        while((j + 3U) < n) {
            bn_limb_t w0 = row[j];
            bn_limb_t w1 = row[j + 1U];
            bn_limb_t w2 = row[j + 2U];
            bn_limb_t w3 = row[j + 3U];
            BN_MULADD2(w0, c, mi, m[j]);
            BN_MULADD2(w1, c, mi, m[j + 1U]);
            BN_MULADD2(w2, c, mi, m[j + 2U]);
            BN_MULADD2(w3, c, mi, m[j + 3U]);
            row[j] = w0;
            row[j + 1U] = w1;
            row[j + 2U] = w2;
            row[j + 3U] = w3;
            j += 4U;
        }
        while(j < n) {
            bn_limb_t w = row[j];
            BN_MULADD2(w, c, mi, m[j]);
            row[j] = w;
            j += 1U;
        }
        sum = (bn_dlimb_t)row[n] + (bn_dlimb_t)c + (bn_dlimb_t)top;
        row[n] = (bn_limb_t)sum;
        top = (bn_limb_t)(sum >> BN_LIMB_BITS);
        i += 1U;
    }

    /* Result is top : wide[n .. 2n) < 2m; the low half (all zero now) is scratch. */
    bn_mont_cond_sub(out, &wide[n], m, n, top, wide);
}

/*
 * out = a * R^{-1} mod m (convert out of Montgomery domain, or R^2 -> R).
 * Requires a < m; wide is a (2n + 2)-limb scratch buffer; out may alias a. Constant-time.
 */
/**
 * @internal
 * @brief Bignum Montgomery from.
 * @param out Output buffer or value.
 * @param a A input.
 * @param m M input.
 * @param n N parameter.
 * @param n0inv N0inv parameter.
 * @param wide Wide parameter.
 */
static void bn_mont_from(bn_limb_t *out, const bn_limb_t *a, const bn_limb_t *m,
                         uint32_t n, bn_limb_t n0inv, bn_limb_t *wide)
{
    uint32_t j = 0U;
    for(j = 0U; j < n; j += 1U) {
        wide[j] = a[j];
    }
    for(j = n; j < (2U * n); j += 1U) {
        wide[j] = 0U;
    }
    bn_mont_reduce_wide(out, wide, m, n, n0inv);
}

#if !NOXTLS_BN_UMAAL
/* One limb position of the integrated Montgomery pass: t[j] + a[j] * bi + mi * m[j] with
 * the two running carries c1 and c2; the low limb is stored one position down. */
#define BN_MONT_STEP(j_) \
    do { \
        bn_limb_t bn_step_w = t[(j_)]; \
        BN_MULADD2(bn_step_w, c1, a[(j_)], bi); \
        BN_MULADD2(bn_step_w, c2, mi, m[(j_)]); \
        t[(j_) - 1U] = bn_step_w; \
    } while (0 == 1)
#endif

/*
 * out = a * b * R^{-1} mod m, with R = 2^(BN_LIMB_BITS * n).
 *
 * On Arm DSP cores (NOXTLS_BN_UMAAL) uses 4-row Thumb-2 UMAAL SOS multiplication +
 * 4-limb block Montgomery reduction over the adjacent (2n + 2)-limb tmp | t scratch;
 * elsewhere uses finely integrated operand scanning (FIOS, Koc et al.).
 *
 * Requires a, b < R and a * b < m * R (true when one operand is < m): the accumulator
 * then stays below 2m, i.e. its limb n is 0 or 1, and one conditional subtraction
 * reduces it fully. Reads a, b, m throughout and writes out only at the final
 * reduction, so out may alias a and/or b. Constant-time: the sequence of operations
 * and memory accesses depends on n only.
 * t   : scratch of (n + 2) limbs (immediately follows tmp in the Montgomery work area).
 * tmp : scratch of n limbs (tmp | t = 2n + 2 limbs).
 */
/**
 * @internal
 * @brief Bignum Montgomery mul.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 * @param m M input.
 * @param n N parameter.
 * @param n0inv N0inv parameter.
 * @param t T parameter.
 * @param tmp Tmp parameter.
 */
static void bn_mont_mul(bn_limb_t *out, const bn_limb_t *a, const bn_limb_t *b,
                        const bn_limb_t *m, uint32_t n, bn_limb_t n0inv,
                        bn_limb_t *t, bn_limb_t *tmp)
{
#if NOXTLS_BN_UMAAL
    bn_limb_t *wide = tmp;
    uint32_t i = 0U;
    uint32_t j = 0U;

    (void)t;
    if(n >= 4U) {
        bn_umaal_mul4_arm(wide, a, b, n);
        for(i = 4U; (i + 3U) < n; i += 4U) {
            bn_umaal_addmul4_arm(&wide[i], a, &b[i], n);
        }
        while(i < n) {
            const bn_limb_t bi = b[i];
            bn_limb_t c = 0U;
            bn_limb_t *row = &wide[i];
            for(j = 0U; j < n; j += 1U) {
                bn_limb_t w = row[j];
                BN_MULADD2(w, c, a[j], bi);
                row[j] = w;
            }
            row[n] = c;
            i += 1U;
        }
    } else {
        for(j = 0U; j < n; j += 1U) {
            wide[j] = 0U;
        }
        for(i = 0U; i < n; i += 1U) {
            const bn_limb_t bi = b[i];
            bn_limb_t c = 0U;
            bn_limb_t *row = &wide[i];
            for(j = 0U; j < n; j += 1U) {
                bn_limb_t w = row[j];
                BN_MULADD2(w, c, a[j], bi);
                row[j] = w;
            }
            row[n] = c;
        }
    }
    bn_mont_reduce_wide(out, wide, m, n, n0inv);
#else
    uint32_t i = 0U;
    uint32_t j = 0U;
    bn_limb_t top = 0U;      /* limb n of the accumulator (0 or 1) */
    const bn_limb_t a0 = a[0];
    const bn_limb_t m0 = m[0];

    for(j = 0U; j < n; j += 1U) {
        t[j] = 0U;
    }

    for(i = 0U; i < n; i += 1U) {
        const bn_limb_t bi = b[i];
        bn_limb_t c1 = 0U;
        bn_limb_t c2 = 0U;
        bn_limb_t w = t[0];
        bn_limb_t mi;
        bn_dlimb_t s;

        BN_MULADD2(w, c1, a0, bi);
        mi = w * n0inv;
        BN_MULADD2(w, c2, mi, m0);       /* w becomes 0: the limb shifted out */
        j = 1U;
        while((j + 3U) < n) {
            BN_MONT_STEP(j);
            BN_MONT_STEP(j + 1U);
            BN_MONT_STEP(j + 2U);
            BN_MONT_STEP(j + 3U);
            j += 4U;
        }
        while(j < n) {
            BN_MONT_STEP(j);
            j += 1U;
        }
        s = (bn_dlimb_t)top + (bn_dlimb_t)c1 + (bn_dlimb_t)c2;
        t[n - 1U] = (bn_limb_t)s;
        top = (bn_limb_t)(s >> BN_LIMB_BITS);
    }

    /* Final conditional subtraction: if the top limb is set or t >= m, subtract m. */
    bn_mont_cond_sub(out, t, m, n, top, tmp);
#endif
}

/*
 * out = a * a * R^{-1} mod m for a < m: Montgomery squaring, separated operand scanning.
 *
 * The off-diagonal products a[i] * a[j] (i < j) are accumulated once and doubled, the
 * diagonal squares are added, then the 2n-limb square is reduced (4-limb Thumb-2 UMAAL
 * blocks on Arm DSP cores, limb-by-limb elsewhere). This is n(n - 1)/2 + n + n^2 limb
 * products instead of the 2n^2 of bn_mont_mul.
 *
 * wide: scratch of (2n + 2) limbs. The callers pass the adjacent tmp | t slices of the
 * Montgomery work area (n + (n + 2) limbs). out may alias a. Constant-time: the sequence
 * of operations and memory accesses depends on n only.
 */
/**
 * @internal
 * @brief Bignum Montgomery sqr.
 * @param out Output buffer or value.
 * @param a A input.
 * @param m M input.
 * @param n N parameter.
 * @param n0inv N0inv parameter.
 * @param wide Wide parameter.
 */
static void bn_mont_sqr(bn_limb_t *out, const bn_limb_t *a, const bn_limb_t *m, uint32_t n,
                        bn_limb_t n0inv, bn_limb_t *wide)
{
    uint32_t i = 0U;
    uint32_t j = 0U;
#if NOXTLS_BN_UMAAL
    if(n >= 4U) {
        bn_umaal_sqr_offdiag4_arm(wide, a, n);
        if((n & 3U) != 0U) {
            for(i = n & ~(uint32_t)3U; (i + 1U) < n; i += 1U) {
                const bn_limb_t ai = a[i];
                bn_limb_t c = 0U;
                bn_limb_t *row = &wide[i];
                for(j = i + 1U; j < n; j += 1U) {
                    bn_limb_t w = row[j];
                    BN_MULADD2(w, c, ai, a[j]);
                    row[j] = w;
                }
                wide[i + n] = c;
            }
            wide[(2U * n) - 1U] = 0U;
        }
    } else {
        for(j = 0U; j < (2U * n); j += 1U) {
            wide[j] = 0U;
        }
        for(i = 0U; (i + 1U) < n; i += 1U) {
            const bn_limb_t ai = a[i];
            bn_limb_t c = 0U;
            bn_limb_t *row = &wide[i];
            for(j = i + 1U; j < n; j += 1U) {
                bn_limb_t w = row[j];
                BN_MULADD2(w, c, ai, a[j]);
                row[j] = w;
            }
            wide[i + n] = c;
        }
    }
    bn_umaal_sqr_dbl_diag_arm(wide, a, n);
    bn_mont_reduce_wide(out, wide, m, n, n0inv);
#else
    bn_limb_t shift_in = 0U;
    bn_limb_t carry = 0U;

    for(j = 0U; j < (2U * n); j += 1U) {
        wide[j] = 0U;
    }

    /* Off-diagonal half: wide = sum over i < j of a[i] * a[j] * 2^(BN_LIMB_BITS * (i + j)). */
    for(i = 0U; (i + 1U) < n; i += 1U) {
        const bn_limb_t ai = a[i];
        bn_limb_t c = 0U;
        bn_limb_t *row = &wide[i];

        j = i + 1U;
        while((j + 3U) < n) {
            bn_limb_t w0 = row[j];
            bn_limb_t w1 = row[j + 1U];
            bn_limb_t w2 = row[j + 2U];
            bn_limb_t w3 = row[j + 3U];
            BN_MULADD2(w0, c, ai, a[j]);
            BN_MULADD2(w1, c, ai, a[j + 1U]);
            BN_MULADD2(w2, c, ai, a[j + 2U]);
            BN_MULADD2(w3, c, ai, a[j + 3U]);
            row[j] = w0;
            row[j + 1U] = w1;
            row[j + 2U] = w2;
            row[j + 3U] = w3;
            j += 4U;
        }
        while(j < n) {
            bn_limb_t w = row[j];
            BN_MULADD2(w, c, ai, a[j]);
            row[j] = w;
            j += 1U;
        }
        wide[i + n] = c;
    }

    /* wide = 2 * wide + sum of a[i]^2 * 2^(2 * BN_LIMB_BITS * i). */
    for(i = 0U; i < n; i += 1U) {
        const bn_limb_t lo = wide[2U * i];
        const bn_limb_t hi = wide[(2U * i) + 1U];
        const bn_dlimb_t sq = (bn_dlimb_t)a[i] * (bn_dlimb_t)a[i];
        bn_dlimb_t sum = (bn_dlimb_t)(bn_limb_t)((lo << 1U) | shift_in) + (bn_dlimb_t)(bn_limb_t)sq + (bn_dlimb_t)carry;

        wide[2U * i] = (bn_limb_t)sum;
        sum = (bn_dlimb_t)(bn_limb_t)((hi << 1U) | (lo >> BN_LIMB_TOP_SHIFT)) + (sq >> BN_LIMB_BITS) + (sum >> BN_LIMB_BITS);
        wide[(2U * i) + 1U] = (bn_limb_t)sum;
        carry = (bn_limb_t)(sum >> BN_LIMB_BITS);
        shift_in = hi >> BN_LIMB_TOP_SHIFT;
    }

    bn_mont_reduce_wide(out, wide, m, n, n0inv);
#endif
}

/*
 * x = 2x mod m (n limbs, x < m on entry), constant-time: the shifted-out carry and the
 * borrow of x - m select the result with masks. tmp: n-limb scratch.
 */
/**
 * @internal
 * @brief Bignum Montgomery double mod.
 * @param x X parameter.
 * @param m M input.
 * @param n N parameter.
 * @param tmp Tmp parameter.
 */
static void bn_mont_double_mod(bn_limb_t *x, const bn_limb_t *m, uint32_t n, bn_limb_t *tmp)
{
    uint32_t j = 0U;
    bn_limb_t carry = 0U;

    for(j = 0U; j < n; j += 1U) {
        bn_limb_t nc = x[j] >> BN_LIMB_TOP_SHIFT;
        x[j] = (x[j] << 1U) | carry;
        carry = nc;
    }
    bn_mont_cond_sub(x, x, m, n, carry, tmp);
}

/*
 * RR = R^2 mod m (R = 2^(BN_LIMB_BITS * n)) for an odd m, n limbs.
 *
 * When the top limb of m is non-zero, 2^(BN_LIMB_BITS*(n-1)) < m, and (BN_LIMB_BITS + n)
 * constant-time doublings give 2^(BN_LIMB_BITS*n + n) mod m, the Montgomery form of 2^n.
 * BN_MONT_RR_SQRS (5 for 32-bit, 6 for 64-bit) Montgomery squarings then give the
 * Montgomery form of 2^(n * BN_LIMB_BITS), i.e. R^2 mod m.
 */
/**
 * @internal
 * @brief Bignum Montgomery RR.
 * @param RR RR parameter.
 * @param m M input.
 * @param n N parameter.
 * @param n0inv N0inv parameter.
 * @param t T parameter.
 * @param tmp Tmp parameter.
 * @param service Service parameter.
 */
static void bn_mont_RR(bn_limb_t *RR, const bn_limb_t *m, uint32_t n, bn_limb_t n0inv,
                       bn_limb_t *t, bn_limb_t *tmp, noxtls_bn_service_fn service)
{
    uint32_t k = 0U;
    uint32_t squarings = BN_MONT_RR_SQRS;
    uint32_t doublings = 0U;

    (void)t;
    noxtls_secure_zero((RR), ((size_t)n * sizeof(bn_limb_t)));
    if(m[n - 1U] == (bn_limb_t)0U) {
        RR[0] = 1U;
        doublings = 2U * BN_LIMB_BITS * n;
        squarings = 0U;
    } else {
        RR[n - 1U] = 1U;                    /* 2^(BN_LIMB_BITS*(n-1)) < m */
        doublings = BN_LIMB_BITS + n;
    }
    for(k = 0U; k < doublings; k += 1U) {
        if((service != NULL) && ((k & 31U) == 0U)) {
            service();
        }
        bn_mont_double_mod(RR, m, n, tmp);
    }
    for(k = 0U; k < squarings; k += 1U) {
        if(service != NULL) {
            service();
        }
        bn_mont_sqr(RR, RR, m, n, n0inv, tmp);   /* tmp | t: 2n + 2 limbs */
    }
}

/* NOXTLS_BN_MONT_WINDOW_BITS (noxtls_config.h): window width of the secret-exponent path. */
#if (NOXTLS_BN_MONT_WINDOW_BITS < 1) || (NOXTLS_BN_MONT_WINDOW_BITS > 6)
#error "NOXTLS_BN_MONT_WINDOW_BITS must be in 1..6"
#endif
#define BN_MONT_WINDOW  ((uint32_t)(NOXTLS_BN_MONT_WINDOW_BITS))
#define BN_MONT_TABLE   ((uint32_t)1U << BN_MONT_WINDOW)

/* Work-area layout shared by the Montgomery exponentiations: one allocation of
 * BN_MONT_WORK_LIMBS(n) limbs, sliced as m | RR | aR | acc | tmp | t (t has n + 2 limbs). */
#define BN_MONT_WORK_LIMBS(n) ((size_t)(6U * (n)) + 2U)

/*
 * Constant-time Montgomery + fixed-window modular exponentiation for ODD modulus.
 * Returns NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NOT_SUPPORTED if the modulus
 * is even (caller then uses the ladder fallback) or NOXTLS_RETURN_NOT_ENOUGH_MEMORY when
 * scratch allocation fails. Only NOT_SUPPORTED may be answered with the ladder:
 * allocation errors are propagated.
 *
 * The base is not reduced first: bn_mont_mul(a, RR) is fully reduced for any a < R as
 * long as RR < m, and a mod_len-byte base is always < R = 2^(BN_LIMB_BITS * n).
 */
/**
 * @internal
 * @brief Bignum mod exp Montgomery.
 * @param result Output result.
 * @param base Base input.
 * @param exp Exp input.
 * @param exp_len Exp len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @param service Service parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t bn_mod_exp_mont(uint8_t *result, const uint8_t *base,
                                       const uint8_t *exp, uint32_t exp_len,
                                       const uint8_t *mod, uint32_t mod_len,
                                       noxtls_bn_service_fn service)
{
    const uint32_t n = (uint32_t)((mod_len + (BN_LIMB_BYTES - 1U)) / BN_LIMB_BYTES);
    const size_t work_bytes = BN_MONT_WORK_LIMBS(n) * sizeof(bn_limb_t);
    const size_t table_bytes = (size_t)BN_MONT_TABLE * (size_t)n * sizeof(bn_limb_t);
    uint32_t nb;          /* exponent bits processed: exp_len * 8 (public) */
    uint32_t nwin = 0U;
    uint32_t win_idx = 0U;
    bn_limb_t n0inv;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    bn_limb_t *work = NULL;
    bn_limb_t *table = NULL;   /* BN_MONT_TABLE * n limbs */
    bn_limb_t *m_l;
    bn_limb_t *RR;            /* R^2 mod m; reused as the constant 1 for the final conversion */
    bn_limb_t *aR;
    bn_limb_t *acc;
    bn_limb_t *tmp;
    bn_limb_t *t;
    bn_limb_t *sel;

    if(n == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    /* Montgomery needs an odd modulus (the low byte is public). */
    if((mod[mod_len - 1U] & 1U) == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    work = (bn_limb_t*)NOXTLS_CALLOC(BN_MONT_WORK_LIMBS(n), sizeof(bn_limb_t));
    table = (bn_limb_t*)NOXTLS_CALLOC((size_t)BN_MONT_TABLE * n, sizeof(bn_limb_t));
    if((work == NULL) || (table == NULL)) {
        NOXTLS_SECURE_FREE(work, work_bytes);
        NOXTLS_SECURE_FREE(table, table_bytes);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;  /* propagate: never mask OOM with the ladder */
    }
    m_l = work;
    RR = &work[n];
    aR = &work[2U * n];
    acc = &work[3U * n];
    tmp = &work[4U * n];
    t = &work[5U * n];
    sel = aR;                 /* aR is only needed while the table is built */

    bn_be_to_limbs(m_l, n, mod, mod_len);
    n0inv = bn_mont_n0inv(m_l[0]);
    bn_mont_RR(RR, m_l, n, n0inv, t, tmp, service);

    bn_be_to_limbs(aR, n, base, mod_len);              /* aR currently holds a (< R) */
    bn_mont_mul(aR, aR, RR, m_l, n, n0inv, t, tmp);    /* aR = a * R mod m */

    /* table[0] = R mod m (Montgomery 1); table[1] = aR; table[i] = table[i-1] * a */
    bn_mont_from(&table[0], RR, m_l, n, n0inv, tmp);
    noxtls_copy_u8((uint8_t *)(void *)&table[(size_t)n], (size_t)n * sizeof(bn_limb_t), (const uint8_t *)(const void *)aR, (size_t)n * sizeof(bn_limb_t));
    {
        uint32_t idx = 0U;
        for(idx = 2U; idx < BN_MONT_TABLE; idx += 1U) {
            if(service != NULL) {
                service();
            }
            bn_mont_mul(&table[(size_t)idx * n], &table[(size_t)(idx - 1U) * n], aR,
                        m_l, n, n0inv, t, tmp);
        }
    }

    /* acc = Montgomery 1 */
    noxtls_copy_u8((uint8_t *)(void *)acc, (size_t)n * sizeof(bn_limb_t), (const uint8_t *)(const void *)&table[0], (size_t)n * sizeof(bn_limb_t));

    /* SECURITY: the window count comes from the public exp_len only. Leading zero bytes of a
     * secret exponent are processed like any other byte (skipping them would reveal how many
     * there are through the number of Montgomery multiplications). */
    nb = exp_len * 8U;
    nwin = (nb + BN_MONT_WINDOW - 1U) / BN_MONT_WINDOW;

    for(win_idx = nwin; win_idx > 0U; win_idx -= 1U) {
        uint32_t bitbase = (uint32_t)((win_idx - 1U) * BN_MONT_WINDOW);
        uint32_t winval = 0U;
        uint32_t b = 0U;
        uint32_t idx = 0U;

        /* Skip the initial w squarings on the first window (win_idx == nwin, public):
         * acc is unconditionally Montgomery 1 there, so 1^(2^w) == 1. */
        if(win_idx < nwin) {
            for(b = 0U; b < BN_MONT_WINDOW; b += 1U) {
                if(service != NULL) {
                    service();
                }
                bn_mont_sqr(acc, acc, m_l, n, n0inv, tmp);  /* tmp | t: 2n + 2 limbs */
            }
        }

        /* extract the w-bit window, most significant bit first */
        for(b = BN_MONT_WINDOW; b > 0U; b -= 1U) {
            uint32_t bp = (uint32_t)(bitbase + b - 1U);
            uint32_t bit = 0U;
            if(bp < nb) {
                uint8_t eb = exp[exp_len - 1U - (bp >> 3U)];
                bit = bn_u8_bit(eb, bp);
            }
            winval = (winval << 1U) | bit;
        }

        /* constant-time gather of table[winval]: accumulate 4 limbs in registers across all entries */
        {
            uint32_t j = 0U;
            while((j + 3U) < n) {
                bn_limb_t s0 = 0U;
                bn_limb_t s1 = 0U;
                bn_limb_t s2 = 0U;
                bn_limb_t s3 = 0U;
                for(idx = 0U; idx < BN_MONT_TABLE; idx += 1U) {
                    const uint32_t d = (uint32_t)(idx ^ winval);
                    const uint32_t eq = (uint32_t)((d - 1U) >> 31U) & 1U;
                    const bn_limb_t mask = (bn_limb_t)((bn_limb_t)0U - (bn_limb_t)eq);
                    const bn_limb_t *row = &table[((size_t)idx * n) + j];
                    s0 |= row[0] & mask;
                    s1 |= row[1] & mask;
                    s2 |= row[2] & mask;
                    s3 |= row[3] & mask;
                }
                sel[j]      = s0;
                sel[j + 1U] = s1;
                sel[j + 2U] = s2;
                sel[j + 3U] = s3;
                j += 4U;
            }
            while(j < n) {
                bn_limb_t s0 = 0U;
                for(idx = 0U; idx < BN_MONT_TABLE; idx += 1U) {
                    const uint32_t d = (uint32_t)(idx ^ winval);
                    const uint32_t eq = (uint32_t)((d - 1U) >> 31U) & 1U;
                    const bn_limb_t mask = (bn_limb_t)((bn_limb_t)0U - (bn_limb_t)eq);
                    s0 |= table[((size_t)idx * n) + j] & mask;
                }
                sel[j] = s0;
                j += 1U;
            }
        }

        if(win_idx == nwin) {
            noxtls_copy_u8((uint8_t *)(void *)acc, (size_t)n * sizeof(bn_limb_t),
                           (const uint8_t *)(const void *)sel, (size_t)n * sizeof(bn_limb_t));
        } else {
            if(service != NULL) {
                service();
            }
            bn_mont_mul(acc, acc, sel, m_l, n, n0inv, t, tmp);
        }
    }

    /* Convert out of Montgomery domain: result = acc * R^{-1} mod m. */
    bn_mont_from(acc, acc, m_l, n, n0inv, tmp);
    bn_limbs_to_be(result, mod_len, acc, n);

    NOXTLS_SECURE_FREE(work, work_bytes);
    NOXTLS_SECURE_FREE(table, table_bytes);
    return rc;
}

/*
 * Montgomery left-to-right square-and-multiply for a PUBLIC exponent and an ODD modulus.
 * No window table: one (6n + 2)-limb work area. The sequence of multiplications depends
 * on the exponent bits (variable time in the exponent only, which is public); every
 * multiplication is the constant-time bn_mont_mul, so nothing depends on the base value.
 * Returns NOT_SUPPORTED for an even modulus, NOT_ENOUGH_MEMORY on allocation failure.
 */
/**
 * @internal
 * @brief Bignum mod exp Montgomery public.
 * @param result Output result.
 * @param base Base input.
 * @param exp Exp input.
 * @param exp_len Exp len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t bn_mod_exp_mont_public(uint8_t *result, const uint8_t *base,
                                              const uint8_t *exp, uint32_t exp_len,
                                              const uint8_t *mod, uint32_t mod_len)
{
    const uint32_t n = (uint32_t)((mod_len + (BN_LIMB_BYTES - 1U)) / BN_LIMB_BYTES);
    const size_t work_bytes = BN_MONT_WORK_LIMBS(n) * sizeof(bn_limb_t);
    uint32_t e_skip = 0U;
    uint32_t nb = 0U;
    uint32_t bitpos = 0U;
    bn_limb_t n0inv;
    bn_limb_t *work = NULL;
    bn_limb_t *m_l;
    bn_limb_t *RR;
    bn_limb_t *aR;
    bn_limb_t *acc;
    bn_limb_t *tmp;
    bn_limb_t *t;

    if(n == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((mod[mod_len - 1U] & 1U) == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    work = (bn_limb_t*)NOXTLS_CALLOC(BN_MONT_WORK_LIMBS(n), sizeof(bn_limb_t));
    if(work == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    m_l = work;
    RR = &work[n];
    aR = &work[2U * n];
    acc = &work[3U * n];
    tmp = &work[4U * n];
    t = &work[5U * n];

    bn_be_to_limbs(m_l, n, mod, mod_len);
    n0inv = bn_mont_n0inv(m_l[0]);
    bn_mont_RR(RR, m_l, n, n0inv, t, tmp, NULL);
    bn_be_to_limbs(aR, n, base, mod_len);              /* a < R */
    bn_mont_mul(aR, aR, RR, m_l, n, n0inv, t, tmp);    /* aR = a * R mod m */

    while((e_skip < exp_len) && (exp[e_skip] == 0U)) {
        e_skip += 1U;
    }
    nb = (exp_len - e_skip) * 8U;
    /* Locate the most significant set bit (public exponent: variable time is fine). */
    while((nb > 0U) && (bn_u8_bit(exp[exp_len - 1U - ((nb - 1U) >> 3U)], nb - 1U) == 0U)) {
        nb -= 1U;
    }

    noxtls_secure_zero(RR, (size_t)n * sizeof(bn_limb_t));
    RR[0] = 1U;                                        /* RR now holds the constant 1 */
    if(nb == 0U) {
        /* x^0 = 1 (m > 1 is guaranteed by the caller) */
        bn_limbs_to_be(result, mod_len, RR, n);
    } else {
        noxtls_copy_u8((uint8_t *)(void *)acc, (size_t)n * sizeof(bn_limb_t),
                       (const uint8_t *)(const void *)aR, (size_t)n * sizeof(bn_limb_t));
        for(bitpos = nb - 1U; bitpos > 0U; bitpos -= 1U) {
            uint32_t bp = bitpos - 1U;
            bn_mont_sqr(acc, acc, m_l, n, n0inv, tmp);  /* tmp | t: 2n + 2 limbs */
            if(bn_u8_bit(exp[exp_len - 1U - (bp >> 3U)], bp) != 0U) {
                bn_mont_mul(acc, acc, aR, m_l, n, n0inv, t, tmp);
            }
        }
        bn_mont_from(acc, acc, m_l, n, n0inv, tmp);  /* leave the Montgomery domain */
        bn_limbs_to_be(result, mod_len, acc, n);
    }

    /* The base may be secret (RSA blinding factor r): wipe the whole work area. */
    NOXTLS_SECURE_FREE(work, work_bytes);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Bignum mod exp.
 * @param result Output result.
 * @param base Base input.
 * @param exp Exp input.
 * @param exp_len Exp len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_exp(uint8_t *result, const uint8_t *base, const uint8_t *exp, uint32_t exp_len, const uint8_t *mod, uint32_t mod_len)
{
    return noxtls_bn_mod_exp_service(result, base, exp, exp_len, mod, mod_len, NULL);
}

/**
 * @brief Bignum mod exp service.
 * @param result Output result.
 * @param base Base input.
 * @param exp Exp input.
 * @param exp_len Exp len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @param service Service parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_exp_service(uint8_t *result, const uint8_t *base,
    const uint8_t *exp, uint32_t exp_len, const uint8_t *mod, uint32_t mod_len,
    noxtls_bn_service_fn service)
{
    uint8_t *temp_result = NULL;
    uint8_t *temp_base = NULL;
    uint8_t *exp_copy = NULL;
    uint8_t *temp = NULL;
    uint32_t total_bits = 0U;
    uint32_t bit_index = 0U;
    uint32_t exp_alloc_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((result == NULL) || (base == NULL) || (exp == NULL) || (mod == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((mod_len == 0U) || (exp_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((mod_len > (uint32_t)(UINT32_MAX / 2U)) ||
       (exp_len > (uint32_t)(UINT32_MAX / 8U))) {
        return NOXTLS_RETURN_FAILED;
    }
    exp_alloc_len = exp_len;

    /* Every residue modulo 1 is 0 (including x^0): the Montgomery and ladder paths below
     * both start from the constant 1 and would return 1, which is not reduced mod 1. */
    if(noxtls_bn_is_one(mod, mod_len) != 0) {
        return noxtls_bn_zero(result, mod_len);
    }

    {
        noxtls_return_t hw_rc = noxtls_bn_platform_try_mod_exp(result, base, exp, exp_len, mod, mod_len);
        if(hw_rc == NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_SUCCESS;
        }
        if(bn_platform_declined(hw_rc) == 0U) {
            noxtls_secure_zero((result), (size_t)(mod_len));
            return hw_rc;
        }
    }

    {
        /* The ladder is used only when Montgomery declines (even modulus); allocation
         * or reduction failures inside Montgomery are propagated, never masked. */
        noxtls_return_t mont_rc = bn_mod_exp_mont(result, base, exp, exp_len, mod, mod_len, service);
        if(mont_rc == NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_SUCCESS;
        }
        if(mont_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            noxtls_secure_zero((result), (size_t)(mod_len));
            return mont_rc;
        }
    }

    temp_result = (uint8_t*)NOXTLS_CALLOC(mod_len, 1);
    temp_base = (uint8_t*)NOXTLS_CALLOC(mod_len, 1);
    exp_copy = (uint8_t*)NOXTLS_CALLOC(exp_len, 1);
    /* temp needs to be mod_len * 2 because multiplication of two mod_len numbers produces mod_len * 2 bytes */
    temp = (uint8_t*)NOXTLS_CALLOC((size_t)mod_len * 2U, 1);

    if((temp_result == NULL) || (temp_base == NULL) || (temp == NULL) || (exp_copy == NULL)) {
        (void)noxtls_debug_printf((const uint8_t *)"ERROR: noxtls_bn_mod_exp: Memory allocation failed!\n");
        if(temp_result != NULL) {
            (void)noxtls_free(temp_result);
        }
        if(temp_base != NULL) {
            (void)noxtls_free(temp_base);
        }
        if(exp_copy != NULL) {
            (void)noxtls_free(exp_copy);
        }
        if(temp != NULL) {
            (void)noxtls_free(temp);
        }
        /* Zero (not one) on failure: a stale "1" could be mistaken for a valid power. */
        noxtls_secure_zero((result), (size_t)(mod_len));
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    rc = noxtls_bn_one(temp_result, mod_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_SECURE_FREE(temp_result, mod_len);
            NOXTLS_SECURE_FREE(temp_base, mod_len);
            NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
            NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
            if((result != NULL) && (mod_len > 0U)) {
                noxtls_secure_zero((result), (size_t)(mod_len));
            }
            return rc;
    }
    rc = noxtls_bn_mod(temp_base, base, mod_len, mod, mod_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_SECURE_FREE(temp_result, mod_len);
            NOXTLS_SECURE_FREE(temp_base, mod_len);
            NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
            NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
            if((result != NULL) && (mod_len > 0U)) {
                noxtls_secure_zero((result), (size_t)(mod_len));
            }
            return rc;
    }
    rc = noxtls_bn_copy(exp_copy, exp, exp_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_SECURE_FREE(temp_result, mod_len);
            NOXTLS_SECURE_FREE(temp_base, mod_len);
            NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
            NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
            if((result != NULL) && (mod_len > 0U)) {
                noxtls_secure_zero((result), (size_t)(mod_len));
            }
            return rc;
    }

    /* Handle zero exponent */
    if(noxtls_bn_is_zero(exp_copy, exp_len) != 0) {
        rc = noxtls_bn_one(result, mod_len);
        NOXTLS_SECURE_FREE(temp_result, mod_len);
        NOXTLS_SECURE_FREE(temp_base, mod_len);
        NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
        NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
        return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_SUCCESS : rc;
    }

    /*
     * SECURITY (NX-15): constant-time Montgomery powering ladder.
     *
     * temp_result (R0) starts at 1, temp_base (R1) at base mod n. For every bit of the
     * exponent, from MSB to LSB, we perform exactly one multiply and one square with the
     * operands selected by a constant-time conditional swap. Unlike the previous
     * right-to-left square-and-multiply, there is no secret-bit-dependent multiply and no
     * early loop termination, so execution time and memory-access pattern are independent
     * of the (secret) exponent value. The loop always runs exp_len*8 iterations.
     */
    /*
     * SECURITY: the ladder always runs exp_len * 8 iterations. Leading zero bytes of the
     * exponent are NOT skipped: a secret exponent (RSA d, DH x, DSA k) can have a zero top
     * byte, and skipping it would reveal that through the iteration count. Callers with a
     * public exponent use noxtls_bn_mod_exp_public(), which trims before reaching here.
     */
    const uint8_t *exp_ptr = exp;
    uint32_t exp_bytes = exp_len;
    total_bits = exp_bytes * 8U;
    (void)bit_index;

    {
        uint32_t i = 0U;
        for(i = total_bits; i > 0U; i -= 1U) {
            if(service != NULL) {
                service();
            }
            uint32_t bitpos = (uint32_t)(i - 1U);
            uint8_t bit = (uint8_t)bn_u8_bit(exp_ptr[exp_bytes - 1U - (bitpos >> 3U)], bitpos);

            bn_ct_cswap(temp_result, temp_base, mod_len, bit);

            /* R1 = R0 * R1 mod n (uses old R0; R0 not yet modified this step) */
            rc = noxtls_bn_mul(temp, temp_result, mod_len, temp_base, mod_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_SECURE_FREE(temp_result, mod_len);
            NOXTLS_SECURE_FREE(temp_base, mod_len);
            NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
            NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
            if((result != NULL) && (mod_len > 0U)) {
                noxtls_secure_zero((result), (size_t)(mod_len));
            }
            return rc;
    }
            rc = noxtls_bn_mod(temp_base, temp, mod_len * 2U, mod, mod_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_SECURE_FREE(temp_result, mod_len);
            NOXTLS_SECURE_FREE(temp_base, mod_len);
            NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
            NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
            if((result != NULL) && (mod_len > 0U)) {
                noxtls_secure_zero((result), (size_t)(mod_len));
            }
            return rc;
    }

            /* R0 = R0 * R0 mod n */
            rc = noxtls_bn_mul(temp, temp_result, mod_len, temp_result, mod_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_SECURE_FREE(temp_result, mod_len);
            NOXTLS_SECURE_FREE(temp_base, mod_len);
            NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
            NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
            if((result != NULL) && (mod_len > 0U)) {
                noxtls_secure_zero((result), (size_t)(mod_len));
            }
            return rc;
    }
            rc = noxtls_bn_mod(temp_result, temp, mod_len * 2U, mod, mod_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_SECURE_FREE(temp_result, mod_len);
            NOXTLS_SECURE_FREE(temp_base, mod_len);
            NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
            NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
            if((result != NULL) && (mod_len > 0U)) {
                noxtls_secure_zero((result), (size_t)(mod_len));
            }
            return rc;
    }

            bn_ct_cswap(temp_result, temp_base, mod_len, bit);
        }
    }

    noxtls_copy_u8(result, (size_t)mod_len, temp_result, (size_t)mod_len);
    /* Wipe intermediates that are derived from the secret exponent (NX-10/NX-15). */
    NOXTLS_SECURE_FREE(temp_result, mod_len);
    NOXTLS_SECURE_FREE(temp_base, mod_len);
    NOXTLS_SECURE_FREE(exp_copy, exp_alloc_len);
    NOXTLS_SECURE_FREE(temp, (size_t)mod_len * 2U);
    return NOXTLS_RETURN_SUCCESS;

}

/**
 * @brief Modular exponentiation with a PUBLIC exponent: result = base ^ exp mod mod.
 * @internal
 *
 * Intended for RSA public operations (verify, encrypt, blinding factor r^e, fault check)
 * and other exponents that are not secret. Uses Montgomery square-and-multiply without
 * a window table: for an odd modulus the scratch is one (6n + 2)-limb block (n = 32-bit
 * limbs of the modulus) instead of the (25n + 2) limbs of noxtls_bn_mod_exp(), and a short
 * exponent (e = 65537: 16 squarings + 1 multiplication) is also faster. The running time
 * depends on the exponent bits; it never depends on the base value, so a secret base
 * (RSA blinding factor) is fine. Do NOT use it for a secret exponent.
 *
 * The platform mod_exp hook is tried first (as in noxtls_bn_mod_exp()); an even modulus
 * falls back to noxtls_bn_mod_exp().
 *
 * @param[out] result  Result, mod_len bytes big-endian (may alias base).
 * @param[in]  base    Base, mod_len bytes big-endian (need not be reduced).
 * @param[in]  exp     Public exponent, exp_len bytes big-endian (leading zeros allowed).
 * @param[in]  exp_len Exponent length in bytes (> 0).
 * @param[in]  mod     Modulus, mod_len bytes big-endian (> 1).
 * @param[in]  mod_len Modulus length in bytes (> 0).
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM,
 *         NOXTLS_RETURN_FAILED (implausible length) or NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 *         @p result is zeroed on failure.
 */
noxtls_return_t noxtls_bn_mod_exp_public(uint8_t *result, const uint8_t *base,
                                         const uint8_t *exp, uint32_t exp_len,
                                         const uint8_t *mod, uint32_t mod_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((result == NULL) || (base == NULL) || (exp == NULL) || (mod == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((mod_len == 0U) || (exp_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((mod_len > (uint32_t)(UINT32_MAX / 2U)) ||
       (exp_len > (uint32_t)(UINT32_MAX / 8U))) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_bn_is_one(mod, mod_len) != 0) {
        return noxtls_bn_zero(result, mod_len);
    }
    /* Strip leading zero bytes of this PUBLIC exponent before platform dispatch
     * and software execution so zero-padded keys (e.g. 256-byte e = 65537) expose
     * their true public exponent length. */
    {
        uint32_t e_skip = 0U;
        while((e_skip < (exp_len - 1U)) && (exp[e_skip] == 0U)) {
            e_skip += 1U;
        }
        exp = &exp[e_skip];
        exp_len -= e_skip;
    }
    rc = noxtls_bn_platform_try_mod_exp(result, base, exp, exp_len, mod, mod_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(bn_platform_declined(rc) == 0U) {
        noxtls_secure_zero((result), (size_t)(mod_len));
        return rc;
    }
    rc = bn_mod_exp_mont_public(result, base, exp, exp_len, mod, mod_len);
    if(rc == NOXTLS_RETURN_NOT_SUPPORTED) {
        /* even modulus: the generic (ladder) path. */
        return noxtls_bn_mod_exp(result, base, exp, exp_len, mod, mod_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero((result), (size_t)(mod_len));
    }
    return rc;
}

/* =====================================================================
 *  Constant-time reduction and prime-modulus inversion
 *
 *  noxtls_bn_mod() is a general, fast, variable-time reducer: it strips
 *  leading zero bytes, dispatches on operand sizes and runs quotient-
 *  dependent branches. That is fine for public values but not for values
 *  derived from private keys or nonces, nor for a secret modulus (RSA p, q).
 *  The routines below have control flow and memory access that depend only
 *  on the public lengths a_len and mod_len (and on the parity of the modulus,
 *  which selects the algorithm and is public for every modulus used here).
 * ===================================================================== */

/*
 * Load limbs [limb_off, limb_off + n) of the big-endian value @p be (be_len bytes) into
 * @p out (n little-endian 32-bit limbs). Bytes above be_len read as zero. The access
 * pattern depends only on be_len, n and limb_off.
 */
/**
 * @internal
 * @brief Bignum big-endian chunk to limbs.
 * @param out Output buffer or value.
 * @param n N parameter.
 * @param be Big-endian input.
 * @param be_len Big-endian len in bytes.
 * @param limb_off Limb off parameter.
 */
static void bn_be_chunk_to_limbs(bn_limb_t *out, uint32_t n, const uint8_t *be, uint32_t be_len,
                                 uint32_t limb_off)
{
    uint32_t j = 0U;
    uint32_t b = 0U;
    for(j = 0U; j < n; j += 1U) {
        bn_limb_t limb = 0U;
        for(b = BN_LIMB_BYTES; b > 0U; b -= 1U) {
            uint32_t k = ((limb_off + j) * BN_LIMB_BYTES) + (b - 1U);   /* byte index from the LSB end */
            uint32_t byte = (k < be_len) ? (uint32_t)be[be_len - 1U - k] : 0U;
            limb = (bn_limb_t)((limb << 8U) | (bn_limb_t)byte);
        }
        out[j] = limb;
    }
}

/* x = (x + y) mod m for x, y < m (n limbs), constant time. tmp: n-limb scratch. */
/**
 * @internal
 * @brief Bignum constant-time add mod.
 * @param x X parameter.
 * @param y Y input.
 * @param m M input.
 * @param n N parameter.
 * @param tmp Tmp parameter.
 */
static void bn_ct_add_mod(bn_limb_t *x, const bn_limb_t *y, const bn_limb_t *m, uint32_t n,
                          bn_limb_t *tmp)
{
    uint32_t j = 0U;
    bn_dlimb_t carry = 0U;
    bn_limb_t borrow;
    bn_limb_t mask;

    for(j = 0U; j < n; j += 1U) {
        bn_dlimb_t s = (bn_dlimb_t)x[j] + (bn_dlimb_t)y[j] + carry;
        x[j] = (bn_limb_t)s;
        carry = s >> BN_LIMB_BITS;
    }
    borrow = bn_limbs_sub(tmp, x, m, n);
    mask = (bn_limb_t)((bn_limb_t)0U - ((bn_limb_t)carry | ((bn_limb_t)1U - borrow)));
    for(j = 0U; j < n; j += 1U) {
        x[j] = (tmp[j] & mask) | (x[j] & ~mask);
    }
}

/*
 * rem = a mod m by bit-serial shift and masked conditional subtraction: a_len * 8 fixed
 * iterations, each a shift, a full-width subtraction and a masked select. Works for any
 * non-zero m (used for an even modulus, where Montgomery does not apply). tmp: n limbs.
 */
/**
 * @internal
 * @brief Bignum mod constant-time bitserial.
 * @param rem Rem parameter.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param m M input.
 * @param n N parameter.
 * @param tmp Tmp parameter.
 */
static void bn_mod_ct_bitserial(bn_limb_t *rem, const uint8_t *a, uint32_t a_len,
                                const bn_limb_t *m, uint32_t n, bn_limb_t *tmp)
{
    uint32_t i = 0U;
    uint32_t j = 0U;

    noxtls_secure_zero(rem, (size_t)n * sizeof(bn_limb_t));
    for(i = a_len * 8U; i > 0U; i -= 1U) {
        uint32_t bp = i - 1U;
        bn_limb_t carry = (bn_limb_t)(((uint32_t)a[a_len - 1U - (bp >> 3U)] >> (bp & 7U)) & 1U);
        bn_limb_t borrow;
        bn_limb_t mask;
        /* rem = 2 * rem + bit; rem < m on entry, so the value is < 2m */
        for(j = 0U; j < n; j += 1U) {
            bn_limb_t nc = rem[j] >> (BN_LIMB_BITS - 1U);
            rem[j] = (rem[j] << 1U) | carry;
            carry = nc;
        }
        borrow = bn_limbs_sub(tmp, rem, m, n);
        mask = (bn_limb_t)(0U - (carry | (1U - borrow)));
        for(j = 0U; j < n; j += 1U) {
            rem[j] = (tmp[j] & mask) | (rem[j] & ~mask);
        }
    }
}

/**
 * @brief Constant-time modular reduction: result = a mod mod.
 * @internal
 *
 * See noxtls_bignum.h. Odd modulus: Montgomery Horner evaluation over n-limb chunks of a
 * (two Montgomery multiplications and one masked addition per chunk, plus R^2 mod m);
 * even modulus: bit-serial masked subtraction. No platform hook is used.
 * @param result Output result.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_ct(uint8_t *result, const uint8_t *a, uint32_t a_len,
                                 const uint8_t *mod, uint32_t mod_len)
{
    uint32_t n = 0U;
    size_t work_bytes = 0U;
    bn_limb_t *work = NULL;
    bn_limb_t *m_l;
    bn_limb_t *RR;
    bn_limb_t *chunk;
    bn_limb_t *acc;
    bn_limb_t *tmp;
    bn_limb_t *t;
    uint32_t m_acc = 0U;
    uint32_t i = 0U;

    if((result == NULL) || (a == NULL) || (mod == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(mod_len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((mod_len > (uint32_t)(UINT32_MAX / 8U)) || (a_len > (uint32_t)(UINT32_MAX / 8U))) {
        noxtls_secure_zero(result, (size_t)mod_len);
        return NOXTLS_RETURN_FAILED;
    }
    /* A zero modulus is invalid; scan every byte (no early exit on the secret value). */
    for(i = 0U; i < mod_len; i += 1U) {
        m_acc |= (uint32_t)mod[i];
    }
    if(m_acc == 0U) {
        noxtls_secure_zero(result, (size_t)mod_len);
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    /* Fast constant-time single subtraction when a_len == mod_len and the top bit of mod
     * is set (2^(8*mod_len - 1) <= mod < 2^(8*mod_len), so 0 <= a < 2*mod). Supports
     * in-place aliasing (result == a) with zero heap allocation. */
    if((a_len == mod_len) && ((mod[0] & 0x80U) != 0U)) {
        uint32_t borrow = 0U;
        uint32_t sub_mask = 0U;
        uint32_t sub_borrow = 0U;
        for(i = mod_len; i > 0U; i -= 1U) {
            const uint32_t diff = ((uint32_t)a[i - 1U] - (uint32_t)mod[i - 1U]) - borrow;
            borrow = (diff >> 31U) & 1U;
        }
        sub_mask = (uint32_t)0U - (borrow ^ 1U);
        for(i = mod_len; i > 0U; i -= 1U) {
            const uint32_t mb = (uint32_t)mod[i - 1U] & sub_mask;
            const uint32_t diff = ((uint32_t)a[i - 1U] - mb) - sub_borrow;
            result[i - 1U] = (uint8_t)(diff & 0xFFU);
            sub_borrow = (diff >> 31U) & 1U;
        }
        return NOXTLS_RETURN_SUCCESS;
    }

    n = (mod_len + (BN_LIMB_BYTES - 1U)) / BN_LIMB_BYTES;
    work_bytes = BN_MONT_WORK_LIMBS(n) * sizeof(bn_limb_t);
    work = (bn_limb_t*)NOXTLS_CALLOC(BN_MONT_WORK_LIMBS(n), sizeof(bn_limb_t));
    if(work == NULL) {
        noxtls_secure_zero(result, (size_t)mod_len);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    m_l = work;
    RR = &work[n];
    chunk = &work[2U * n];
    acc = &work[3U * n];
    tmp = &work[4U * n];
    t = &work[5U * n];

    bn_be_to_limbs(m_l, n, mod, mod_len);
    if((mod[mod_len - 1U] & 1U) != 0U) {
        /* Odd m. With A_c the n-limb chunks of a (a = sum A_c * R^c, R = 2^(32n)), Horner
         * keeps acc = (a >> (32 n c)) * R mod m: acc = mont(acc, RR) + mont(A_c, RR). Each
         * Montgomery product has an operand < R and RR < m, so it is fully reduced. The
         * final mont(acc, 1) removes the factor R. m == 1 is excluded below (RR needs m > 1). */
        const uint32_t a_limbs = (a_len + (BN_LIMB_BYTES - 1U)) / BN_LIMB_BYTES;
        const uint32_t chunks = (a_limbs + n - 1U) / n;
        bn_limb_t n0inv;
        uint32_t c = 0U;

        noxtls_secure_zero(acc, (size_t)n * sizeof(bn_limb_t));
        if(noxtls_bn_is_one(mod, mod_len) == 0) {
            n0inv = bn_mont_n0inv(m_l[0]);
            bn_mont_RR(RR, m_l, n, n0inv, t, tmp, NULL);
            for(c = chunks; c > 0U; c -= 1U) {
                bn_be_chunk_to_limbs(chunk, n, a, a_len, (c - 1U) * n);
                if(c == chunks) {
                    bn_mont_mul(acc, chunk, RR, m_l, n, n0inv, t, tmp);
                } else {
                    bn_mont_mul(acc, acc, RR, m_l, n, n0inv, t, tmp);
                    bn_mont_mul(chunk, chunk, RR, m_l, n, n0inv, t, tmp);
                    bn_ct_add_mod(acc, chunk, m_l, n, tmp);
                }
            }
            bn_mont_from(acc, acc, m_l, n, n0inv, tmp);
        }
    } else {
        bn_mod_ct_bitserial(acc, a, a_len, m_l, n, tmp);
    }
    /* a is fully consumed: result may alias it. */
    bn_limbs_to_be(result, mod_len, acc, n);
    NOXTLS_SECURE_FREE(work, work_bytes);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Constant-time inverse modulo an odd prime: result = a^(p-2) mod p.
 * @internal
 *
 * See noxtls_bignum.h. a is reduced with noxtls_bn_mod_ct(), raised to the public exponent
 * p - 2 with the fixed-window Montgomery exponentiation, and the result is checked with
 * a * result == 1 (mod p), so a zero a or a composite p fails instead of returning a wrong
 * inverse. Only the final pass/fail outcome selects a branch.
 * @param result Output result.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param p P input.
 * @param p_len P len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_inv_prime_ct(uint8_t *result, const uint8_t *a, uint32_t a_len,
                                           const uint8_t *p, uint32_t p_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t *a_red = NULL;
    uint8_t *pm2 = NULL;
    uint8_t *prod = NULL;
    uint32_t i = 0U;

    if((result == NULL) || (a == NULL) || (p == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((p_len == 0U) || (p_len > (uint32_t)(UINT32_MAX / 8U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* p must be odd and > 2 (public properties of a prime modulus). */
    if(((p[p_len - 1U] & 1U) == 0U) || (noxtls_bn_is_one(p, p_len) != 0)) {
        noxtls_secure_zero(result, (size_t)p_len);
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    a_red = (uint8_t*)NOXTLS_CALLOC(p_len, 1U);
    pm2 = (uint8_t*)NOXTLS_CALLOC(p_len, 1U);
    prod = (uint8_t*)NOXTLS_CALLOC((size_t)p_len * 2U, 1U);
    if((a_red == NULL) || (pm2 == NULL) || (prod == NULL)) {
        rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    } else {
        /* pm2 = p - 2 (p is odd and > 1, so p >= 3 and no borrow leaves the buffer) */
        uint32_t borrow = 2U;
        for(i = p_len; i > 0U; i -= 1U) {
            uint32_t d = (uint32_t)p[i - 1U] - borrow;
            pm2[i - 1U] = (uint8_t)(d & 0xFFU);
            borrow = (d >> 31U) & 1U;
        }
        rc = noxtls_bn_mod_ct(a_red, a, a_len, p, p_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_bn_mod_exp(result, a_red, pm2, p_len, p, p_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_bn_mul(prod, a_red, p_len, result, p_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_bn_mod_ct(prod, prod, p_len * 2U, p, p_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            /* prod[0..p_len) must be 1: OR of every byte but the last, plus (last ^ 1). */
            uint32_t acc = (uint32_t)prod[p_len - 1U] ^ 1U;
            for(i = 0U; (i + 1U) < p_len; i += 1U) {
                acc |= (uint32_t)prod[i];
            }
            rc = (acc == 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
        }
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(result, (size_t)p_len);
    }
    NOXTLS_SECURE_FREE(a_red, (size_t)p_len);
    NOXTLS_SECURE_FREE(pm2, (size_t)p_len);
    NOXTLS_SECURE_FREE(prod, (size_t)p_len * 2U);
    return rc;
}

/* =====================================================================
 *  Modular inversion for arbitrary moduli (odd or even).
 *
 *  Odd modulus: binary extended GCD over 32-bit limbs, maintaining
 *  x1 * a == u (mod m) and x2 * a == v (mod m). Halving modulo m is valid
 *  because 2 is invertible modulo an odd m.
 *
 *  Even modulus m = 2^e * o (o odd): a^-1 mod o by the odd routine, a^-1 mod
 *  2^e by Newton/Hensel lifting, then CRT recombination
 *  r = x_o + o * (((y - x_o) * o^-1) mod 2^e), which is < m.
 * ===================================================================== */

/* Returns 1 when the n-limb value is zero, otherwise 0. */
/**
 * @internal
 * @brief Bignum inv is zero.
 * @param a A input.
 * @param n N parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_is_zero(const bn_limb_t *a, uint32_t n)
{
    uint32_t i = 0U;
    bn_limb_t acc = 0U;
    for(i = 0U; i < n; i += 1U) {
        acc |= a[i];
    }
    return (acc == 0U) ? 1U : 0U;
}

/* Returns 1 when the n-limb value is one, otherwise 0. */
/**
 * @internal
 * @brief Bignum inv is one.
 * @param a A input.
 * @param n N parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_is_one(const bn_limb_t *a, uint32_t n)
{
    uint32_t i = 0U;
    bn_limb_t acc = 0U;
    if(n == 0U) {
        return 0U;
    }
    for(i = 1U; i < n; i += 1U) {
        acc |= a[i];
    }
    return ((acc == 0U) && (a[0] == 1U)) ? 1U : 0U;
}

/* Returns 1 when a >= b (both n limbs), otherwise 0. */
/**
 * @internal
 * @brief Bignum inv ge.
 * @param a A input.
 * @param b B input.
 * @param n N parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_ge(const bn_limb_t *a, const bn_limb_t *b, uint32_t n)
{
    uint32_t i = n;
    uint32_t res = 1U;
    uint32_t done = 0U;
    while((i > 0U) && (done == 0U)) {
        i -= 1U;
        if(a[i] != b[i]) {
            res = (a[i] > b[i]) ? 1U : 0U;
            done = 1U;
        }
    }
    return res;
}

/* r = a + b over n limbs; returns the final carry (0 or 1). r may alias a or b. */
/**
 * @internal
 * @brief Bignum inv add.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @param n N parameter.
 * @return Result value.
 */
static bn_limb_t bn_inv_add(bn_limb_t *r, const bn_limb_t *a, const bn_limb_t *b, uint32_t n)
{
    uint32_t i = 0U;
    bn_dlimb_t carry = 0U;
    for(i = 0U; i < n; i += 1U) {
        bn_dlimb_t s = (bn_dlimb_t)a[i] + (bn_dlimb_t)b[i] + carry;
        r[i] = (bn_limb_t)s;
        carry = s >> BN_LIMB_BITS;
    }
    return (bn_limb_t)carry;
}

/* x = (x - y) mod m for x, y < m (n limbs). */
/**
 * @internal
 * @brief Bignum inv sub mod.
 * @param x X parameter.
 * @param y Y input.
 * @param m M input.
 * @param n N parameter.
 */
static void bn_inv_sub_mod(bn_limb_t *x, const bn_limb_t *y, const bn_limb_t *m, uint32_t n)
{
    if(bn_limbs_sub(x, x, y, n) != 0U) {
        /* x - y wrapped modulo 2^(BN_LIMB_BITS*n); adding m wraps back into [0, m). */
        (void)bn_inv_add(x, x, m, n);
    }
}

/* out (w limbs) = a * b mod 2^(BN_LIMB_BITS*w), with a and b taken as w-limb values. out must not alias a or b. */
/**
 * @internal
 * @brief Bignum inv mul lo.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 * @param w W parameter.
 */
static void bn_inv_mul_lo(bn_limb_t *out, const bn_limb_t *a, const bn_limb_t *b, uint32_t w)
{
    uint32_t i = 0U;
    uint32_t j = 0U;
    noxtls_secure_zero(out, (size_t)w * sizeof(bn_limb_t));
    for(i = 0U; i < w; i += 1U) {
        bn_dlimb_t carry = 0U;
        for(j = 0U; (i + j) < w; j += 1U) {
            bn_dlimb_t t = (bn_dlimb_t)out[i + j] + ((bn_dlimb_t)a[i] * (bn_dlimb_t)b[j]) + carry;
            out[i + j] = (bn_limb_t)t;
            carry = t >> BN_LIMB_BITS;
        }
    }
}

/* out (na + nb limbs) = a (na limbs) * b (nb limbs). out must not alias a or b. */
/**
 * @internal
 * @brief Bignum inv mul full.
 * @param out Output buffer or value.
 * @param a A input.
 * @param na Na parameter.
 * @param b B input.
 * @param nb Nb parameter.
 */
static void bn_inv_mul_full(bn_limb_t *out, const bn_limb_t *a, uint32_t na, const bn_limb_t *b, uint32_t nb)
{
    uint32_t i = 0U;
    uint32_t j = 0U;
    noxtls_secure_zero(out, ((size_t)na + (size_t)nb) * sizeof(bn_limb_t));
    for(i = 0U; i < na; i += 1U) {
        bn_dlimb_t carry = 0U;
        for(j = 0U; j < nb; j += 1U) {
            bn_dlimb_t t = (bn_dlimb_t)out[i + j] + ((bn_dlimb_t)a[i] * (bn_dlimb_t)b[j]) + carry;
            out[i + j] = (bn_limb_t)t;
            carry = t >> BN_LIMB_BITS;
        }
        out[i + nb] = (bn_limb_t)carry;
    }
}

/*
 * r = a^-1 mod 2^(32w) for odd a (low w limbs of a are used), by Newton/Hensel
 * lifting r <- r * (2 - a * r). t1 and t2 are w-limb scratch buffers.
 */
/**
 * @internal
 * @brief Bignum inv pow2.
 * @param r R parameter.
 * @param a A input.
 * @param w W parameter.
 * @param t1 T1 parameter.
 * @param t2 T2 parameter.
 */
static void bn_inv_pow2(bn_limb_t *r, const bn_limb_t *a, uint32_t w, bn_limb_t *t1, bn_limb_t *t2)
{
    uint32_t good_bits = 3U;   /* a * a == 1 (mod 8) for odd a */
    const uint32_t total_bits = w * BN_LIMB_BITS;
    uint32_t i = 0U;

    noxtls_secure_zero(r, (size_t)w * sizeof(bn_limb_t));
    for(i = 0U; i < w; i += 1U) {
        r[i] = a[i];
    }
    while(good_bits < total_bits) {
        bn_inv_mul_lo(t1, a, r, w);                 /* t1 = a * r            */
        for(i = 0U; i < w; i += 1U) {               /* t1 = -t1 (two's compl) */
            t1[i] = (bn_limb_t)(~t1[i]);
        }
        noxtls_secure_zero(t2, (size_t)w * sizeof(bn_limb_t));
        t2[0] = 3U;                                 /* -x = ~x + 1; then + 2  */
        (void)bn_inv_add(t1, t1, t2, w);            /* t1 = 2 - a * r         */
        bn_inv_mul_lo(t2, r, t1, w);                /* t2 = r * (2 - a * r)   */
        for(i = 0U; i < w; i += 1U) {
            r[i] = t2[i];
        }
        good_bits *= 2U;
    }
}

/* Number of trailing zero bits of a non-zero 32-bit word (de Bruijn, O(1), MISRA-clean). */
/**
 * @internal
 * @brief Bignum inv ctz32.
 * @param x X parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_ctz32(uint32_t x)
{
    static const uint8_t k_debruijn32[32] = {
        0U, 1U, 28U, 2U, 29U, 14U, 24U, 3U,
        30U, 22U, 20U, 15U, 25U, 17U, 4U, 8U,
        31U, 27U, 13U, 23U, 21U, 19U, 16U, 7U,
        26U, 12U, 18U, 6U, 11U, 5U, 10U, 9U
    };
    const uint32_t lsb = x & (0U - x);
    return (uint32_t)k_debruijn32[(lsb * 0x077CB531U) >> 27U];
}

/* Number of trailing zero bits of a non-zero limb (variable time). */
/**
 * @internal
 * @brief Bignum inv ctz.
 * @param x X parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_ctz(bn_limb_t x)
{
#if NOXTLS_BN_MONT_LIMB64
    const uint32_t lo = (uint32_t)x;
    if(lo != 0U) {
        return bn_inv_ctz32(lo);
    }
    return 32U + bn_inv_ctz32((uint32_t)(x >> 32U));
#else
    return bn_inv_ctz32((uint32_t)x);
#endif
}

/* a = a >> z over n limbs, 1 <= z <= 31. */
/**
 * @internal
 * @brief Bignum inv shr.
 * @param a A parameter.
 * @param n N parameter.
 * @param z Z parameter.
 */
static void bn_inv_shr(bn_limb_t *a, uint32_t n, uint32_t z)
{
    uint32_t i = 0U;
    for(i = 0U; (i + 1U) < n; i += 1U) {
        a[i] = (bn_limb_t)((a[i] >> z) | (bn_limb_t)(a[i + 1U] << (BN_LIMB_BITS - z)));
    }
    a[n - 1U] >>= z;
}

/*
 * x = x / 2^z mod m for odd m, x < m, 1 <= z <= 31, in one pass: with
 * k = (x * (-m^-1)) mod 2^z the sum x + k * m is divisible by 2^z and
 * (x + k * m) / 2^z < m. n0inv = -m^-1 mod 2^32.
 */
/**
 * @internal
 * @brief Bignum inv div pow2 mod.
 * @param x X parameter.
 * @param m M input.
 * @param n N parameter.
 * @param n0inv N0inv parameter.
 * @param z Z parameter.
 */
static void bn_inv_div_pow2_mod(bn_limb_t *x, const bn_limb_t *m, uint32_t n, bn_limb_t n0inv, uint32_t z)
{
    const bn_limb_t k = (bn_limb_t)((x[0] * n0inv) & (bn_limb_t)(((bn_limb_t)1U << z) - 1U));
    bn_limb_t carry = 0U;
    bn_limb_t prev = 0U;
    uint32_t i = 0U;

    for(i = 0U; i < n; i += 1U) {
        bn_limb_t w = x[i];
        BN_MULADD2(w, carry, k, m[i]);
        if(i > 0U) {
            x[i - 1U] = (bn_limb_t)((prev >> z) | (bn_limb_t)(w << (BN_LIMB_BITS - z)));
        }
        prev = w;
    }
    x[n - 1U] = (bn_limb_t)((prev >> z) | (bn_limb_t)(carry << (BN_LIMB_BITS - z)));
}

/* r = a - b over n limbs (a >= b); returns 1 when the difference is zero. r may alias a. */
/**
 * @internal
 * @brief Bignum inv sub is zero.
 * @param r R parameter.
 * @param a A input.
 * @param b B input.
 * @param n N parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_sub_is_zero(bn_limb_t *r, const bn_limb_t *a, const bn_limb_t *b, uint32_t n)
{
    uint32_t i = 0U;
    bn_limb_t borrow = 0U;
    bn_limb_t acc = 0U;
    for(i = 0U; i < n; i += 1U) {
        const bn_limb_t ai = a[i];
        const bn_limb_t d = ai - b[i];
        const bn_limb_t e = d - borrow;
        const bn_limb_t under_a = (ai < b[i]) ? 1U : 0U;
        const bn_limb_t under_d = (d < borrow) ? 1U : 0U;
        borrow = under_a | under_d;
        r[i] = e;
        acc |= e;
    }
    return (acc == 0U) ? 1U : 0U;
}

#if !NOXTLS_BN_MONT_LIMB64
/*
 * Pornin 29-bit batched binary GCD helpers (32-bit limbs).
 *
 * Each outer step runs 29 binary-GCD iterations on 31-bit top + 29-bit bottom
 * approximations in 4 uint32_t registers, yielding signed 2x2 matrix entries
 * with |f| + |g| <= 2^29, then updates (v, u) and cofactors (x2, x1) mod m
 * in one linear pass per pair. All intermediate products satisfy
 * |f*a + g*b + q*m + carry| <= 2^62 + 2^30 < 2^63 - 1 (no int64_t overflow).
 */
#define BN_INV_BATCH_BITS 29U
#define BN_INV_BATCH_MASK ((uint32_t)0x1FFFFFFFU)

/**
 * @internal
 * @brief Bignum inv clz32.
 * @param x X parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_clz32(uint32_t x)
{
    uint32_t n = 0U;
    uint32_t v = x;
    if(v == 0U) {
        return 32U;
    }
    if((v & 0xFFFF0000U) == 0U) {
        n += 16U;
        v <<= 16U;
    }
    if((v & 0xFF000000U) == 0U) {
        n += 8U;
        v <<= 8U;
    }
    if((v & 0xF0000000U) == 0U) {
        n += 4U;
        v <<= 4U;
    }
    if((v & 0xC0000000U) == 0U) {
        n += 2U;
        v <<= 2U;
    }
    if((v & 0x80000000U) == 0U) {
        n += 1U;
    }
    return n;
}

/**
 * @internal
 * @brief Bignum inv top31.
 * @param w W input.
 * @param nu Nu parameter.
 * @param word_idx Word idx.
 * @param bit_off Bit off parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_top31(const uint32_t *w, uint32_t nu, uint32_t word_idx, uint32_t bit_off)
{
    const uint32_t lo = (word_idx < nu) ? w[word_idx] : 0U;
    if(bit_off == 0U) {
        return lo;
    }
    const uint32_t hi = ((word_idx + 1U) < nu) ? w[word_idx + 1U] : 0U;
    return (lo >> bit_off) | (hi << (32U - bit_off));
}

/* dst[0..nu-1] = |(f * v + g * u) / 2^29| where (f * v + g * u) is divisible by 2^29.
 * Returns 1 if the signed value was negative (and therefore negated), 0 otherwise. */
/**
 * @internal
 * @brief Bignum inv lincomb shr29.
 * @param dst Dst output buffer.
 * @param v V input.
 * @param u U input.
 * @param nu Nu parameter.
 * @param f F parameter.
 * @param g G parameter.
 * @return Computed result or status value.
 */
static uint32_t bn_inv_lincomb_shr29(uint32_t *dst, const uint32_t *v, const uint32_t *u,
                                     uint32_t nu, int32_t f, int32_t g)
{
    const int64_t f64 = (int64_t)f;
    const int64_t g64 = (int64_t)g;
    int64_t carry = 0;
    uint32_t prev = 0U;
    uint32_t i = 0U;
    uint32_t neg = 0U;

    for(i = 0U; i < nu; i += 1U) {
        const int64_t acc = carry + (f64 * (int64_t)v[i]) + (g64 * (int64_t)u[i]);
        const uint64_t uacc = (uint64_t)acc;
        const uint32_t w = (uint32_t)(uacc & 0xFFFFFFFFULL);
        carry = (int64_t)(int32_t)(uint32_t)(uacc >> 32U);
        if(i > 0U) {
            dst[i - 1U] = (prev >> BN_INV_BATCH_BITS) | (w << (32U - BN_INV_BATCH_BITS));
        }
        prev = w;
    }
    {
        const uint32_t top_w = (uint32_t)((uint64_t)carry & 0xFFFFFFFFULL);
        dst[nu - 1U] = (prev >> BN_INV_BATCH_BITS) | (top_w << (32U - BN_INV_BATCH_BITS));
        if(carry < 0) {
            uint64_t c = 1ULL;
            for(i = 0U; i < nu; i += 1U) {
                const uint32_t inv_w = ~dst[i];
                const uint64_t s = (uint64_t)inv_w + c;
                dst[i] = (uint32_t)s;
                c = s >> 32U;
            }
            neg = 1U;
        }
    }
    return neg;
}

/* dst[0..n-1] = (f * x2 + g * x1) / 2^29 mod m, for odd m, x1/x2 < m, |f|+|g| <= 2^29. */
/**
 * @internal
 * @brief Bignum inv cofactor mod.
 * @param dst Dst output buffer.
 * @param x2 X2 input.
 * @param x1 X1 input.
 * @param m M input.
 * @param n N parameter.
 * @param n0inv N0inv parameter.
 * @param f F parameter.
 * @param g G parameter.
 */
static void bn_inv_cofactor_mod(uint32_t *dst, const uint32_t *x2, const uint32_t *x1,
                                const uint32_t *m, uint32_t n, uint32_t n0inv,
                                int32_t f, int32_t g)
{
    const int64_t f64 = (int64_t)f;
    const int64_t g64 = (int64_t)g;
    const int64_t t0 = (f64 * (int64_t)x2[0]) + (g64 * (int64_t)x1[0]);
    const uint32_t lo0 = (uint32_t)((uint64_t)t0 & 0xFFFFFFFFULL);
    const uint32_t q32 = (lo0 * n0inv) & BN_INV_BATCH_MASK;
    const int64_t q64 = (int64_t)q32;
    int64_t carry = 0;
    uint32_t prev = 0U;
    uint32_t i = 0U;

    for(i = 0U; i < n; i += 1U) {
        const int64_t acc = carry + (f64 * (int64_t)x2[i]) + (g64 * (int64_t)x1[i]) + (q64 * (int64_t)m[i]);
        const uint64_t uacc = (uint64_t)acc;
        const uint32_t w = (uint32_t)(uacc & 0xFFFFFFFFULL);
        carry = (int64_t)(int32_t)(uint32_t)(uacc >> 32U);
        if(i > 0U) {
            dst[i - 1U] = (prev >> BN_INV_BATCH_BITS) | (w << (32U - BN_INV_BATCH_BITS));
        }
        prev = w;
    }
    {
        const uint32_t top_w = (uint32_t)((uint64_t)carry & 0xFFFFFFFFULL);
        dst[n - 1U] = (prev >> BN_INV_BATCH_BITS) | (top_w << (32U - BN_INV_BATCH_BITS));
        if(carry < 0) {
            (void)bn_inv_add(dst, dst, m, n);
        } else if(((top_w >> BN_INV_BATCH_BITS) != 0U) || (bn_inv_ge(dst, m, n) != 0U)) {
            (void)bn_limbs_sub(dst, dst, m, n);
        } else {
            /* Already in [0, m). */
        }
    }
}
#endif /* !NOXTLS_BN_MONT_LIMB64 */

/*
 * Binary extended GCD for odd m > 1: on success x1 holds a^-1 mod m (x1 < m).
 * a may be >= m (it only seeds the GCD pair). All buffers are n limbs; scratch is 2n limbs.
 * Returns NOXTLS_RETURN_FAILED when gcd(a, m) != 1.
 *
 * Invariants: x1 * a == u and x2 * a == v (mod m), u, v > 0 until the end. On 32-bit
 * limb targets, 29-bit Pornin-batched binary GCD shrinks (v, u) down to <= 32 bits in
 * ~n*32/29 passes before the final single-limb loop. Variable time: callers invert values
 * that are public or blinded.
 */
/**
 * @internal
 * @brief Bignum inv odd.
 * @param a A input.
 * @param m M input.
 * @param n N parameter.
 * @param u U parameter.
 * @param v V parameter.
 * @param x1 X1 parameter.
 * @param x2 X2 parameter.
 * @param scratch Scratch parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t bn_inv_odd(const bn_limb_t *a, const bn_limb_t *m, uint32_t n,
                                  bn_limb_t *u, bn_limb_t *v, bn_limb_t *x1, bn_limb_t *x2,
                                  bn_limb_t *scratch)
{
    uint32_t i = 0U;
    uint32_t iter = 0U;
    const uint32_t max_iter = (2U * n * BN_LIMB_BITS) + 4U;
    const bn_limb_t n0inv = bn_mont_n0inv(m[0]);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t done = 0U;

    for(i = 0U; i < n; i += 1U) {
        u[i] = a[i];
        v[i] = m[i];
        x1[i] = 0U;
        x2[i] = 0U;
    }
    x1[0] = 1U;
    if(bn_inv_is_zero(u, n) != 0U) {
        return NOXTLS_RETURN_FAILED;
    }

#if !NOXTLS_BN_MONT_LIMB64
    if((n >= 2U) && (scratch != NULL)) {
        uint32_t *t1 = scratch;
        uint32_t *t2 = &scratch[n];
        uint32_t nu = n;
        uint32_t batch = 0U;
        const uint32_t max_batches = (4U * n) + 16U;

        while((done == 0U) && (batch < max_batches)) {
            uint32_t top_or;
            uint32_t bl;
            uint32_t shift;
            uint32_t widx;
            uint32_t boff;
            uint32_t ha;
            uint32_t hb;
            uint32_t la;
            uint32_t lb;
            int32_t f0 = 1;
            int32_t g0 = 0;
            int32_t f1 = 0;
            int32_t g1 = 1;
            uint32_t step;
            uint32_t neg_v;
            uint32_t neg_u;

            while((nu > 1U) && ((u[nu - 1U] | v[nu - 1U]) == 0U)) {
                nu -= 1U;
            }
            top_or = u[nu - 1U] | v[nu - 1U];
            bl = (nu * 32U) - bn_inv_clz32(top_or);
            if(bl <= 31U) {
                break;
            }

            shift = bl - 31U;
            widx = shift >> 5U;
            boff = shift & 31U;
            ha = bn_inv_top31(v, nu, widx, boff);
            hb = bn_inv_top31(u, nu, widx, boff);
            la = v[0];
            lb = u[0];

            for(step = 0U; step < BN_INV_BATCH_BITS; step += 1U) {
                if((lb & 1U) == 0U) {
                    lb >>= 1U;
                    hb >>= 1U;
                    f0 += f0;
                    g0 += g0;
                } else {
                    if(hb < ha) {
                        uint32_t ut;
                        int32_t st;
                        ut = ha; ha = hb; hb = ut;
                        ut = la; la = lb; lb = ut;
                        st = f0; f0 = f1; f1 = st;
                        st = g0; g0 = g1; g1 = st;
                    }
                    hb = (hb - ha) >> 1U;
                    lb = (lb - la) >> 1U;
                    f1 -= f0;
                    g1 -= g0;
                    f0 += f0;
                    g0 += g0;
                }
            }

            neg_v = bn_inv_lincomb_shr29(t1, v, u, nu, f0, g0);
            neg_u = bn_inv_lincomb_shr29(t2, v, u, nu, f1, g1);
            for(i = 0U; i < nu; i += 1U) {
                v[i] = t1[i];
                u[i] = t2[i];
            }
            if(neg_v != 0U) {
                f0 = -f0;
                g0 = -g0;
            }
            if(neg_u != 0U) {
                f1 = -f1;
                g1 = -g1;
            }

            bn_inv_cofactor_mod(t1, x2, x1, m, n, n0inv, f0, g0);
            bn_inv_cofactor_mod(t2, x2, x1, m, n, n0inv, f1, g1);
            for(i = 0U; i < n; i += 1U) {
                x2[i] = t1[i];
                x1[i] = t2[i];
            }

            if(bn_inv_is_zero(u, nu) != 0U) {
                if(bn_inv_is_one(v, nu) != 0U) {
                    for(i = 0U; i < n; i += 1U) {
                        x1[i] = x2[i];
                    }
                    rc = NOXTLS_RETURN_SUCCESS;
                }
                done = 1U;
            }
            batch += 1U;
        }
    }
#else
    (void)scratch;
#endif

    while((done == 0U) && (iter < max_iter)) {
        iter += 1U;
        /* u and v are non-zero here, so the shifts terminate. */
        while((u[0] & 1U) == 0U) {
            const uint32_t z = (u[0] == 0U) ? (BN_LIMB_BITS - 1U) : bn_inv_ctz(u[0]);
            bn_inv_shr(u, n, z);
            bn_inv_div_pow2_mod(x1, m, n, n0inv, z);
        }
        while((v[0] & 1U) == 0U) {
            const uint32_t z = (v[0] == 0U) ? (BN_LIMB_BITS - 1U) : bn_inv_ctz(v[0]);
            bn_inv_shr(v, n, z);
            bn_inv_div_pow2_mod(x2, m, n, n0inv, z);
        }
        if(bn_inv_ge(u, v, n) != 0U) {
            const uint32_t zero = bn_inv_sub_is_zero(u, u, v, n);
            bn_inv_sub_mod(x1, x2, m, n);
            if(zero != 0U) {
                /* u == v before the subtraction: v = gcd(a, m). */
                if(bn_inv_is_one(v, n) != 0U) {
                    for(i = 0U; i < n; i += 1U) {
                        x1[i] = x2[i];
                    }
                    rc = NOXTLS_RETURN_SUCCESS;
                }
                done = 1U;
            }
        } else {
            (void)bn_inv_sub_is_zero(v, v, u, n);   /* u < v: never zero */
            bn_inv_sub_mod(x2, x1, m, n);
        }
    }
    return rc;
}

#define BN_INV_NBUF 8U

/**
 * @brief Compute the modular inverse r = a^-1 mod m for any modulus m > 1.
 * @internal
 *
 * Works for odd and even moduli (e.g. e^-1 mod lambda(n)). @p a may be longer
 * than @p m and need not be reduced.
 *
 * @param[out] result Inverse, m_len bytes big-endian, in [1, m). Zeroed on failure.
 * @param[in] a Value to invert (a_len bytes, big-endian).
 * @param[in] a_len Length of @p a in bytes.
 * @param[in] m Modulus (m_len bytes, big-endian; leading zero bytes allowed).
 * @param[in] m_len Length of @p m in bytes; must be positive.
 * @return NOXTLS_RETURN_SUCCESS when the inverse exists.
 * @return NOXTLS_RETURN_NULL for NULL pointers; NOXTLS_RETURN_INVALID_PARAM when m_len is zero or a length
 *         exceeds UINT32_MAX / 8 (@p result is left untouched in these cases).
 * @return NOXTLS_RETURN_FAILED when m <= 1 or gcd(a, m) != 1.
 * @return NOXTLS_RETURN_NOT_ENOUGH_MEMORY when scratch allocation fails.
 */
noxtls_return_t noxtls_bn_mod_inv(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *m, uint32_t m_len)
{
    bn_limb_t *buf[BN_INV_NBUF];
    uint32_t n = 0U;
    uint32_t i = 0U;
    uint32_t alloc_ok = 1U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((result == NULL) || (a == NULL) || (m == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(m_len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* Validate lengths before touching @p result: an implausible m_len must not be
     * used to size a write into the caller's buffer. */
    if((m_len > (UINT32_MAX / 8U)) || (a_len > (UINT32_MAX / 8U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* Optional platform hardware modular inversion hook (public or blinded inputs). */
    {
        const noxtls_return_t hw_rc = noxtls_bn_platform_try_mod_inv(result, a, a_len, m, m_len);
        if(hw_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            if(hw_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(result, (size_t)m_len);
            }
            return hw_rc;
        }
    }
    /* Fast path for the secp256r1 prime field: a^(p-2) mod p (constant-time ladder). */
    {
        static const uint8_t secp256r1_p[32] = {
            0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U, 0x00U, 0x00U, 0x01U,
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x00U, 0x00U, 0x00U, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
            0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU
        };
        if((m_len == 32U) && (noxtls_bn_cmp(m, secp256r1_p, 32U) == 0)) {
            /* Shared storage is opt-in and requires external serialization. */
#if NOXTLS_ECC_SHARED_SCRATCH
            static uint8_t m_minus_2[32];
            static uint8_t two_buf[32];
            static uint8_t a_mod_m_p256[32];
#else
            uint8_t m_minus_2[32];
            uint8_t two_buf[32];
            uint8_t a_mod_m_p256[32];
#endif
            noxtls_secure_zero(m_minus_2, sizeof(m_minus_2));
            noxtls_secure_zero(two_buf, sizeof(two_buf));
            noxtls_secure_zero(a_mod_m_p256, sizeof(a_mod_m_p256));
            rc = noxtls_bn_mod(a_mod_m_p256, a, a_len, m, m_len);
            if((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_bn_is_zero(a_mod_m_p256, m_len) == 0)) {
                two_buf[31] = 2U;
                rc = noxtls_bn_copy(m_minus_2, m, m_len);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = noxtls_bn_sub(m_minus_2, m_minus_2, two_buf, m_len);
                }
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = noxtls_bn_mod_exp(result, a_mod_m_p256, m_minus_2, m_len, m, m_len);
                }
            } else if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = NOXTLS_RETURN_FAILED;
            } else {
                /* propagate the reduction error */
            }
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(result, (size_t)m_len);
            }
            noxtls_secure_zero(m_minus_2, sizeof(m_minus_2));
            noxtls_secure_zero(two_buf, sizeof(two_buf));
            noxtls_secure_zero(a_mod_m_p256, sizeof(a_mod_m_p256));
            return rc;
        }
    }

    /* Limb count large enough for both operands. */
    n = (((a_len > m_len) ? a_len : m_len) + (BN_LIMB_BYTES - 1U)) / BN_LIMB_BYTES;

    /* buf[0..6]: n limbs (a, m, u, v, x1, x2, o); buf[7]: 2n limbs (scratch / product). */
    for(i = 0U; i < BN_INV_NBUF; i += 1U) {
        size_t cnt = (i == (BN_INV_NBUF - 1U)) ? ((size_t)n * 2U) : (size_t)n;
        buf[i] = (bn_limb_t*)NOXTLS_CALLOC(cnt, sizeof(bn_limb_t));
        if(buf[i] == NULL) {
            alloc_ok = 0U;
        }
    }

    if(alloc_ok == 0U) {
        rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    } else {
        bn_limb_t *al = buf[0];
        bn_limb_t *ml = buf[1];
        bn_limb_t *u = buf[2];
        bn_limb_t *v = buf[3];
        bn_limb_t *x1 = buf[4];
        bn_limb_t *x2 = buf[5];
        bn_limb_t *o = buf[6];
        bn_limb_t *wide = buf[7];
        bn_limb_t *res = NULL;

        bn_be_to_limbs(al, n, a, a_len);
        bn_be_to_limbs(ml, n, m, m_len);

        if((bn_inv_is_zero(ml, n) != 0U) || (bn_inv_is_one(ml, n) != 0U)) {
            rc = NOXTLS_RETURN_FAILED;                    /* m <= 1: no inverse */
        } else if((ml[0] & 1U) != 0U) {
            rc = bn_inv_odd(al, ml, n, u, v, x1, x2, wide); /* odd modulus */
            res = x1;
        } else if((al[0] & 1U) == 0U) {
            rc = NOXTLS_RETURN_FAILED;                    /* a and m both even: gcd >= 2 */
        } else {
            /* Even modulus: m = 2^e * o with o odd. */
            uint32_t e = 0U;
            uint32_t q = 0U;
            uint32_t s = 0U;
            uint32_t w = 0U;
            while(ml[e / BN_LIMB_BITS] == 0U) {
                e += BN_LIMB_BITS;
            }
            while(((ml[e / BN_LIMB_BITS] >> (e % BN_LIMB_BITS)) & 1U) == 0U) {
                e += 1U;
            }
            q = e / BN_LIMB_BITS;
            s = e % BN_LIMB_BITS;
            for(i = 0U; i < n; i += 1U) {
                bn_limb_t lo = ((i + q) < n) ? ml[i + q] : 0U;
                bn_limb_t hi = ((i + q + 1U) < n) ? ml[i + q + 1U] : 0U;
                o[i] = (s == 0U) ? lo : (bn_limb_t)((lo >> s) | (bn_limb_t)(hi << (BN_LIMB_BITS - s)));
            }
            w = (e + BN_LIMB_BITS - 1U) / BN_LIMB_BITS;   /* 1 <= w <= n */

            if(bn_inv_is_one(o, n) != 0U) {
                /* m is a power of two: r = a^-1 mod 2^e. */
                bn_inv_pow2(u, al, w, wide, &wide[w]);
                for(i = w; i < n; i += 1U) {
                    u[i] = 0U;
                }
                if((e % BN_LIMB_BITS) != 0U) {
                    u[w - 1U] &= (bn_limb_t)(((bn_limb_t)1U << (e % BN_LIMB_BITS)) - (bn_limb_t)1U);
                }
                res = u;
                rc = NOXTLS_RETURN_SUCCESS;
            } else {
                rc = bn_inv_odd(al, o, n, u, v, x1, x2, wide);  /* x1 = a^-1 mod o */
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    /* u = y = a^-1 mod 2^(32w); v = o^-1 mod 2^(32w). */
                    bn_inv_pow2(u, al, w, wide, &wide[w]);
                    bn_inv_pow2(v, o, w, wide, &wide[w]);
                    /* x2 = (y - x1) mod 2^(32w); u = h = x2 * o^-1 mod 2^(32w). */
                    (void)bn_limbs_sub(x2, u, x1, w);
                    bn_inv_mul_lo(u, x2, v, w);
                    for(i = w; i < n; i += 1U) {
                        u[i] = 0U;
                    }
                    /* wide = o * h (< m, so fits in n limbs); x1 = x1 + o * h. */
                    if((e % BN_LIMB_BITS) != 0U) {
                        u[w - 1U] &= (bn_limb_t)(((bn_limb_t)1U << (e % BN_LIMB_BITS)) - (bn_limb_t)1U);
                    }
                    bn_inv_mul_full(wide, o, n, u, n);
                    (void)bn_inv_add(x1, x1, wide, n);
                    res = x1;
                }
            }
        }

        if((rc == NOXTLS_RETURN_SUCCESS) && (res != NULL)) {
            bn_limbs_to_be(result, m_len, res, n);
        }
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(result, (size_t)m_len);
    }
    for(i = 0U; i < BN_INV_NBUF; i += 1U) {
        size_t cnt = (i == (BN_INV_NBUF - 1U)) ? ((size_t)n * 2U) : (size_t)n;
        NOXTLS_SECURE_FREE(buf[i], cnt * sizeof(bn_limb_t));
    }
    return rc;
}

/* Build-config queries for tests removed (reference backend removed). */

#endif /* NOXTLS_BIGNUM_ENABLED */

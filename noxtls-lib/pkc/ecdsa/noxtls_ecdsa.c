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
* File:    noxtls_ecdsa.c
* Summary: Elliptic Curve Digital Signature Algorithm (ECDSA) Implementation
*
*
*****************************************************************************/

#include <stdint.h>
#include <string.h>
#include "common/noxtls_debug_printf.h"

#ifndef NOXTLS_ECDSA_PROFILE
#define NOXTLS_ECDSA_PROFILE 0
#endif
#if NOXTLS_ECDSA_PROFILE
#include "common/noxtls_time.h"
#endif

#include "common/noxtls_memory.h"
#include "noxtls_ct.h"
#include "noxtls_ecdsa.h"
#include "noxtls_ecdsa_accel_port.h"
#include "pkc/ecc/noxtls_ecc.h"
#if NOXTLS_FEATURE_ATECC608
#include "pkc/ecc/noxtls_ecc_opaque.h"
#endif
#include "pkc/rsa/noxtls_bignum.h"
#include "pkc/rsa/noxtls_bn_platform.h"
#include "mdigest/md5/noxtls_md5.h"
#include "mdigest/sha1/noxtls_sha1.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/sha512/noxtls_sha512.h"
#include "pkc/noxtls_pkc_rng.h"
#if NOXTLS_FEATURE_HMAC_DRBG
#include "drbg/noxtls_drbg_internal.h"
#endif
#ifdef ESP_PLATFORM
#include "noxtls_esp_hw_crypto.h"
#endif

#if NOXTLS_FEATURE_ECDSA

#if defined(__GNUC__) || defined(__clang__)
#define ECDSA_NOINLINE __attribute__((noinline))
#else
#define ECDSA_NOINLINE
#endif

#ifndef NOXTLS_ECDSA_SIGN_SELF_VERIFY
#define NOXTLS_ECDSA_SIGN_SELF_VERIFY 0
#endif



/**
 * @internal
 * @brief ECDSA bytes remaining.
 * @param ptr Ptr input.
 * @param end End input.
 * @return Computed result or status value.
 */
static size_t ecdsa_bytes_remaining(const uint8_t *ptr, const uint8_t *end)
{
    uintptr_t start_addr;
    uintptr_t end_addr;
    if((ptr == NULL) || (end == NULL)) {
        return 0U;
    }
    start_addr = (uintptr_t)ptr;
    end_addr = (uintptr_t)end;
    if(start_addr > end_addr) {
        return 0U;
    }
    return (size_t)(end_addr - start_addr);
}

static const uint32_t ecdsa_s_p256_order_words[8] = {
    0xFC632551U, 0xF3B9CAC2U, 0xA7179E84U, 0xBCE6FAADU,
    0xFFFFFFFFU, 0xFFFFFFFFU, 0x00000000U, 0xFFFFFFFFU
};

/* Per-step signing timings are diagnostics: they are only kept (80 B .bss) when
 * NOXTLS_ECDSA_PROFILE or NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS is enabled; otherwise
 * noxtls_ecdsa_last_sign_timing() reports an all-zero record from read-only data. */
#if NOXTLS_ECDSA_PROFILE || NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS
#define ECDSA_SIGN_TIMING 1
static noxtls_ecdsa_sign_timing_t s_ecdsa_last_sign_timing;
#define ECDSA_TIMING_SET(field, value) (s_ecdsa_last_sign_timing.field = (value))
#define ECDSA_TIMING_ADD(field, value) (s_ecdsa_last_sign_timing.field += (value))
#define ECDSA_TIMING_RESET() noxtls_secure_zero(&s_ecdsa_last_sign_timing, sizeof(s_ecdsa_last_sign_timing))
#else
#define ECDSA_SIGN_TIMING 0
static const noxtls_ecdsa_sign_timing_t s_ecdsa_zero_sign_timing = { 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
#define ECDSA_TIMING_SET(field, value) ((void)(value))
#define ECDSA_TIMING_ADD(field, value) ((void)(value))
#define ECDSA_TIMING_RESET() ((void)0)
#endif

/* Retained for on-target commissioning diagnostics.  These describe the
 * last signer invocation without involving the radio/controller path. */
#if NOXTLS_ECC_STATUS_WORDS
volatile int32_t noxtls_ecdsa_sign_last_rc = (int32_t)NOXTLS_RETURN_SUCCESS;
volatile uint32_t noxtls_ecdsa_sign_last_stage = 0U;
#endif

#ifdef NOXTLS_ECDSA_VERIFY_DEBUG



/**
 * @internal
 * @brief Print a hex string
 *
 * @param[in] label The label to print the hex string from
 * @param[in] buf The buffer to print the hex string from
 * @param[in] len The length of the buffer to print the hex string from
 */
static void ecdsa_debug_hex(const uint8_t *label, const uint8_t *buf, uint32_t len)
{
    uint32_t i = 0U;
    (void)noxtls_debug_printf((const uint8_t *)"[ecdsa_verify] %s (%u bytes): ", label, (uint32_t)len);
    if (buf != NULL) {
        for (i = 0U; i < len; i += 1U) {
            (void)noxtls_debug_printf((const uint8_t *)"%02X", buf[i]);
        }
    } else {
        (void)noxtls_debug_printf((const uint8_t *)"(null)");
    }
    (void)noxtls_debug_printf((const uint8_t *)"\n");
}
#endif

/**
 * @internal
 * @brief Get the current time in microseconds
 *
 * @return The current time in microseconds
 */
static uint64_t ecdsa_profile_now_us(void)
{
#if NOXTLS_ECDSA_PROFILE
    return noxtls_time_mono_us();
#else
    return 0U;
#endif
}

/**
 * @internal
 * @brief Get the elapsed time in microseconds
 *
 * @param[in] start_us The start time in microseconds
 * @return The elapsed time in microseconds
 */
static uint64_t ecdsa_profile_elapsed_us(uint64_t start_us)
{
    uint64_t now_us = (uint64_t)(ecdsa_profile_now_us());

    if (now_us < start_us) {
        return 0U;
    }
    return now_us - start_us;
}

/**
 * @brief Get the last sign timing
 *
 * @return The last sign timing
 */
const noxtls_ecdsa_sign_timing_t *noxtls_ecdsa_last_sign_timing(void)
{
#if ECDSA_SIGN_TIMING
    return &s_ecdsa_last_sign_timing;
#else
    return &s_ecdsa_zero_sign_timing;
#endif
}

/**
 * @internal
 * @brief Generate bits from the DRBG
 *
 * @param[out] out The output to generate the bits into
 * @param[in] requested_bits The number of bits to generate
 * @return The return code
 */
static noxtls_return_t ecdsa_drbg_generate_bits(uint8_t *out, uint32_t requested_bits)
{
    if (out == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_ECDSA, out, requested_bits);
}

/**
 * @internal
 * @brief Check if the order is P-256
 *
 * @param[in] mod The modulus to check if the order is P-256 from
 * @param[in] size The size of the modulus to check if the order is P-256 from
 * @return 1 if the order is P-256, 0 otherwise
 */
static int ecdsa_order_is_p256(const uint8_t *mod, uint32_t size)
{
    static const uint8_t s_p256_order_be[32] = {
        0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U, 0x00U, 0x00U, 0x00U,
        0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
        0xBCU, 0xE6U, 0xFAU, 0xADU, 0xA7U, 0x17U, 0x9EU, 0x84U,
        0xF3U, 0xB9U, 0xCAU, 0xC2U, 0xFCU, 0x63U, 0x25U, 0x51U
    };
    if(mod == NULL) {
        return 0;
    }
    if(size != 32U) {
        return 0;
    }
    if(noxtls_ct_equal(mod, s_p256_order_be, (size_t)32U) == 0) {
        return 0;
    }
    return 1;
}

#if NOXTLS_ECC_P384_FAST && NOXTLS_ECC_ENABLE_SECP384R1 && \
    !(defined(NOXTLS_P384_GENERIC_ARITHMETIC) && NOXTLS_P384_GENERIC_ARITHMETIC)
/**
 * @internal
 * @brief Check if the order is the secp384r1 group order
 *
 * @param mod The order
 * @param size The size of the order
 * @return 1 if the order is secp384r1, 0 otherwise
 */
static int ecdsa_order_is_p384(const uint8_t *mod, uint32_t size)
{
    static const uint8_t s_p384_order_be[48] = {
        0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
        0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
        0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
        0xC7U, 0x63U, 0x4DU, 0x81U, 0xF4U, 0x37U, 0x2DU, 0xDFU,
        0x58U, 0x1AU, 0x0DU, 0xB2U, 0x48U, 0xB0U, 0xA7U, 0x7AU,
        0xECU, 0xECU, 0x19U, 0x6AU, 0xCCU, 0xC5U, 0x29U, 0x73U
    };
    if((mod == NULL) || (size != 48U)) {
        return 0;
    }
    return (noxtls_ct_equal(mod, s_p384_order_be, (size_t)48U) != 0) ? 1 : 0;
}
#define ECDSA_P384_USE_MULADD 1
#else
#define ECDSA_P384_USE_MULADD 0
#endif

/**
 * @internal
 * @brief Convert words from big endian to little endian
 *
 * @param[out] out The output to convert the words from big endian to little endian into
 * @param[in] in The input to convert the words from big endian to little endian from
 */
static void p256_scalar_words_from_be(uint32_t *out, const uint8_t *in)
{
    uint32_t i = 0U;

    for (i = 0U; i < 8U; i += 1U) {
        uint32_t off = (uint32_t)(32U - ((i + 1U) * 4U));
        out[i] = (((uint32_t)in[off]) << 24U) |
                 (((uint32_t)in[off + 1U]) << 16U) |
                 (((uint32_t)in[off + 2U]) << 8U) |
                 ((uint32_t)in[off + 3U]);
    }
}

/**
 * @internal
 * @brief Convert words from little endian to big endian
 *
 * @param[out] out The output to convert the words from little endian to big endian into
 * @param[in] in The input to convert the words from little endian to big endian from
 */
static void p256_scalar_words_to_be(uint8_t *out, const uint32_t *in)
{
    uint32_t i = 0U;

    for (i = 0U; i < 8U; i += 1U) {
        uint32_t w = (uint32_t)(in[i]);
        uint32_t off = (uint32_t)(32U - ((i + 1U) * 4U));
        out[off] = (uint8_t)(w >> 24U);
        out[off + 1U] = (uint8_t)(w >> 16U);
        out[off + 2U] = (uint8_t)(w >> 8U);
        out[off + 3U] = (uint8_t)w;
    }
}

/**
 * @internal
 * @brief Compare two scalars
 *
 * @param[in] a The first scalar to compare
 * @param[in] b The second scalar to compare
 * @param[in] len The length of the scalars to compare
 * @return 1 if the first scalar is greater than the second scalar, -1 if the first scalar is less than the second scalar, 0 if the scalars are equal
 */
static int p256_scalar_cmp_words(const uint32_t *a, const uint32_t *b, uint32_t len)
{
    uint32_t i = 0U;

    for (i = len; i > 0U; i -= 1U) {
        if (a[i - 1U] > b[i - 1U]) {
            return 1;
        }
        if (a[i - 1U] < b[i - 1U]) {
            return -1;
        }
    }
    return 0;
}

/**
 * @internal
 * @brief Check if the scalar is zero
 *
 * @param[in] a The scalar to check if the scalar is zero from
 * @return 1 if the scalar is zero, 0 otherwise
 */
static int p256_scalar_is_zero_words(const uint32_t *a)
{
    uint32_t i = 0U;
    uint32_t acc = 0U;

    for (i = 0U; i < 8U; i += 1U) {
        acc |= a[i];
    }

    return (acc == 0U) ? 1 : 0;
}

/**
 * @internal
 * @brief Check if the scalar is one
 *
 * @param[in] a The scalar to check if the scalar is one from
 * @return 1 if the scalar is one, 0 otherwise
 */
static int p256_scalar_is_one_words(const uint32_t *a)
{
    return ((a[0] == 1U) &&
            (a[1] == 0U) &&
            (a[2] == 0U) &&
            (a[3] == 0U) &&
            (a[4] == 0U) &&
            (a[5] == 0U) &&
            (a[6] == 0U) &&
            (a[7] == 0U)) ? 1 : 0;
}

/**
 * @internal
 * @brief Right shift a scalar by 1
 *
 * @param[in] a The scalar to right shift by 1 from
 */
static void p256_scalar_rshift1_words(uint32_t *a)
{
    uint32_t i = 0U;
    uint32_t carry = 0U;

    for (i = 8U; i > 0U; i -= 1U) {
        uint32_t w = (uint32_t)(a[i - 1U]);
        a[i - 1U] = (w >> 1U) | (carry << 31U);
        carry = w & 1U;
    }
}

/**
 * @internal
 * @brief Subtract two scalars
 *
 * @param[out] out The output to subtract the two scalars into
 * @param[in] a The first scalar to subtract from
 * @param[in] b The second scalar to subtract from
 * @param[in] len The length of the scalars to subtract
 * @return 1 if the first scalar is greater than the second scalar, -1 if the first scalar is less than the second scalar, 0 if the scalars are equal
 */
static uint32_t p256_scalar_sub_words(uint32_t *out,
                                      const uint32_t *a,
                                      const uint32_t *b,
                                      uint32_t len)
{
    uint64_t borrow = 0U;
    uint32_t i = 0U;

    /* Branch-free: the operands are secret (nonce, key and their products). */
    for (i = 0U; i < len; i += 1U) {
        uint64_t diff = ((uint64_t)a[i] - (uint64_t)b[i]) - borrow;
        out[i] = (uint32_t)diff;
        borrow = (diff >> 63U) & 1U;
    }
    return (uint32_t)borrow;
}

/**
 * @internal
 * @brief a = (a >= m) ? a - m : a over @p len words, in constant time
 *
 * @param[in,out] a The value
 * @param[in] m The modulus
 * @param[in] len Number of words (at most 9)
 */
static void p256_scalar_csub_words(uint32_t *a, const uint32_t *m, uint32_t len)
{
    uint32_t diff[9];
    uint32_t mask;
    uint32_t i;

    /* mask = all ones when no borrow (a >= m): take the difference. */
    mask = p256_scalar_sub_words(diff, a, m, len) - 1U;
    for (i = 0U; i < len; i += 1U) {
        a[i] = (diff[i] & mask) | (a[i] & ~mask);
    }
    noxtls_secure_zero(diff, sizeof(diff));
}

/**
 * @internal
 * @brief Subtract two scalars modulo the order
 *
 * @param[out] out The output to subtract the two scalars modulo the order into
 * @param[in] a The first scalar to subtract from
 * @param[in] b The second scalar to subtract from
 */
static void p256_scalar_sub_mod_words(uint32_t *out, const uint32_t *a, const uint32_t *b)
{
    uint32_t mask;
    uint64_t carry = 0U;
    uint32_t i;

    /* out = a - b, plus n when that borrowed (a, b < n); no data-dependent branch. */
    mask = 0U - p256_scalar_sub_words(out, a, b, 8U);
    for (i = 0U; i < 8U; i += 1U) {
        uint64_t t = (uint64_t)out[i] + ((uint64_t)ecdsa_s_p256_order_words[i] & (uint64_t)mask) + carry;
        out[i] = (uint32_t)t;
        carry = t >> 32U;
    }
}

/**
 * @internal
 * @brief Add the order and right shift a scalar by 1
 *
 * @param[out] out The output to add the order and right shift a scalar by 1 into
 * @param[in] in The scalar to add the order and right shift a scalar by 1 from
 */
static void p256_scalar_add_order_and_rshift1_words(uint32_t *out, const uint32_t *in)
{
    uint32_t sum[8];
    uint32_t i = 0U;
    uint32_t carry_word = 0U;
    uint64_t carry = 0U;

    for (i = 0U; i < 8U; i += 1U) {
        uint64_t t = (uint64_t)in[i] + (uint64_t)ecdsa_s_p256_order_words[i] + carry;
        sum[i] = (uint32_t)t;
        carry = (uint32_t)(t >> 32U);
    }

    carry_word = (uint32_t)carry;
    for (i = 8U; i > 0U; i -= 1U) {
        uint32_t w = (uint32_t)(sum[i - 1U]);
        out[i - 1U] = (w >> 1U) | (carry_word << 31U);
        carry_word = w & 1U;
    }
    noxtls_secure_zero(sum, sizeof(sum));
}

/** -n^-1 mod 2^32 and R^2 mod n (R = 2^256) for Montgomery multiplication modulo the P-256 order. */
#define P256_SCALAR_N0_INV 0xEE00BC4FU
static const uint32_t ecdsa_s_p256_order_rr[8] = {
    0xBE79EEA2U, 0x83244C95U, 0x49BD6FA6U, 0x4699799CU,
    0x2B6BEC59U, 0x2845B239U, 0xF3D95620U, 0x66E12D94U
};

/**
 * @internal
 * @brief Montgomery product r = a * b / 2^256 mod n (n the P-256 order), constant time
 *
 * Operands below n give a result below n. A fixed sequence of word operations: no branch
 * or memory index depends on the operands.
 *
 * @param[out] r The product (may alias a or b)
 * @param[in] a The first factor, below n
 * @param[in] b The second factor, below n
 */
static void p256_scalar_mont_mul_words(uint32_t *r, const uint32_t *a, const uint32_t *b)
{
    uint32_t t[10];
    uint32_t n9[9];
    uint32_t i;
    uint32_t j;

    for (i = 0U; i < 10U; i += 1U) {
        t[i] = 0U;
    }
    for (i = 0U; i < 8U; i += 1U) {
        n9[i] = ecdsa_s_p256_order_words[i];
    }
    n9[8] = 0U;
    for (i = 0U; i < 8U; i += 1U) {
        const uint32_t ai = a[i];
        uint64_t acc = 0U;
        uint32_t m;

        /* t += a[i] * b */
        for (j = 0U; j < 8U; j += 1U) {
            acc += (uint64_t)t[j] + ((uint64_t)ai * (uint64_t)b[j]);
            t[j] = (uint32_t)(acc & 0xFFFFFFFFU);
            acc >>= 32U;
        }
        acc += (uint64_t)t[8];
        t[8] = (uint32_t)(acc & 0xFFFFFFFFU);
        t[9] = (uint32_t)(acc >> 32U);
        /* t = (t + m * n) / 2^32 with m chosen so that the low word cancels */
        m = t[0] * P256_SCALAR_N0_INV;
        acc = ((uint64_t)t[0] + ((uint64_t)m * (uint64_t)n9[0])) >> 32U;
        for (j = 1U; j < 8U; j += 1U) {
            acc += (uint64_t)t[j] + ((uint64_t)m * (uint64_t)n9[j]);
            t[j - 1U] = (uint32_t)(acc & 0xFFFFFFFFU);
            acc >>= 32U;
        }
        acc += (uint64_t)t[8];
        t[7] = (uint32_t)(acc & 0xFFFFFFFFU);
        t[8] = t[9] + (uint32_t)(acc >> 32U);
    }
    /* t < 2n over 9 words: one conditional subtraction */
    p256_scalar_csub_words(t, n9, 9U);
    for (i = 0U; i < 8U; i += 1U) {
        r[i] = t[i];
    }
    noxtls_secure_zero(t, sizeof(t));
}

/**
 * @internal
 * @brief Reduce a 32-bit scalar
 *
 * @param[out] out The output to reduce the 32-bit scalar into
 * @param[in] in The 32-bit scalar to reduce from
 */
static void p256_scalar_reduce32(uint8_t *out, const uint8_t *in)
{
    uint32_t words[8];

    (void)p256_scalar_words_from_be(words, in);
    p256_scalar_csub_words(words, ecdsa_s_p256_order_words, 8U);
    (void)p256_scalar_words_to_be(out, words);
    noxtls_secure_zero(words, sizeof(words));
}

/**
 * @internal
 * @brief Add two scalars modulo the order
 *
 * @param[out] out The output to add the two scalars modulo the order into
 * @param[in] a The first scalar to add
 * @param[in] b The second scalar to add
 */
static void p256_scalar_add_mod(uint8_t *out, const uint8_t *a, const uint8_t *b)
{
    uint32_t aw[8];
    uint32_t bw[8];
    uint32_t sum[9];
    uint32_t n9[9];
    uint64_t carry = 0U;
    uint32_t i = 0U;

    p256_scalar_words_from_be(aw, a);
    p256_scalar_words_from_be(bw, b);
    noxtls_secure_zero(sum, (size_t)(sizeof(sum)));
    noxtls_secure_zero(n9, (size_t)(sizeof(n9)));
    noxtls_copy_u8((uint8_t *)(void *)(n9), (size_t)(sizeof(aw)), (const uint8_t *)(const void *)(ecdsa_s_p256_order_words), (size_t)(sizeof(aw)));
    for(i = 0; i < 8U; i++) {
        uint64_t t = (uint64_t)aw[i] + (uint64_t)bw[i] + carry;
        sum[i] = (uint32_t)t;
        carry = (uint32_t)(t >> 32U);
    }
    sum[8] = (uint32_t)carry;
    p256_scalar_csub_words(sum, n9, 9U);
    (void)p256_scalar_words_to_be(out, sum);
    /* sum is h + r*d during signing: one stale copy with the signature gives d. */
    noxtls_secure_zero(aw, sizeof(aw));
    noxtls_secure_zero(bw, sizeof(bw));
    noxtls_secure_zero(sum, sizeof(sum));
}

/**
 * @internal
 * @brief Multiply two scalars modulo the order
 *
 * @param[out] out The output to multiply the two scalars modulo the order into
 * @param[in] a The first scalar to multiply
 * @param[in] b The second scalar to multiply
 */
static void p256_scalar_mul_mod(uint8_t *out, const uint8_t *a, const uint8_t *b)
{
    uint32_t aw[8];
    uint32_t bw[8];

    (void)p256_scalar_words_from_be(aw, a);
    (void)p256_scalar_words_from_be(bw, b);
    /* Inputs are below 2^256 < 2n: one conditional subtraction brings them below n. */
    p256_scalar_csub_words(aw, ecdsa_s_p256_order_words, 8U);
    p256_scalar_csub_words(bw, ecdsa_s_p256_order_words, 8U);
    p256_scalar_mont_mul_words(aw, aw, bw);                       /* a b / R */
    p256_scalar_mont_mul_words(aw, aw, ecdsa_s_p256_order_rr);    /* a b */
    (void)p256_scalar_words_to_be(out, aw);
    /* Operands include k^-1, d and h + r*d: wipe every copy before returning. */
    noxtls_secure_zero(aw, sizeof(aw));
    noxtls_secure_zero(bw, sizeof(bw));
}

/**
 * @internal
 * @brief Constant-time modular inverse modulo the P-256 curve order via Fermat's Little Theorem.
 *
 * Computes a^(n - 2) mod n in Montgomery domain. The exponent n - 2 is a public constant
 * and p256_scalar_mont_mul_words() is branchless, so execution has zero secret-dependent
 * control flow or memory accesses. Maps a == 0 mod n to 0.
 *
 * @param[out] out 32-byte big-endian inverse (or 0 if input == 0 mod n).
 * @param[in]  a   32-byte big-endian scalar.
 */
static void p256_scalar_inv_mod_ct(uint8_t *out, const uint8_t *a)
{
    /* P-256 order n - 2 in little-endian 32-bit words (public constant). */
    static const uint32_t exp_nm2[8] = {
        0xFC63254FU, 0xF3B9CAC2U, 0xA7179E84U, 0xBCE6FAADU,
        0xFFFFFFFFU, 0xFFFFFFFFU, 0x00000000U, 0xFFFFFFFFU
    };
    static const uint32_t one_words[8] = {
        1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U
    };
    uint32_t base_m[8];
    uint32_t acc_m[8];
    uint32_t wi = 0U;
    uint32_t bi = 0U;

    (void)p256_scalar_words_from_be(base_m, a);
    p256_scalar_csub_words(base_m, ecdsa_s_p256_order_words, 8U);
    p256_scalar_mont_mul_words(base_m, base_m, ecdsa_s_p256_order_rr);
    p256_scalar_mont_mul_words(acc_m, one_words, ecdsa_s_p256_order_rr);

    for (wi = 8U; wi > 0U; wi -= 1U) {
        const uint32_t w = exp_nm2[wi - 1U];
        for (bi = 32U; bi > 0U; bi -= 1U) {
            p256_scalar_mont_mul_words(acc_m, acc_m, acc_m);
            if (((w >> (bi - 1U)) & 1U) != 0U) {
                p256_scalar_mont_mul_words(acc_m, acc_m, base_m);
            }
        }
    }

    p256_scalar_mont_mul_words(acc_m, acc_m, one_words);
    (void)p256_scalar_words_to_be(out, acc_m);
    noxtls_secure_zero(base_m, sizeof(base_m));
    noxtls_secure_zero(acc_m, sizeof(acc_m));
}

/**
 * @internal
 * @brief Inverse a scalar modulo the order
 *
 * @param[out] out The output to inverse the scalar modulo the order into
 * @param[in] a The scalar to inverse from
 * @return The return code
 */
static noxtls_return_t p256_scalar_inv_mod(uint8_t *out, const uint8_t *a)
{
    uint32_t u[8];
    uint32_t v[8];
    uint32_t x1[8];
    uint32_t x2[8];
    uint8_t check[32];
    uint8_t one[32];
    uint32_t iter = 0U;
    const uint32_t max_iter = 4096U;

    noxtls_secure_zero((u), sizeof(u));
    noxtls_secure_zero((v), sizeof(v));
    noxtls_secure_zero((x1), sizeof(x1));
    noxtls_secure_zero((x2), sizeof(x2));
    noxtls_secure_zero((check), sizeof(check));
    noxtls_secure_zero((one), sizeof(one));

    (void)p256_scalar_words_from_be(u, a);
    p256_scalar_csub_words(u, ecdsa_s_p256_order_words, 8U);
    if (p256_scalar_is_zero_words(u) != 0) {
        return NOXTLS_RETURN_FAILED;
    }

    noxtls_copy_u8((uint8_t *)(void *)v, sizeof(v), (const uint8_t *)(const void *)ecdsa_s_p256_order_words, sizeof(v));
    x1[0] = 1U;

    uint8_t done = 0U;
    for (iter = 0U; iter < max_iter; iter += 1U) {
        while ((u[0] & 1U) == 0U) {
            (void)p256_scalar_rshift1_words(u);
            if ((x1[0] & 1U) != 0U) {
                p256_scalar_add_order_and_rshift1_words(x1, x1);
            } else {
                (void)p256_scalar_rshift1_words(x1);
            }
        }

        while ((v[0] & 1U) == 0U) {
            (void)p256_scalar_rshift1_words(v);
            if ((x2[0] & 1U) != 0U) {
                p256_scalar_add_order_and_rshift1_words(x2, x2);
            } else {
                (void)p256_scalar_rshift1_words(x2);
            }
        }

        if (p256_scalar_cmp_words(u, v, 8U) >= 0) {
            (void)p256_scalar_sub_words(u, u, v, 8U);
            (void)p256_scalar_sub_mod_words(x1, x1, x2);
            if ((p256_scalar_is_zero_words(u) != 0) || (p256_scalar_is_one_words(u) != 0)) {
                done = 1U;
            }
        } else {
            (void)p256_scalar_sub_words(v, v, u, 8U);
            (void)p256_scalar_sub_mod_words(x2, x2, x1);
            if ((p256_scalar_is_zero_words(v) != 0) || (p256_scalar_is_one_words(v) != 0)) {
                done = 1U;
            }
        }
        if (done != 0U) {
            break;
        }
    }

    {
        noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

        if (p256_scalar_is_one_words(u) != 0) {
            (void)p256_scalar_words_to_be(out, x1);
        } else if (p256_scalar_is_one_words(v) != 0) {
            (void)p256_scalar_words_to_be(out, x2);
        } else {
            rc = NOXTLS_RETURN_FAILED;
        }

        if (rc == NOXTLS_RETURN_SUCCESS) {
            (void)p256_scalar_mul_mod(check, a, out);
            one[31] = 0x01U;
            if (noxtls_ct_equal(check, one, (size_t)32U) == 0) {
                rc = NOXTLS_RETURN_FAILED;
            }
        }
        /* x1 / x2 hold the inverse of the (blinded) nonce. */
        noxtls_secure_zero(u, sizeof(u));
        noxtls_secure_zero(v, sizeof(v));
        noxtls_secure_zero(x1, sizeof(x1));
        noxtls_secure_zero(x2, sizeof(x2));
        noxtls_secure_zero(check, sizeof(check));
        return rc;
    }
}

/**
 * @internal
 * @brief Helper function to hash a noxtls_message
 *
 * @param hash Output hash
 * @param msg Input message buffer.
 * @param len Length in bytes or elements.
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if hash is NULL
 */
#if NOXTLS_FEATURE_MD5
static noxtls_return_t ecdsa_hash_run_md5(uint8_t *hash, const uint8_t *msg, uint32_t len)
{
    noxtls_sha_ctx_t ctx;
    if (noxtls_md5_init(&ctx) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if (noxtls_md5_update(&ctx, msg, len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if (noxtls_md5_finish(&ctx, hash) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif
#if NOXTLS_FEATURE_SHA1
/**
 * @internal
 * @brief ECDSA hash run SHA-1.
 * @param hash Hash digest buffer.
 * @param msg Input message buffer.
 * @param len Length in bytes or elements.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_hash_run_sha1(uint8_t *hash, const uint8_t *msg, uint32_t len, noxtls_hash_algos_t hash_algo)
{
    noxtls_sha_ctx_t ctx;
    if (noxtls_sha1_init(&ctx, hash_algo) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if (noxtls_sha1_update(&ctx, msg, len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if (noxtls_sha1_finish(&ctx, hash) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif
#if NOXTLS_FEATURE_SHA224 || NOXTLS_FEATURE_SHA256
/**
 * @internal
 * @brief ECDSA hash run SHA-256.
 * @param hash Hash digest buffer.
 * @param msg Input message buffer.
 * @param len Length in bytes or elements.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_hash_run_sha256(uint8_t *hash, const uint8_t *msg, uint32_t len, noxtls_hash_algos_t hash_algo)
{
    noxtls_sha_ctx_t ctx;
    if (noxtls_sha256_init(&ctx, hash_algo) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if (noxtls_sha256_update(&ctx, msg, len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if (noxtls_sha256_finish(&ctx, hash) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
/**
 * @internal
 * @brief ECDSA hash run SHA-512.
 * @param hash Hash digest buffer.
 * @param msg Input message buffer.
 * @param len Length in bytes or elements.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_hash_run_sha512(uint8_t *hash, const uint8_t *msg, uint32_t len, noxtls_hash_algos_t hash_algo)
{
    noxtls_sha512_ctx_t ctx512;
    if (noxtls_sha512_init(&ctx512, hash_algo) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if (noxtls_sha512_update(&ctx512, msg, len) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if (noxtls_sha512_finish(&ctx512, hash) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif

/**
 * @internal
 * @brief ECDSA hash message.
 * @param hash Hash digest buffer.
 * @param hash_len Hash digest length in bytes.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static noxtls_return_t ecdsa_hash_message(uint8_t *hash, uint32_t *hash_len, const uint8_t *noxtls_message, uint32_t message_len, noxtls_hash_algos_t hash_algo)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((hash == NULL) || (hash_len == NULL) || (noxtls_message == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    switch (hash_algo) {
#if NOXTLS_FEATURE_MD5
        case NOXTLS_HASH_MD5:
            rc = ecdsa_hash_run_md5(hash, noxtls_message, message_len);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            *hash_len = 16U;
            break;
#endif
#if NOXTLS_FEATURE_SHA1
        case NOXTLS_HASH_SHA1:
            rc = ecdsa_hash_run_sha1(hash, noxtls_message, message_len, hash_algo);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            *hash_len = 20U;
            break;
#endif
#if NOXTLS_FEATURE_SHA224
        case NOXTLS_HASH_SHA_224:
            rc = ecdsa_hash_run_sha256(hash, noxtls_message, message_len, hash_algo);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            *hash_len = 28U;
            break;
#endif
#if NOXTLS_FEATURE_SHA256
        case NOXTLS_HASH_SHA_256:
            rc = ecdsa_hash_run_sha256(hash, noxtls_message, message_len, hash_algo);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            *hash_len = 32U;
            break;
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
        case NOXTLS_HASH_SHA_384:
        case NOXTLS_HASH_SHA_512:
            rc = ecdsa_hash_run_sha512(hash, noxtls_message, message_len, hash_algo);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            *hash_len = (hash_algo == NOXTLS_HASH_SHA_384) ? 48U : 64U;
            break;
#endif
        case NOXTLS_HASH_MD4:
        case NOXTLS_HASH_SHA_512_224:
        case NOXTLS_HASH_SHA_512_256:
        case NOXTLS_HASH_SHA3_224:
        case NOXTLS_HASH_SHA3_256:
        case NOXTLS_HASH_SHA3_384:
        case NOXTLS_HASH_SHA3_512:
            return NOXTLS_RETURN_NOT_SUPPORTED;
        default:
            return NOXTLS_RETURN_INVALID_ALGORITHM;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Check that a * inv == 1 (mod m)
 *
 * @param[out] prod Scratch product buffer (2 * size bytes)
 * @param[out] check Scratch reduced buffer (size bytes)
 * @param[in] a The value
 * @param[in] inv The candidate inverse
 * @param[in] one The constant 1 (size bytes)
 * @param[in] mod The modulus
 * @param[in] size Length of the operands in bytes
 * @param[out] verified Set to 1 when the product is 1, 0 otherwise
 * @return NOXTLS_RETURN_SUCCESS when the check could be computed, or the bignum error
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static noxtls_return_t ecdsa_inverse_check(uint8_t *prod, uint8_t *check, const uint8_t *a,
                                           const uint8_t *inv, const uint8_t *one,
                                           const uint8_t *mod, uint32_t size, int *verified)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    noxtls_return_t rc = noxtls_bn_mul(prod, a, size, inv, size);
    *verified = 0;
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_bn_mod(check, prod, size * 2U, mod, size);
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_bn_cmp(check, one, size) == 0)) {
        *verified = 1;
    }
    return rc;
}

/**
 * @internal
 * @brief Modular inverse for prime modulus using Fermat: a^(p-2) mod p
 *
 * @param result Result of the modular inverse
 * @param a Value to invert
 * @param mod Modulus
 * @param size Size of the modulus
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if result is NULL
 */
static ECDSA_NOINLINE noxtls_return_t ecdsa_mod_inv_prime_generic(uint8_t *result,
                                                                 const uint8_t *a,
                                                                 const uint8_t *mod,
                                                                 uint32_t size)
{
    uint8_t mod_minus_2[ECC_MAX_KEY_SIZE];
    uint8_t two[ECC_MAX_KEY_SIZE];
    uint8_t a_mod[ECC_MAX_KEY_SIZE];
    uint8_t prod[ECC_MAX_KEY_SIZE * 2U];
    uint8_t check[ECC_MAX_KEY_SIZE];
    uint8_t one[ECC_MAX_KEY_SIZE];
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    int verified = 0;

    if ((result == NULL) || (a == NULL) || (mod == NULL) || (size == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if (size > ECC_MAX_KEY_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero((mod_minus_2), sizeof(mod_minus_2));
    noxtls_secure_zero((two), sizeof(two));
    noxtls_secure_zero((a_mod), sizeof(a_mod));
    noxtls_secure_zero((prod), sizeof(prod));
    noxtls_secure_zero((check), sizeof(check));
    noxtls_secure_zero((one), sizeof(one));

    /* a_mod = a mod p. Every bignum status below is checked: an allocation
     * failure must never be mistaken for a verified inverse. */
    if (noxtls_bn_cmp(a, mod, size) >= 0) {
        rc = noxtls_bn_mod(a_mod, a, size, mod, size);
    } else {
        /* MISRA 15.7: final else path */
        (void)noxtls_bn_copy(a_mod, a, size);
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_bn_is_zero(a_mod, size) != 0)) {
        rc = NOXTLS_RETURN_FAILED;
    }

    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* mod_minus_2 = p - 2 */
        two[size - 1U] = 0x02U;
        one[size - 1U] = 0x01U;
        (void)noxtls_bn_copy(mod_minus_2, mod, size);
        (void)noxtls_bn_sub(mod_minus_2, mod_minus_2, two, size);

        /* Fast path: hardware modular inverse (self-verifies a * inv == 1 mod p), else software. */
        if (noxtls_bn_platform_try_mod_inv(result, a_mod, size, mod, size) == NOXTLS_RETURN_SUCCESS) {
            verified = 1;
        } else if (noxtls_bn_mod_inv(result, a_mod, size, mod, size) == NOXTLS_RETURN_SUCCESS) {
            rc = ecdsa_inverse_check(prod, check, a_mod, result, one, mod, size, &verified);
        } else {
            /* MISRA 15.7: fall through to Fermat inverse */
        }
    }

    if ((rc == NOXTLS_RETURN_SUCCESS) && (verified == 0)) {
        /* Fallback path: Fermat inverse for odd-prime orders. */
        rc = noxtls_bn_mod_exp(result, a_mod, mod_minus_2, size, mod, size);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ecdsa_inverse_check(prod, check, a_mod, result, one, mod, size, &verified);
        }
    }

    if ((rc == NOXTLS_RETURN_SUCCESS) && (verified == 0)) {
        rc = noxtls_bn_mod_inv(result, a_mod, size, mod, size);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ecdsa_inverse_check(prod, check, a_mod, result, one, mod, size, &verified);
        }
        if ((rc == NOXTLS_RETURN_SUCCESS) && (verified == 0)) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }

    noxtls_secure_zero(a_mod, sizeof(a_mod));
    noxtls_secure_zero(prod, sizeof(prod));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(result, (size_t)size);
        if (rc != NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

/**
 * @internal
 * @brief Modular inverse modulo a prime group order (P-256 dedicated path, else generic).
 *
 * @param result Result of the modular inverse
 * @param a Value to invert
 * @param mod Modulus
 * @param size Size of the modulus
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success
 */
static noxtls_return_t ecdsa_mod_inv_prime(uint8_t *result,
                                           const uint8_t *a,
                                           const uint8_t *mod,
                                           uint32_t size)
{
    if ((result == NULL) || (a == NULL) || (mod == NULL) || (size == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if (ecdsa_order_is_p256(mod, size) != 0) {
        uint8_t a_mod[32];
        uint8_t check[32];
        uint8_t one[32];
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;

        noxtls_secure_zero(one, sizeof(one));
        p256_scalar_reduce32(a_mod, a);
        if (noxtls_bn_is_zero(a_mod, 32U) == 0) {
            const noxtls_return_t hw_rc = noxtls_bn_platform_try_mod_inv(result, a_mod, 32U, mod, 32U);
            if (hw_rc == NOXTLS_RETURN_SUCCESS) {
                rc = NOXTLS_RETURN_SUCCESS;
            } else if (p256_scalar_inv_mod(result, a_mod) == NOXTLS_RETURN_SUCCESS) {
                rc = NOXTLS_RETURN_SUCCESS;
            } else if (noxtls_bn_mod_inv(result, a_mod, 32U, mod, 32U) == NOXTLS_RETURN_SUCCESS) {
                (void)p256_scalar_mul_mod(check, a_mod, result);
                one[31] = 0x01U;
                if (memcmp(check, one, (size_t)32U) == 0) {
                    rc = NOXTLS_RETURN_SUCCESS;
                }
            } else {
                /* MISRA 15.7: no inverse */
            }
        }
        noxtls_secure_zero(a_mod, sizeof(a_mod));
        noxtls_secure_zero(check, sizeof(check));
        return rc;
    }
    return ecdsa_mod_inv_prime_generic(result, a, mod, size);
}

/**
 * @brief Initialize ECDSA signature structure
 *
 * @param sig ECDSA signature structure
 * @param size Size of the signature
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if sig is NULL
 */
noxtls_return_t noxtls_ecdsa_signature_init(ecdsa_signature_t *sig, uint32_t size)
{
    if (sig == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    /* Clear only defined fields to avoid C/C++ ABI mismatch (caller may be C++ with different struct layout). */
    noxtls_secure_zero((sig->r), (size_t)(ECC_MAX_KEY_SIZE));
    noxtls_secure_zero((sig->s), (size_t)(ECC_MAX_KEY_SIZE));
    sig->size = size;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Free ECDSA signature structure
 *
 * @param sig ECDSA signature structure
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if sig is NULL
 */
noxtls_return_t noxtls_ecdsa_signature_free(ecdsa_signature_t *sig)
{
    if (sig == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    /* Clear only defined fields to avoid C/C++ ABI mismatch (caller may be C++ with different struct layout). */
    noxtls_secure_zero((sig->r), (size_t)(ECC_MAX_KEY_SIZE));
    noxtls_secure_zero((sig->s), (size_t)(ECC_MAX_KEY_SIZE));
    sig->size = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/* Minimal DER helpers for noxtls_ecdsa_signature_parse_der (no cert dependency) */
/**
 * @internal
 * @brief Get a length from a DER-encoded signature
 *
 * @param[in] p The pointer to the length to get from the DER-encoded signature
 * @param[in] e The end of the DER-encoded signature
 * @return The length of the length to get from the DER-encoded signature
 */
static uint32_t ecdsa_der_get_length(const uint8_t **p, const uint8_t *e)
{
    const uint8_t *base = *p;
    size_t rem = 0U;
    uint32_t len = 0U;
    size_t idx = 0U;

    if ((base == NULL) || (e == NULL) || ((uintptr_t)base >= (uintptr_t)e)) {
        return 0U;
    }
    rem = ecdsa_bytes_remaining(base, e);
    if (((uint32_t)base[idx] & 0x80U) != 0U) {
        uint8_t n = (uint8_t)((uint32_t)base[idx] & 0x7FU);
        idx += 1U;
        /* DER: the long form needs a non-zero first octet (no leading zero) and is
         * only allowed for lengths of 128 and above. */
        if ((n == 0U) || (n > 4U) || ((idx + (size_t)n) > rem) || (base[idx] == 0U)) {
            return 0U;
        }
        while (n > 0U) {
            len = (len << 8U) | (uint32_t)base[idx];
            idx += 1U;
            n -= 1U;
        }
        if (len < 0x80U) {
            return 0U;
        }
    } else {
        len = (uint32_t)base[idx] & 0x7FU;
        idx += 1U;
    }
    *p = &base[idx];
    return len;
}

/**
 * @internal
 * @brief Get a tag from a DER-encoded signature
 *
 * @param[in] p The pointer to the tag to get from the DER-encoded signature
 * @param[in] e The end of the DER-encoded signature
 * @param[in] expect The tag to expect
 * @return The return code
 */
static int ecdsa_der_get_tag(const uint8_t **p, const uint8_t *e, uint8_t expect)
{
    const uint8_t *base = *p;

    if ((base == NULL) || (e == NULL) || ((uintptr_t)base >= (uintptr_t)e) || (base[0] != expect)) {
        return -1;
    }
    *p = &base[1];
    return 0;
}

/**
 * @internal
 * @brief Get an integer from a DER-encoded signature
 *
 * @param[in] p The pointer to the integer to get from the DER-encoded signature
 * @param[in] e The end of the DER-encoded signature
 * @param[out] buf The buffer to get the integer into
 * @param[in] buf_size The size of the buffer to get the integer into
 * @param[out] out_len The length of the integer to get from the DER-encoded signature
 * @return The return code
 */
static int ecdsa_der_get_integer(const uint8_t **p, const uint8_t *e, uint8_t *buf, uint32_t buf_size, uint32_t *out_len)
{
    const uint8_t *base = *p;
    uint32_t len = 0U;
    size_t rem = 0U;

    if ((base == NULL) || (e == NULL) || (buf == NULL) || (out_len == NULL) || ((uintptr_t)base >= (uintptr_t)e)) {
        return -1;
    }
    if (base[0] != 0x02U) {
        return -1;
    }
    *p = &base[1];
    len = ecdsa_der_get_length(p, e);
    base = *p;
    if ((base == NULL) || (len == 0U) || (len > buf_size)) {
        return -1;
    }
    rem = ecdsa_bytes_remaining(base, e);
    if ((size_t)len > rem) {
        return -1;
    }
    /* DER INTEGER for r / s: non-negative (sign bit clear) and minimal (a leading 0x00
     * only when the next octet has its top bit set). */
    if ((base[0] & 0x80U) != 0U) {
        return -1;
    }
    if ((len > 1U) && (base[0] == 0x00U) && ((base[1] & 0x80U) == 0U)) {
        return -1;
    }
    *out_len = len;
    noxtls_copy_u8(buf, (size_t)buf_size, base, (size_t)(len));
    *p = &base[len];
    return 0;
}

/**
 * @brief Parse a DER-encoded ECDSA signature into fixed-width r and s (IEEE 1363 / X9.62 style layout).
 *
 * Expects ASN.1 SEQUENCE { r INTEGER, s INTEGER } as used in TLS and PKIX, in strict DER: the
 * SEQUENCE fills @p der_len exactly, holds exactly two INTEGERs, every length uses the minimal form,
 * and each INTEGER is non-negative and minimal (a single leading 0x00 only before an octet with its
 * top bit set). Integers are normalized to @p coord_size bytes each, big-endian, in @p out->r and
 * @p out->s; @p out->size is set to @p coord_size. Shorter values are zero-padded on the left; a
 * value longer than @p coord_size is accepted only if its leading octets are zero (otherwise BAD_DATA).
 *
 * @param[in] der DER-encoded signature bytes.
 * @param[in] der_len Length of @p der in bytes.
 * @param[out] out Receives r and s; any prior content is cleared.
 * @param[in] coord_size Field size in bytes for r and s (e.g. 32 for P-256, 48 for P-384); must be 1..ECC_MAX_KEY_SIZE.
 *
 * @return NOXTLS_RETURN_SUCCESS on success.
 * @return NOXTLS_RETURN_NULL if @p der or @p out is NULL, or @p coord_size is zero or larger than ECC_MAX_KEY_SIZE.
 * @return NOXTLS_RETURN_BAD_DATA if @p der is not a well-formed ECDSA signature SEQUENCE/INTEGERs or r/s do not fit @p coord_size.
 */
noxtls_return_t noxtls_ecdsa_signature_parse_der(const uint8_t *der, uint32_t der_len, ecdsa_signature_t *out, uint32_t coord_size)
{
    const uint8_t *ptr = NULL;
    const uint8_t *end = NULL;
    uint32_t seq_len = 0U;
    uint32_t r_len = 0U;
    uint32_t s_len = 0U;
    /* DER INTEGERs carry a 0x00 sign octet when the top bit is set, so r/s can be one octet
     * longer than the field (two for secp224k1, whose order exceeds its field); with
     * ECC_MAX_KEY_SIZE derived from the enabled curves the buffers need that headroom. */
    uint8_t r[ECC_MAX_KEY_SIZE + 2U];
    uint8_t s[ECC_MAX_KEY_SIZE + 2U];

    if ((der == NULL) || (out == NULL) || (coord_size == 0U) || (coord_size > ECC_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_NULL;
    }

    ptr = der;
    end = &der[der_len];

    if ((uintptr_t)ptr >= (uintptr_t)end) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if (ecdsa_der_get_tag(&ptr, end, 0x30U) != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    seq_len = ecdsa_der_get_length(&ptr, end);
    if (seq_len == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* The SEQUENCE must fill the input exactly (no trailing octets). */
    if (ecdsa_bytes_remaining(ptr, end) != (size_t)seq_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    {
        const uint8_t *seq_end = &ptr[seq_len];
        if (ecdsa_der_get_integer(&ptr, seq_end, r, (uint32_t)sizeof(r), &r_len) != 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if (ecdsa_der_get_integer(&ptr, seq_end, s, (uint32_t)sizeof(s), &s_len) != 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        /* Exactly two INTEGERs: nothing may follow s inside the SEQUENCE. */
        if (ptr != seq_end) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }

    noxtls_secure_zero((out), sizeof(ecdsa_signature_t));
    out->size = coord_size;

    if (r_len <= coord_size) {
        noxtls_copy_u8(&out->r[coord_size - r_len], sizeof(out->r) - (size_t)(coord_size - r_len), r, (size_t)(r_len));
    } else {
        uint32_t skip = (uint32_t)(r_len - coord_size);
        uint32_t i = 0U;
        for (i = 0U; i < skip; i += 1U) {
            if (r[i] != 0U) {
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
        noxtls_copy_u8(out->r, sizeof(out->s), &r[skip], (size_t)(coord_size));
    }
    if (s_len <= coord_size) {
        noxtls_copy_u8(&out->s[coord_size - s_len], sizeof(out->s) - (size_t)(coord_size - s_len), s, (size_t)(s_len));
    } else {
        uint32_t skip = (uint32_t)(s_len - coord_size);
        uint32_t i = 0U;
        for (i = 0U; i < skip; i += 1U) {
            if (s[i] != 0U) {
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
        noxtls_copy_u8(out->s, sizeof(out->s), &s[skip], (size_t)(coord_size));
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Bit length of a big-endian unsigned integer
 *
 * @param[in] a The integer
 * @param[in] len Length of @p a in bytes
 * @return Number of significant bits (0 for zero)
 */
static uint32_t ecdsa_bit_length(const uint8_t *a, uint32_t len)
{
    uint32_t i = 0U;
    uint32_t bits = 0U;

    for (i = 0U; (i < len) && (bits == 0U); i += 1U) {
        if (a[i] != 0U) {
            uint32_t top = (uint32_t)a[i];
            bits = (len - i) * 8U;
            while ((top & 0x80U) == 0U) {
                top <<= 1U;
                bits -= 1U;
            }
        }
    }
    return bits;
}

/**
 * @internal
 * @brief Convert a message digest to the ECDSA integer e, reduced mod n
 *
 * SEC 1 v2 section 4.1.3 step 5 / FIPS 186-5 section 6.4.1: e is the leftmost
 * bitlen(n) bits of the digest. For every supported curve except secp224k1 the
 * order fills its top byte, so this is plain byte truncation; secp224k1 has a
 * 225-bit order and needs the extra bit shift.
 *
 * @param[out] e Receives e mod n (@p nlen bytes, big-endian)
 * @param[in] digest The digest
 * @param[in] digest_len Length of @p digest in bytes
 * @param[in] n The group order
 * @param[in] nlen Length of @p n in bytes
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
/* NOLINTBEGIN(bugprone-easily-swappable-parameters) */
static noxtls_return_t ecdsa_digest_to_scalar(uint8_t *e, const uint8_t *digest, uint32_t digest_len,
                                              const uint8_t *n, uint32_t nlen)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    const uint32_t n_bits = ecdsa_bit_length(n, nlen);
    uint32_t take = digest_len;
    uint32_t shift = 0U;
    uint32_t i = 0U;

    noxtls_secure_zero(e, (size_t)nlen);
    if ((digest_len * 8U) > n_bits) {
        take = (n_bits + 7U) / 8U;
        shift = (take * 8U) - n_bits;
    }
    if (take > nlen) {
        take = nlen;
    }
    noxtls_copy_u8(&e[nlen - take], (size_t)take, digest, (size_t)take);
    for (i = 0U; i < shift; i += 1U) {
        (void)noxtls_bn_rshift1(e, nlen);
    }

    if (ecdsa_order_is_p256(n, nlen) != 0) {
        p256_scalar_reduce32(e, e);
    } else if (noxtls_bn_cmp(e, n, nlen) >= 0) {
        rc = noxtls_bn_mod(e, e, nlen, n, nlen);
    } else {
        /* MISRA 15.7: already reduced */
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(e, (size_t)nlen);
    }
    return rc;
}

/**
 * @internal
 * @brief result = u * P for a scalar u (0 <= u < n) of nlen bytes
 *
 * noxtls_ecc_point_multiply() takes a coordinate-sized scalar. When the order is
 * one byte longer than a coordinate (secp224k1) u can exceed 2^(8*size); then
 * u*P = -((n - u)*P), and n - u < 2^(8*size) because n < 2^(8*size + 1).
 *
 * @param[out] result The product
 * @param[in] u The scalar (@p nlen bytes, big-endian)
 * @param[in] nlen Length of the group order in bytes (>= curve->size)
 * @param[in] point The point
 * @param[in] curve The curve
 * @return NOXTLS_RETURN_SUCCESS on success, otherwise an error code
 */
static noxtls_return_t ecdsa_point_mul_order_scalar(ecc_point_t *result, const uint8_t *u, uint32_t nlen,
                                                    const ecc_point_t *point, const ecc_curve_params_t *curve)
{
    const uint32_t size = curve->size;
    const uint32_t extra = nlen - size;
    uint8_t neg_u[ECC_MAX_KEY_SIZE];
    uint8_t neg_y[ECC_MAX_KEY_SIZE];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((extra == 0U) || (noxtls_bn_is_zero(u, extra) != 0)) {
        return noxtls_ecc_point_multiply_public(result, &u[extra], point, curve);
    }

    noxtls_secure_zero(neg_u, sizeof(neg_u));
    noxtls_secure_zero(neg_y, sizeof(neg_y));
    (void)noxtls_bn_sub(neg_u, curve->n, u, nlen);
    if (noxtls_bn_is_zero(neg_u, extra) == 0) {
        /* u >= n or n >= 2^(8*size + 1): not a valid reduced scalar for this curve. */
        return NOXTLS_RETURN_FAILED;
    }
    rc = noxtls_ecc_point_multiply_public(result, &neg_u[extra], point, curve);
    if ((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_bn_is_zero(result->y, size) == 0)) {
        (void)noxtls_bn_sub(neg_y, curve->p, result->y, size);
        noxtls_copy_u8(result->y, sizeof(result->y), neg_y, (size_t)size);
    }
    return rc;
}

/* Constant-time modular multiply out = a * b mod mod (all len bytes): uses platform
 * hardware mod_mul hook when available, otherwise software multiply + constant-time reduce. */
/**
 * @internal
 * @brief ECDSA bignum mul mod constant-time.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 * @param mod Mod input.
 * @param len Length in bytes or elements.
 * @param prod_scratch Prod scratch parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_bn_mul_mod_ct(uint8_t *out,
                                           const uint8_t *a,
                                           const uint8_t *b,
                                           const uint8_t *mod,
                                           uint32_t len,
                                           uint8_t *prod_scratch)
{
    noxtls_return_t rc = noxtls_bn_platform_try_mod_mul(out, a, len, b, len, mod, len);
    if (rc != NOXTLS_RETURN_NOT_SUPPORTED) {
        return rc;
    }
    rc = noxtls_bn_mul(prod_scratch, a, len, b, len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_bn_mod_ct(out, prod_scratch, len * 2U, mod, len);
    }
    return rc;
}

/**
 * @internal
 * @brief Low-heap constant-time modular inverse modulo prime order n via Fermat (a^(n - 2) mod n).
 *
 * Uses square-and-multiply over the public exponent n - 2 with ecdsa_bn_mul_mod_ct(),
 * avoiding the large Montgomery precomputation table so embedded peak heap stays minimal
 * while keeping zero secret-dependent control flow or memory accesses.
 *
 * @param[out] out          Inverse result (nlen bytes; 0 if a == 0 mod n).
 * @param[in]  a            Value to invert (nlen bytes, reduced < n).
 * @param[in]  n            Odd prime curve order (nlen bytes, n > 2).
 * @param[in]  nlen         Byte length of n (1..ECC_MAX_KEY_SIZE).
 * @param[in]  prod_scratch Caller scratch buffer (at least 2 * nlen bytes).
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on allocation failure.
 */
static noxtls_return_t ecdsa_bn_mod_inv_fermat_ct(uint8_t *out,
                                                  const uint8_t *a,
                                                  const uint8_t *n,
                                                  uint32_t nlen,
                                                  uint8_t *prod_scratch)
{
    uint8_t exp[ECC_MAX_KEY_SIZE];
    uint8_t acc[ECC_MAX_KEY_SIZE];
    uint8_t base[ECC_MAX_KEY_SIZE];
    uint32_t i = 0U;
    uint32_t borrow = 2U;
    uint32_t started = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((nlen == 0U) || (nlen > ECC_MAX_KEY_SIZE) || ((n[nlen - 1U] & 1U) == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    noxtls_secure_zero(exp, sizeof(exp));
    noxtls_secure_zero(acc, sizeof(acc));
    noxtls_secure_zero(base, sizeof(base));
    noxtls_copy_u8(exp, sizeof(exp), n, (size_t)nlen);
    for (i = nlen; i > 0U; i -= 1U) {
        const uint32_t d = (uint32_t)exp[i - 1U] - borrow;
        exp[i - 1U] = (uint8_t)(d & 0xFFU);
        borrow = (d >> 31U) & 1U;
    }
    noxtls_copy_u8(base, sizeof(base), a, (size_t)nlen);
    acc[nlen - 1U] = 0x01U;

    for (i = 0U; (i < (nlen * 8U)) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        const uint32_t bit = ((uint32_t)exp[i >> 3U] >> (7U - (i & 7U))) & 1U;
        if (started != 0U) {
            rc = ecdsa_bn_mul_mod_ct(acc, acc, acc, n, nlen, prod_scratch);
        }
        if ((rc == NOXTLS_RETURN_SUCCESS) && (bit != 0U)) {
            rc = ecdsa_bn_mul_mod_ct(acc, acc, base, n, nlen, prod_scratch);
            started = 1U;
        }
    }

    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(out, (size_t)nlen, acc, (size_t)nlen);
    } else {
        noxtls_secure_zero(out, (size_t)nlen);
    }
    noxtls_secure_zero(exp, sizeof(exp));
    noxtls_secure_zero(acc, sizeof(acc));
    noxtls_secure_zero(base, sizeof(base));
    return rc;
}

/**
 * @internal
 * @brief k^-1 mod n computed as (k * b)^-1 * b for a fresh random b in [1, n-1].
 *
 * Uses constant-time Fermat inversion in software (p256_scalar_inv_mod_ct for P-256,
 * ecdsa_bn_mod_inv_fermat_ct for other prime orders) combined with multiplicative
 * blinding by a fresh PKC DRBG mask b (also protecting optional hardware PKA hooks).
 *
 * @param[out] k_inv The inverse (nlen bytes)
 * @param[in] k The nonce (nlen bytes, 1..n-1)
 * @param[in] n The group order
 * @param[in] nlen Length of n in bytes
 * @param[in] is_p256 1 when n is the P-256 order
 * @return NOXTLS_RETURN_SUCCESS, or an error (the output is wiped)
 */
static ECDSA_NOINLINE noxtls_return_t ecdsa_nonce_inverse_blinded(uint8_t *k_inv, const uint8_t *k,
                                                                  const uint8_t *n, uint32_t nlen,
                                                                  int is_p256)
{
    uint8_t b[ECC_MAX_KEY_SIZE];
    uint8_t kb[ECC_MAX_KEY_SIZE];
    uint8_t prod[ECC_MAX_KEY_SIZE * 2U];
    uint32_t tries = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((nlen == 0U) || (nlen > ECC_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero(b, sizeof(b));
    noxtls_secure_zero(kb, sizeof(kb));
    noxtls_secure_zero(prod, sizeof(prod));
    for (tries = 0U; tries < 8U; tries += 1U) {
        /* b uniform-ish in [0, n-1]: draw nlen bytes and reduce (bias negligible, b is
         * only a mask); b == 0 is redrawn. */
        rc = ecdsa_drbg_generate_bits(prod, nlen * 8U);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        if (is_p256 != 0) {
            p256_scalar_reduce32(b, prod);      /* b < 2^256 < 2n: one conditional subtraction */
        } else {
            rc = noxtls_bn_mod_ct(b, prod, nlen, n, nlen);
        }
        if (rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        if (noxtls_bn_is_zero(b, nlen) != 0) {
            rc = NOXTLS_RETURN_FAILED;
            continue;
        }
        /* kb = k * b mod n */
        if (is_p256 != 0) {
            (void)p256_scalar_mul_mod(kb, k, b);
        } else {
            rc = ecdsa_bn_mul_mod_ct(kb, k, b, n, nlen, prod);  /* k * b: secret */
            if (rc != NOXTLS_RETURN_SUCCESS) {
                break;
            }
        }
        /* k_inv = (k * b)^-1 * b mod n.
         * Use hardware modular inverse on the blinded scalar kb if present; in software,
         * always use constant-time Fermat inversion (defense-in-depth alongside blinding,
         * with zero secret-dependent branches even if blinding entropy were ever weak). */
        rc = noxtls_bn_platform_try_mod_inv(k_inv, kb, nlen, n, nlen);
        if (rc == NOXTLS_RETURN_NOT_SUPPORTED) {
            if (is_p256 != 0) {
                p256_scalar_inv_mod_ct(k_inv, kb);
                rc = NOXTLS_RETURN_SUCCESS;
            } else {
                rc = ecdsa_bn_mod_inv_fermat_ct(k_inv, kb, n, nlen, prod);
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            if (is_p256 != 0) {
                (void)p256_scalar_mul_mod(k_inv, k_inv, b);
            } else {
                rc = ecdsa_bn_mul_mod_ct(k_inv, k_inv, b, n, nlen, prod);  /* k^-1: secret */
            }
        }
        break;
    }
    noxtls_secure_zero(b, sizeof(b));
    noxtls_secure_zero(kb, sizeof(kb));
    noxtls_secure_zero(prod, sizeof(prod));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(k_inv, (size_t)nlen);
    }
    return rc;
}

#if NOXTLS_FEATURE_HMAC_DRBG
/* RFC 6979 nonce generator state (an HMAC_DRBG without reseed). */
typedef struct
{
    uint8_t K[NOXTLS_HMAC_DRBG_MAX_OUTLEN];
    uint8_t V[NOXTLS_HMAC_DRBG_MAX_OUTLEN];
    noxtls_hash_algos_t hash_algo;
    uint32_t hlen;
    uint32_t used;          /* non-zero once a candidate has been produced */
} ecdsa_nonce_gen_t;

/**
 * @internal
 * @brief ECDSA nonce hash len.
 * @param hash_algo Hash algorithm identifier.
 * @return Computed result or status value.
 */
static uint32_t ecdsa_nonce_hash_len(noxtls_hash_algos_t hash_algo)
{
    uint32_t len = 0U;

    if (hash_algo == NOXTLS_HASH_SHA_256) {
        len = 32U;
    } else if (hash_algo == NOXTLS_HASH_SHA_384) {
        len = 48U;
    } else if (hash_algo == NOXTLS_HASH_SHA_512) {
        len = 64U;
    } else if (hash_algo == NOXTLS_HASH_SHA_224) {
        len = 28U;
    } else if (hash_algo == NOXTLS_HASH_SHA1) {
        len = 20U;
    } else if (hash_algo == NOXTLS_HASH_MD5) {
        len = 16U;
    } else {
        /* MISRA 15.7: not an HMAC digest */
    }
    return len;
}

/* HMAC digest for a precomputed digest of unknown origin: chosen by its length. */
/**
 * @internal
 * @brief ECDSA nonce hash for digest.
 * @param digest_len Message digest length in bytes.
 * @return Result value.
 */
static noxtls_hash_algos_t ecdsa_nonce_hash_for_digest(uint32_t digest_len)
{
    noxtls_hash_algos_t algo = NOXTLS_HASH_SHA_256;

#if NOXTLS_FEATURE_SHA1
    if (digest_len == 20U) {
        algo = NOXTLS_HASH_SHA1;
    }
#endif
#if NOXTLS_FEATURE_SHA224
    if (digest_len == 28U) {
        algo = NOXTLS_HASH_SHA_224;
    }
#endif
#if NOXTLS_FEATURE_SHA384
    if (digest_len == 48U) {
        algo = NOXTLS_HASH_SHA_384;
    }
#endif
#if NOXTLS_FEATURE_SHA512
    if (digest_len == 64U) {
        algo = NOXTLS_HASH_SHA_512;
    }
#endif
    return algo;
}

/**
 * @internal
 * @brief Seed the generator (RFC 6979 3.2 steps b-g).
 *
 * With @p z this is the hedged construction of draft-irtf-cfrg-det-sigs-with-noise
 * section 4: HMAC input V || tag || Z || pad || int2octets(x) || pad || bits2octets(h1),
 * each pad filling up to the next multiple of the hash block size.
 *
 * @param[out] gen Generator state
 * @param[in] hash_algo HMAC digest
 * @param[in] x Private key, @p x_len octets (left padded to @p nlen here)
 * @param[in] h bits2octets(h1), @p nlen octets
 * @param[in] z Additional randomness (NULL for deterministic ECDSA)
 * @param x_len X len in bytes.
 * @param nlen Nlen parameter.
 * @param z_len Z len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_nonce_seed(ecdsa_nonce_gen_t *gen, noxtls_hash_algos_t hash_algo,
                                        const uint8_t *x, uint32_t x_len, const uint8_t *h, uint32_t nlen,
                                        const uint8_t *z, uint32_t z_len)
{
    noxtls_drbg_seg_t segs[6];
    const uint32_t hlen = ecdsa_nonce_hash_len(hash_algo);
    const uint32_t block = (hlen > 32U) ? 128U : 64U;
    uint32_t count = 0U;
    uint32_t i;

    if (hlen == 0U) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    noxtls_secure_zero(gen, sizeof(*gen));
    gen->hash_algo = hash_algo;
    gen->hlen = hlen;
    for (i = 0U; i < hlen; i += 1U) {
        gen->V[i] = 0x01U;
    }
    if (z != NULL) {
        segs[count].data = z;
        segs[count].len = z_len;
        count += 1U;
        segs[count].data = NULL;
        segs[count].len = (block - ((hlen + 1U + z_len) % block)) % block;
        count += 1U;
    }
    segs[count].data = NULL;
    segs[count].len = nlen - x_len;
    count += 1U;
    segs[count].data = x;
    segs[count].len = x_len;
    count += 1U;
    if (z != NULL) {
        segs[count].data = NULL;
        segs[count].len = (block - (nlen % block)) % block;
        count += 1U;
    }
    segs[count].data = h;
    segs[count].len = nlen;
    count += 1U;
    return noxtls_hmac_drbg_core_update(gen->K, gen->V, hash_algo, hlen, segs, count);
}

/**
 * @internal
 * @brief Next nonce in [1, n-1] (RFC 6979 3.2 step h).
 *
 * @p k receives nlen octets. For secp224k1, whose order is one octet longer than a
 * coordinate, candidates of 2^224 or more are also rejected (probability 2^-111 of
 * differing from RFC 6979).
 * @param gen Gen parameter.
 * @param k K parameter.
 * @param n N input.
 * @param nlen Nlen parameter.
 * @param extra Extra parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_nonce_next(ecdsa_nonce_gen_t *gen, uint8_t *k,
                                        const uint8_t *n, uint32_t nlen, uint32_t extra)
{
    const uint32_t shift = (nlen * 8U) - ecdsa_bit_length(n, nlen);
    uint32_t attempt;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    for (attempt = 0U; (attempt < 100U) && (rc == NOXTLS_RETURN_SUCCESS); attempt += 1U) {
        uint32_t i;
        uint32_t nonzero = 0U;
        uint32_t high = 0U;
        uint32_t borrow = 0U;

        if (gen->used != 0U) {
            /* K = HMAC_K(V || 0x00), V = HMAC_K(V) */
            rc = noxtls_hmac_drbg_core_update(gen->K, gen->V, gen->hash_algo, gen->hlen, NULL, 0U);
        }
        gen->used = 1U;
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_drbg_core_generate(gen->K, gen->V, gen->hash_algo, gen->hlen, k, nlen);
        }
        if (rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        /* bits2int: keep the leftmost qlen bits. */
        for (i = 0U; i < shift; i += 1U) {
            (void)noxtls_bn_rshift1(k, nlen);
        }
        for (i = nlen; i > 0U; i -= 1U) {
            uint32_t diff = ((uint32_t)k[i - 1U] - (uint32_t)n[i - 1U]) - borrow;
            borrow = (diff >> 8U) & 1U;
            nonzero |= (uint32_t)k[i - 1U];
        }
        for (i = 0U; i < extra; i += 1U) {
            high |= (uint32_t)k[i];
        }
        if ((borrow != 0U) && (nonzero != 0U) && (high == 0U)) {
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    noxtls_secure_zero(k, (size_t)nlen);
    return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_FAILED : rc;
}
#endif /* NOXTLS_FEATURE_HMAC_DRBG */

/*
 * Nonce selection of one signature: mode, HMAC digest and optional caller-supplied
 * noise for the hedged mode. allow_hw permits the accelerator port, which brings its
 * own nonce source.
 */
typedef struct
{
    noxtls_ecdsa_nonce_t mode;
    noxtls_hash_algos_t hash_algo;
    const uint8_t *noise;
    uint32_t noise_len;
    uint8_t allow_hw;
    const uint8_t *k_fixed;        /* restartable signing: the nonce, nlen octets, and */
    const ecc_point_t *kg_fixed;   /* k * G computed in earlier calls */
} ecdsa_nonce_opt_t;

/**
 * @internal
 * @brief Common exit for noxtls_ecdsa_sign()
 *
 * Wipes and frees the scratch block (it holds the nonce k and k^-1, either of
 * which reveals the private key together with the signature) and, on failure,
 * wipes the signature so a caller never sees a partial or invalid (r, s).
 *
 * @param[in] scratch The scratch block (may be NULL)
 * @param[in] scratch_len Length of @p scratch in bytes
 * @param[out] signature The signature output
 * @param[in] rc The result to report
 * @param[in] sign_t0 Start timestamp for timing diagnostics
 * @return @p rc
 */
static noxtls_return_t ecdsa_sign_finish(uint8_t *scratch, size_t scratch_len,
                                         ecdsa_signature_t *signature,
                                         noxtls_return_t rc, uint64_t sign_t0)
{
    if (scratch != NULL) {
        noxtls_secure_zero(scratch, scratch_len);
        (void)noxtls_free(scratch);
    }
    if ((rc != NOXTLS_RETURN_SUCCESS) && (signature != NULL)) {
        noxtls_secure_zero(signature->r, sizeof(signature->r));
        noxtls_secure_zero(signature->s, sizeof(signature->s));
    }
    NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_rc, (int32_t)rc);
    ECDSA_TIMING_SET(total_us, ecdsa_profile_elapsed_us(sign_t0));
    return rc;
}

/**
 * @brief ECDSA Signature Generation
 * 
 * Algorithm:
 * 1. Hash the noxtls_message: h = HASH(noxtls_message)
 * 2. Generate random nonce k in [1, n-1]
 * 3. Compute (x, y) = k * G
 * 4. r = x mod n (if r == 0U, go to step 2)
 * 5. s = k^-1U * (h + r * d) mod n (if s == 0U, go to step 2)
 * 6. Signature is (r, s)
 *
 * @param key ECC key
 * @param noxtls_message Message to sign
 * @param message_len Length of the noxtls_message
 * @param signature ECDSA signature structure
 * @param hash_algo Hash algorithm
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if key is NULL
 */
/*
 * Internal hash_algo flag: the input of the sign / verify core is already the message digest
 * (1..64 bytes). Never a valid noxtls_hash_algos_t value; the public message APIs reject it.
 */
#define ECDSA_INPUT_IS_DIGEST ((noxtls_hash_algos_t)0x80000000U)

static noxtls_return_t ecdsa_verify_core(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len,
                                         const ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo);

/**
 * @internal
 * @brief h = HASH(message), or h = message itself when @p hash_algo carries ECDSA_INPUT_IS_DIGEST.
 * @param hash Hash digest buffer.
 * @param hash_len Hash digest length in bytes.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_hash_or_digest(uint8_t *hash, uint32_t *hash_len,
                                            const uint8_t *noxtls_message, uint32_t message_len,
                                            noxtls_hash_algos_t hash_algo)
{
    if ((hash_algo & ECDSA_INPUT_IS_DIGEST) == 0U) {
        return ecdsa_hash_message(hash, hash_len, noxtls_message, message_len, hash_algo);
    }
    if ((noxtls_message == NULL) || (message_len == 0U) || (message_len > 64U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_copy_u8(hash, 64U, noxtls_message, (size_t)message_len);
    *hash_len = message_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Non-zero when the private scalar @p d (size octets) is in [1, n - 1].
 *
 * Constant time in @p d. An order longer than the scalar (secp224k1) is above every
 * value of d.
 * @param d D input.
 * @param n N input.
 * @param size Size in bytes or limbs.
 * @param nlen Nlen parameter.
 * @return Computed result or status value.
 */
static int32_t ecdsa_private_scalar_valid(const uint8_t *d, const uint8_t *n, uint32_t size, uint32_t nlen)
{
    uint32_t any = 0U;
    uint32_t borrow = 0U;
    uint32_t i;

    for (i = size; i > 0U; i -= 1U) {
        const uint32_t diff = (uint32_t)d[i - 1U] - (uint32_t)n[(nlen - size) + (i - 1U)] - borrow;

        any |= (uint32_t)d[i - 1U];
        borrow = diff >> 31U;
    }
    return ((any != 0U) && ((nlen > size) || (borrow != 0U))) ? 1 : 0;
}

/**
 * @internal
 * @brief ECDSA signature over HASH(message), or over a precomputed digest (ECDSA_INPUT_IS_DIGEST);
 *        shared by noxtls_ecdsa_sign() and noxtls_ecdsa_sign_digest().
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @param opt Opt input.
 * @param nonce_state Nonce state parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_sign_body(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len,
                                       ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo,
                                       const ecdsa_nonce_opt_t *opt, void *nonce_state)
{
    uint8_t hash_fast[64];
    uint8_t h_fast[ECC_MAX_KEY_SIZE];
    uint32_t hash_fast_len = 0U;
    uint8_t *scratch = NULL;
    size_t scratch_len = 0U;
    uint8_t *hash = NULL;
    uint8_t *k = NULL;
    uint8_t *k_inv = NULL;
    uint8_t *h = NULL;
    uint8_t *r_w = NULL;        /* r as an nlen-byte value mod n */
    uint8_t *r_times_d = NULL;
    uint8_t *sum_tmp = NULL;
    uint8_t *h_plus_rd = NULL;
    uint8_t *s_product = NULL;  /* k_inv * h_plus_rd is 2*nlen bytes; must not write into signature->s */
    uint8_t *s_w = NULL;        /* s as an nlen-byte value mod n */
    ecc_point_t kG;
    uint32_t size = 0U;
    uint32_t nlen = 0U;         /* length of the order n (> size only for secp224k1) */
    uint32_t extra = 0U;        /* nlen - size */
    uint32_t max_attempts = 100U;
    uint32_t attempt = 0U;
    int is_p256 = 0;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    uint64_t sign_t0 = 0U;
    uint64_t step_t0 = 0U;
#if NOXTLS_FEATURE_HMAC_DRBG
    ecdsa_nonce_gen_t *nonce_gen = (ecdsa_nonce_gen_t *)nonce_state;
#else
    (void)nonce_state;
#endif
    NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_rc, (int32_t)NOXTLS_RETURN_SUCCESS);
    NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 1U);

    if ((key == NULL) || (noxtls_message == NULL) || (signature == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_FEATURE_ATECC608
    /* Key held by a crypto provider (secure element): the private scalar is not in host memory. */
    if (noxtls_ecc_opaque_is_bound(key) != 0) {
        /* The secure element chooses the nonce. */
        if (opt->allow_hw == 0U) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        return noxtls_ecc_opaque_ecdsa_sign(key, noxtls_message, message_len, signature,
                                            ((hash_algo & ECDSA_INPUT_IS_DIGEST) != 0U) ? NOXTLS_CRYPTO_HASH_PREHASHED : (uint32_t)hash_algo);
    }
#endif

    if((key->curve == NULL) || (key->d == NULL) || (key->curve->n == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }

    size = key->curve->size;
    nlen = noxtls_ecc_curve_order_size(key->curve);
    if ((size == 0U) || (size > ECC_MAX_KEY_SIZE) || (nlen < size) || (nlen > ECC_MAX_KEY_SIZE)) {
        NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_rc, (int32_t)NOXTLS_RETURN_FAILED);
        return NOXTLS_RETURN_FAILED;
    }
    extra = nlen - size;
    /* A key that was only initialised holds d = 0: nothing may be signed with it. */
    if (ecdsa_private_scalar_valid(key->d, key->curve->n, size, nlen) == 0) {
        NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_rc, (int32_t)NOXTLS_RETURN_INVALID_PARAM);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    is_p256 = ecdsa_order_is_p256(key->curve->n, nlen);
    noxtls_secure_zero((hash_fast), sizeof(hash_fast));
    noxtls_secure_zero((h_fast), sizeof(h_fast));
    ECDSA_TIMING_RESET();
    sign_t0 = ecdsa_profile_now_us();

    /* Step 1: hash once on stack so accelerator can bypass software allocations/loops. */
    step_t0 = ecdsa_profile_now_us();
    rc = ecdsa_hash_or_digest(hash_fast, &hash_fast_len, noxtls_message, message_len, hash_algo);
    ECDSA_TIMING_SET(hash_prepare_us, ecdsa_profile_elapsed_us(step_t0));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_rc, (int32_t)rc);
        return rc;
    }
    rc = ecdsa_digest_to_scalar(h_fast, hash_fast, hash_fast_len, key->curve->n, nlen);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return ecdsa_sign_finish(NULL, 0U, signature, rc, sign_t0);
    }

    /* Fast backend path (platform hook) before software math hot loop. */
    step_t0 = ecdsa_profile_now_us();
    rc = (opt->allow_hw != 0U) ? noxtls_ecdsa_sign_accel_port(key, h_fast, nlen, signature) :
         NOXTLS_RETURN_NOT_SUPPORTED;
    ECDSA_TIMING_SET(accel_port_us, ecdsa_profile_elapsed_us(step_t0));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 9U);
        ECDSA_TIMING_SET(total_us, ecdsa_profile_elapsed_us(sign_t0));
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Allocate one contiguous scratch block to reduce allocator overhead in hot path. */
    {
        size_t off = 0U;
        scratch_len = (size_t)(64U + ((size_t)nlen * 10U) + ((size_t)size * 2U) + 2U);
        scratch = (uint8_t *)NOXTLS_CALLOC(scratch_len, 1U);
        if (scratch == NULL) {
            NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 2U);
            return ecdsa_sign_finish(NULL, 0U, signature, NOXTLS_RETURN_FAILED, sign_t0);
        }
        hash = &scratch[off];
        off += 64U;
        k = &scratch[off];
        off += (size_t)nlen;
        k_inv = &scratch[off];
        off += (size_t)nlen;
        h = &scratch[off];
        off += (size_t)nlen;
        r_w = &scratch[off];
        off += (size_t)nlen;
        r_times_d = &scratch[off];
        off += ((size_t)nlen + (size_t)size);
        sum_tmp = &scratch[off];
        off += ((size_t)nlen + 1U);
        /* h + r*d can be up to 2n-2, so we need nlen + 1U bytes to avoid dropping carry in add */
        h_plus_rd = &scratch[off];
        off += ((size_t)nlen + 1U);
        s_product = &scratch[off];
        off += ((size_t)nlen * 2U);
        s_w = &scratch[off];
        off += (size_t)nlen;
        (void)off;
    }

    /* Initialize signature structure */
    (void)noxtls_ecc_point_init(&kG, size);
    noxtls_copy_u8((uint8_t *)(hash), sizeof(hash_fast), (const uint8_t *)(hash_fast), sizeof(hash_fast));
    noxtls_copy_u8(h, (size_t)nlen, h_fast, (size_t)(nlen));

#if NOXTLS_FEATURE_ECC_RESTARTABLE
    if (opt->k_fixed != NULL) {
        max_attempts = 1U;
    }
#endif

#if NOXTLS_FEATURE_HMAC_DRBG
    if ((opt->mode != NOXTLS_ECDSA_NONCE_RANDOM) && (opt->k_fixed == NULL)) {
        uint8_t z[ECC_MAX_KEY_SIZE];
        const uint8_t *noise = NULL;
        uint32_t noise_len = 0U;

        rc = NOXTLS_RETURN_SUCCESS;
        if (opt->mode == NOXTLS_ECDSA_NONCE_HEDGED) {
            noise = opt->noise;
            noise_len = opt->noise_len;
            if (noise == NULL) {
                noise = z;
                noise_len = nlen;
                rc = ecdsa_drbg_generate_bits(z, nlen * 8U);
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ecdsa_nonce_seed(nonce_gen, opt->hash_algo, key->d, size, h, nlen, noise, noise_len);
        }
        noxtls_secure_zero(z, sizeof(z));
        if (rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 3U);
            return ecdsa_sign_finish(scratch, scratch_len, signature, rc, sign_t0);
        }
    }
#endif
    /* No valid (r, s) yet: exhausting the retry loop must report failure. */
    rc = NOXTLS_RETURN_FAILED;

    /* Step 2-5: Generate signature with retry if r or s is zero */
    for (attempt = 0U; attempt < max_attempts; attempt += 1U) {
        ECDSA_TIMING_SET(attempts, attempt + 1U);
        /* Step 2: Generate random nonce k uniform in [1, n-1] (FIPS 186-5 A.3.2
         * rejection sampling, no modulo bias on any order). For secp224k1 k is drawn
         * from [1, 2^(8*size) - 1], which omits a 2^-111 fraction of [1, n-1] and
         * keeps k within the coordinate-sized scalar of noxtls_ecc_point_multiply(). */
        step_t0 = ecdsa_profile_now_us();
        if (opt->k_fixed != NULL) {
            noxtls_copy_u8(k, (size_t)nlen, opt->k_fixed, (size_t)nlen);
            rc = NOXTLS_RETURN_SUCCESS;
        } else
#if NOXTLS_FEATURE_HMAC_DRBG
        if (opt->mode != NOXTLS_ECDSA_NONCE_RANDOM) {
            rc = ecdsa_nonce_next(nonce_gen, k, key->curve->n, nlen, extra);
        } else
#endif
        {
            rc = noxtls_ecc_random_scalar(k, key->curve, NOXTLS_PKC_RNG_SLOT_ECDSA);
        }
        if (rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 3U);
            return ecdsa_sign_finish(scratch, scratch_len, signature, rc, sign_t0);
        }
        ECDSA_TIMING_ADD(nonce_generate_us, ecdsa_profile_elapsed_us(step_t0));

        /* Step 3: Compute (x, y) = k * G */
        step_t0 = ecdsa_profile_now_us();
        if (opt->kg_fixed != NULL) {
            noxtls_copy_u8(kG.x, sizeof(kG.x), opt->kg_fixed->x, (size_t)size);
            noxtls_copy_u8(kG.y, sizeof(kG.y), opt->kg_fixed->y, (size_t)size);
            rc = NOXTLS_RETURN_SUCCESS;
        } else {
            rc = noxtls_ecc_point_multiply(&kG, &k[extra], &key->curve->G, key->curve);
        }
        ECDSA_TIMING_ADD(base_point_mul_us, ecdsa_profile_elapsed_us(step_t0));
        if (rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 4U);
            return ecdsa_sign_finish(scratch, scratch_len, signature, rc, sign_t0);
        }

        /* Step 4: r = x mod n */
        step_t0 = ecdsa_profile_now_us();
        if (is_p256 != 0) {
            p256_scalar_reduce32(r_w, kG.x);
        } else {
            rc = noxtls_bn_mod_ct(r_w, kG.x, size, key->curve->n, nlen);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 4U);
                return ecdsa_sign_finish(scratch, scratch_len, signature, rc, sign_t0);
            }
        }
        ECDSA_TIMING_ADD(r_reduce_us, ecdsa_profile_elapsed_us(step_t0));

        /* If r == 0U, retry (x < p < 2^(8*size), so r always fits a coordinate) */
        if ((noxtls_bn_is_zero(r_w, nlen) != 0) ||
            ((extra != 0U) && (noxtls_bn_is_zero(r_w, extra) == 0))) {
            rc = NOXTLS_RETURN_FAILED;
            continue;
        }

        /* Step 5: s = k^-1U * (h + r * d) mod n */
        /* Compute k^-1 mod n */
        step_t0 = ecdsa_profile_now_us();
        rc = ecdsa_nonce_inverse_blinded(k_inv, k, key->curve->n, nlen, is_p256);
        ECDSA_TIMING_ADD(nonce_inv_us, ecdsa_profile_elapsed_us(step_t0));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 5U);
            NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_rc, (int32_t)rc);
            if (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
                return ecdsa_sign_finish(scratch, scratch_len, signature, rc, sign_t0);
            }
            continue;
        }

        /* Compute r * d */
        step_t0 = ecdsa_profile_now_us();
        if (is_p256 != 0) {
            (void)p256_scalar_mul_mod(r_times_d, r_w, key->d);
            p256_scalar_add_mod(h_plus_rd, h, r_times_d);
            (void)p256_scalar_mul_mod(s_w, k_inv, h_plus_rd);
        } else {
            /* Each bignum step can fail (allocation): a wrong s must never be
             * released, so any failure aborts the signature. */
            if (nlen == size) {
                rc = ecdsa_bn_mul_mod_ct(r_times_d, r_w, key->d, key->curve->n, nlen, s_product);
            } else {
                rc = noxtls_bn_mul(r_times_d, r_w, nlen, key->d, size);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    /* r * d is secret: constant-time reduction (issue 69) */
                    rc = noxtls_bn_mod_ct(r_times_d, r_times_d, nlen + size, key->curve->n, nlen);
                }
            }

            /* Compute (h + r * d) mod n in constant time: both operands are < n so
             * 0 <= sum < 2n and at most one conditional subtraction of n is needed. */
            if (rc == NOXTLS_RETURN_SUCCESS) {
                uint32_t carry = 0U;
                uint32_t borrow = 0U;
                uint32_t i = 0U;
                uint32_t sub_mask = 0U;
                for (i = 0U; i < nlen; i += 1U) {
                    uint32_t idx = (uint32_t)(nlen - 1U - i);
                    uint32_t sum = (uint32_t)h[idx] + (uint32_t)r_times_d[idx] + carry;
                    sum_tmp[idx] = (uint8_t)(sum & 0xFFU);
                    carry = sum >> 8U;
                }
                for (i = 0U; i < nlen; i += 1U) {
                    uint32_t idx = (uint32_t)(nlen - 1U - i);
                    uint32_t diff = (uint32_t)sum_tmp[idx] - (uint32_t)key->curve->n[idx] - borrow;
                    h_plus_rd[idx] = (uint8_t)(diff & 0xFFU);
                    borrow = (diff >> 31U) & 1U;
                }
                /* Subtract n when carry == 1 or sum_tmp >= n (borrow == 0). */
                sub_mask = (uint32_t)(0U - (carry | (borrow ^ 1U)));
                for (i = 0U; i < nlen; i += 1U) {
                    h_plus_rd[i] = (uint8_t)((h_plus_rd[i] & (uint8_t)sub_mask) |
                                             (sum_tmp[i] & (uint8_t)(~sub_mask)));
                }

                /* Compute s = k^-1U * (h + r * d) mod n */
                rc = ecdsa_bn_mul_mod_ct(s_w, k_inv, h_plus_rd, key->curve->n, nlen, s_product);
            }
            if (rc != NOXTLS_RETURN_SUCCESS) {
                NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 6U);
                return ecdsa_sign_finish(scratch, scratch_len, signature, rc, sign_t0);
            }
        }
        ECDSA_TIMING_ADD(s_compute_us, ecdsa_profile_elapsed_us(step_t0));

        /* If s == 0U, retry. Also retry when s does not fit the coordinate-sized
         * signature field (only possible for secp224k1, probability ~2^-111). */
        if ((noxtls_bn_is_zero(s_w, nlen) != 0) ||
            ((extra != 0U) && (noxtls_bn_is_zero(s_w, extra) == 0))) {
            rc = NOXTLS_RETURN_FAILED;
            continue;
        }
        noxtls_copy_u8(signature->r, sizeof(signature->r), &r_w[extra], (size_t)size);
        noxtls_copy_u8(signature->s, sizeof(signature->s), &s_w[extra], (size_t)size);

#if NOXTLS_ECDSA_SIGN_SELF_VERIFY
        /* Optional sign-time verification hardening against faulted signatures. */
        {
            step_t0 = ecdsa_profile_now_us();
            noxtls_return_t verify_rc = ecdsa_verify_core(key, noxtls_message, message_len, signature, hash_algo);
            ECDSA_TIMING_ADD(self_verify_us, ecdsa_profile_elapsed_us(step_t0));
            if (verify_rc != NOXTLS_RETURN_SUCCESS) {
                rc = NOXTLS_RETURN_FAILED;
                continue;
            }
        }
#endif

        /* Success! */
        NOXTLS_ECC_STATUS_SET(noxtls_ecdsa_sign_last_stage, 9U);
        return ecdsa_sign_finish(scratch, scratch_len, signature, NOXTLS_RETURN_SUCCESS, sign_t0);
    }

    /* Retry budget exhausted without a valid (r, s): never report success. */
    (void)rc;
    return ecdsa_sign_finish(scratch, scratch_len, signature, NOXTLS_RETURN_FAILED, sign_t0);
}

/* Run the signer and wipe the nonce generator on every exit. */
/**
 * @internal
 * @brief ECDSA sign core.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @param opt Opt input.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_sign_core(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len,
                                       ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo,
                                       const ecdsa_nonce_opt_t *opt)
{
    noxtls_return_t rc;
#if NOXTLS_FEATURE_HMAC_DRBG
    ecdsa_nonce_gen_t nonce_gen;

    noxtls_secure_zero(&nonce_gen, sizeof(nonce_gen));
    rc = ecdsa_sign_body(key, noxtls_message, message_len, signature, hash_algo, opt, &nonce_gen);
    noxtls_secure_zero(&nonce_gen, sizeof(nonce_gen));
#else
    rc = ecdsa_sign_body(key, noxtls_message, message_len, signature, hash_algo, opt, NULL);
#endif
    return rc;
}

/* Validate a requested nonce mode and fill the signing options. */
/**
 * @internal
 * @brief ECDSA nonce options.
 * @param opt Opt parameter.
 * @param mode Mode parameter.
 * @param nonce_hash Nonce hash parameter.
 * @param allow_hw Allow hw parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_nonce_options(ecdsa_nonce_opt_t *opt, noxtls_ecdsa_nonce_t mode,
                                           noxtls_hash_algos_t nonce_hash, uint8_t allow_hw)
{
    if ((mode != NOXTLS_ECDSA_NONCE_RANDOM) && (mode != NOXTLS_ECDSA_NONCE_DETERMINISTIC) &&
        (mode != NOXTLS_ECDSA_NONCE_HEDGED)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#if !NOXTLS_FEATURE_HMAC_DRBG
    if (mode != NOXTLS_ECDSA_NONCE_RANDOM) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    opt->mode = mode;
    opt->hash_algo = nonce_hash;
    opt->noise = NULL;
    opt->noise_len = 0U;
    opt->allow_hw = allow_hw;
    opt->k_fixed = NULL;
    opt->kg_fixed = NULL;
    return NOXTLS_RETURN_SUCCESS;
}

/* HMAC digest used with a precomputed digest when the caller does not name one. */
/**
 * @internal
 * @brief ECDSA default digest hash.
 * @param digest_len Message digest length in bytes.
 * @return Result value.
 */
static noxtls_hash_algos_t ecdsa_default_digest_hash(uint32_t digest_len)
{
#if NOXTLS_FEATURE_HMAC_DRBG
    return ecdsa_nonce_hash_for_digest(digest_len);
#else
    (void)digest_len;
    return NOXTLS_HASH_SHA_256;
#endif
}

/**
 * @brief ECDSA sign.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo)
{
    ecdsa_nonce_opt_t opt;
    noxtls_return_t rc;

    if ((hash_algo & ECDSA_INPUT_IS_DIGEST) != 0U) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    rc = ecdsa_nonce_options(&opt, NOXTLS_ECDSA_NONCE_MODE, hash_algo, 1U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecdsa_sign_core(key, noxtls_message, message_len, signature, hash_algo, &opt);
    }
    return rc;
}

/**
 * @brief ECDSA sign ex.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @param nonce_mode Nonce mode parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign_ex(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len,
                                     ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo,
                                     noxtls_ecdsa_nonce_t nonce_mode)
{
    ecdsa_nonce_opt_t opt;
    noxtls_return_t rc;

    if ((hash_algo & ECDSA_INPUT_IS_DIGEST) != 0U) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    rc = ecdsa_nonce_options(&opt, nonce_mode, hash_algo,
                             (nonce_mode == NOXTLS_ECDSA_NONCE_RANDOM) ? 1U : 0U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecdsa_sign_core(key, noxtls_message, message_len, signature, hash_algo, &opt);
    }
    return rc;
}

/**
 * @brief ECDSA signature over a precomputed message digest.
 *
 * Same as noxtls_ecdsa_sign() with h = @p digest instead of HASH(message): the digest
 * (1..64 bytes) is truncated to the bit length of the group order as usual. Used where the
 * hash is computed incrementally (TLS 1.2 CertificateVerify over a running transcript).
 *
 * @param key ECC private key
 * @param digest Message digest
 * @param digest_len Digest length in bytes (1..64)
 * @param signature ECDSA signature structure
 * @return noxtls_return_t as noxtls_ecdsa_sign(); NOXTLS_RETURN_INVALID_PARAM for a bad digest length
 */
noxtls_return_t noxtls_ecdsa_sign_digest(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len, ecdsa_signature_t *signature)
{
    ecdsa_nonce_opt_t opt;
    noxtls_return_t rc = ecdsa_nonce_options(&opt, NOXTLS_ECDSA_NONCE_MODE,
                                             ecdsa_default_digest_hash(digest_len), 1U);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecdsa_sign_core(key, digest, digest_len, signature, ECDSA_INPUT_IS_DIGEST, &opt);
    }
    return rc;
}

/**
 * @brief ECDSA sign digest ex.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @param nonce_mode Nonce mode parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign_digest_ex(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len,
                                            ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo,
                                            noxtls_ecdsa_nonce_t nonce_mode)
{
    ecdsa_nonce_opt_t opt;
    noxtls_return_t rc = ecdsa_nonce_options(&opt, nonce_mode, hash_algo,
                                             (nonce_mode == NOXTLS_ECDSA_NONCE_RANDOM) ? 1U : 0U);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecdsa_sign_core(key, digest, digest_len, signature, ECDSA_INPUT_IS_DIGEST, &opt);
    }
    return rc;
}

/**
 * @brief ECDSA sign digest noise.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @param noise Noise input.
 * @param noise_len Noise len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign_digest_noise(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len,
                                               ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo,
                                               const uint8_t *noise, uint32_t noise_len)
{
    ecdsa_nonce_opt_t opt;
    noxtls_return_t rc;

    if (noise == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if ((noise_len == 0U) || (noise_len > 128U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = ecdsa_nonce_options(&opt, NOXTLS_ECDSA_NONCE_HEDGED, hash_algo, 0U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        opt.noise = noise;
        opt.noise_len = noise_len;
        rc = ecdsa_sign_core(key, digest, digest_len, signature, ECDSA_INPUT_IS_DIGEST, &opt);
    }
    return rc;
}

/**
 * @internal
 * @brief result = u1 * G + u2 * Q with two scalar multiplications and one add.
 *
 * Used where the joint multiplication does not apply (order longer than a coordinate,
 * or the ESP point-multiply accelerator). Out of line so its two points are not part
 * of noxtls_ecdsa_verify's frame on the common noxtls_ecc_point_muladd() path.
 * @param result Output result.
 * @param u1 U1 input.
 * @param u2 U2 input.
 * @param nlen Nlen parameter.
 * @param key Cryptographic key structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static ECDSA_NOINLINE noxtls_return_t ecdsa_verify_two_mults(ecc_point_t *result,
                                                             const uint8_t *u1, const uint8_t *u2,
                                                             uint32_t nlen, const ecc_key_t *key)
{
    ecc_point_t u1G;
    ecc_point_t u2Q;
    noxtls_return_t rc;

    (void)noxtls_ecc_point_init(&u1G, key->curve->size);
    (void)noxtls_ecc_point_init(&u2Q, key->curve->size);
    rc = ecdsa_point_mul_order_scalar(&u1G, u1, nlen, &key->curve->G, key->curve);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecdsa_point_mul_order_scalar(&u2Q, u2, nlen, &key->Q, key->curve);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecc_point_add(result, &u1G, &u2Q, key->curve);
    }
#ifdef NOXTLS_ECDSA_VERIFY_DEBUG
    (void)ecdsa_debug_hex("u1G.x", u1G.x, key->curve->size);
    (void)ecdsa_debug_hex("u2Q.x", u2Q.x, key->curve->size);
#endif
    return rc;
}

/**
 * @internal
 * @brief ECDSA Signature Verification
 *
 * Algorithm:
 * 1. Verify r and s are in [1, n-1]
 * 2. Hash the noxtls_message: h = HASH(noxtls_message)
 * 3. u1 = s^-1 * h mod n
 * 4. u2 = s^-1 * r mod n
 * 5. Compute (x, y) = u1 * G + u2 * Q
 * 6. v = x mod n
 * 7. Accept if v == r
 *
 * @param key ECC key
 * @param noxtls_message Message to verify
 * @param message_len Length of the noxtls_message
 * @param signature ECDSA signature structure
 * @param hash_algo Hash algorithm
 * @return noxtls_return_t NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if key is NULL
 */
static noxtls_return_t ecdsa_verify_core(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len,
                                         const ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo)
{
    uint8_t hash_fast[64];
    uint8_t h_fast[ECC_MAX_KEY_SIZE];
    uint32_t hash_fast_len = 0U;
    uint8_t *scratch = NULL;
    uint8_t *hash = NULL;
    uint8_t *h = NULL;
    uint8_t *s_inv = NULL;
    uint8_t *u1 = NULL;
    uint8_t *u2 = NULL;
    ecc_point_t result;  /* keep on stack: single output point */
    uint8_t *v = NULL;
    uint8_t r_w[ECC_MAX_KEY_SIZE];  /* r and s widened to the order length */
    uint8_t s_w[ECC_MAX_KEY_SIZE];
    uint32_t size = 0U;
    uint32_t nlen = 0U;
    uint32_t extra = 0U;
    int is_p256 = 0;
    int joint = 0;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    
    if ((key == NULL) || (noxtls_message == NULL) || (signature == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if (key->curve == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

#if !NOXTLS_FEATURE_NRF54_HW_ACCEL
    rc = noxtls_ecc_point_validate_public(&key->Q, key->curve);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
#endif
    
    size = key->curve->size;
    nlen = noxtls_ecc_curve_order_size(key->curve);
    if ((key->curve->n == NULL) || (size == 0U) || (size > ECC_MAX_KEY_SIZE) || (nlen < size) || (nlen > ECC_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_FAILED;
    }
    extra = nlen - size;
    is_p256 = ecdsa_order_is_p256(key->curve->n, nlen);
    /* r and s are coordinate-sized; compare and compute with them as nlen-byte
     * values because n is one byte longer than a coordinate for secp224k1. */
    noxtls_secure_zero(r_w, sizeof(r_w));
    noxtls_secure_zero(s_w, sizeof(s_w));
    noxtls_copy_u8(&r_w[extra], (size_t)size, signature->r, (size_t)size);
    noxtls_copy_u8(&s_w[extra], (size_t)size, signature->s, (size_t)size);
#ifdef NOXTLS_ECDSA_VERIFY_DEBUG
    (void)noxtls_debug_printf((const uint8_t *)"[ecdsa_verify] size=%u message_len=%u\n", (uint32_t)size, (uint32_t)message_len);
#endif

    /* Step 1: Verify r and s are in [1, n-1] */
    if ((noxtls_bn_is_zero(r_w, nlen) != 0) ||
       (noxtls_bn_cmp(r_w, key->curve->n, nlen) >= 0)) {
        rc = NOXTLS_RETURN_FAILED;
        if (scratch != NULL) {
            (void)noxtls_free(scratch);
        }

        return rc;
    }

    if ((noxtls_bn_is_zero(s_w, nlen) != 0) ||
       (noxtls_bn_cmp(s_w, key->curve->n, nlen) >= 0)) {
        rc = NOXTLS_RETURN_FAILED;
        if (scratch != NULL) {
            (void)noxtls_free(scratch);
        }

        return rc;
    }

    noxtls_secure_zero((hash_fast), sizeof(hash_fast));
    noxtls_secure_zero((h_fast), sizeof(h_fast));
    /* Step 2: Hash on stack first so accel path can avoid software allocations. */
    rc = ecdsa_hash_or_digest(hash_fast, &hash_fast_len, noxtls_message, message_len, hash_algo);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = ecdsa_digest_to_scalar(h_fast, hash_fast, hash_fast_len, key->curve->n, nlen);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Fast backend path (platform hook) before software verification math. */
    rc = noxtls_ecdsa_verify_accel_port(key, h_fast, nlen, signature);
    if ((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_FAILED)) {
        return rc;
    }
#if NOXTLS_FEATURE_NRF54_HW_ACCEL
    /* Hardware declined: validate public key on curve before software verification. */
    rc = noxtls_ecc_point_validate_public(&key->Q, key->curve);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
#endif

    /* Allocate one contiguous scratch block to reduce allocator overhead in software path. */
    {
        const size_t scratch_len = (size_t)(64U + ((size_t)nlen * 7U));
        size_t off = 0U;
        scratch = (uint8_t *)NOXTLS_CALLOC(scratch_len, 1U);
        if (scratch == NULL) {
            return NOXTLS_RETURN_FAILED;
        }
        hash = &scratch[off];
        off += 64U;
        h = &scratch[off];
        off += (size_t)nlen;
        s_inv = &scratch[off];
        off += (size_t)nlen;
        /* u1, u2 hold mul result (2*nlen bytes) before bn_mod; after mod, nlen-byte value in first bytes */
        u1 = &scratch[off];
        off += ((size_t)nlen * 2U);
        u2 = &scratch[off];
        off += ((size_t)nlen * 2U);
        v = &scratch[off];
        (void)off;
    }

    if ((hash == NULL) || (h == NULL) || (s_inv == NULL) || (u1 == NULL) || (u2 == NULL) || (v == NULL)) {
        rc = NOXTLS_RETURN_FAILED;
        if (scratch != NULL) {
            (void)noxtls_free(scratch);
        }

        return rc;
    }

    (void)noxtls_ecc_point_init(&result, size);
    noxtls_copy_u8((uint8_t *)(hash), sizeof(hash_fast), (const uint8_t *)(hash_fast), sizeof(hash_fast));
    noxtls_copy_u8(h, (size_t)nlen, h_fast, (size_t)(nlen));

#ifdef NOXTLS_ECDSA_VERIFY_DEBUG
    (void)noxtls_debug_printf((const uint8_t *)"[ecdsa_verify] hash_len=%u\n", (uint32_t)hash_fast_len);
    (void)ecdsa_debug_hex("h", h, size);
    (void)ecdsa_debug_hex("signature->r", signature->r, size);
    (void)ecdsa_debug_hex("signature->s", signature->s, size);
#endif

    /* Step 3: u1 = s^-1 * h mod n.
     * P-256 has a dedicated scalar inverse path that avoids the slower generic
     * big-number inverse used for larger/generic curves. */
    if (is_p256 != 0) {
        rc = ecdsa_mod_inv_prime(s_inv, s_w, key->curve->n, nlen);
    } else {
        rc = noxtls_bn_mod_inv(s_inv, s_w, nlen, key->curve->n, nlen);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        if (scratch != NULL) {
            (void)noxtls_free(scratch);
        }

        return rc;
    }
    if (is_p256 != 0) {
        (void)p256_scalar_mul_mod(u1, s_inv, h);
        (void)p256_scalar_mul_mod(u2, s_inv, r_w);
    } else {
        /* Try platform hardware mod_mul first; fall back to software mul + mod. */
        rc = noxtls_bn_platform_try_mod_mul(v, s_inv, nlen, h, nlen, key->curve->n, nlen);
        if (rc == NOXTLS_RETURN_NOT_SUPPORTED) {
            rc = noxtls_bn_mul(u1, s_inv, nlen, h, nlen);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_bn_mod(v, u1, nlen * 2U, key->curve->n, nlen);
            }
        }
        noxtls_copy_u8(u1, (size_t)nlen, v, (size_t)(nlen));

        /* Step 4: u2 = s^-1 * r mod n */
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_bn_platform_try_mod_mul(v, s_inv, nlen, r_w, nlen, key->curve->n, nlen);
            if (rc == NOXTLS_RETURN_NOT_SUPPORTED) {
                rc = noxtls_bn_mul(u2, s_inv, nlen, r_w, nlen);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    rc = noxtls_bn_mod(v, u2, nlen * 2U, key->curve->n, nlen);
                }
            }
        }
        noxtls_copy_u8(u2, (size_t)nlen, v, (size_t)(nlen));
        if (rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(scratch);
            return rc;
        }
    }
#ifdef NOXTLS_ECDSA_VERIFY_DEBUG
    (void)ecdsa_debug_hex("s_inv", s_inv, size);
    (void)ecdsa_debug_hex("u1", u1, size);
    (void)ecdsa_debug_hex("u2", u2, size);
#endif

    /* Step 5: Compute (x, y) = u1 * G + u2 * Q. u1 and u2 are public (derived from
     * the signature and the digest): the joint multiplication is variable time. */
    joint = (size == 32U) ? 1 : 0;
#if ECDSA_P384_USE_MULADD
    if (ecdsa_order_is_p384(key->curve->n, nlen) != 0) {
        joint = 1;
    }
#endif
    if ((joint != 0) && (extra == 0U)
#ifdef ESP_PLATFORM
        /* The ESP point-multiply accelerator only serves single multiplications. */
        && (noxtls_esp_hw_ecc_compiled_in() == 0)
#endif
       ) {
        rc = noxtls_ecc_point_muladd(&result, u1, &key->curve->G, u2, &key->Q, key->curve);
    } else {
        /* u1, u2 are nlen-byte values mod n (may exceed a coordinate for secp224k1). */
        rc = ecdsa_verify_two_mults(&result, u1, u2, nlen, key);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        if (scratch != NULL) {
            (void)noxtls_free(scratch);
        }

        return rc;
    }
#ifdef NOXTLS_ECDSA_VERIFY_DEBUG
    (void)ecdsa_debug_hex("result.x", result.x, size);
    (void)ecdsa_debug_hex("result.y", result.y, size);
#endif

    /* Step 6: v = x mod n. u1*G + u2*Q == O (affine (0, 0)) must be rejected:
     * reducing its zero x would otherwise be compared against r. */
    if ((noxtls_bn_is_zero(result.x, size) != 0) && (noxtls_bn_is_zero(result.y, size) != 0)) {
        if (scratch != NULL) {
            (void)noxtls_free(scratch);
        }

        return NOXTLS_RETURN_FAILED;
    }
    if (is_p256 != 0) {
        p256_scalar_reduce32(v, result.x);
    } else {
        rc = noxtls_bn_mod(v, result.x, size, key->curve->n, nlen);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(scratch);
            return rc;
        }
    }
#ifdef NOXTLS_ECDSA_VERIFY_DEBUG
    (void)ecdsa_debug_hex("result.x (before mod n)", result.x, size);
    (void)ecdsa_debug_hex("v", v, size);
    (void)ecdsa_debug_hex("signature->r (compare)", signature->r, size);
    (void)noxtls_debug_printf((const uint8_t *)"[ecdsa_verify] v %s r (cmp=%d)\n",
           (void)noxtls_bn_cmp(v, signature->r, size) == 0 ? "==" : "!=",
           noxtls_bn_cmp(v, signature->r, size));
#endif

    /* Step 7: Accept if v == r */
    if (noxtls_bn_cmp(v, r_w, nlen) == 0) {
        rc = NOXTLS_RETURN_SUCCESS;
    } else {
        rc = NOXTLS_RETURN_FAILED;
#ifdef NOXTLS_ECDSA_VERIFY_DEBUG
        {
            uint32_t i = 0U;
            uint8_t u1_plus_u2_buf[ECC_MAX_KEY_SIZE + 1U];
            uint8_t u1_plus_u2_mod_n_buf[ECC_MAX_KEY_SIZE];
            uint8_t s_times_s_inv[ECC_MAX_KEY_SIZE * 2];
            uint8_t s_times_s_inv_mod_n[ECC_MAX_KEY_SIZE];
            uint16_t carry = 0U;
            noxtls_secure_zero((u1_plus_u2_buf), sizeof(u1_plus_u2_buf));
            noxtls_secure_zero((u1_plus_u2_mod_n_buf), sizeof(u1_plus_u2_mod_n_buf));
            noxtls_secure_zero((s_times_s_inv), sizeof(s_times_s_inv));
            noxtls_secure_zero((s_times_s_inv_mod_n), sizeof(s_times_s_inv_mod_n));
            (void)noxtls_bn_mul(s_times_s_inv, signature->s, size, s_inv, size);
            (void)noxtls_bn_mod(s_times_s_inv_mod_n, s_times_s_inv, size * 2U, key->curve->n, size);
            for (i = size; i > 0U; i -= 1U) {
                uint16_t sum = (uint16_t)u1[i-1] + (uint16_t)u2[i-1] + carry;
                u1_plus_u2_buf[i] = (uint8_t)(sum & 0xFFU);
                carry = (uint32_t)(sum >> 8U);
            }
            u1_plus_u2_buf[0] = (uint8_t)carry;
            {
                const uint8_t *sum_ptr = &u1_plus_u2_buf[1];
                uint32_t sum_len = (uint32_t)(size);
                if (carry != 0U) {
                    sum_ptr = u1_plus_u2_buf;
                    sum_len = size + 1U;
                }
                (void)noxtls_bn_mod(u1_plus_u2_mod_n_buf, sum_ptr, sum_len, key->curve->n, size);
            }
            (void)noxtls_debug_printf((const uint8_t *)"[ecdsa_verify] FAILED v != r (size=%u)\n", (uint32_t)size);
            (void)noxtls_debug_printf((const uint8_t *)"  s*s_inv mod n= ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", s_times_s_inv_mod_n[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"  (expect 00...01)\n");
            (void)noxtls_debug_printf((const uint8_t *)"  h            = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", h[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n  signature->r = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", signature->r[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n  signature->s = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", signature->s[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n  s_inv        = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", s_inv[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n  u1           = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", u1[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n  u2           = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", u2[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n  (u1+u2) mod n = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", u1_plus_u2_mod_n_buf[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"  (expect 00...01 when u1+u2=1)\n");
            (void)noxtls_debug_printf((const uint8_t *)"  result.x     = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", result.x[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n  v            = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", v[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n");
        }
        {
            uint32_t i = 0U;
            (void)noxtls_debug_printf((const uint8_t *)"[ecdsa_verify] FAILED: v != r\n  v = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", v[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n  r = ");
            for (i = 0U; i < size; i += 1U) {
                (void)noxtls_debug_printf((const uint8_t *)"%02X", signature->r[i]);
            }
            (void)noxtls_debug_printf((const uint8_t *)"\n");
        }
#endif
    }

    if (scratch != NULL) {
        (void)noxtls_free(scratch);
    }

    return rc;
}

/**
 * @brief ECDSA verify.
 * @param key Cryptographic key structure.
 * @param noxtls_message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_verify(const ecc_key_t *key, const uint8_t *noxtls_message, uint32_t message_len, const ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo)
{
    if ((hash_algo & ECDSA_INPUT_IS_DIGEST) != 0U) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    return ecdsa_verify_core(key, noxtls_message, message_len, signature, hash_algo);
}

/**
 * @brief ECDSA verification against a precomputed message digest.
 *
 * Same as noxtls_ecdsa_verify() with h = @p digest instead of HASH(message) (1..64 bytes,
 * truncated to the bit length of the group order).
 *
 * @param key ECC public key
 * @param digest Message digest
 * @param digest_len Digest length in bytes (1..64)
 * @param signature ECDSA signature structure
 * @return NOXTLS_RETURN_SUCCESS when the signature is valid; NOXTLS_RETURN_FAILED otherwise
 */
noxtls_return_t noxtls_ecdsa_verify_digest(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len, const ecdsa_signature_t *signature)
{
    return ecdsa_verify_core(key, digest, digest_len, signature, ECDSA_INPUT_IS_DIGEST);
}

#if NOXTLS_FEATURE_ECC_RESTARTABLE
/* Choose the nonce (configured mode) and start k * G. */
/**
 * @internal
 * @brief ECDSA restart sign start.
 * @param ctx Operation context.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_restart_sign_start(noxtls_ecc_restart_t *ctx, const ecc_key_t *key,
                                                const uint8_t *digest, uint32_t digest_len,
                                                noxtls_hash_algos_t hash_algo)
{
    const uint32_t size = key->curve->size;
    const uint32_t nlen = noxtls_ecc_curve_order_size(key->curve);
    const uint32_t extra = nlen - size;
    noxtls_return_t rc;

#if NOXTLS_ECDSA_NONCE_MODE != NOXTLS_ECDSA_NONCE_RANDOM
    {
        ecdsa_nonce_gen_t gen;
        uint8_t h[ECC_MAX_KEY_SIZE];
        uint8_t z[ECC_MAX_KEY_SIZE];
        const uint8_t *noise = NULL;
        uint32_t noise_len = 0U;

        noxtls_secure_zero(&gen, sizeof(gen));
        rc = ecdsa_digest_to_scalar(h, digest, digest_len, key->curve->n, nlen);
#if NOXTLS_ECDSA_NONCE_MODE == NOXTLS_ECDSA_NONCE_HEDGED
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noise = z;
            noise_len = nlen;
            rc = ecdsa_drbg_generate_bits(z, nlen * 8U);
        }
#endif
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ecdsa_nonce_seed(&gen, hash_algo, key->d, size, h, nlen, noise, noise_len);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ecdsa_nonce_next(&gen, ctx->k, key->curve->n, nlen, extra);
        }
        noxtls_secure_zero(&gen, sizeof(gen));
        noxtls_secure_zero(z, sizeof(z));
        noxtls_secure_zero(h, sizeof(h));
    }
#else
    (void)digest;
    (void)digest_len;
    (void)hash_algo;
    rc = noxtls_ecc_random_scalar(ctx->k, key->curve, NOXTLS_PKC_RNG_SLOT_ECDSA);
#endif
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ecc_restart_mul_start(&ctx->mul, &ctx->k[extra], &key->curve->G, key->curve, 1U);
    }
    return rc;
}

/**
 * @brief ECDSA sign restartable.
 * @param ctx Operation context.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_sign_restartable(noxtls_ecc_restart_t *ctx, const ecc_key_t *key,
                                              const uint8_t *digest, uint32_t digest_len,
                                              ecdsa_signature_t *signature, noxtls_hash_algos_t hash_algo)
{
    ecdsa_nonce_opt_t opt;
    uint32_t budget;
    uint32_t size;
    uint32_t nlen;
    noxtls_return_t rc;

    if ((ctx == NULL) || (key == NULL) || (digest == NULL) || (signature == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((key->curve == NULL) || (key->d == NULL) || (key->curve->n == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    if ((digest_len == 0U) || (digest_len > 64U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    size = key->curve->size;
    nlen = noxtls_ecc_curve_order_size(key->curve);
    if ((size == 0U) || (size > ECC_MAX_KEY_SIZE) || (nlen < size) || (nlen > ECC_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_FAILED;
    }
    if (ctx->op == NOXTLS_ECC_RESTART_IDLE) {
#if NOXTLS_FEATURE_ATECC608
        if (noxtls_ecc_opaque_is_bound(key) != 0) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
#endif
        if (ecdsa_private_scalar_valid(key->d, key->curve->n, size, nlen) == 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        rc = ecdsa_restart_sign_start(ctx, key, digest, digest_len, hash_algo);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_ecc_restart_free(ctx);
            return rc;
        }
        ctx->op = NOXTLS_ECC_RESTART_SIGN;
    } else if ((ctx->op != NOXTLS_ECC_RESTART_SIGN) || (ctx->mul.curve != key->curve)) {
        return NOXTLS_RETURN_BAD_STATE;
    } else {
        /* MISRA 15.7: resume */
    }

    budget = (ctx->max_ops == 0U) ? UINT32_MAX : ctx->max_ops;
    rc = noxtls_ecc_restart_mul_step(&ctx->mul, &ctx->point, &budget);
    if (rc == NOXTLS_RETURN_IN_PROGRESS) {
        return rc;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ecdsa_nonce_options(&opt, NOXTLS_ECDSA_NONCE_RANDOM, hash_algo, 0U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* r = 0 or s = 0 fails the operation (probability about 2^-255). */
        opt.k_fixed = ctx->k;
        opt.kg_fixed = &ctx->point;
        rc = ecdsa_sign_core(key, digest, digest_len, signature, ECDSA_INPUT_IS_DIGEST, &opt);
    }
    noxtls_ecc_restart_free(ctx);
    return rc;
}

/* r and s must be in [1, n-1]; both widened to nlen octets. */
/**
 * @internal
 * @brief ECDSA restart in range.
 * @param v V input.
 * @param n N input.
 * @param nlen Nlen parameter.
 * @return Computed result or status value.
 */
static int ecdsa_restart_in_range(const uint8_t *v, const uint8_t *n, uint32_t nlen)
{
    return ((noxtls_bn_is_zero(v, nlen) == 0) && (noxtls_bn_cmp(v, n, nlen) < 0)) ? 1 : 0;
}

/* u1 = h / s and u2 = r / s mod n. */
/**
 * @internal
 * @brief ECDSA restart verify scalars.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @param u1 U1 parameter.
 * @param u2 U2 parameter.
 * @param nlen Nlen parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_restart_verify_scalars(const ecc_key_t *key, const uint8_t *digest, uint32_t digest_len,
                                                    const ecdsa_signature_t *signature,
                                                    uint8_t *u1, uint8_t *u2, uint32_t nlen)
{
    const uint32_t size = key->curve->size;
    const uint8_t *n = key->curve->n;
    uint8_t r_w[ECC_MAX_KEY_SIZE];
    uint8_t s_w[ECC_MAX_KEY_SIZE];
    uint8_t h[ECC_MAX_KEY_SIZE];
    uint8_t w[ECC_MAX_KEY_SIZE];
    uint8_t prod[ECC_MAX_KEY_SIZE * 2U];
    noxtls_return_t rc;

    noxtls_secure_zero(r_w, sizeof(r_w));
    noxtls_secure_zero(s_w, sizeof(s_w));
    noxtls_copy_u8(&r_w[nlen - size], (size_t)size, signature->r, (size_t)size);
    noxtls_copy_u8(&s_w[nlen - size], (size_t)size, signature->s, (size_t)size);
    if ((ecdsa_restart_in_range(r_w, n, nlen) == 0) || (ecdsa_restart_in_range(s_w, n, nlen) == 0)) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = ecdsa_digest_to_scalar(h, digest, digest_len, n, nlen);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_bn_mod_inv(w, s_w, nlen, n, nlen);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_bn_mul(prod, w, nlen, h, nlen);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_bn_mod(u1, prod, nlen * 2U, n, nlen);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_bn_mul(prod, w, nlen, r_w, nlen);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_bn_mod(u2, prod, nlen * 2U, n, nlen);
    }
    return rc;
}

/*
 * Start u * P. A u that does not fit a coordinate (secp224k1 only, probability 2^-111)
 * is not supported by the resumable ladder.
 */
/**
 * @internal
 * @brief ECDSA restart mul public.
 * @param ctx Operation context.
 * @param u U input.
 * @param nlen Nlen parameter.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t ecdsa_restart_mul_public(noxtls_ecc_restart_t *ctx, const uint8_t *u, uint32_t nlen,
                                                const ecc_point_t *point, const ecc_curve_params_t *curve)
{
    const uint32_t extra = nlen - curve->size;

    if ((extra != 0U) && (noxtls_bn_is_zero(u, extra) == 0)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return noxtls_ecc_restart_mul_start(&ctx->mul, &u[extra], point, curve, 0U);
}

/**
 * @brief ECDSA verify restartable.
 * @param ctx Operation context.
 * @param key Cryptographic key structure.
 * @param digest Message digest buffer.
 * @param digest_len Message digest length in bytes.
 * @param signature Signature buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecdsa_verify_restartable(noxtls_ecc_restart_t *ctx, const ecc_key_t *key,
                                                const uint8_t *digest, uint32_t digest_len,
                                                const ecdsa_signature_t *signature)
{
    ecc_point_t second;
    ecc_point_t sum;
    uint8_t u1[ECC_MAX_KEY_SIZE];
    uint8_t v[ECC_MAX_KEY_SIZE];
    uint32_t budget;
    uint32_t size;
    uint32_t nlen;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((ctx == NULL) || (key == NULL) || (digest == NULL) || (signature == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((key->curve == NULL) || (key->curve->n == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    if ((digest_len == 0U) || (digest_len > 64U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    size = key->curve->size;
    nlen = noxtls_ecc_curve_order_size(key->curve);
    if ((size == 0U) || (size > ECC_MAX_KEY_SIZE) || (nlen < size) || (nlen > ECC_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_FAILED;
    }
    budget = (ctx->max_ops == 0U) ? UINT32_MAX : ctx->max_ops;

    if (ctx->op == NOXTLS_ECC_RESTART_IDLE) {
        if (noxtls_ecc_point_validate_public(&key->Q, key->curve) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        rc = ecdsa_restart_verify_scalars(key, digest, digest_len, signature, u1, ctx->k, nlen);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ecdsa_restart_mul_public(ctx, u1, nlen, &key->curve->G, key->curve);
        }
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_ecc_restart_free(ctx);
            return rc;
        }
        ctx->op = NOXTLS_ECC_RESTART_VERIFY;
        ctx->stage = 1U;
    } else if ((ctx->op != NOXTLS_ECC_RESTART_VERIFY) || (ctx->mul.curve != key->curve)) {
        return NOXTLS_RETURN_BAD_STATE;
    } else {
        /* MISRA 15.7: resume */
    }

    if (ctx->stage == 1U) {
        rc = noxtls_ecc_restart_mul_step(&ctx->mul, &ctx->point, &budget);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = ecdsa_restart_mul_public(ctx, ctx->k, nlen, &key->Q, key->curve);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                ctx->stage = 2U;
            }
        }
        if (rc != NOXTLS_RETURN_SUCCESS) {
            if (rc != NOXTLS_RETURN_IN_PROGRESS) {
                noxtls_ecc_restart_free(ctx);
            }
            return rc;
        }
    }

    (void)noxtls_ecc_point_init(&second, size);
    rc = noxtls_ecc_restart_mul_step(&ctx->mul, &second, &budget);
    if (rc == NOXTLS_RETURN_IN_PROGRESS) {
        return rc;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_point_init(&sum, size);
        rc = noxtls_ecc_point_add(&sum, &ctx->point, &second, key->curve);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if ((noxtls_bn_is_zero(sum.x, size) != 0) && (noxtls_bn_is_zero(sum.y, size) != 0)) {
            rc = NOXTLS_RETURN_FAILED;
        } else {
            rc = noxtls_bn_mod(v, sum.x, size, key->curve->n, nlen);
        }
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) &&
        ((noxtls_bn_cmp(&v[nlen - size], signature->r, size) != 0) ||
         ((nlen != size) && (noxtls_bn_is_zero(v, nlen - size) == 0)))) {
        rc = NOXTLS_RETURN_FAILED;
    }
    noxtls_ecc_restart_free(ctx);
    return rc;
}
#endif /* NOXTLS_FEATURE_ECC_RESTARTABLE */

#endif /* NOXTLS_FEATURE_ECDSA */

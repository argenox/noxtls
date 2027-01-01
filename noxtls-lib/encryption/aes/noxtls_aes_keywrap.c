/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*****************************************************************************/

/**
 * @file noxtls_aes_keywrap.c
 * @brief AES Key Wrap / Unwrap (RFC 3394 §2.2).
 */

#include <stdint.h>
#include <string.h>

#include "noxtls_aes_keywrap.h"
#include "common/noxtls_ct.h"

/** @brief RFC 3394 §2.2.3.1 default initial value (0xA6 repeated). */
#define NOXTLS_AES_KW_IV_OCTET 0xA6U
/** @brief Rounds of the wrapping process (j = 0..5). */
#define NOXTLS_AES_KW_ROUNDS 6U
/** @brief Minimum semiblocks of key data (n >= 2). */
#define NOXTLS_AES_KW_MIN_N 2U

/**
 * @brief XOR the big-endian 64-bit counter t into A.
 * @internal
 *
 * @param [in,out] a 8-octet register A.
 * @param [in] t Counter value n*j + i.
 */
static void noxtls_aes_kw_xor_t(uint8_t *a, uint32_t t)
{
    a[4] ^= (uint8_t)(t >> 24);
    a[5] ^= (uint8_t)(t >> 16);
    a[6] ^= (uint8_t)(t >> 8);
    a[7] ^= (uint8_t)t;
}

/**
 * @brief RFC 3394 wrapping function W (section 2.2.1 steps 2 and 3).
 *
 * @p wrapped holds A in the first semiblock and R[1..n] after it; it is
 * transformed in place and wiped on error.
 */
static noxtls_return_t noxtls_aes_kw_w(const uint8_t *kek, noxtls_aes_type_t type, uint32_t n, uint8_t *wrapped)
{
    uint8_t b[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t *a = wrapped;
    const uint32_t plain_len = n * NOXTLS_AES_KW_SEMIBLOCK;
    uint32_t i;
    uint32_t j;
    noxtls_return_t rc;

    for(j = 0U; j < NOXTLS_AES_KW_ROUNDS; j++) {
        for(i = 1U; i <= n; i++) {
            uint8_t *r = &wrapped[i * NOXTLS_AES_KW_SEMIBLOCK];

            (void)noxtls_copy_u8((uint8_t *)(void *)(b), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(a), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
            (void)noxtls_copy_u8((uint8_t *)(void *)(&b[NOXTLS_AES_KW_SEMIBLOCK]), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(r), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
            rc = noxtls_aes_encrypt_ecb(kek, b, NOXTLS_AES_BLOCK_LENGTH, NULL, b, type);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(b, sizeof(b));
                noxtls_secure_zero(wrapped, plain_len + NOXTLS_AES_KW_SEMIBLOCK);
                return rc;
            }
            (void)noxtls_copy_u8((uint8_t *)(void *)(a), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(b), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
            noxtls_aes_kw_xor_t(a, (n * j) + i);
            (void)noxtls_copy_u8((uint8_t *)(void *)(r), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(&b[NOXTLS_AES_KW_SEMIBLOCK]), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
        }
    }
    noxtls_secure_zero(b, sizeof(b));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief RFC 3394 unwrapping function W^-1: @p a is the integrity register,
 *        @p plain holds R[1..n]; both are transformed in place.
 */
static noxtls_return_t noxtls_aes_kw_w_inv(const uint8_t *kek, noxtls_aes_type_t type, uint32_t n,
                                           uint8_t *a, uint8_t *plain)
{
    uint8_t b[NOXTLS_AES_BLOCK_LENGTH];
    const uint32_t wrapped_len = (n + 1U) * NOXTLS_AES_KW_SEMIBLOCK;
    uint32_t i;
    uint32_t j;
    noxtls_return_t rc;

    for(j = NOXTLS_AES_KW_ROUNDS; j > 0U; j--) {
        for(i = n; i > 0U; i--) {
            uint8_t *r = &plain[(i - 1U) * NOXTLS_AES_KW_SEMIBLOCK];

            (void)noxtls_copy_u8((uint8_t *)(void *)(b), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(a), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
            noxtls_aes_kw_xor_t(b, (n * (j - 1U)) + i);
            (void)noxtls_copy_u8((uint8_t *)(void *)(&b[NOXTLS_AES_KW_SEMIBLOCK]), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(r), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
            rc = noxtls_aes_decrypt_ecb(kek, b, NOXTLS_AES_BLOCK_LENGTH, NULL, b, type);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(b, sizeof(b));
                noxtls_secure_zero(plain, wrapped_len - NOXTLS_AES_KW_SEMIBLOCK);
                return rc;
            }
            (void)noxtls_copy_u8((uint8_t *)(void *)(a), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(b), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
            (void)noxtls_copy_u8((uint8_t *)(void *)(r), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(&b[NOXTLS_AES_KW_SEMIBLOCK]), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
        }
    }
    noxtls_secure_zero(b, sizeof(b));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_aes_key_wrap(const uint8_t *kek, noxtls_aes_type_t type,
                                    const uint8_t *plain, uint32_t plain_len,
                                    uint8_t *wrapped)
{
    uint8_t *a;
    uint32_t n;
    noxtls_return_t rc;

    if((kek == NULL) || (plain == NULL) || (wrapped == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((type != NOXTLS_AES_128_BIT) && (type != NOXTLS_AES_192_BIT) && (type != NOXTLS_AES_256_BIT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(((plain_len % NOXTLS_AES_KW_SEMIBLOCK) != 0U) ||
       ((plain_len / NOXTLS_AES_KW_SEMIBLOCK) < NOXTLS_AES_KW_MIN_N)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(plain_len > (UINT32_MAX - NOXTLS_AES_KW_SEMIBLOCK)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    n = plain_len / NOXTLS_AES_KW_SEMIBLOCK;

    /* §2.2.1: A = IV, R[i] = P[i]; C[0] = A lives in wrapped[0..7]. */
    a = wrapped;
    noxtls_move_u8(&wrapped[NOXTLS_AES_KW_SEMIBLOCK], plain_len, plain, plain_len);
    noxtls_fill_u8(a, NOXTLS_AES_KW_SEMIBLOCK, NOXTLS_AES_KW_IV_OCTET, NOXTLS_AES_KW_SEMIBLOCK);

    rc = noxtls_aes_kw_w(kek, type, n, wrapped);
    return rc;
}

noxtls_return_t noxtls_aes_key_unwrap(const uint8_t *kek, noxtls_aes_type_t type,
                                      const uint8_t *wrapped, uint32_t wrapped_len,
                                      uint8_t *plain)
{
    uint8_t a[NOXTLS_AES_KW_SEMIBLOCK];
    uint8_t diff = 0U;
    uint32_t n;
    uint32_t i;
    noxtls_return_t rc;

    if((kek == NULL) || (wrapped == NULL) || (plain == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((type != NOXTLS_AES_128_BIT) && (type != NOXTLS_AES_192_BIT) && (type != NOXTLS_AES_256_BIT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(((wrapped_len % NOXTLS_AES_KW_SEMIBLOCK) != 0U) ||
       ((wrapped_len / NOXTLS_AES_KW_SEMIBLOCK) < (NOXTLS_AES_KW_MIN_N + 1U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    n = (wrapped_len / NOXTLS_AES_KW_SEMIBLOCK) - 1U;

    /* §2.2.2: A = C[0], R[i] = C[i]; R lives in plain. */
    (void)noxtls_copy_u8((uint8_t *)(void *)(a), (size_t)(NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(wrapped), (size_t)(NOXTLS_AES_KW_SEMIBLOCK));
    (void)noxtls_move_u8((uint8_t *)(void *)(plain), (size_t)(wrapped_len - NOXTLS_AES_KW_SEMIBLOCK), (const uint8_t *)(const void *)(&wrapped[NOXTLS_AES_KW_SEMIBLOCK]), (size_t)(wrapped_len - NOXTLS_AES_KW_SEMIBLOCK));

    rc = noxtls_aes_kw_w_inv(kek, type, n, a, plain);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* §2.2.3: constant-time integrity check A == IV. */
    for(i = 0U; i < NOXTLS_AES_KW_SEMIBLOCK; i++) {
        diff |= (uint8_t)(a[i] ^ NOXTLS_AES_KW_IV_OCTET);
    }
    if(diff != 0U) {
        (void)noxtls_secure_zero(plain, (size_t)(wrapped_len - NOXTLS_AES_KW_SEMIBLOCK));
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_aes_keywrap_self_test(void)
{
    /* RFC 3394 §4.1: wrap 128 bits of key data with a 128-bit KEK. */
    static const uint8_t kek[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    static const uint8_t key_data[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };
    static const uint8_t expected[24] = {
        0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47,
        0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
        0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5
    };
    uint8_t wrapped[24];
    uint8_t unwrapped[16];

    if(noxtls_aes_key_wrap(kek, NOXTLS_AES_128_BIT, key_data, sizeof(key_data),
                            wrapped) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_ct_memcmp(wrapped, expected, sizeof(expected)) != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_aes_key_unwrap(kek, NOXTLS_AES_128_BIT, expected, sizeof(expected),
                              unwrapped) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_ct_memcmp(unwrapped, key_data, sizeof(key_data)) != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    wrapped[0] ^= 0x01U;
    if(noxtls_aes_key_unwrap(kek, NOXTLS_AES_128_BIT, wrapped, sizeof(wrapped),
                             unwrapped) != NOXTLS_RETURN_FAILED) {
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_AES_KWP

/** RFC 5649 alternative IV prefix. */
static const uint8_t noxtls_aes_kwp_aiv[4] = { 0xA6U, 0x59U, 0x59U, 0xA6U };

/** @brief True for the three AES key size selectors. */
static uint32_t noxtls_aes_kw_type_ok(noxtls_aes_type_t type)
{
    return ((type == NOXTLS_AES_128_BIT) || (type == NOXTLS_AES_192_BIT) || (type == NOXTLS_AES_256_BIT)) ? 1U : 0U;
}

noxtls_return_t noxtls_aes_key_wrap_pad(const uint8_t *kek, noxtls_aes_type_t type,
                                        const uint8_t *plain, uint32_t plain_len,
                                        uint8_t *wrapped, uint32_t wrapped_cap, uint32_t *wrapped_len)
{
    uint32_t padded;
    uint32_t i;
    noxtls_return_t rc;

    if((kek == NULL) || (plain == NULL) || (wrapped == NULL) || (wrapped_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *wrapped_len = 0U;
    if((noxtls_aes_kw_type_ok(type) == 0U) || (plain_len == 0U) ||
       (plain_len > (UINT32_MAX - (2U * NOXTLS_AES_KW_SEMIBLOCK)))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    padded = ((plain_len + NOXTLS_AES_KW_SEMIBLOCK - 1U) / NOXTLS_AES_KW_SEMIBLOCK) * NOXTLS_AES_KW_SEMIBLOCK;
    if(wrapped_cap < (padded + NOXTLS_AES_KW_SEMIBLOCK)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    noxtls_move_u8(&wrapped[NOXTLS_AES_KW_SEMIBLOCK], padded, plain, plain_len);
    for(i = plain_len; i < padded; i++) {
        wrapped[NOXTLS_AES_KW_SEMIBLOCK + i] = 0U;
    }
    for(i = 0U; i < 4U; i++) {
        wrapped[i] = noxtls_aes_kwp_aiv[i];
        wrapped[4U + i] = (uint8_t)(plain_len >> (24U - (8U * i)));
    }

    if(padded == NOXTLS_AES_KW_SEMIBLOCK) {
        /* One semiblock: a single ECB encryption of AIV || P. */
        uint8_t b[NOXTLS_AES_BLOCK_LENGTH];

        noxtls_copy_u8(b, sizeof(b), wrapped, sizeof(b));
        rc = noxtls_aes_encrypt_ecb(kek, b, NOXTLS_AES_BLOCK_LENGTH, NULL, wrapped, type);
        noxtls_secure_zero(b, sizeof(b));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(wrapped, (size_t)padded + NOXTLS_AES_KW_SEMIBLOCK);
        }
    } else {
        rc = noxtls_aes_kw_w(kek, type, padded / NOXTLS_AES_KW_SEMIBLOCK, wrapped);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *wrapped_len = padded + NOXTLS_AES_KW_SEMIBLOCK;
    }
    return rc;
}

noxtls_return_t noxtls_aes_key_unwrap_pad(const uint8_t *kek, noxtls_aes_type_t type,
                                          const uint8_t *wrapped, uint32_t wrapped_len,
                                          uint8_t *plain, uint32_t plain_cap, uint32_t *plain_len)
{
    uint8_t a[NOXTLS_AES_KW_SEMIBLOCK];
    uint32_t padded;
    uint32_t mli = 0U;
    uint32_t bad = 0U;
    uint32_t i;
    noxtls_return_t rc;

    if((kek == NULL) || (wrapped == NULL) || (plain == NULL) || (plain_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *plain_len = 0U;
    if((noxtls_aes_kw_type_ok(type) == 0U) || ((wrapped_len % NOXTLS_AES_KW_SEMIBLOCK) != 0U) ||
       (wrapped_len < NOXTLS_AES_BLOCK_LENGTH) || (wrapped_len > 0x7FFFFFF8U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    padded = wrapped_len - NOXTLS_AES_KW_SEMIBLOCK;
    if(plain_cap < padded) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(padded == NOXTLS_AES_KW_SEMIBLOCK) {
        uint8_t b[NOXTLS_AES_BLOCK_LENGTH];

        rc = noxtls_aes_decrypt_ecb(kek, wrapped, NOXTLS_AES_BLOCK_LENGTH, NULL, b, type);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(a, sizeof(a), b, sizeof(a));
            noxtls_copy_u8(plain, plain_cap, &b[NOXTLS_AES_KW_SEMIBLOCK], NOXTLS_AES_KW_SEMIBLOCK);
        }
        noxtls_secure_zero(b, sizeof(b));
    } else {
        noxtls_copy_u8(a, sizeof(a), wrapped, sizeof(a));
        noxtls_move_u8(plain, padded, &wrapped[NOXTLS_AES_KW_SEMIBLOCK], padded);
        rc = noxtls_aes_kw_w_inv(kek, type, padded / NOXTLS_AES_KW_SEMIBLOCK, a, plain);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(plain, padded);
        return rc;
    }

    /* RFC 5649 section 3: AIV prefix, length range and zero padding, all
     * evaluated without secret-dependent branches. */
    for(i = 0U; i < 4U; i++) {
        bad |= (uint32_t)a[i] ^ (uint32_t)noxtls_aes_kwp_aiv[i];
        mli = (mli << 8U) | (uint32_t)a[4U + i];
    }
    /* padded - 8 < mli <= padded (padded <= 0x7FFFFFF0). */
    bad |= mli >> 31U;
    bad |= (padded - mli) >> 31U;
    bad |= (mli - (padded - NOXTLS_AES_KW_SEMIBLOCK) - 1U) >> 31U;
    for(i = padded - NOXTLS_AES_KW_SEMIBLOCK; i < padded; i++) {
        const uint32_t is_pad = (uint32_t)(((uint64_t)i - (uint64_t)mli) >> 63U) ^ 1U; /* i >= mli */

        bad |= (0U - is_pad) & (uint32_t)plain[i];
    }
    noxtls_secure_zero(a, sizeof(a));

    if(bad != 0U) {
        noxtls_secure_zero(plain, padded);
        return NOXTLS_RETURN_FAILED;
    }
    *plain_len = mli;
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_AES_KWP */

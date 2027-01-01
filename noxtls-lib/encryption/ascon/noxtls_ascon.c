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
* File:    noxtls_ascon.c
* Summary: Ascon AEAD, hash and XOFs (NIST SP 800-232)
*
*****************************************************************************/

/**
 * @file noxtls_ascon.c
 * @brief NIST SP 800-232 Ascon functions.
 * @ingroup noxtls_encryption
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_ascon.h"

#if NOXTLS_FEATURE_ASCON

#include "common/noxtls_ct.h"

/* Initial values (SP 800-232 section 4.1 and 5). */
#define NOXTLS_ASCON_IV_AEAD128  (0x00001000808c0001ULL)
#define NOXTLS_ASCON_IV_HASH256  (0x0000080100cc0002ULL)
#define NOXTLS_ASCON_IV_XOF128   (0x0000080000cc0003ULL)
#define NOXTLS_ASCON_IV_CXOF128  (0x0000080000cc0004ULL)

#define NOXTLS_ASCON_AEAD_RATE   (16U)
#define NOXTLS_ASCON_HASH_RATE   (8U)

#define NOXTLS_ASCON_STATE_HASH       (1U)
#define NOXTLS_ASCON_STATE_XOF        (2U)
#define NOXTLS_ASCON_STATE_SQUEEZING  (3U)

#define NOXTLS_ASCON_ROTR(x, n) (((x) >> (n)) | ((x) << (64U - (n))))

/* Ascon-p[rounds]: the last `rounds` rounds of the 16-round constant schedule. */
static void noxtls_ascon_permute(uint64_t s[5], uint32_t rounds)
{
    uint64_t x0 = s[0];
    uint64_t x1 = s[1];
    uint64_t x2 = s[2];
    uint64_t x3 = s[3];
    uint64_t x4 = s[4];
    uint32_t i;

    for (i = 12U - rounds; i < 12U; i += 1U) {
        uint64_t t0;
        uint64_t t1;
        uint64_t t2;
        uint64_t t3;
        uint64_t t4;

        x2 ^= (((uint64_t)0xfU - (uint64_t)i) << 4U) | (uint64_t)i;
        x0 ^= x4;
        x4 ^= x3;
        x2 ^= x1;
        t0 = x0 ^ (~x1 & x2);
        t1 = x1 ^ (~x2 & x3);
        t2 = x2 ^ (~x3 & x4);
        t3 = x3 ^ (~x4 & x0);
        t4 = x4 ^ (~x0 & x1);
        t1 ^= t0;
        t0 ^= t4;
        t3 ^= t2;
        t2 = ~t2;
        x0 = t0 ^ NOXTLS_ASCON_ROTR(t0, 19U) ^ NOXTLS_ASCON_ROTR(t0, 28U);
        x1 = t1 ^ NOXTLS_ASCON_ROTR(t1, 61U) ^ NOXTLS_ASCON_ROTR(t1, 39U);
        x2 = t2 ^ NOXTLS_ASCON_ROTR(t2, 1U) ^ NOXTLS_ASCON_ROTR(t2, 6U);
        x3 = t3 ^ NOXTLS_ASCON_ROTR(t3, 10U) ^ NOXTLS_ASCON_ROTR(t3, 17U);
        x4 = t4 ^ NOXTLS_ASCON_ROTR(t4, 7U) ^ NOXTLS_ASCON_ROTR(t4, 41U);
    }
    s[0] = x0;
    s[1] = x1;
    s[2] = x2;
    s[3] = x3;
    s[4] = x4;
}

/* The state is addressed as little-endian bytes. */
static void noxtls_ascon_xor_byte(uint64_t s[5], uint32_t pos, uint8_t b)
{
    s[pos / 8U] ^= (uint64_t)b << (8U * (pos % 8U));
}

static uint8_t noxtls_ascon_get_byte(const uint64_t s[5], uint32_t pos)
{
    return (uint8_t)((s[pos / 8U] >> (8U * (pos % 8U))) & 0xFFU);
}

static uint64_t noxtls_ascon_load64(const uint8_t *p)
{
    uint64_t v = 0U;
    uint32_t i;

    for (i = 0U; i < 8U; i += 1U) {
        v |= (uint64_t)p[i] << (8U * i);
    }
    return v;
}

/* Common AEAD path; decrypt selects which side of the rate is the ciphertext. */
static void noxtls_ascon_aead(const uint8_t *key, const uint8_t *nonce,
                              const uint8_t *aad, uint32_t aad_len,
                              const uint8_t *in, uint32_t len, uint8_t *out,
                              uint8_t tag[NOXTLS_ASCON_AEAD128_TAG_SIZE], int decrypt)
{
    uint64_t s[5];
    uint64_t k0 = noxtls_ascon_load64(key);
    uint64_t k1 = noxtls_ascon_load64(&key[8]);
    uint32_t pos = 0U;
    uint32_t i;

    s[0] = NOXTLS_ASCON_IV_AEAD128;
    s[1] = k0;
    s[2] = k1;
    s[3] = noxtls_ascon_load64(nonce);
    s[4] = noxtls_ascon_load64(&nonce[8]);
    noxtls_ascon_permute(s, 12U);
    s[3] ^= k0;
    s[4] ^= k1;

    if (aad_len != 0U) {
        for (i = 0U; i < aad_len; i += 1U) {
            noxtls_ascon_xor_byte(s, pos, aad[i]);
            pos += 1U;
            if (pos == NOXTLS_ASCON_AEAD_RATE) {
                noxtls_ascon_permute(s, 8U);
                pos = 0U;
            }
        }
        noxtls_ascon_xor_byte(s, pos, 0x01U);
        noxtls_ascon_permute(s, 8U);
    }
    /* Domain separation between associated data and plaintext. */
    s[4] ^= 0x8000000000000000ULL;

    pos = 0U;
    for (i = 0U; i < len; i += 1U) {
        uint8_t c = in[i];
        uint8_t k = noxtls_ascon_get_byte(s, pos);
        uint8_t o = (uint8_t)(c ^ k);

        /* The rate byte becomes the ciphertext byte in both directions. */
        noxtls_ascon_xor_byte(s, pos, (decrypt != 0) ? o : c);
        out[i] = o;
        pos += 1U;
        if (pos == NOXTLS_ASCON_AEAD_RATE) {
            noxtls_ascon_permute(s, 8U);
            pos = 0U;
        }
    }
    noxtls_ascon_xor_byte(s, pos, 0x01U);

    s[2] ^= k0;
    s[3] ^= k1;
    noxtls_ascon_permute(s, 12U);
    s[3] ^= k0;
    s[4] ^= k1;
    for (i = 0U; i < NOXTLS_ASCON_AEAD128_TAG_SIZE; i += 1U) {
        tag[i] = noxtls_ascon_get_byte(s, 24U + i);
    }
    noxtls_secure_zero(s, sizeof(s));
    noxtls_secure_zero(&k0, sizeof(k0));
    noxtls_secure_zero(&k1, sizeof(k1));
}

noxtls_return_t noxtls_ascon_aead128_encrypt(const uint8_t key[NOXTLS_ASCON_AEAD128_KEY_SIZE],
                                             const uint8_t nonce[NOXTLS_ASCON_AEAD128_NONCE_SIZE],
                                             const uint8_t *aad, uint32_t aad_len,
                                             const uint8_t *plaintext, uint32_t plaintext_len,
                                             uint8_t *ciphertext,
                                             uint8_t tag[NOXTLS_ASCON_AEAD128_TAG_SIZE])
{
    if ((key == NULL) || (nonce == NULL) || (tag == NULL) || ((aad == NULL) && (aad_len != 0U)) ||
        (((plaintext == NULL) || (ciphertext == NULL)) && (plaintext_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_ascon_aead(key, nonce, aad, aad_len, plaintext, plaintext_len, ciphertext, tag, 0);
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_ascon_aead128_decrypt(const uint8_t key[NOXTLS_ASCON_AEAD128_KEY_SIZE],
                                             const uint8_t nonce[NOXTLS_ASCON_AEAD128_NONCE_SIZE],
                                             const uint8_t *aad, uint32_t aad_len,
                                             const uint8_t *ciphertext, uint32_t ciphertext_len,
                                             const uint8_t tag[NOXTLS_ASCON_AEAD128_TAG_SIZE],
                                             uint8_t *plaintext)
{
    uint8_t computed[NOXTLS_ASCON_AEAD128_TAG_SIZE];
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((key == NULL) || (nonce == NULL) || (tag == NULL) || ((aad == NULL) && (aad_len != 0U)) ||
        (((ciphertext == NULL) || (plaintext == NULL)) && (ciphertext_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_ascon_aead(key, nonce, aad, aad_len, ciphertext, ciphertext_len, plaintext, computed, 1);
    if (noxtls_ct_memcmp(computed, tag, sizeof(computed)) != 0) {
        /* Never release unauthenticated plaintext. */
        if (ciphertext_len != 0U) {
            noxtls_secure_zero(plaintext, (size_t)ciphertext_len);
        }
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    noxtls_secure_zero(computed, sizeof(computed));
    return rc;
}

static noxtls_return_t noxtls_ascon_start(noxtls_ascon_ctx_t *ctx, uint64_t iv, uint8_t state)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    ctx->s[0] = iv;
    noxtls_ascon_permute(ctx->s, 12U);
    ctx->state = state;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_ascon_hash256_init(noxtls_ascon_ctx_t *ctx)
{
    return noxtls_ascon_start(ctx, NOXTLS_ASCON_IV_HASH256, (uint8_t)NOXTLS_ASCON_STATE_HASH);
}

noxtls_return_t noxtls_ascon_xof128_init(noxtls_ascon_ctx_t *ctx)
{
    return noxtls_ascon_start(ctx, NOXTLS_ASCON_IV_XOF128, (uint8_t)NOXTLS_ASCON_STATE_XOF);
}

static void noxtls_ascon_absorb(noxtls_ascon_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    uint32_t i;

    for (i = 0U; i < len; i += 1U) {
        noxtls_ascon_xor_byte(ctx->s, ctx->pos, data[i]);
        ctx->pos += 1U;
        if (ctx->pos == NOXTLS_ASCON_HASH_RATE) {
            noxtls_ascon_permute(ctx->s, 12U);
            ctx->pos = 0U;
        }
    }
}

/* Pad with a single 1 bit and permute. */
static void noxtls_ascon_pad(noxtls_ascon_ctx_t *ctx)
{
    noxtls_ascon_xor_byte(ctx->s, ctx->pos, 0x01U);
    noxtls_ascon_permute(ctx->s, 12U);
    ctx->pos = 0U;
}

noxtls_return_t noxtls_ascon_cxof128_init(noxtls_ascon_ctx_t *ctx, const uint8_t *custom, uint32_t custom_len)
{
    noxtls_return_t rc;

    if ((custom == NULL) && (custom_len != 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if (custom_len > NOXTLS_ASCON_CXOF_MAX_CUSTOM) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_ascon_start(ctx, NOXTLS_ASCON_IV_CXOF128, (uint8_t)NOXTLS_ASCON_STATE_XOF);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* Z0 is the customization length in bits as a 64-bit block, then Z itself, padded. */
        ctx->s[0] ^= (uint64_t)custom_len * 8U;
        noxtls_ascon_permute(ctx->s, 12U);
        noxtls_ascon_absorb(ctx, custom, custom_len);
        noxtls_ascon_pad(ctx);
    }
    return rc;
}

noxtls_return_t noxtls_ascon_update(noxtls_ascon_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    if ((ctx == NULL) || ((data == NULL) && (len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if ((ctx->state != (uint8_t)NOXTLS_ASCON_STATE_HASH) && (ctx->state != (uint8_t)NOXTLS_ASCON_STATE_XOF)) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    noxtls_ascon_absorb(ctx, data, len);
    return NOXTLS_RETURN_SUCCESS;
}

static void noxtls_ascon_output(noxtls_ascon_ctx_t *ctx, uint8_t *out, uint32_t out_len)
{
    uint32_t i;

    for (i = 0U; i < out_len; i += 1U) {
        if (ctx->pos == NOXTLS_ASCON_HASH_RATE) {
            noxtls_ascon_permute(ctx->s, 12U);
            ctx->pos = 0U;
        }
        out[i] = noxtls_ascon_get_byte(ctx->s, ctx->pos);
        ctx->pos += 1U;
    }
}

noxtls_return_t noxtls_ascon_squeeze(noxtls_ascon_ctx_t *ctx, uint8_t *out, uint32_t out_len)
{
    if ((ctx == NULL) || ((out == NULL) && (out_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->state == (uint8_t)NOXTLS_ASCON_STATE_XOF) {
        noxtls_ascon_pad(ctx);
        ctx->state = (uint8_t)NOXTLS_ASCON_STATE_SQUEEZING;
    }
    if (ctx->state != (uint8_t)NOXTLS_ASCON_STATE_SQUEEZING) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    noxtls_ascon_output(ctx, out, out_len);
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_ascon_hash256_final(noxtls_ascon_ctx_t *ctx, uint8_t digest[NOXTLS_ASCON_HASH256_SIZE])
{
    if ((ctx == NULL) || (digest == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->state != (uint8_t)NOXTLS_ASCON_STATE_HASH) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    noxtls_ascon_pad(ctx);
    noxtls_ascon_output(ctx, digest, NOXTLS_ASCON_HASH256_SIZE);
    noxtls_secure_zero(ctx, sizeof(*ctx));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_ascon_clone(noxtls_ascon_ctx_t *dst, const noxtls_ascon_ctx_t *src)
{
    if ((dst == NULL) || (src == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *dst = *src;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_ascon_hash256(const uint8_t *data, uint32_t len,
                                     uint8_t digest[NOXTLS_ASCON_HASH256_SIZE])
{
    noxtls_ascon_ctx_t ctx;
    noxtls_return_t rc = noxtls_ascon_hash256_init(&ctx);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ascon_update(&ctx, data, len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ascon_hash256_final(&ctx, digest);
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

noxtls_return_t noxtls_ascon_self_test(void)
{
    /* Key 00..0f, nonce 10..1f, empty AD, plaintext 20 21 22. */
    static const uint8_t expected_ct[3] = { 0xe8U, 0xc3U, 0xdeU };
    static const uint8_t expected_tag[16] = {
        0xafU, 0x8eU, 0x12U, 0x81U, 0x6bU, 0x8eU, 0xdfU, 0x39U, 0xadU, 0x15U, 0x71U, 0xa9U, 0x49U, 0x2bU, 0x7cU, 0xa2U
    };
    /* Ascon-Hash256 of the empty message. */
    static const uint8_t expected_hash[32] = {
        0x0bU, 0x3bU, 0xe5U, 0x85U, 0x0fU, 0x2fU, 0x6bU, 0x98U, 0xcaU, 0xf2U, 0x9fU, 0x8fU, 0xdeU, 0xa8U, 0x9bU, 0x64U,
        0xa1U, 0xfaU, 0x70U, 0xaaU, 0x24U, 0x9bU, 0x8fU, 0x83U, 0x9bU, 0xd5U, 0x3bU, 0xaaU, 0x30U, 0x4dU, 0x92U, 0xb2U
    };
    uint8_t key[16];
    uint8_t nonce[16];
    uint8_t pt[3];
    uint8_t ct[3];
    uint8_t tag[16];
    uint8_t digest[32];
    uint32_t i;
    noxtls_return_t rc;

    for (i = 0U; i < 16U; i += 1U) {
        key[i] = (uint8_t)i;
        nonce[i] = (uint8_t)(0x10U + i);
    }
    for (i = 0U; i < 3U; i += 1U) {
        pt[i] = (uint8_t)(0x20U + i);
    }
    rc = noxtls_ascon_aead128_encrypt(key, nonce, NULL, 0U, pt, 3U, ct, tag);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(ct, expected_ct, sizeof(ct)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
        if (noxtls_ct_memcmp(tag, expected_tag, sizeof(tag)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_ascon_hash256(NULL, 0U, digest);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(digest, expected_hash, sizeof(digest)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_ASCON */

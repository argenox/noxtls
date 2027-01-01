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
* File:    noxtls_sm3.c
* Summary: SM3 hash (GB/T 32905-2016)
*
*****************************************************************************/

/**
 * @file noxtls_sm3.c
 * @brief SM3 hash.
 * @ingroup noxtls_mdigest
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_sm3.h"

#if NOXTLS_FEATURE_SM3

#include "common/noxtls_ct.h"

/* Rotate left by n mod 32 (n may be 0 or >= 32). */
static uint32_t noxtls_sm3_rotl(uint32_t x, uint32_t n)
{
    uint32_t s = n & 31U;

    return (s == 0U) ? x : ((x << s) | (x >> (32U - s)));
}

static void noxtls_sm3_compress(uint32_t h[8], const uint8_t block[NOXTLS_SM3_BLOCK_SIZE])
{
    uint32_t w[68];
    uint32_t v[8];
    uint32_t j;

    for (j = 0U; j < 16U; j += 1U) {
        w[j] = ((uint32_t)block[4U * j] << 24U) | ((uint32_t)block[(4U * j) + 1U] << 16U) |
               ((uint32_t)block[(4U * j) + 2U] << 8U) | (uint32_t)block[(4U * j) + 3U];
    }
    for (j = 16U; j < 68U; j += 1U) {
        uint32_t x = w[j - 16U] ^ w[j - 9U] ^ noxtls_sm3_rotl(w[j - 3U], 15U);

        w[j] = x ^ noxtls_sm3_rotl(x, 15U) ^ noxtls_sm3_rotl(x, 23U) ^ noxtls_sm3_rotl(w[j - 13U], 7U) ^ w[j - 6U];
    }
    for (j = 0U; j < 8U; j += 1U) {
        v[j] = h[j];
    }
    for (j = 0U; j < 64U; j += 1U) {
        uint32_t a12 = noxtls_sm3_rotl(v[0], 12U);
        uint32_t t = (j < 16U) ? 0x79cc4519U : 0x7a879d8aU;
        uint32_t ss1 = noxtls_sm3_rotl(a12 + v[4] + noxtls_sm3_rotl(t, j), 7U);
        uint32_t ss2 = ss1 ^ a12;
        uint32_t ff = (j < 16U) ? (v[0] ^ v[1] ^ v[2]) : ((v[0] & v[1]) | (v[0] & v[2]) | (v[1] & v[2]));
        uint32_t gg = (j < 16U) ? (v[4] ^ v[5] ^ v[6]) : ((v[4] & v[5]) | (~v[4] & v[6]));
        uint32_t tt1 = ff + v[3] + ss2 + (w[j] ^ w[j + 4U]);
        uint32_t tt2 = gg + v[7] + ss1 + w[j];

        v[3] = v[2];
        v[2] = noxtls_sm3_rotl(v[1], 9U);
        v[1] = v[0];
        v[0] = tt1;
        v[7] = v[6];
        v[6] = noxtls_sm3_rotl(v[5], 19U);
        v[5] = v[4];
        v[4] = tt2 ^ noxtls_sm3_rotl(tt2, 9U) ^ noxtls_sm3_rotl(tt2, 17U);
    }
    for (j = 0U; j < 8U; j += 1U) {
        h[j] ^= v[j];
    }
    noxtls_secure_zero(w, sizeof(w));
    noxtls_secure_zero(v, sizeof(v));
}

noxtls_return_t noxtls_sm3_init(noxtls_sm3_ctx_t *ctx)
{
    static const uint32_t iv[8] = {
        0x7380166fU, 0x4914b2b9U, 0x172442d7U, 0xda8a0600U, 0xa96f30bcU, 0x163138aaU, 0xe38dee4dU, 0xb0fb0e4eU
    };
    uint32_t i;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    for (i = 0U; i < 8U; i += 1U) {
        ctx->h[i] = iv[i];
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_sm3_update(noxtls_sm3_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    uint32_t i;

    if ((ctx == NULL) || ((data == NULL) && (len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    for (i = 0U; i < len; i += 1U) {
        uint32_t pos = (uint32_t)(ctx->length % NOXTLS_SM3_BLOCK_SIZE);

        ctx->data[pos] = data[i];
        ctx->length += 1U;
        if (pos == (NOXTLS_SM3_BLOCK_SIZE - 1U)) {
            noxtls_sm3_compress(ctx->h, ctx->data);
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_sm3_finish(noxtls_sm3_ctx_t *ctx, uint8_t digest[NOXTLS_SM3_DIGEST_SIZE])
{
    uint32_t pos;
    uint32_t i;
    uint64_t bits;

    if ((ctx == NULL) || (digest == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    pos = (uint32_t)(ctx->length % NOXTLS_SM3_BLOCK_SIZE);
    bits = ctx->length * 8U;
    ctx->data[pos] = 0x80U;
    pos += 1U;
    if (pos > 56U) {
        noxtls_secure_zero(&ctx->data[pos], (size_t)(NOXTLS_SM3_BLOCK_SIZE - pos));
        noxtls_sm3_compress(ctx->h, ctx->data);
        pos = 0U;
    }
    noxtls_secure_zero(&ctx->data[pos], (size_t)(56U - pos));
    for (i = 0U; i < 8U; i += 1U) {
        ctx->data[56U + i] = (uint8_t)((bits >> (56U - (8U * i))) & 0xFFU);
    }
    noxtls_sm3_compress(ctx->h, ctx->data);
    for (i = 0U; i < NOXTLS_SM3_DIGEST_SIZE; i += 1U) {
        digest[i] = (uint8_t)((ctx->h[i / 4U] >> (24U - (8U * (i % 4U)))) & 0xFFU);
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_sm3_clone(noxtls_sm3_ctx_t *dst, const noxtls_sm3_ctx_t *src)
{
    if ((dst == NULL) || (src == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *dst = *src;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_sm3_self_test(void)
{
    static const uint8_t msg[3] = { 0x61U, 0x62U, 0x63U };
    static const uint8_t expected[32] = {
        0x66U, 0xc7U, 0xf0U, 0xf4U, 0x62U, 0xeeU, 0xedU, 0xd9U, 0xd1U, 0xf2U, 0xd4U, 0x6bU, 0xdcU, 0x10U, 0xe4U, 0xe2U,
        0x41U, 0x67U, 0xc4U, 0x87U, 0x5cU, 0xf2U, 0xf7U, 0xa2U, 0x29U, 0x7dU, 0xa0U, 0x2bU, 0x8fU, 0x4bU, 0xa8U, 0xe0U
    };
    noxtls_sm3_ctx_t ctx;
    uint8_t out[32];
    noxtls_return_t rc = noxtls_sm3_init(&ctx);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sm3_update(&ctx, msg, 3U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sm3_finish(&ctx, out);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(out, expected, sizeof(out)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_SM3 */

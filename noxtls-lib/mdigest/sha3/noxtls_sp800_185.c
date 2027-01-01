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
* File:    noxtls_sp800_185.c
* Summary: cSHAKE, KMAC and TupleHash (NIST SP 800-185)
*
*****************************************************************************/

/**
 * @file noxtls_sp800_185.c
 * @brief NIST SP 800-185 functions over the SHA-3 sponge.
 * @ingroup noxtls_mdigest
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_sp800_185.h"

#if NOXTLS_FEATURE_SP800_185

#include "common/noxtls_ct.h"

#define NOXTLS_SP800_185_KIND_CSHAKE  (1U)
#define NOXTLS_SP800_185_KIND_KMAC    (2U)
#define NOXTLS_SP800_185_KIND_TUPLE   (3U)

#define NOXTLS_SP800_185_ABSORBING    (1U)
#define NOXTLS_SP800_185_SQUEEZING    (2U)
#define NOXTLS_SP800_185_DONE         (3U)

/* cSHAKE padding suffix (bits 00 then pad10*1). */
#define NOXTLS_CSHAKE_DOMAIN_SEP      (0x04U)

/* SHAKE128 and SHAKE256 share update and squeeze; only init differs. */
static noxtls_return_t noxtls_sp185_absorb(noxtls_sp800_185_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    return (len == 0U) ? NOXTLS_RETURN_SUCCESS : noxtls_shake256_update(&ctx->sponge, data, len);
}

/*
 * left_encode / right_encode of a value given in bytes, encoded as its bit
 * length. Returns the encoded size (at most 9).
 */
static uint32_t noxtls_sp185_encode(uint8_t out[9], uint64_t bytes, int left)
{
    uint64_t x = bytes * 8U;
    uint32_t n = 1U;
    uint32_t i;
    uint32_t base = (left != 0) ? 1U : 0U;

    while ((n < 8U) && ((x >> (8U * n)) != 0U)) {
        n += 1U;
    }
    for (i = 0U; i < n; i += 1U) {
        out[base + i] = (uint8_t)((x >> (8U * (n - 1U - i))) & 0xFFU);
    }
    out[(left != 0) ? 0U : n] = (uint8_t)n;
    return n + 1U;
}

/* Absorb encode_string(s) and count the bytes absorbed. */
static noxtls_return_t noxtls_sp185_encode_string(noxtls_sp800_185_ctx_t *ctx, const uint8_t *s, uint32_t len,
                                                  uint64_t *total)
{
    uint8_t enc[9];
    uint32_t n = noxtls_sp185_encode(enc, len, 1);
    noxtls_return_t rc = noxtls_sp185_absorb(ctx, enc, n);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp185_absorb(ctx, s, len);
    }
    *total += (uint64_t)n + (uint64_t)len;
    return rc;
}

/* bytepad(..., rate) prefix: left_encode(rate), which is not a bit length. */
static noxtls_return_t noxtls_sp185_pad_begin(noxtls_sp800_185_ctx_t *ctx, uint64_t *total)
{
    uint8_t enc[2];

    enc[0] = 1U;
    enc[1] = ctx->sponge.rate;
    *total = 2U;
    return noxtls_sp185_absorb(ctx, enc, 2U);
}

static noxtls_return_t noxtls_sp185_pad_end(noxtls_sp800_185_ctx_t *ctx, uint64_t total)
{
    static const uint8_t zero = 0U;
    uint32_t rate = ctx->sponge.rate;
    uint32_t used = (uint32_t)(total % rate);
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    while ((rc == NOXTLS_RETURN_SUCCESS) && (used != 0U) && (used < rate)) {
        rc = noxtls_sp185_absorb(ctx, &zero, 1U);
        used += 1U;
    }
    return rc;
}

static noxtls_return_t noxtls_sp185_start(noxtls_sp800_185_ctx_t *ctx, uint32_t strength, uint8_t kind,
                                          const uint8_t *name, uint32_t name_len,
                                          const uint8_t *custom, uint32_t custom_len)
{
    noxtls_return_t rc;
    uint64_t total = 0U;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    if (((name == NULL) && (name_len != 0U)) || ((custom == NULL) && (custom_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (strength == 128U) {
        rc = noxtls_shake128_init(&ctx->sponge);
    } else if (strength == 256U) {
        rc = noxtls_shake256_init(&ctx->sponge);
    } else {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && ((name_len != 0U) || (custom_len != 0U))) {
        ctx->sponge.domain_sep = (uint8_t)NOXTLS_CSHAKE_DOMAIN_SEP;
        rc = noxtls_sp185_pad_begin(ctx, &total);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sp185_encode_string(ctx, name, name_len, &total);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sp185_encode_string(ctx, custom, custom_len, &total);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sp185_pad_end(ctx, total);
        }
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        ctx->kind = kind;
        ctx->state = (uint8_t)NOXTLS_SP800_185_ABSORBING;
    }
    return rc;
}

noxtls_return_t noxtls_cshake_init(noxtls_sp800_185_ctx_t *ctx, uint32_t strength,
                                   const uint8_t *name, uint32_t name_len,
                                   const uint8_t *custom, uint32_t custom_len)
{
    return noxtls_sp185_start(ctx, strength, (uint8_t)NOXTLS_SP800_185_KIND_CSHAKE,
                              name, name_len, custom, custom_len);
}

noxtls_return_t noxtls_kmac_init(noxtls_sp800_185_ctx_t *ctx, uint32_t strength,
                                 const uint8_t *key, uint32_t key_len,
                                 const uint8_t *custom, uint32_t custom_len)
{
    static const uint8_t name[4] = { 0x4bU, 0x4dU, 0x41U, 0x43U }; /* "KMAC" */
    uint64_t total = 0U;
    noxtls_return_t rc;

    if ((ctx == NULL) || ((key == NULL) && (key_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_sp185_start(ctx, strength, (uint8_t)NOXTLS_SP800_185_KIND_KMAC, name, 4U, custom, custom_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp185_pad_begin(ctx, &total);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp185_encode_string(ctx, key, key_len, &total);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp185_pad_end(ctx, total);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
    return rc;
}

noxtls_return_t noxtls_tuplehash_init(noxtls_sp800_185_ctx_t *ctx, uint32_t strength,
                                      const uint8_t *custom, uint32_t custom_len)
{
    static const uint8_t name[9] = { 0x54U, 0x75U, 0x70U, 0x6cU, 0x65U, 0x48U, 0x61U, 0x73U, 0x68U }; /* "TupleHash" */

    return noxtls_sp185_start(ctx, strength, (uint8_t)NOXTLS_SP800_185_KIND_TUPLE, name, 9U, custom, custom_len);
}

noxtls_return_t noxtls_sp800_185_update(noxtls_sp800_185_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    uint64_t total = 0U;

    if ((ctx == NULL) || ((data == NULL) && (len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->state != (uint8_t)NOXTLS_SP800_185_ABSORBING) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if (ctx->kind == (uint8_t)NOXTLS_SP800_185_KIND_TUPLE) {
        return noxtls_sp185_encode_string(ctx, data, len, &total);
    }
    return noxtls_sp185_absorb(ctx, data, len);
}

/* Append right_encode(L) for KMAC/TupleHash and pad. */
static noxtls_return_t noxtls_sp185_finish_absorb(noxtls_sp800_185_ctx_t *ctx, uint32_t encoded_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (ctx->kind != (uint8_t)NOXTLS_SP800_185_KIND_CSHAKE) {
        uint8_t enc[9];
        uint32_t n = noxtls_sp185_encode(enc, encoded_len, 0);

        rc = noxtls_sp185_absorb(ctx, enc, n);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_final(&ctx->sponge);
    }
    return rc;
}

noxtls_return_t noxtls_sp800_185_final(noxtls_sp800_185_ctx_t *ctx, uint8_t *out, uint32_t out_len)
{
    noxtls_return_t rc;

    if ((ctx == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->state != (uint8_t)NOXTLS_SP800_185_ABSORBING) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if (out_len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if ((ctx->kind == (uint8_t)NOXTLS_SP800_185_KIND_KMAC) && (out_len < NOXTLS_KMAC_MIN_OUTPUT_LEN)) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_sp185_finish_absorb(ctx, out_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_squeeze(&ctx->sponge, out, out_len);
    }
    noxtls_secure_zero(&ctx->sponge, sizeof(ctx->sponge));
    ctx->state = (uint8_t)NOXTLS_SP800_185_DONE;
    return rc;
}

noxtls_return_t noxtls_sp800_185_squeeze(noxtls_sp800_185_ctx_t *ctx, uint8_t *out, uint32_t out_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((ctx == NULL) || ((out == NULL) && (out_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->state == (uint8_t)NOXTLS_SP800_185_ABSORBING) {
        if ((ctx->kind == (uint8_t)NOXTLS_SP800_185_KIND_KMAC) && (out_len < NOXTLS_KMAC_MIN_OUTPUT_LEN)) {
            if (out_len != 0U) {
                noxtls_secure_zero(out, (size_t)out_len);
            }
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        /* XOF mode encodes an output length of 0. */
        rc = noxtls_sp185_finish_absorb(ctx, 0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            ctx->state = (uint8_t)NOXTLS_SP800_185_SQUEEZING;
        }
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (ctx->state != (uint8_t)NOXTLS_SP800_185_SQUEEZING)) {
        rc = NOXTLS_RETURN_BAD_STATE;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_squeeze(&ctx->sponge, out, out_len);
    }
    return rc;
}

noxtls_return_t noxtls_sp800_185_free(noxtls_sp800_185_ctx_t *ctx)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_cshake(uint32_t strength,
                              const uint8_t *name, uint32_t name_len,
                              const uint8_t *custom, uint32_t custom_len,
                              const uint8_t *data, uint32_t data_len,
                              uint8_t *out, uint32_t out_len)
{
    noxtls_sp800_185_ctx_t ctx;
    noxtls_return_t rc = noxtls_cshake_init(&ctx, strength, name, name_len, custom, custom_len);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp800_185_update(&ctx, data, data_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp800_185_final(&ctx, out, out_len);
    }
    (void)noxtls_sp800_185_free(&ctx);
    return rc;
}

noxtls_return_t noxtls_kmac(uint32_t strength,
                            const uint8_t *key, uint32_t key_len,
                            const uint8_t *custom, uint32_t custom_len,
                            const uint8_t *data, uint32_t data_len,
                            uint8_t *out, uint32_t out_len)
{
    noxtls_sp800_185_ctx_t ctx;
    noxtls_return_t rc = noxtls_kmac_init(&ctx, strength, key, key_len, custom, custom_len);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp800_185_update(&ctx, data, data_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp800_185_final(&ctx, out, out_len);
    }
    (void)noxtls_sp800_185_free(&ctx);
    return rc;
}

/* Recompute KMAC with L = tag_len in pieces, so that any tag length needs no large buffer. */
static noxtls_return_t noxtls_sp185_kmac_check(uint32_t strength,
                                               const uint8_t *key, uint32_t key_len,
                                               const uint8_t *custom, uint32_t custom_len,
                                               const uint8_t *data, uint32_t data_len,
                                               const uint8_t *tag, uint32_t tag_len,
                                               uint32_t min_len)
{
    noxtls_sp800_185_ctx_t ctx;
    uint8_t block[32];
    uint32_t offset = 0U;
    uint32_t diff = 0U;
    noxtls_return_t rc;

    if (tag == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (tag_len < min_len) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_kmac_init(&ctx, strength, key, key_len, custom, custom_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp800_185_update(&ctx, data, data_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sp185_finish_absorb(&ctx, tag_len);
    }
    while ((rc == NOXTLS_RETURN_SUCCESS) && (offset < tag_len)) {
        uint32_t n = ((tag_len - offset) < (uint32_t)sizeof(block)) ? (tag_len - offset) : (uint32_t)sizeof(block);

        rc = noxtls_shake256_squeeze(&ctx.sponge, block, n);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            diff |= (noxtls_ct_memcmp(block, &tag[offset], n) != 0) ? 1U : 0U;
            offset += n;
        }
    }
    (void)noxtls_sp800_185_free(&ctx);
    noxtls_secure_zero(block, sizeof(block));
    if ((rc == NOXTLS_RETURN_SUCCESS) && (diff != 0U)) {
        rc = NOXTLS_RETURN_FAILED;
    }
    return rc;
}

noxtls_return_t noxtls_kmac_verify(uint32_t strength,
                                   const uint8_t *key, uint32_t key_len,
                                   const uint8_t *custom, uint32_t custom_len,
                                   const uint8_t *data, uint32_t data_len,
                                   const uint8_t *tag, uint32_t tag_len)
{
    return noxtls_sp185_kmac_check(strength, key, key_len, custom, custom_len, data, data_len,
                                   tag, tag_len, NOXTLS_KMAC_MIN_VERIFY_TAG_LEN);
}

noxtls_return_t noxtls_kmac_verify_truncated(uint32_t strength,
                                             const uint8_t *key, uint32_t key_len,
                                             const uint8_t *custom, uint32_t custom_len,
                                             const uint8_t *data, uint32_t data_len,
                                             const uint8_t *tag, uint32_t tag_len)
{
    return noxtls_sp185_kmac_check(strength, key, key_len, custom, custom_len, data, data_len,
                                   tag, tag_len, NOXTLS_KMAC_MIN_OUTPUT_LEN);
}

noxtls_return_t noxtls_sp800_185_self_test(void)
{
    /* NIST KMAC sample #2: K = 40..5f, X = 00010203, S = "My Tagged Application", L = 256. */
    static const uint8_t custom[21] = {
        0x4dU, 0x79U, 0x20U, 0x54U, 0x61U, 0x67U, 0x67U, 0x65U, 0x64U, 0x20U, 0x41U,
        0x70U, 0x70U, 0x6cU, 0x69U, 0x63U, 0x61U, 0x74U, 0x69U, 0x6fU, 0x6eU
    };
    static const uint8_t data[4] = { 0U, 1U, 2U, 3U };
    static const uint8_t expected[32] = {
        0x3bU, 0x1fU, 0xbaU, 0x96U, 0x3cU, 0xd8U, 0xb0U, 0xb5U, 0x9eU, 0x8cU, 0x1aU, 0x6dU, 0x71U, 0x88U, 0x8bU, 0x71U,
        0x43U, 0x65U, 0x1aU, 0xf8U, 0xbaU, 0x0aU, 0x70U, 0x70U, 0xc0U, 0x97U, 0x9eU, 0x28U, 0x11U, 0x32U, 0x4aU, 0xa5U
    };
    uint8_t key[32];
    uint8_t out[32];
    uint32_t i;
    noxtls_return_t rc;

    for (i = 0U; i < 32U; i += 1U) {
        key[i] = (uint8_t)(0x40U + i);
    }
    rc = noxtls_kmac(128U, key, 32U, custom, 21U, data, 4U, out, 32U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(out, expected, sizeof(out)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_SP800_185 */

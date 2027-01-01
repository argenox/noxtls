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
* File:    noxtls_blake3.c
* Summary: BLAKE3 hash, keyed hash and key derivation
*
*****************************************************************************/

/**
 * @file noxtls_blake3.c
 * @brief BLAKE3, portable single-threaded implementation.
 * @ingroup noxtls_mdigest
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_blake3.h"

#if NOXTLS_FEATURE_BLAKE3

#include "common/noxtls_ct.h"

#define NOXTLS_BLAKE3_CHUNK_START         (1U)
#define NOXTLS_BLAKE3_CHUNK_END           (2U)
#define NOXTLS_BLAKE3_PARENT              (4U)
#define NOXTLS_BLAKE3_ROOT                (8U)
#define NOXTLS_BLAKE3_KEYED_HASH          (16U)
#define NOXTLS_BLAKE3_DERIVE_KEY_CONTEXT  (32U)
#define NOXTLS_BLAKE3_DERIVE_KEY_MATERIAL (64U)

#define NOXTLS_BLAKE3_ROTR(x, n) (((x) >> (n)) | ((x) << (32U - (n))))

static const uint32_t noxtls_blake3_iv[8] = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU, 0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
};

/* Deferred compression: the node whose output may become the root. */
typedef struct
{
    uint32_t cv[8];
    uint32_t m[16];
    uint64_t counter;
    uint32_t block_len;
    uint32_t flags;
} noxtls_blake3_node_t;

static void noxtls_blake3_load_words(uint32_t *words, const uint8_t *bytes, uint32_t count)
{
    uint32_t i;

    for (i = 0U; i < count; i += 1U) {
        words[i] = (uint32_t)bytes[4U * i] | ((uint32_t)bytes[(4U * i) + 1U] << 8U) |
                   ((uint32_t)bytes[(4U * i) + 2U] << 16U) | ((uint32_t)bytes[(4U * i) + 3U] << 24U);
    }
}

static void noxtls_blake3_compress(const uint32_t cv[8], const uint32_t m[16], uint64_t counter,
                                   uint32_t block_len, uint32_t flags, uint32_t out[16])
{
    static const uint8_t perm[16] = { 2U, 6U, 3U, 10U, 7U, 0U, 4U, 13U, 1U, 11U, 12U, 5U, 9U, 14U, 15U, 8U };
    static const uint8_t g[8][4] = {
        { 0U, 4U, 8U, 12U }, { 1U, 5U, 9U, 13U }, { 2U, 6U, 10U, 14U }, { 3U, 7U, 11U, 15U },
        { 0U, 5U, 10U, 15U }, { 1U, 6U, 11U, 12U }, { 2U, 7U, 8U, 13U }, { 3U, 4U, 9U, 14U }
    };
    uint32_t v[16];
    uint8_t s[16];
    uint8_t t[16];
    uint32_t round;
    uint32_t i;

    for (i = 0U; i < 8U; i += 1U) {
        v[i] = cv[i];
    }
    for (i = 0U; i < 4U; i += 1U) {
        v[8U + i] = noxtls_blake3_iv[i];
    }
    v[12] = (uint32_t)(counter & 0xFFFFFFFFU);
    v[13] = (uint32_t)(counter >> 32U);
    v[14] = block_len;
    v[15] = flags;
    for (i = 0U; i < 16U; i += 1U) {
        s[i] = (uint8_t)i;
    }
    for (round = 0U; round < 7U; round += 1U) {
        for (i = 0U; i < 8U; i += 1U) {
            uint32_t a = g[i][0];
            uint32_t b = g[i][1];
            uint32_t c = g[i][2];
            uint32_t d = g[i][3];

            v[a] = v[a] + v[b] + m[s[2U * i]];
            v[d] = NOXTLS_BLAKE3_ROTR(v[d] ^ v[a], 16U);
            v[c] = v[c] + v[d];
            v[b] = NOXTLS_BLAKE3_ROTR(v[b] ^ v[c], 12U);
            v[a] = v[a] + v[b] + m[s[(2U * i) + 1U]];
            v[d] = NOXTLS_BLAKE3_ROTR(v[d] ^ v[a], 8U);
            v[c] = v[c] + v[d];
            v[b] = NOXTLS_BLAKE3_ROTR(v[b] ^ v[c], 7U);
        }
        for (i = 0U; i < 16U; i += 1U) {
            t[i] = s[perm[i]];
        }
        for (i = 0U; i < 16U; i += 1U) {
            s[i] = t[i];
        }
    }
    for (i = 0U; i < 8U; i += 1U) {
        out[i] = v[i] ^ v[i + 8U];
        out[i + 8U] = v[i + 8U] ^ cv[i];
    }
    noxtls_secure_zero(v, sizeof(v));
}

/* Chaining value of a node; cv may alias node->cv or node->m. */
static void noxtls_blake3_node_cv(const noxtls_blake3_node_t *node, uint32_t cv[8])
{
    uint32_t out[16];
    uint32_t i;

    noxtls_blake3_compress(node->cv, node->m, node->counter, node->block_len, node->flags, out);
    for (i = 0U; i < 8U; i += 1U) {
        cv[i] = out[i];
    }
    noxtls_secure_zero(out, sizeof(out));
}

static void noxtls_blake3_parent(const noxtls_blake3_ctx_t *ctx, const uint32_t left[8], const uint32_t right[8],
                                 noxtls_blake3_node_t *node)
{
    uint32_t i;

    for (i = 0U; i < 8U; i += 1U) {
        node->m[i] = left[i];
        node->m[i + 8U] = right[i];
    }
    for (i = 0U; i < 8U; i += 1U) {
        node->cv[i] = ctx->key[i];
    }
    node->counter = 0U;
    node->block_len = NOXTLS_BLAKE3_BLOCK_LEN;
    node->flags = (uint32_t)ctx->flags | NOXTLS_BLAKE3_PARENT;
}

/* The buffered block of the current chunk as a node (its last block). */
static void noxtls_blake3_chunk_node(const noxtls_blake3_ctx_t *ctx, noxtls_blake3_node_t *node)
{
    uint8_t block[NOXTLS_BLAKE3_BLOCK_LEN] = { 0U };
    uint32_t i;

    noxtls_copy_u8(block, sizeof(block), ctx->block, (size_t)ctx->block_len);
    noxtls_blake3_load_words(node->m, block, 16U);
    for (i = 0U; i < 8U; i += 1U) {
        node->cv[i] = ctx->cv[i];
    }
    node->counter = ctx->chunk_counter;
    node->block_len = ctx->block_len;
    node->flags = (uint32_t)ctx->flags | NOXTLS_BLAKE3_CHUNK_END |
                  ((ctx->blocks_compressed == 0U) ? NOXTLS_BLAKE3_CHUNK_START : 0U);
    noxtls_secure_zero(block, sizeof(block));
}

static noxtls_return_t noxtls_blake3_setup(noxtls_blake3_ctx_t *ctx, const uint32_t key[8], uint32_t flags)
{
    uint32_t i;

    noxtls_secure_zero(ctx, sizeof(*ctx));
    for (i = 0U; i < 8U; i += 1U) {
        ctx->key[i] = key[i];
        ctx->cv[i] = key[i];
    }
    ctx->flags = (uint8_t)flags;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_blake3_init(noxtls_blake3_ctx_t *ctx)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return noxtls_blake3_setup(ctx, noxtls_blake3_iv, 0U);
}

noxtls_return_t noxtls_blake3_init_keyed(noxtls_blake3_ctx_t *ctx, const uint8_t key[NOXTLS_BLAKE3_KEY_LEN])
{
    uint32_t words[8];
    noxtls_return_t rc;

    if ((ctx == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_blake3_load_words(words, key, 8U);
    rc = noxtls_blake3_setup(ctx, words, NOXTLS_BLAKE3_KEYED_HASH);
    noxtls_secure_zero(words, sizeof(words));
    return rc;
}

noxtls_return_t noxtls_blake3_init_derive_key(noxtls_blake3_ctx_t *ctx, const uint8_t *context, uint32_t context_len)
{
    uint8_t context_key[NOXTLS_BLAKE3_KEY_LEN];
    uint32_t words[8];
    noxtls_return_t rc;

    if ((ctx == NULL) || ((context == NULL) && (context_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_blake3_setup(ctx, noxtls_blake3_iv, NOXTLS_BLAKE3_DERIVE_KEY_CONTEXT);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_blake3_update(ctx, context, context_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_blake3_finish(ctx, context_key, NOXTLS_BLAKE3_KEY_LEN);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_blake3_load_words(words, context_key, 8U);
        rc = noxtls_blake3_setup(ctx, words, NOXTLS_BLAKE3_DERIVE_KEY_MATERIAL);
        noxtls_secure_zero(words, sizeof(words));
    }
    noxtls_secure_zero(context_key, sizeof(context_key));
    return rc;
}

/* A full chunk is finished and more input follows: merge it into the tree. */
static void noxtls_blake3_push_chunk(noxtls_blake3_ctx_t *ctx)
{
    noxtls_blake3_node_t node;
    uint32_t cv[8];
    uint64_t total = ctx->chunk_counter + 1U;
    uint32_t i;

    noxtls_blake3_chunk_node(ctx, &node);
    noxtls_blake3_node_cv(&node, cv);
    /* Every trailing zero bit of the chunk count closes one subtree. */
    while (((total & 1U) == 0U) && (ctx->stack_len > 0U)) {
        ctx->stack_len -= 1U;
        noxtls_blake3_parent(ctx, ctx->stack[ctx->stack_len], cv, &node);
        noxtls_blake3_node_cv(&node, cv);
        total >>= 1U;
    }
    if (ctx->stack_len < NOXTLS_BLAKE3_MAX_DEPTH) {
        for (i = 0U; i < 8U; i += 1U) {
            ctx->stack[ctx->stack_len][i] = cv[i];
        }
        ctx->stack_len += 1U;
    }
    ctx->chunk_counter += 1U;
    for (i = 0U; i < 8U; i += 1U) {
        ctx->cv[i] = ctx->key[i];
    }
    ctx->block_len = 0U;
    ctx->blocks_compressed = 0U;
    noxtls_secure_zero(&node, sizeof(node));
    noxtls_secure_zero(cv, sizeof(cv));
}

noxtls_return_t noxtls_blake3_update(noxtls_blake3_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    uint32_t offset = 0U;

    if ((ctx == NULL) || ((data == NULL) && (len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    while (offset < len) {
        uint32_t take;

        if (ctx->block_len == NOXTLS_BLAKE3_BLOCK_LEN) {
            /* More input follows, so the buffered block is not the last one. */
            if (ctx->blocks_compressed == ((NOXTLS_BLAKE3_CHUNK_LEN / NOXTLS_BLAKE3_BLOCK_LEN) - 1U)) {
                noxtls_blake3_push_chunk(ctx);
            } else {
                uint32_t m[16];
                uint32_t out[16];
                uint32_t i;

                noxtls_blake3_load_words(m, ctx->block, 16U);
                noxtls_blake3_compress(ctx->cv, m, ctx->chunk_counter, NOXTLS_BLAKE3_BLOCK_LEN,
                                       (uint32_t)ctx->flags |
                                       ((ctx->blocks_compressed == 0U) ? NOXTLS_BLAKE3_CHUNK_START : 0U), out);
                for (i = 0U; i < 8U; i += 1U) {
                    ctx->cv[i] = out[i];
                }
                ctx->blocks_compressed += 1U;
                ctx->block_len = 0U;
                noxtls_secure_zero(m, sizeof(m));
                noxtls_secure_zero(out, sizeof(out));
            }
        }
        take = NOXTLS_BLAKE3_BLOCK_LEN - (uint32_t)ctx->block_len;
        if (take > (len - offset)) {
            take = len - offset;
        }
        noxtls_copy_u8(&ctx->block[ctx->block_len], (size_t)(NOXTLS_BLAKE3_BLOCK_LEN - (uint32_t)ctx->block_len),
                       &data[offset], (size_t)take);
        ctx->block_len = (uint8_t)(ctx->block_len + take);
        offset += take;
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_blake3_finish(const noxtls_blake3_ctx_t *ctx, uint8_t *out, uint32_t out_len)
{
    noxtls_blake3_node_t node;
    uint32_t words[16];
    uint32_t remaining;
    uint32_t offset = 0U;
    uint64_t block_counter = 0U;

    if ((ctx == NULL) || ((out == NULL) && (out_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_blake3_chunk_node(ctx, &node);
    for (remaining = ctx->stack_len; remaining > 0U; remaining -= 1U) {
        uint32_t cv[8];

        noxtls_blake3_node_cv(&node, cv);
        noxtls_blake3_parent(ctx, ctx->stack[remaining - 1U], cv, &node);
        noxtls_secure_zero(cv, sizeof(cv));
    }
    while (offset < out_len) {
        uint32_t i;
        uint32_t take = ((out_len - offset) < 64U) ? (out_len - offset) : 64U;

        noxtls_blake3_compress(node.cv, node.m, block_counter, node.block_len,
                               node.flags | NOXTLS_BLAKE3_ROOT, words);
        for (i = 0U; i < take; i += 1U) {
            out[offset + i] = (uint8_t)((words[i / 4U] >> (8U * (i % 4U))) & 0xFFU);
        }
        offset += take;
        block_counter += 1U;
    }
    noxtls_secure_zero(&node, sizeof(node));
    noxtls_secure_zero(words, sizeof(words));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_blake3_clone(noxtls_blake3_ctx_t *dst, const noxtls_blake3_ctx_t *src)
{
    if ((dst == NULL) || (src == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *dst = *src;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_blake3_self_test(void)
{
    static const uint8_t expected[32] = {
        0xafU, 0x13U, 0x49U, 0xb9U, 0xf5U, 0xf9U, 0xa1U, 0xa6U, 0xa0U, 0x40U, 0x4dU, 0xeaU, 0x36U, 0xdcU, 0xc9U, 0x49U,
        0x9bU, 0xcbU, 0x25U, 0xc9U, 0xadU, 0xc1U, 0x12U, 0xb7U, 0xccU, 0x9aU, 0x93U, 0xcaU, 0xe4U, 0x1fU, 0x32U, 0x62U
    };
    noxtls_blake3_ctx_t ctx;
    uint8_t out[32];
    noxtls_return_t rc = noxtls_blake3_init(&ctx);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_blake3_finish(&ctx, out, 32U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(out, expected, sizeof(out)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_BLAKE3 */

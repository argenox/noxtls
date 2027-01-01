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
* File:    noxtls_aes_cmac.c
* Summary: AES-CMAC (RFC 4493 / NIST SP 800-38B).
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stdint.h>
#include <string.h>
#include "noxtls_aes.h"
#include "noxtls_aes_accel.h"
#include "noxtls_aes_internal.h"
#include "noxtls_aes_cmac.h"
#include "noxtls_common.h"
#include "common/noxtls_accel_port.h"
#include "noxtls_ct.h"

#if NOXTLS_FEATURE_AES_CMAC

/** Rb from RFC 4493: 0x87 for 128-bit block */
#define NOXTLS_AES_CMAC_RB  0x87U

#if defined(__GNUC__) || defined(__clang__)
typedef uint32_t __attribute__((may_alias)) cmac_u32_alias_t;
#endif

/**
 * @brief XOR a 16-byte input block into an aligned 4-word chaining state without memcpy.
 */
static inline void cmac_xor_into_words(uint32_t state_w[4], const uint8_t *block)
{
#if defined(__GNUC__) || defined(__clang__)
    if ((((uintptr_t)block) & 3U) == 0U) {
        const cmac_u32_alias_t *bw = (const cmac_u32_alias_t *)(const void *)block;
        state_w[0] ^= bw[0];
        state_w[1] ^= bw[1];
        state_w[2] ^= bw[2];
        state_w[3] ^= bw[3];
        return;
    }
#endif
    {
        uint8_t *sb = (uint8_t *)(void *)state_w;
        uint32_t k = 0U;
        for (k = 0U; k < NOXTLS_AES_BLOCK_LENGTH; k += 1U) {
            sb[k] ^= block[k];
        }
    }
}

/**
 * @brief Left-shift by one bit of a 16-byte block (MSB first).
 */
static void cmac_shift_left(uint8_t block[NOXTLS_AES_BLOCK_LENGTH])
{
    uint32_t i = 0U;
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;

    for (i = 0U; i < (block_sz - 1U); i += 1U) {
        block[i] = (uint8_t)((((uint32_t)block[i] << 1U)
                              | (((uint32_t)block[i + 1U]) >> 7U)));
    }
    block[block_sz - 1U] = (uint8_t)(((uint32_t)block[block_sz - 1U]) << 1U);
}

/**
 * @brief XOR two blocks into destination.
 */
static void cmac_xor_block(uint8_t dst[NOXTLS_AES_BLOCK_LENGTH],
                           const uint8_t a[NOXTLS_AES_BLOCK_LENGTH],
                           const uint8_t b[NOXTLS_AES_BLOCK_LENGTH])
{
    noxtls_aes_xor_block(dst, a, b);
}

/**
 * @brief Resolve AES key length from type.
 */
static noxtls_return_t cmac_key_len_from_type(noxtls_aes_type_t type,
                                              uint8_t *key_len)
{
    if (key_len == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    switch (type) {
        case NOXTLS_AES_128_BIT:
            *key_len = 16U;
            break;
        case NOXTLS_AES_192_BIT:
            *key_len = 24U;
            break;
        case NOXTLS_AES_256_BIT:
            *key_len = 32U;
            break;
        default:
            return NOXTLS_RETURN_INVALID_PARAM;
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Absorb one complete CMAC block into context state in place.
 *        Every caller wipes ctx on failure.
 */
static noxtls_return_t cmac_absorb_block(noxtls_aes_cmac_context_t *ctx, const noxtls_aes_context_t *actx,
                                         const uint8_t block[NOXTLS_AES_BLOCK_LENGTH])
{
    noxtls_aes_xor_block(ctx->state, ctx->state, block);
    return noxtls_aes_encrypt_block_ctx_nowipe_internal(actx, ctx->state, ctx->state);
}

/**
 * @brief Derive subkey K1 (complete last block) or K2 (padded last block),
 *        RFC 4493 section 2.3, from L = E_K(0^128).
 */
static noxtls_return_t cmac_subkey(const noxtls_aes_context_t *actx, uint8_t want_k2,
                                   uint8_t subkey[NOXTLS_AES_BLOCK_LENGTH])
{
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;
    uint8_t msb = 0U;
    noxtls_return_t rc;

    noxtls_secure_zero(subkey, (size_t)block_sz);
    rc = noxtls_aes_encrypt_block_ctx_nowipe_internal(actx, subkey, subkey);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(subkey, (size_t)block_sz);
        return rc;
    }
    /* K1 = L << 1 (^ Rb), K2 = K1 << 1 (^ Rb); masks keep it branch-free. */
    msb = (uint8_t)(subkey[0] >> 7U);
    cmac_shift_left(subkey);
    subkey[block_sz - 1U] ^= (uint8_t)((uint8_t)(0U - msb) & (uint8_t)NOXTLS_AES_CMAC_RB);
    if (want_k2 != 0U) {
        msb = (uint8_t)(subkey[0] >> 7U);
        cmac_shift_left(subkey);
        subkey[block_sz - 1U] ^= (uint8_t)((uint8_t)(0U - msb) & (uint8_t)NOXTLS_AES_CMAC_RB);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* Streaming CMAC API; extents follow AES block size and caller lengths. */
noxtls_return_t noxtls_aes_cmac_init(noxtls_aes_cmac_context_t *ctx,
                                     const uint8_t *key,
                                     noxtls_aes_type_t type)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((ctx == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    noxtls_secure_zero((ctx), sizeof(*(ctx)));
    ctx->type = type;
    rc = cmac_key_len_from_type(type, &ctx->key_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx, sizeof(*ctx));
        return rc;
    }
    noxtls_copy_u8(ctx->key, sizeof(ctx->key), key, (size_t)(ctx->key_len));

    ctx->initialized = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Absorb message bytes with an expanded key (body of noxtls_aes_cmac_update()).
 *
 * @param[in,out] ctx Initialized CMAC context; wiped on a block failure.
 * @param[in] actx AES context prepared from the context key.
 * @param[in] msg Message bytes.
 * @param[in] msg_len Number of bytes, not 0.
 * @return NOXTLS_RETURN_SUCCESS or the block backend error.
 */
static noxtls_return_t cmac_update_keyed(noxtls_aes_cmac_context_t *ctx, const noxtls_aes_context_t *actx,
                                         const uint8_t *msg, uint32_t msg_len)
{
    uint32_t offset = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;

    /* Fill any partial block first. */
    if (ctx->partial_len > 0U) {
        uint32_t need = (uint32_t)(block_sz - (uint32_t)ctx->partial_len);
        uint32_t take = (uint32_t)((msg_len < need) ? msg_len : need);
        noxtls_copy_u8(&ctx->partial[ctx->partial_len], sizeof(ctx->partial) - (size_t)(ctx->partial_len), msg, (size_t)(take));
        ctx->partial_len = (uint8_t)(ctx->partial_len + take);
        offset += take;

        /* Keep a full block buffered until we know more data follows. */
        if ((ctx->partial_len == (uint8_t)block_sz) && (offset < msg_len)) {
            rc = cmac_absorb_block(ctx, actx, ctx->partial);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(ctx, sizeof(*ctx));
                return rc;
            }
            ctx->partial_len = 0U;
        }
    }

    if ((msg_len - offset) > block_sz) {
        uint32_t state_w[NOXTLS_AES_BLOCK_LENGTH / 4U];
        uint8_t * const state_bytes = (uint8_t *)(void *)state_w;

        noxtls_copy_u8(state_bytes, NOXTLS_AES_BLOCK_LENGTH, ctx->state, (size_t)block_sz);
        while ((msg_len - offset) > block_sz) {
            cmac_xor_into_words(state_w, &msg[offset]);
            rc = noxtls_aes_encrypt_block_ctx_nowipe_internal(actx, state_bytes, state_bytes);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(state_w, sizeof(state_w));
                noxtls_secure_zero(ctx, sizeof(*ctx));
                return rc;
            }
            offset += block_sz;
        }
        noxtls_copy_u8(ctx->state, sizeof(ctx->state), state_bytes, (size_t)block_sz);
        noxtls_secure_zero(state_w, sizeof(state_w));
    }

    if (offset < msg_len) {
        uint32_t rem = (uint32_t)(msg_len - offset);
        noxtls_copy_u8(ctx->partial, sizeof(ctx->partial), &msg[offset], (size_t)(rem));
        ctx->partial_len = (uint8_t)rem;
    }

    ctx->total_len += msg_len;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_aes_cmac_update(noxtls_aes_cmac_context_t *ctx,
                                       const uint8_t *msg,
                                       uint32_t msg_len)
{
    noxtls_aes_context_t actx;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->initialized == 0U) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if ((msg_len > 0U) && (msg == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if (msg_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if (((uint32_t)ctx->partial_len + msg_len) <= (uint32_t)NOXTLS_AES_BLOCK_LENGTH) {
        /* Only buffered: no block is absorbed, so no key schedule is needed. */
        noxtls_copy_u8(&ctx->partial[ctx->partial_len], sizeof(ctx->partial) - (size_t)(ctx->partial_len), msg, (size_t)msg_len);
        ctx->partial_len = (uint8_t)(ctx->partial_len + msg_len);
        ctx->total_len += msg_len;
        return NOXTLS_RETURN_SUCCESS;
    }

    /* One key expansion for all the blocks of this call (the context keeps the raw key). */
    rc = noxtls_aes_prepare_context(&actx, ctx->key, ctx->type);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = cmac_update_keyed(ctx, &actx, msg, msg_len);
    } else {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(&actx, sizeof(actx));
    return rc;
}

static noxtls_return_t cmac_final_keyed(noxtls_aes_cmac_context_t *ctx,
                                        const noxtls_aes_context_t *actx,
                                        uint8_t *mac)
{
    uint8_t final_block[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t subkey[NOXTLS_AES_BLOCK_LENGTH];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    const uint32_t block_sz = (uint32_t)NOXTLS_AES_BLOCK_LENGTH;

    noxtls_secure_zero((final_block), sizeof(final_block));
    if ((ctx->total_len != 0U) && (ctx->partial_len == (uint8_t)block_sz)) {
        /* Complete last block: M_last = M_n ^ K1. */
        noxtls_copy_u8(final_block, sizeof(final_block), ctx->partial, (size_t)(block_sz));
        rc = cmac_subkey(actx, 0U, subkey);
    } else
    {
        /* Empty message or partial last block: M_last = pad(M_n) ^ K2. */
        if (ctx->total_len != 0U) {
            noxtls_copy_u8(final_block, sizeof(final_block), ctx->partial, (size_t)(ctx->partial_len));
            final_block[ctx->partial_len] = 0x80U;
        } else {
            final_block[0] = 0x80U;
        }
        rc = cmac_subkey(actx, 1U, subkey);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        cmac_xor_block(final_block, final_block, subkey);
        rc = cmac_absorb_block(ctx, actx, final_block);
    }
    noxtls_secure_zero(subkey, sizeof(subkey));
    noxtls_secure_zero(final_block, sizeof(final_block));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(mac, NOXTLS_AES_BLOCK_LENGTH);
        noxtls_secure_zero(ctx, sizeof(*ctx));
        return rc;
    }

    noxtls_copy_u8(mac, (size_t)block_sz, ctx->state, (size_t)(block_sz));
    /* Done: wipe the key and chaining state (initialized becomes 0). */
    noxtls_secure_zero(ctx, sizeof(*ctx));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_aes_cmac_final(noxtls_aes_cmac_context_t *ctx,
                                      uint8_t *mac)
{
    noxtls_aes_context_t actx;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((ctx == NULL) || (mac == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (ctx->initialized == 0U) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }

    rc = noxtls_aes_prepare_context(&actx, ctx->key, ctx->type);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(&actx, sizeof(actx));
        noxtls_secure_zero(mac, NOXTLS_AES_BLOCK_LENGTH);
        noxtls_secure_zero(ctx, sizeof(*ctx));
        return rc;
    }

    rc = cmac_final_keyed(ctx, &actx, mac);
    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(&actx, sizeof(actx));
    return rc;
}

/**
 * @brief Compute AES-CMAC over a message (RFC 4493) with a single key expansion.
 */
noxtls_return_t noxtls_aes_cmac(const uint8_t *key,
                         const uint8_t *msg,
                         uint32_t msg_len,
                         uint8_t *mac,
                         noxtls_aes_type_t type)
{
    noxtls_aes_cmac_context_t ctx;
    noxtls_aes_context_t actx;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if ((key == NULL) || (mac == NULL) || ((msg_len > 0U) && (msg == NULL))) {
        if (mac != NULL) {
            noxtls_secure_zero(mac, NOXTLS_AES_BLOCK_LENGTH);
        }
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_PORT_AES_CMAC_ACCEL
    {
        noxtls_return_t port_rc = noxtls_aes_cmac_accel_port(key, type, msg, msg_len, mac);
        if (port_rc != NOXTLS_RETURN_NOT_SUPPORTED) {
            if (port_rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(mac, NOXTLS_AES_BLOCK_LENGTH);
            }
            return port_rc;
        }
    }
#endif

    rc = noxtls_aes_cmac_init(&ctx, key, type);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(mac, NOXTLS_AES_BLOCK_LENGTH);
        noxtls_secure_zero(&ctx, sizeof(ctx));
        return rc;
    }

    rc = noxtls_aes_prepare_context(&actx, key, type);
    if ((rc == NOXTLS_RETURN_SUCCESS) && (msg_len > 0U)) {
        rc = cmac_update_keyed(&ctx, &actx, msg, msg_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = cmac_final_keyed(&ctx, &actx, mac);
    } else {
        noxtls_secure_zero(mac, NOXTLS_AES_BLOCK_LENGTH);
    }

    noxtls_aes_wipe_stack_internal();
    noxtls_secure_zero(&actx, sizeof(actx));
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

#endif /* NOXTLS_FEATURE_AES_CMAC */

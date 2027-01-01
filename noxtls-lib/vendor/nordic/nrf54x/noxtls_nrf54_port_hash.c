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
* File:    noxtls_nrf54_port_hash.c
* Summary: NoxTLS SHA-2 accelerator ports on the nRF54L CRACEN
*
*****************************************************************************/

/**
 * @file noxtls_nrf54_port_hash.c
 * @brief SHA-224/256 and SHA-384/512 block hooks served by the CRACEN BA413.
 * @ingroup noxtls_nrf54
 *
 * NoxTLS keeps buffering, padding and the message length; the hooks convert
 * the chaining value between the context words and the FIPS 180-4 byte order
 * used by the engine and run whole blocks in hardware. A message in RRAM is
 * read by the CryptoMaster DMA directly.
 */

#include <stddef.h>
#include <string.h>

#include "common/noxtls_accel_port.h"
#include "noxtls_sha.h"
#include "sha256/noxtls_sha256_accel_port.h"
#include "sha512/noxtls_sha512.h"
#if NOXTLS_PORT_SHA3_ACCEL
#include "sha3/noxtls_sha3.h"
#endif
#if NOXTLS_PORT_HMAC_ACCEL
#include "mac/noxtls_hmac.h"
#endif
#include "noxtls_nrf54_hash.h"

/** @brief SHA-256 chaining words. */
#define NOXTLS_NRF54_PORT_SHA256_WORDS  8U
/** @brief SHA-512 chaining words. */
#define NOXTLS_NRF54_PORT_SHA512_WORDS  8U
/** @brief Bytes per 32-bit word. */
#define NOXTLS_NRF54_PORT_W32_BYTES     4U
/** @brief Bytes per 64-bit word. */
#define NOXTLS_NRF54_PORT_W64_BYTES     8U
/** @brief Bits per byte. */
#define NOXTLS_NRF54_PORT_BITS_PER_BYTE 8U
/** @brief Digest bytes of SHA-224 / SHA-256 / SHA-384 / SHA-512. */
#define NOXTLS_NRF54_PORT_DIGEST_224    28U
#define NOXTLS_NRF54_PORT_DIGEST_256    32U
#define NOXTLS_NRF54_PORT_DIGEST_384    48U
#define NOXTLS_NRF54_PORT_DIGEST_512    64U

/**
 * @brief Nrf54 port put be32.
 * @internal
 * @param dst Parameter dst.
 * @param w Parameter w.
 */
static void noxtls_nrf54_port_put_be32(uint8_t *dst, uint32_t w)
{
    dst[0] = (uint8_t)(w >> (3U * NOXTLS_NRF54_PORT_BITS_PER_BYTE));
    dst[1] = (uint8_t)(w >> (2U * NOXTLS_NRF54_PORT_BITS_PER_BYTE));
    dst[2] = (uint8_t)(w >> NOXTLS_NRF54_PORT_BITS_PER_BYTE);
    dst[3] = (uint8_t)w;
}

/**
 * @brief Nrf54 port get be32.
 * @internal
 * @param src Parameter src.
 * @return Operation result or status value.
 */
static uint32_t noxtls_nrf54_port_get_be32(const uint8_t *src)
{
    return ((uint32_t)src[0] << (3U * NOXTLS_NRF54_PORT_BITS_PER_BYTE)) |
           ((uint32_t)src[1] << (2U * NOXTLS_NRF54_PORT_BITS_PER_BYTE)) |
           ((uint32_t)src[2] << NOXTLS_NRF54_PORT_BITS_PER_BYTE) |
           (uint32_t)src[3];
}

/**
 * @brief Nrf54 port put be64.
 * @internal
 * @param dst Parameter dst.
 * @param w Parameter w.
 */
static void noxtls_nrf54_port_put_be64(uint8_t *dst, uint64_t w)
{
    noxtls_nrf54_port_put_be32(dst, (uint32_t)(w >> 32U));
    noxtls_nrf54_port_put_be32(&dst[NOXTLS_NRF54_PORT_W32_BYTES], (uint32_t)w);
}

/**
 * @brief Nrf54 port get be64.
 * @internal
 * @param src Parameter src.
 * @return Operation result or status value.
 */
static uint64_t noxtls_nrf54_port_get_be64(const uint8_t *src)
{
    return ((uint64_t)noxtls_nrf54_port_get_be32(src) << 32U) |
           (uint64_t)noxtls_nrf54_port_get_be32(&src[NOXTLS_NRF54_PORT_W32_BYTES]);
}

/**
 * @brief Sha256 blocks accel port.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @param block_count Parameter block_count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_blocks_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input, uint32_t block_count)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((ctx != NULL) && (input != NULL) && (block_count >= (uint32_t)NOXTLS_NRF54_CONFIG_SHA256_MIN_BLOCKS)) {
        uint8_t st[NOXTLS_NRF54_HASH_STATE_256];
        uint32_t i;

        for (i = 0U; i < NOXTLS_NRF54_PORT_SHA256_WORDS; i++) {
            noxtls_nrf54_port_put_be32(&st[i * NOXTLS_NRF54_PORT_W32_BYTES], ctx->u.md32.h[i]);
        }
        if (noxtls_nrf54_hash_blocks(NOXTLS_NRF54_SHA256, st, input, block_count) == NOXTLS_RETURN_SUCCESS) {
            for (i = 0U; i < NOXTLS_NRF54_PORT_SHA256_WORDS; i++) {
                ctx->u.md32.h[i] = noxtls_nrf54_port_get_be32(&st[i * NOXTLS_NRF54_PORT_W32_BYTES]);
            }
            rc = NOXTLS_RETURN_SUCCESS;
        }
        noxtls_nrf54_wipe(st, (uint32_t)sizeof(st));
    }
    return rc;
}

/**
 * @brief Sha256 round accel port.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_round_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input)
{
#if (NOXTLS_NRF54_CONFIG_SHA256_MIN_BLOCKS > 1U)
    (void)ctx;
    (void)input;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    return noxtls_sha256_blocks_accel_port(ctx, input, 1U);
#endif
}

/**
 * @brief Sha512 blocks accel port.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @param block_count Parameter block_count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha512_blocks_accel_port(noxtls_sha512_ctx_t *ctx, const uint8_t *input, uint32_t block_count)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((ctx != NULL) && (input != NULL) && (block_count != 0U)) {
        uint8_t st[NOXTLS_NRF54_HASH_STATE_512];
        uint32_t i;

        for (i = 0U; i < NOXTLS_NRF54_PORT_SHA512_WORDS; i++) {
            noxtls_nrf54_port_put_be64(&st[i * NOXTLS_NRF54_PORT_W64_BYTES], ctx->h[i]);
        }
        if (noxtls_nrf54_hash_blocks(NOXTLS_NRF54_SHA512, st, input, block_count) == NOXTLS_RETURN_SUCCESS) {
            for (i = 0U; i < NOXTLS_NRF54_PORT_SHA512_WORDS; i++) {
                ctx->h[i] = noxtls_nrf54_port_get_be64(&st[i * NOXTLS_NRF54_PORT_W64_BYTES]);
            }
            rc = NOXTLS_RETURN_SUCCESS;
        }
        noxtls_nrf54_wipe(st, (uint32_t)sizeof(st));
    }
    return rc;
}

#if NOXTLS_PORT_SHA2_FINISH_ACCEL
/**
 * @brief Sha256 finish accel port.
 * @param ctx Parameter ctx.
 * @param hash Parameter hash.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_finish_accel_port(noxtls_sha_ctx_t *ctx, uint8_t *hash)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((ctx != NULL) && (hash != NULL) && (ctx->u.md32.length == 0U) &&
        ((uint32_t)ctx->u.md32.data_len <= NOXTLS_NRF54_HASH_BLOCK_256)) {
        uint32_t algo = 0U;
        uint32_t dlen = 0U;

        if (ctx->algo == NOXTLS_HASH_SHA_256) {
            algo = NOXTLS_NRF54_HASH_ALGO_SHA256;
            dlen = NOXTLS_NRF54_PORT_DIGEST_256;
        } else if (ctx->algo == NOXTLS_HASH_SHA_224) {
            algo = NOXTLS_NRF54_HASH_ALGO_SHA224;
            dlen = NOXTLS_NRF54_PORT_DIGEST_224;
        } else {
            /* Unsupported algorithm. */
        }
        if (algo != 0U) {
            if (noxtls_nrf54_hash_digest(algo, dlen, ctx->u.md32.data, (uint32_t)ctx->u.md32.data_len, hash) ==
                NOXTLS_RETURN_SUCCESS) {
                noxtls_nrf54_wipe(ctx->u.md32.data, NOXTLS_NRF54_HASH_BLOCK_256);
                ctx->u.md32.data_len = 0U;
                rc = NOXTLS_RETURN_SUCCESS;
            }
        }
    }
    return rc;
}

/**
 * @brief Sha512 finish accel port.
 * @param ctx Parameter ctx.
 * @param hash Parameter hash.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha512_finish_accel_port(noxtls_sha512_ctx_t *ctx, uint8_t *hash)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((ctx != NULL) && (hash != NULL) && (ctx->length == 0U) &&
        ((uint32_t)ctx->data_len < NOXTLS_NRF54_HASH_BLOCK_512)) {
        uint32_t algo = 0U;
        uint32_t dlen = 0U;

        if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_512) {
            algo = NOXTLS_NRF54_HASH_ALGO_SHA512;
            dlen = NOXTLS_NRF54_PORT_DIGEST_512;
        } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA_384) {
            algo = NOXTLS_NRF54_HASH_ALGO_SHA384;
            dlen = NOXTLS_NRF54_PORT_DIGEST_384;
        } else {
            /* SHA-512/224 and SHA-512/256 have custom IVs; use software/block path. */
        }
        if (algo != 0U) {
            if (noxtls_nrf54_hash_digest(algo, dlen, ctx->data, (uint32_t)ctx->data_len, hash) ==
                NOXTLS_RETURN_SUCCESS) {
                noxtls_nrf54_wipe(ctx->data, NOXTLS_NRF54_HASH_BLOCK_512);
                ctx->data_len = 0U;
                rc = NOXTLS_RETURN_SUCCESS;
            }
        }
    }
    return rc;
}
#endif

#if NOXTLS_PORT_HMAC_ACCEL
/**
 * @brief Hmac accel port.
 * @param hash_algo Parameter hash_algo.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param data Parameter data.
 * @param data_len Parameter data_len.
 * @param mac Parameter mac.
 * @param mac_len Parameter mac_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_hmac_accel_port(noxtls_hash_algos_t hash_algo, const uint8_t *key, uint32_t key_len,
                                       const uint8_t *data, uint32_t data_len, uint8_t *mac, uint32_t *mac_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((mac != NULL) && (mac_len != NULL) && ((key != NULL) || (key_len == 0U)) &&
        ((data != NULL) || (data_len == 0U))) {
        uint32_t algo = 0U;
        uint32_t blen = 0U;
        uint32_t dlen = 0U;

        if (hash_algo == NOXTLS_HASH_SHA_256) {
            algo = NOXTLS_NRF54_HASH_ALGO_SHA256;
            blen = NOXTLS_NRF54_HASH_BLOCK_256;
            dlen = NOXTLS_NRF54_PORT_DIGEST_256;
        } else if (hash_algo == NOXTLS_HASH_SHA_224) {
            algo = NOXTLS_NRF54_HASH_ALGO_SHA224;
            blen = NOXTLS_NRF54_HASH_BLOCK_256;
            dlen = NOXTLS_NRF54_PORT_DIGEST_224;
        } else if (hash_algo == NOXTLS_HASH_SHA_384) {
            algo = NOXTLS_NRF54_HASH_ALGO_SHA384;
            blen = NOXTLS_NRF54_HASH_BLOCK_512;
            dlen = NOXTLS_NRF54_PORT_DIGEST_384;
        } else if (hash_algo == NOXTLS_HASH_SHA_512) {
            algo = NOXTLS_NRF54_HASH_ALGO_SHA512;
            blen = NOXTLS_NRF54_HASH_BLOCK_512;
            dlen = NOXTLS_NRF54_PORT_DIGEST_512;
        } else {
            /* Other hash algorithms stay in software. */
        }
        if ((algo != 0U) && (*mac_len >= dlen)) {
            if (noxtls_nrf54_hmac(algo, blen, dlen, key, key_len, data, data_len, mac) == NOXTLS_RETURN_SUCCESS) {
                *mac_len = dlen;
                rc = NOXTLS_RETURN_SUCCESS;
            }
        }
    }
    return rc;
}
#endif

#if NOXTLS_PORT_SHA3_ACCEL
/**
 * @brief Sha3 blocks accel port.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @param block_count Parameter block_count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha3_blocks_accel_port(noxtls_sha3_ctx_t *ctx, const uint8_t *input, uint32_t block_count)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((ctx != NULL) && (input != NULL) && (block_count != 0U) && (ctx->buffer_len == 0U)) {
        uint32_t mode = 0U;
        uint32_t rate = (uint32_t)ctx->rate;

        if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA3_224) {
            mode = NOXTLS_NRF54_SHA3_MODE_224;
        } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA3_256) {
            mode = NOXTLS_NRF54_SHA3_MODE_256;
        } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA3_384) {
            mode = NOXTLS_NRF54_SHA3_MODE_384;
        } else if ((noxtls_hash_algos_t)ctx->algo == NOXTLS_HASH_SHA3_512) {
            mode = NOXTLS_NRF54_SHA3_MODE_512;
        } else if (rate == (uint32_t)SHA3_SHAKE256_RATE_BYTES) {
            /* SHAKE256 shares the exact 136-byte rate of SHA3-256 during whole-block absorption. */
            mode = NOXTLS_NRF54_SHA3_MODE_256;
        } else {
            /* SHAKE128 (rate 168) uses per-block keccak_permute_accel_port. */
        }
        if (mode != 0U) {
            uint8_t state_bytes[NOXTLS_NRF54_SHA3_STATE_BYTES];
            uint64_t nz = 0U;
            uint32_t i;

            for (i = 0U; i < SHA3_STATE_LANES; i++) {
                nz |= ctx->state[i];
            }
            if (nz != 0U) {
                (void)memcpy(state_bytes, ctx->state, sizeof(state_bytes));
            }
            if (noxtls_nrf54_sha3_blocks(mode, rate, state_bytes, (nz == 0U) ? 1U : 0U, input, block_count) ==
                NOXTLS_RETURN_SUCCESS) {
                (void)memcpy(ctx->state, state_bytes, sizeof(state_bytes));
                rc = NOXTLS_RETURN_SUCCESS;
            }
            noxtls_nrf54_wipe(state_bytes, (uint32_t)sizeof(state_bytes));
        }
    }
    return rc;
}

/**
 * @brief Keccak permute accel port.
 * @param state Parameter state.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_keccak_permute_accel_port(uint64_t state[SHA3_STATE_LANES])
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if (state != NULL) {
        uint8_t state_bytes[NOXTLS_NRF54_SHA3_STATE_BYTES];

        (void)memcpy(state_bytes, state, sizeof(state_bytes));
        if (noxtls_nrf54_keccak_permute(state_bytes) == NOXTLS_RETURN_SUCCESS) {
            (void)memcpy(state, state_bytes, sizeof(state_bytes));
            rc = NOXTLS_RETURN_SUCCESS;
        }
        noxtls_nrf54_wipe(state_bytes, (uint32_t)sizeof(state_bytes));
    }
    return rc;
}
#endif

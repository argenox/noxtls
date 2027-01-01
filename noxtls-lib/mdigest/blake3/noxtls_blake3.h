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
* File:    noxtls_blake3.h
* Summary: BLAKE3 hash, keyed hash and key derivation
*
*****************************************************************************/

/**
 * @file noxtls_blake3.h
 * @brief BLAKE3 (portable, single-threaded): hash, keyed hash, derive-key and
 *        extendable output.
 * @ingroup noxtls_mdigest
 */

#ifndef NOXTLS_BLAKE3_H_
#define NOXTLS_BLAKE3_H_

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_BLAKE3_OUT_LEN    (32U)
#define NOXTLS_BLAKE3_KEY_LEN    (32U)
#define NOXTLS_BLAKE3_BLOCK_LEN  (64U)
#define NOXTLS_BLAKE3_CHUNK_LEN  (1024U)
/** Tree depth for a 2^64 byte input. */
#define NOXTLS_BLAKE3_MAX_DEPTH  (54U)

/** @brief BLAKE3 context (about 1.9 KiB; all fields are private). */
typedef struct
{
    uint64_t chunk_counter;
    uint32_t key[8];
    uint32_t cv[8];
    uint32_t stack[NOXTLS_BLAKE3_MAX_DEPTH][8];
    uint8_t block[NOXTLS_BLAKE3_BLOCK_LEN];
    uint8_t block_len;
    uint8_t blocks_compressed;
    uint8_t stack_len;
    uint8_t flags;
} noxtls_blake3_ctx_t;

/** @brief Start an unkeyed hash. */
noxtls_return_t noxtls_blake3_init(noxtls_blake3_ctx_t *ctx);
/** @brief Start a keyed hash (MAC / PRF mode). */
noxtls_return_t noxtls_blake3_init_keyed(noxtls_blake3_ctx_t *ctx, const uint8_t key[NOXTLS_BLAKE3_KEY_LEN]);
/**
 * @brief Start key derivation mode. @p context is a hard-coded, globally unique
 *        application string; the key material goes to noxtls_blake3_update().
 */
noxtls_return_t noxtls_blake3_init_derive_key(noxtls_blake3_ctx_t *ctx, const uint8_t *context, uint32_t context_len);
noxtls_return_t noxtls_blake3_update(noxtls_blake3_ctx_t *ctx, const uint8_t *data, uint32_t len);
/**
 * @brief Produce @p out_len bytes of output. The context is not modified, so
 *        more input may be added afterwards.
 */
noxtls_return_t noxtls_blake3_finish(const noxtls_blake3_ctx_t *ctx, uint8_t *out, uint32_t out_len);
/** @brief Copy a context, including absorbed data. */
noxtls_return_t noxtls_blake3_clone(noxtls_blake3_ctx_t *dst, const noxtls_blake3_ctx_t *src);
/** @brief Known-answer test (official empty-input vector). */
noxtls_return_t noxtls_blake3_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_BLAKE3_H_ */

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
* File:    noxtls_sha512.h
* Summary: SHA-384, SHA-512, SHA-512/224 and SHA-512/256 Hash Definition
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_SHA512_H_
#define NOXTLS_SHA512_H_

#include "noxtls_common.h"
#include "noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HASH_SHA512_BLOCK_SIZE  (128U)
#define HASH_SHA512_OUT_LEN     (64U)
#define HASH_SHA512_224_OUT_LEN (28U)
#define HASH_SHA512_256_OUT_LEN (32U)
#define HASH_SHA512_LENGTH_LEN  (16U)
#define SHA512_BLOCK_SIZE_BITS  (1024U)
#define SHA512_PAD_BYTE         (0x80u)
#define SHA512_ROUND_COUNT      (80U)
#define SHA512_STATE_WORDS      (8U)
#define SHA384_STATE_WORDS      (6U)
#define SHA512_WORD_BYTES       (8U)
#define SHA512_WORDS_PER_BLOCK  (16U)

NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint64_t h[8];      /* holds state */
    uint64_t length;    /* bytes compressed so far; 64-bit so the padding
                         * encodes the true length past 4 GiB */
    uint8_t data[HASH_SHA512_BLOCK_SIZE];  /* Used for holding remainder data */
    uint8_t data_len;   /* Counts data in data */
    uint8_t algo;       /* noxtls_hash_algos_t value (SHA-384/512/512-224/512-256) */
} noxtls_sha512_ctx_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Start a new SHA-512, SHA-384, SHA-512/224 or SHA-512/256 computation (FIPS 180-4).
 *
 * @details Loads the initial chaining value for the selected variant and clears the block
 * buffer. Call it again to reuse the context for another message.
 * @param[out] ctx Caller-allocated SHA-512 family context. Previous contents are overwritten. Must not be NULL.
 * @param[in] algo NOXTLS_HASH_SHA_512, NOXTLS_HASH_SHA_384, NOXTLS_HASH_SHA_512_224 or NOXTLS_HASH_SHA_512_256.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 * NOXTLS_RETURN_INVALID_ALGORITHM for any other algo value.
 */
noxtls_return_t noxtls_sha512_init(noxtls_sha512_ctx_t * ctx, noxtls_hash_algos_t algo);
/**
 * @brief Absorb message bytes into a SHA-512 family computation.
 *
 * @details May be called any number of times between noxtls_sha512_init and
 * noxtls_sha512_finish. Whole 128-byte blocks are compressed straight from data. A trailing
 * partial block is buffered in the context.
 * @param[in,out] ctx Context initialised by noxtls_sha512_init. Must not be NULL.
 * @param[in] data Message bytes, len readable bytes. Not retained. No alignment requirement. A NULL pointer is treated as an empty input and returns success.
 * @param[in] len Number of bytes in data. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 * A hardware port error code if an accelerator reports a failure.
 */
noxtls_return_t noxtls_sha512_update(noxtls_sha512_ctx_t * ctx, const uint8_t * data, uint32_t len);
/**
 * @brief Pad the message, finish the computation and write the digest.
 *
 * @details Writes 64 bytes for SHA-512, 48 for SHA-384, 28 for SHA-512/224 or 32 for
 * SHA-512/256, as selected at init. After this call the context must be initialised again
 * before it is reused. On any failure the output buffer and the whole context are zeroed, so
 * no partial digest is released.
 * @param[in,out] ctx Context that received the whole message. Must not be NULL.
 * @param[out] hash Receives the digest. Caller-allocated, at least the digest size of the selected variant (HASH_SHA512_OUT_LEN, 64 bytes, fits all). Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL.
 * NOXTLS_RETURN_FAILED if the context is corrupt, or the block function error.
 */
noxtls_return_t noxtls_sha512_finish(noxtls_sha512_ctx_t * ctx, uint8_t * hash);
/**
 * @brief Hash a buffer with SHA-512 in one call and compare the result with an expected digest.
 *
 * @details Always uses SHA-512 (64-byte digest), not the truncated variants. The comparison is
 * constant time (noxtls_ct_equal). The temporary context and digest are zeroed before
 * returning.
 * @param[in] data Message bytes, len readable bytes. May be NULL when len is 0.
 * @param[in] len Number of bytes in data.
 * @param[in] expected Expected digest, HASH_SHA512_OUT_LEN (64) readable bytes. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_FAILED if they differ, expected is NULL or hashing failed.
 */
noxtls_return_t noxtls_sha512_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);

/**
 * @brief Optional platform hook: process whole SHA-384/512 blocks in hardware.
 *
 * @details Implemented by the selected accelerator port when NOXTLS_PORT_SHA512_ACCEL is
 * set (common/noxtls_accel_port.h). Updates ctx->h only. The caller keeps the
 * buffered data and the message length. The CC13xx port preserves the chaining state on
 * error and propagates admitted failures.
 * @param[in,out] ctx Context. The chaining value is ctx->h, eight 64-bit words in host order.
 * @param[in] input Whole blocks, block_count times 128 readable bytes.
 * @param[in] block_count Number of 128-byte blocks.
 * @return NOXTLS_RETURN_SUCCESS if all blocks were compressed. NOXTLS_RETURN_NOT_SUPPORTED to request the software path.
 * An admitted hardware error code otherwise.
 */
noxtls_return_t noxtls_sha512_blocks_accel_port(noxtls_sha512_ctx_t * ctx, const uint8_t * input, uint32_t block_count);
/**
 * @brief Set the debug trace level of the SHA-512 module.
 *
 * @details The level is one process-wide variable with no locking. A level above 0 prints
 * internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it
 * can expose the data being hashed. Leave it at 0 in production builds.
 * @param[in] lvl 0 disables tracing (default). Any non-zero value enables it.
 */
void noxtls_sha512_set_debug(uint8_t lvl);

#ifdef __cplusplus
}
#endif

#endif

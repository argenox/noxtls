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
* File:    noxtls_md4.h
* Summary: NoxTLS MD4
*
* MD4 is cryptographically broken and should not be used.
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_MD4_H_
#define NOXTLS_MD4_H_

#include "noxtls_sha.h"
#include "noxtls_common.h"
#include "noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HASH_MD4_BLOCK_SIZE  (64)
#define HASH_MD4_BLOCK_BITS (512U)
#define HASH_MD4_LENGTH_LEN (8)   /* length in bytes (64-bit) */
#define HASH_MD4_STATE_WORDS (4)   /* 4 x 32-bit words = 128 bits */
#define HASH_MD4_OUT_LEN    (16)
#define MD4_WORD_BYTES (4U)
#define MD4_WORDS_PER_BLOCK (16U)
/* RFC 1320: three compression rounds (F, G, H), 16 left-rotate steps each. */
#define MD4_COMPRESS_ROUNDS (3U)
#define MD4_ROT_SHIFT_TABLE_LEN (MD4_COMPRESS_ROUNDS * MD4_WORDS_PER_BLOCK)
#define MD4_ROT_SHIFT_ROUND2_BASE (MD4_WORDS_PER_BLOCK)
#define MD4_ROT_SHIFT_ROUND3_BASE ((MD4_WORDS_PER_BLOCK) * 2U)
#define MD4_PAD_BYTE (0x80u)
#define MD4_ROUND2_CONST (0x5a827999u)
#define MD4_ROUND3_CONST (0x6ed9eba1u)

/**
 * @brief Start a new MD4 computation (RFC 1320).
 *
 * @details Sets the context tag to NOXTLS_HASH_MD4, loads the initial chaining value and clears the block
 * buffer. Call it again to reuse the context for another message.
 * @param[out] ctx Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_md4_init(noxtls_sha_ctx_t * ctx);
/* data must point to at least len bytes. len > 0x7FFFFFFF or overflow of total length returns NOXTLS_RETURN_INVALID_PARAM. */
/**
 * @brief Absorb message bytes into an MD4 computation.
 *
 * @details May be called any number of times between noxtls_md4_init and noxtls_md4_finish.
 * Bytes that do not fill a 64-byte block are buffered in the context.
 * @param[in,out] ctx Context initialised by noxtls_md4_init. Must not be NULL.
 * @param[in] data Message bytes, len readable bytes. Not retained. A NULL pointer is treated as an empty input and returns success.
 * @param[in] len Number of bytes in data. At most 0x7FFFFFFF per call. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 * NOXTLS_RETURN_INVALID_PARAM if len exceeds 0x7FFFFFFF or the total message length counter would overflow.
 */
noxtls_return_t noxtls_md4_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
/**
 * @brief Pad the message, finish the MD4 computation and write the digest.
 *
 * @details After this call the context must be initialised again before it is reused.
 * @param[in,out] ctx Context that received the whole message. Must not be NULL.
 * @param[out] hash Receives HASH_MD4_OUT_LEN (16) bytes. Caller-allocated. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL.
 * NOXTLS_RETURN_FAILED if the internal block processing fails.
 */
noxtls_return_t noxtls_md4_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
/**
 * @brief Hash a buffer with MD4 in one call and compare the result with an expected digest.
 *
 * @details Intended for self tests. The comparison uses memcmp and is not constant time, so do
 * not use it to check secret values.
 * @param[in] data Message bytes, len readable bytes. May be NULL when len is 0.
 * @param[in] len Number of bytes in data. At most 0x7FFFFFFF.
 * @param[in] expected Expected digest, HASH_MD4_OUT_LEN (16) readable bytes. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_FAILED if they differ or hashing failed.
 */
noxtls_return_t noxtls_md4_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
/**
 * @brief Set the debug trace level of the MD4 module.
 *
 * @details The level is one process-wide variable with no locking. A level above 0 prints
 * internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it
 * can expose the data being hashed. Leave it at 0 in production builds.
 * @param[in] lvl 0 disables tracing (default). Any non-zero value enables it.
 */
void noxtls_md4_set_debug(uint8_t lvl);

#ifdef __cplusplus
}
#endif

#endif


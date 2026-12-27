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
* File:    noxtls_md5.h
* Summary: Message Digest Algorithm 5 (MD5)
* Defined in RFC 1321
*
* MD5 is cryptographically broken and should not be used.
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_MD5_H_
#define NOXTLS_MD5_H_

#include "noxtls_sha.h"
#include "noxtls_common.h"
#include "noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HASH_MD5_OUT_LEN (16)
#define MD5_BLOCK_SIZE_BYTES (64U)
#define MD5_BLOCK_SIZE_BITS (512U)
#define MD5_LENGTH_FIELD_BYTES (8U)
#define MD5_PAD_BYTE (0x80u)
#define MD5_ROUND_COUNT (64U)
#define MD5_STATE_WORDS (4U)
#define MD5_WORD_BYTES (4U)
#define MD5_WORDS_PER_BLOCK (16U)

/**
 * @brief Start a new MD5 computation (RFC 1321).
 *
 * @details Sets the context tag to NOXTLS_HASH_MD5, loads the initial chaining value and clears the block
 * buffer. Call it again to reuse the context for another message.
 * @param[out] ctx Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_md5_init(noxtls_sha_ctx_t * ctx);
/**
 * @brief Absorb message bytes into an MD5 computation.
 *
 * @details May be called any number of times between noxtls_md5_init and noxtls_md5_finish.
 * Bytes that do not fill a 64-byte block are buffered in the context.
 * @param[in,out] ctx Context initialised by noxtls_md5_init. Must not be NULL.
 * @param[in] data Message bytes, len readable bytes. Not retained. May be NULL only when len is 0.
 * @param[in] len Number of bytes in data. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero.
 * NOXTLS_RETURN_INVALID_BLOCK_SIZE if the context is corrupt or was not initialised.
 */
noxtls_return_t noxtls_md5_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
/**
 * @brief Pad the message, finish the MD5 computation and write the digest.
 *
 * @details After this call the context must be initialised again before it is reused. If the
 * final block processing fails, the output buffer and the context are zeroed.
 * @param[in,out] ctx Context that received the whole message. Must not be NULL.
 * @param[out] hash Receives HASH_MD5_OUT_LEN (16) bytes. Caller-allocated. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL.
 * NOXTLS_RETURN_FAILED or the block function error if the computation fails.
 */
noxtls_return_t noxtls_md5_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
/**
 * @brief Hash a buffer with MD5 in one call and compare the result with an expected digest.
 *
 * @details The comparison is constant time (noxtls_ct_equal).
 * @param[in] data Message bytes, len readable bytes. May be NULL when len is 0.
 * @param[in] len Number of bytes in data.
 * @param[in] expected Expected digest, HASH_MD5_OUT_LEN (16) readable bytes. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_FAILED if they differ or hashing failed.
 */
noxtls_return_t noxtls_md5_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
/**
 * @brief Set the debug trace level of the MD5 module.
 *
 * @details The level is one process-wide variable with no locking. A level above 0 prints
 * internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it
 * can expose the data being hashed. Leave it at 0 in production builds.
 * @param[in] lvl 0 disables tracing (default). Any non-zero value enables it.
 */
void noxtls_md5_set_debug(uint8_t lvl);

#ifdef __cplusplus
}
#endif

#endif

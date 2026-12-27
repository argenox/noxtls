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
* File:    noxtls_ripemd160.h
* Summary: RIPEMD-160 (ISO/IEC 10118-3) Implementation
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_RIPEMD160_H_
#define NOXTLS_RIPEMD160_H_

#include "noxtls_sha.h"
#include "noxtls_common.h"
#include "noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HASH_RIPEMD160_OUT_LEN    (20)
#define RIPEMD160_BLOCK_SIZE_BYTES (64U)
#define RIPEMD160_BLOCK_SIZE_BITS  (512U)
#define RIPEMD160_STATE_WORDS      (5U)
#define RIPEMD160_WORD_BYTES       (4U)
#define RIPEMD160_WORDS_PER_BLOCK  (16U) /* one 512-bit block as uint32_t little-endian words */

/* Default chaining variables H0..H4 (RIPEMD-160, ISO/IEC 10118-3). */
#define RIPEMD160_IV0 (0x67452301u)
#define RIPEMD160_IV1 (0xEFCDAB89u)
#define RIPEMD160_IV2 (0x98BADCFEu)
#define RIPEMD160_IV3 (0x10325476u)
#define RIPEMD160_IV4 (0xC3D2E1F0u)

/**
 * @brief Start a new RIPEMD-160 computation (ISO/IEC 10118-3).
 *
 * @details Sets the context tag to NOXTLS_HASH_RIPEMD160, loads the initial chaining value and
 * clears the block buffer.
 * @param[out] ctx Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_ripemd160_init(noxtls_sha_ctx_t * ctx);

/**
 * @brief Absorb message bytes into a RIPEMD-160 computation.
 *
 * @details May be called any number of times between noxtls_ripemd160_init and
 * noxtls_ripemd160_finish. Bytes that do not fill a 64-byte block are buffered in the context.
 * @param[in,out] ctx Context initialised by noxtls_ripemd160_init. Must not be NULL.
 * @param[in] data Message bytes, len readable bytes. Not retained. May be NULL only when len is 0.
 * @param[in] len Number of bytes in data. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero.
 */
noxtls_return_t noxtls_ripemd160_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);

/**
 * @brief Pad the message, finish the RIPEMD-160 computation and write the digest.
 *
 * @details Initialise the context again before reuse.
 * @param[in,out] ctx Context that received the whole message. Must not be NULL.
 * @param[out] hash Receives HASH_RIPEMD160_OUT_LEN (20) bytes. Caller-allocated. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL.
 * NOXTLS_RETURN_FAILED if the internal block processing fails.
 */
noxtls_return_t noxtls_ripemd160_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);

/**
 * @brief Hash a buffer with RIPEMD-160 in one call and compare the result with an expected digest.
 *
 * @details The comparison is constant time (noxtls_ct_equal). The temporary context and digest
 * are zeroed before returning.
 * @param[in] data Message bytes, len readable bytes. May be NULL only when len is 0.
 * @param[in] len Number of bytes in data.
 * @param[in] expected Expected digest, HASH_RIPEMD160_OUT_LEN (20) readable bytes. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_FAILED if they differ or on any error.
 */
noxtls_return_t noxtls_ripemd160_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);

#ifdef __cplusplus
}
#endif

#endif

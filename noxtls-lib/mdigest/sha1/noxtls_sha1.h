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
* File:    noxtls_sha1.h
* Summary: Secure Hashing Algorithm SHA-1
* Defined in FIPS
*
* Note: SHA-1 is no longer recommended due to significant cryptographic weaknesses. 
* It is vulnerable to practical collision and chosen-prefix attacks, allowing attackers 
* to create different inputs with the same hash. T
* his makes SHA-1 unsuitable for security-sensitive applications.
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_SHA1_H_
#define NOXTLS_SHA1_H_

#include "noxtls_sha.h"
#include "noxtls_common.h"
#include "noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HASH_SHA1_OUT_LEN       (20)
#define SHA1_BLOCK_SIZE_BYTES   (64U)
#define SHA1_BLOCK_SIZE_BITS    (512U)
#define SHA1_LENGTH_FIELD_BYTES (8U)
#define SHA1_PAD_BYTE           (0x80u)
#define SHA1_ROUND_COUNT        (80u)
#define SHA1_STATE_WORDS        (5U)

/**
 * @brief Start a new SHA-1 computation (FIPS 180-4).
 *
 * @details Loads the initial chaining value and clears the block buffer. Call it again to reuse
 * the context for another message.
 * @param[out] ctx Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.
 * @param[in] algo Must be NOXTLS_HASH_SHA1.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 * NOXTLS_RETURN_INVALID_ALGORITHM if algo is not NOXTLS_HASH_SHA1.
 */
noxtls_return_t noxtls_sha1_init(noxtls_sha_ctx_t * ctx, noxtls_hash_algos_t algo);
/**
 * @brief Absorb message bytes into a SHA-1 computation.
 *
 * @details May be called any number of times between noxtls_sha1_init and noxtls_sha1_finish.
 * Bytes that do not fill a 64-byte block are buffered in the context.
 * @param[in,out] ctx Context initialised by noxtls_sha1_init. Must not be NULL.
 * @param[in] data Message bytes, len readable bytes. Not retained. Must not be NULL, even when len is 0.
 * @param[in] len Number of bytes in data. 0 is allowed.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or data is NULL.
 * Another code if the block function fails.
 */
noxtls_return_t noxtls_sha1_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
/**
 * @brief Pad the message, finish the SHA-1 computation and write the digest.
 *
 * @details After this call the context must be initialised again before it is reused. If the
 * final block processing fails, the output buffer and the context are zeroed.
 * @param[in,out] ctx Context that received the whole message. Must not be NULL.
 * @param[out] hash Receives HASH_SHA1_OUT_LEN (20) bytes. Caller-allocated. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL.
 * NOXTLS_RETURN_FAILED or the block function error if the computation fails.
 */
noxtls_return_t noxtls_sha1_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
/**
 * @brief Hash a buffer with SHA-1 in one call and compare the result with an expected digest.
 *
 * @details The comparison is constant time (noxtls_ct_equal).
 * @param[in] data Message bytes, len readable bytes. Must not be NULL, even when len is 0.
 * @param[in] len Number of bytes in data.
 * @param[in] expected Expected digest, HASH_SHA1_OUT_LEN (20) readable bytes. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_NULL if expected or data is NULL.
 * NOXTLS_RETURN_FAILED if the digests differ.
 */
noxtls_return_t noxtls_sha1_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
/**
 * @brief Set the debug trace level of the SHA-1 module.
 *
 * @details The level is one process-wide variable with no locking. A level above 0 prints
 * internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it
 * can expose the data being hashed. Leave it at 0 in production builds.
 * @param[in] lvl 0 disables tracing (default). Any non-zero value enables it.
 */
void noxtls_sha1_set_debug(uint8_t lvl);

#ifdef __cplusplus
}
#endif

#endif

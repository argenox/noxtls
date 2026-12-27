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
* File:    noxtls_sha256.h
* Summary: SHA-256 Hash Definitions
* Based on FIPS 180-4
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_SHA256_H_
#define NOXTLS_SHA256_H_

#include "noxtls_sha.h"
#include "noxtls_common.h"
#include "noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HASH_SHA256_OUT_LEN       (32U)
#define HASH_SHA224_OUT_LEN       (28U) /* SHA-224 digest size (bytes) */
#define SHA256_BLOCK_SIZE_BYTES   (64U)
#define SHA256_BLOCK_SIZE_BITS    (512U)
#define SHA256_LENGTH_FIELD_BYTES (8U)
#define SHA256_PAD_BYTE           (0x80u)
#define SHA256_ROUND_COUNT        (64U)
#define SHA256_STATE_WORDS        (8U)
#define SHA224_STATE_WORDS        (7U)
#define SHA256_WORD_BYTES         (4U)
#define SHA256_WORDS_PER_BLOCK    (16U)

/**
 * @brief Start a new SHA-256 or SHA-224 computation (FIPS 180-4).
 *
 * @details Loads the initial chaining value for the selected variant and clears the block
 * buffer. Call it again to reuse the context for another message.
 * @param[out] ctx Caller-allocated generic hash context. Previous contents are overwritten. Must not be NULL.
 * @param[in] algo NOXTLS_HASH_SHA_256 or NOXTLS_HASH_SHA_224.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 * NOXTLS_RETURN_INVALID_ALGORITHM for any other algo value.
 */
noxtls_return_t noxtls_sha256_init(noxtls_sha_ctx_t * ctx, noxtls_hash_algos_t algo);
/**
 * @brief Absorb message bytes into a SHA-256 or SHA-224 computation.
 *
 * @details May be called any number of times between noxtls_sha256_init and
 * noxtls_sha256_finish. Whole 64-byte blocks are compressed straight from data. A trailing
 * partial block is buffered in the context. When a hardware SHA-256 port is built in, whole
 * blocks are offered to it first and software is used if the port declines.
 * @param[in,out] ctx Context initialised by noxtls_sha256_init. Must not be NULL.
 * @param[in] data Message bytes, len readable bytes. Not retained. No alignment requirement. A NULL pointer is treated as an empty input and returns success.
 * @param[in] len Number of bytes in data. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 * A hardware port error code if an accelerator reports a failure.
 */
noxtls_return_t noxtls_sha256_update(noxtls_sha_ctx_t * ctx, const uint8_t * data, uint32_t len);
/**
 * @brief Pad the message, finish the computation and write the digest.
 *
 * @details Writes 32 bytes for SHA-256 or 28 bytes for SHA-224, as selected at init. After this
 * call the context must be initialised again before it is reused. On any failure the output
 * buffer and the whole context are zeroed, so no partial digest is released.
 * @param[in,out] ctx Context that received the whole message. Must not be NULL.
 * @param[out] hash Receives HASH_SHA256_OUT_LEN (32) or HASH_SHA224_OUT_LEN (28) bytes. Caller-allocated. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL.
 * NOXTLS_RETURN_FAILED if the context is corrupt, or the block function error.
 */
noxtls_return_t noxtls_sha256_finish(noxtls_sha_ctx_t * ctx, uint8_t * hash);
/**
 * @brief Hash a buffer with SHA-256 in one call and compare the result with an expected digest.
 *
 * @details The comparison is constant time (noxtls_ct_equal). The temporary context and digest
 * are zeroed before returning.
 * @param[in] data Message bytes, len readable bytes. May be NULL when len is 0.
 * @param[in] len Number of bytes in data.
 * @param[in] expected Expected digest, HASH_SHA256_OUT_LEN (32) readable bytes. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_FAILED if they differ, expected is NULL or hashing failed.
 */
noxtls_return_t noxtls_sha256_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
/**
 * @brief Hash a buffer with SHA-224 in one call and compare the result with an expected digest.
 *
 * @details The comparison is constant time (noxtls_ct_equal). The temporary context and digest
 * are zeroed before returning.
 * @param[in] data Message bytes, len readable bytes. May be NULL when len is 0.
 * @param[in] len Number of bytes in data.
 * @param[in] expected Expected digest, HASH_SHA224_OUT_LEN (28) readable bytes. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_FAILED if they differ, expected is NULL or hashing failed.
 */
noxtls_return_t noxtls_sha224_verify(const uint8_t * data, uint32_t len, const uint8_t * expected);
/**
 * @brief Set the debug trace level of the SHA-256 module.
 *
 * @details The level is one process-wide variable with no locking. A level above 0 prints
 * internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it
 * can expose the data being hashed. Leave it at 0 in production builds.
 * @param[in] lvl 0 disables tracing (default). Any non-zero value enables it.
 */
void noxtls_sha256_set_debug(uint8_t lvl);

#ifdef __cplusplus
}
#endif

#endif

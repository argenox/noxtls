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
* File:    noxtls_sha3.h
* Summary: SHA-3 (Keccak) Hash Definitions
* Based on FIPS 202
*
*
*****************************************************************************/

/** @addtogroup noxtls_mdigest */
/** @{ */

#ifndef NOXTLS_SHA3_H
#define NOXTLS_SHA3_H

#include <stdint.h>
#include "noxtls_hash.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SHA3_STATE_SIZE 200  /* 1600 bits = 200 bytes */
#define SHA3_MAX_X_SIZE 5U
#define SHA3_MAX_Y_SIZE 5U
#define SHA3_MAX_RATE_BYTES       (144U)
#define SHA3_LANE_BYTES           (8U)
#define SHA3_DOMAIN_SEP           (0x06u)
#define SHA3_PAD_FINAL_BYTE       (0x80u)
#define SHA3_KECCAK_ROUNDS        (24U)
#define SHA3_RATE_224_BYTES       (144u)
#define SHA3_CAPACITY_224_BYTES   (56u)
#define SHA3_RATE_256_BYTES       (136u)
#define SHA3_CAPACITY_256_BYTES   (64U)
#define SHA3_RATE_384_BYTES       (104u)
#define SHA3_CAPACITY_384_BYTES   (96u)
#define SHA3_RATE_512_BYTES       (72u)
#define SHA3_CAPACITY_512_BYTES   (128U)
/* SHAKE256 (FIPS 202): rate 1088 bits = 136 bytes, capacity 512 bits = 64 bytes */
#define SHA3_SHAKE128_RATE_BYTES   (168u)
#define SHA3_SHAKE128_CAPACITY_BYTES (32U)
#define SHA3_SHAKE128_DOMAIN_SEP   (0x1Fu)
#define SHA3_SHAKE256_RATE_BYTES   (136u)
#define SHA3_SHAKE256_CAPACITY_BYTES (64U)
#define SHA3_SHAKE256_DOMAIN_SEP   (0x1Fu)

/* SHA-3 output lengths */
#define HASH_SHA3_224_OUT_LEN     (28)
#define HASH_SHA3_256_OUT_LEN     (32)
#define HASH_SHA3_384_OUT_LEN     (48)
#define HASH_SHA3_512_OUT_LEN     (64)

NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
/* Number of 64-bit lanes in the Keccak-f[1600] state (5 x 5). */
#define SHA3_STATE_LANES (SHA3_STATE_SIZE / SHA3_LANE_BYTES)

/*
 * Input is XORed straight into the lanes and output is read straight from
 * them (lane i holds state bytes 8i..8i+7, little-endian per FIPS 202), so
 * no separate rate buffer is kept. All fields other than state are small.
 */
typedef struct
{
    uint64_t state[SHA3_STATE_LANES]; /* 1600-bit Keccak state as 25 lanes */
    uint8_t rate;                     /* Rate in bytes (r/8, at most 168) */
    uint8_t buffer_len;               /* Absorb/squeeze position within the rate block */
    uint8_t output_len;               /* Digest length in bytes (0 for SHAKE) */
    uint8_t domain_sep;               /* Domain separation suffix (0x06 SHA-3, 0x1F SHAKE) */
    uint8_t finalized;                /* Non-zero once padding has been applied */
    uint8_t algo;                     /* noxtls_hash_algos_t value, 0 for SHAKE */
} noxtls_sha3_ctx_t;
NOXTLS_MSVC_WARNING_POP

/* SHA-3 initialization functions */
/**
 * @brief Start a new SHA3-224 computation (FIPS 202).
 *
 * @details Zeroes the context and selects a rate of 144 bytes and a 28-byte digest. Call it
 * again to reuse the context for another message.
 * @param[out] ctx Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_sha3_224_init(noxtls_sha3_ctx_t * ctx);
/**
 * @brief Start a new SHA3-256 computation (FIPS 202).
 *
 * @details Zeroes the context and selects a rate of 136 bytes and a 32-byte digest. Call it
 * again to reuse the context for another message.
 * @param[out] ctx Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_sha3_256_init(noxtls_sha3_ctx_t * ctx);
/**
 * @brief Start a new SHA3-384 computation (FIPS 202).
 *
 * @details Zeroes the context and selects a rate of 104 bytes and a 48-byte digest. Call it
 * again to reuse the context for another message.
 * @param[out] ctx Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_sha3_384_init(noxtls_sha3_ctx_t * ctx);
/**
 * @brief Start a new SHA3-512 computation (FIPS 202).
 *
 * @details Zeroes the context and selects a rate of 72 bytes and a 64-byte digest. Call it
 * again to reuse the context for another message.
 * @param[out] ctx Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_sha3_512_init(noxtls_sha3_ctx_t * ctx);

/* SHA-3 update and finish functions */
/**
 * @brief Absorb message bytes into a SHA3-224, SHA3-256, SHA3-384 or SHA3-512 computation.
 *
 * @details May be called any number of times between one of the noxtls_sha3_NNN_init functions
 * and noxtls_sha3_finish. Input is XORed directly into the Keccak state, so no separate block
 * buffer is kept.
 * @param[in,out] ctx Context initialised by a noxtls_sha3_NNN_init function. Must not be NULL.
 * @param[in] data Message bytes, len readable bytes. Not retained. May be NULL only when len is 0.
 * @param[in] len Number of bytes in data. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero.
 * NOXTLS_RETURN_FAILED if the context was already finished or is not initialised.
 */
noxtls_return_t noxtls_sha3_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
/**
 * @brief Apply SHA-3 padding, run the final permutation and write the digest.
 *
 * @details The digest length is fixed by the init function: 28, 32, 48 or 64 bytes. The context
 * is marked finished. Initialise it again before reuse.
 * @param[in,out] ctx Context that received the whole message. Must not be NULL.
 * @param[out] hash Receives the digest (HASH_SHA3_224_OUT_LEN, HASH_SHA3_256_OUT_LEN, HASH_SHA3_384_OUT_LEN or HASH_SHA3_512_OUT_LEN bytes). Caller-allocated. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or hash is NULL.
 * NOXTLS_RETURN_FAILED if the context was already finished.
 */
noxtls_return_t noxtls_sha3_finish(noxtls_sha3_ctx_t * ctx, uint8_t * hash);

/* SHAKE256 (FIPS 202, extendable output). Used by Ed448 (RFC 8032). */
/**
 * @brief Start a new SHAKE128 extendable-output computation (FIPS 202).
 *
 * @details Zeroes the context and selects a rate of 168 bytes (128-bit security strength). The
 * call order is init, update (any number of times), final (once), squeeze (any number of times).
 * @param[out] ctx Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_shake128_init(noxtls_sha3_ctx_t * ctx);
/**
 * @brief Absorb input bytes into a SHAKE128 computation.
 *
 * @param[in,out] ctx Context initialised by noxtls_shake128_init and not yet finalised. Must not be NULL.
 * @param[in] data Input bytes, len readable bytes. Not retained. May be NULL only when len is 0.
 * @param[in] len Number of bytes in data. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero.
 * NOXTLS_RETURN_FAILED if noxtls_shake128_final was already called or the context is not initialised.
 */
noxtls_return_t noxtls_shake128_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
/**
 * @brief End the absorb phase of a SHAKE128 computation.
 *
 * @details Applies the SHAKE padding and switches the context to the squeeze phase. Calling it
 * again on a finalised context does nothing and returns success.
 * @param[in,out] ctx Context initialised by noxtls_shake128_init. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_shake128_final(noxtls_sha3_ctx_t * ctx);
/**
 * @brief Read output bytes from a finalised SHAKE128 computation.
 *
 * @details Can be called repeatedly. Successive calls continue the same output stream, so two
 * calls for 16 bytes return the same 32 bytes as one call for 32 bytes.
 * @param[in,out] ctx Context finalised by noxtls_shake128_final. Must not be NULL.
 * @param[out] out Receives out_len bytes. Caller-allocated. May be NULL only when out_len is 0.
 * @param[in] out_len Number of output bytes to produce. Any length.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or out is NULL with out_len non-zero.
 * NOXTLS_RETURN_FAILED if noxtls_shake128_final has not been called.
 */
noxtls_return_t noxtls_shake128_squeeze(noxtls_sha3_ctx_t * ctx, uint8_t * out, uint32_t out_len);

/**
 * @brief Start a new SHAKE256 extendable-output computation (FIPS 202).
 *
 * @details Zeroes the context and selects a rate of 136 bytes (256-bit security strength). The
 * call order is init, update (any number of times), final (once), squeeze (any number of times).
 * @param[out] ctx Caller-allocated SHA-3 context. Previous contents are overwritten. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_shake256_init(noxtls_sha3_ctx_t * ctx);
/**
 * @brief Absorb input bytes into a SHAKE256 computation.
 *
 * @param[in,out] ctx Context initialised by noxtls_shake256_init and not yet finalised. Must not be NULL.
 * @param[in] data Input bytes, len readable bytes. Not retained. May be NULL only when len is 0.
 * @param[in] len Number of bytes in data. 0 is allowed and does nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL with len non-zero.
 * NOXTLS_RETURN_FAILED if noxtls_shake256_final was already called or the context is not initialised.
 */
noxtls_return_t noxtls_shake256_update(noxtls_sha3_ctx_t * ctx, const uint8_t * data, uint32_t len);
/**
 * @brief End the absorb phase of a SHAKE256 computation.
 *
 * @details Applies the SHAKE padding and switches the context to the squeeze phase. Calling it
 * again on a finalised context does nothing and returns success.
 * @param[in,out] ctx Context initialised by noxtls_shake256_init. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL.
 */
noxtls_return_t noxtls_shake256_final(noxtls_sha3_ctx_t * ctx);
/**
 * @brief Read output bytes from a finalised SHAKE256 computation.
 *
 * @details Can be called repeatedly. Successive calls continue the same output stream, so two
 * calls for 16 bytes return the same 32 bytes as one call for 32 bytes.
 * @param[in,out] ctx Context finalised by noxtls_shake256_final. Must not be NULL.
 * @param[out] out Receives out_len bytes. Caller-allocated. May be NULL only when out_len is 0.
 * @param[in] out_len Number of output bytes to produce. Any length.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or out is NULL with out_len non-zero.
 * NOXTLS_RETURN_FAILED if noxtls_shake256_final has not been called.
 */
noxtls_return_t noxtls_shake256_squeeze(noxtls_sha3_ctx_t * ctx, uint8_t * out, uint32_t out_len);

/* Utility functions */
/**
 * @brief Set the debug trace level of the SHA-3 module.
 *
 * @details The level is one process-wide variable with no locking. A level above 0 prints
 * internal state (padded blocks, chaining values, digests) through noxtls_debug_printf, so it
 * can expose the data being hashed. Leave it at 0 in production builds.
 * @param[in] lvl 0 disables tracing (default). Any non-zero value enables it.
 */
void noxtls_sha3_set_debug(uint8_t lvl);
/**
 * @brief Hash a buffer with a SHA-3 fixed-length function in one call and compare with an expected digest.
 *
 * @details The comparison is constant time (noxtls_ct_equal). The temporary context and digest
 * are zeroed before returning.
 * @param[in] data Message bytes, len readable bytes. May be NULL only when len is 0.
 * @param[in] len Number of bytes in data.
 * @param[in] expected Expected digest, 28, 32, 48 or 64 readable bytes as selected by algo. Must not be NULL.
 * @param[in] algo NOXTLS_HASH_SHA3_224, NOXTLS_HASH_SHA3_256, NOXTLS_HASH_SHA3_384 or NOXTLS_HASH_SHA3_512.
 * @return NOXTLS_RETURN_SUCCESS if the digests are equal. NOXTLS_RETURN_NOT_SUPPORTED if algo names a hash that is not SHA-3.
 * NOXTLS_RETURN_FAILED if the digests differ, algo is unknown or hashing failed.
 */
noxtls_return_t noxtls_sha3_verify(const uint8_t * data, uint32_t len, const uint8_t * expected, noxtls_hash_algos_t algo);

#ifdef __cplusplus
}
#endif

#endif

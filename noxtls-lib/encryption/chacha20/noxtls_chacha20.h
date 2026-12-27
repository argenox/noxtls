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
* File:    noxtls_chacha20.h
* Summary: ChaCha20 Stream Cipher Algorithm Definition
*
* Implementation of ChaCha20 as specified in RFC 7539
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_CHACHA20_H_
#define NOXTLS_CHACHA20_H_

/* Standard Includes */
#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_CHACHA20_DEBUG (0)

/* ChaCha20 Constants */
#define NOXTLS_CHACHA20_KEY_SIZE       32  /* 256-bit key */
#define NOXTLS_CHACHA20_NONCE_SIZE     12  /* 96-bit nonce (RFC 7539) */
#define NOXTLS_CHACHA20_BLOCK_SIZE     64  /* 512-bit block */
#define NOXTLS_CHACHA20_ROUNDS         20  /* 20 rounds (10 double rounds) */
#define NOXTLS_CHACHA20_STATE_WORDS    16  /* 512-bit state as 32-bit words (RFC 7539) */
#define NOXTLS_CHACHA20_DOUBLE_ROUNDS (NOXTLS_CHACHA20_ROUNDS / 2)  /* Double-round iterations (must match even NOXTLS_CHACHA20_ROUNDS) */

/* ChaCha20 Context Structure */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint32_t state[NOXTLS_CHACHA20_STATE_WORDS]; /* constants, key, counter (word 12), nonce */
    uint8_t keystream[NOXTLS_CHACHA20_BLOCK_SIZE]; /* Current keystream block */
    uint32_t keystream_pos;  /* Position in current keystream block */
} noxtls_chacha20_context_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Initialize a ChaCha20 stream context (RFC 8439 layout: 256-bit key, 96-bit nonce, 32-bit
 *        block counter).
 *
 * @details Key, nonce and counter are loaded into the context state; the caller's buffers can be
 *        released after the call. The context holds key material: wipe it with noxtls_secure_zero
 *        when the stream is finished.
 * @param[out] ctx Caller-allocated context.
 * @param[in] key 32-byte (256-bit) key. Copied into ctx.
 * @param[in] nonce 12-byte nonce. Must never repeat under the same key.
 * @param[in] counter Initial block counter, 0 to UINT32_MAX. Use 0 for a plain stream. RFC 8439
 *        AEAD uses 1 for the payload because block 0 derives the Poly1305 key.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx, key or nonce is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM if counter exceeds UINT32_MAX.
 */
noxtls_return_t noxtls_chacha20_init(noxtls_chacha20_context_t *ctx, 
                  const uint8_t *key, 
                  const uint8_t *nonce, 
                  uint64_t counter);

/**
 * @brief Encrypt or decrypt data by XOR with the ChaCha20 keystream.
 *
 * @details Encryption and decryption are the same operation. Calls can be chained with chunks of
 *        any size; the keystream position is kept in ctx. One (key, nonce) pair yields at most
 *        2^32 blocks (256 GiB); when the block counter wraps, the call fails and output is zeroed.
 * @param[in,out] ctx Context initialized with noxtls_chacha20_init.
 * @param[in] input Input bytes, input_len bytes. Must not be NULL.
 * @param[out] output Caller-allocated buffer of input_len bytes. May be exactly input (in place).
 * @param[in] input_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx, input or output is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM if the 32-bit block counter is exhausted.
 */
noxtls_return_t noxtls_chacha20_process(noxtls_chacha20_context_t *ctx,
                     const uint8_t *input,
                     uint8_t *output,
                     uint32_t input_len);

/**
 * @brief Encrypt a buffer with ChaCha20 in one call.
 *
 * @details Runs noxtls_chacha20_init and noxtls_chacha20_process on a stack context and wipes it.
 *        ChaCha20 alone gives no integrity protection: use noxtls_chacha20_poly1305_encrypt unless
 *        you authenticate the ciphertext separately.
 * @param[in] key 32-byte (256-bit) key. Not retained.
 * @param[in] nonce 12-byte nonce. Must never repeat under the same key.
 * @param[in] counter Initial block counter, 0 to UINT32_MAX.
 * @param[in] input Plaintext, input_len bytes. Must not be NULL.
 * @param[in] input_len Plaintext length in bytes.
 * @param[out] output Caller-allocated buffer of input_len bytes. May be exactly input (in place).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, nonce, input or output is
 *        NULL. NOXTLS_RETURN_INVALID_PARAM if counter exceeds UINT32_MAX or the block counter is
 *        exhausted.
 */
noxtls_return_t noxtls_chacha20_encrypt(const uint8_t *key,
                     const uint8_t *nonce,
                     uint64_t counter,
                     const uint8_t *input,
                     uint32_t input_len,
                     uint8_t *output);

/**
 * @brief Decrypt a buffer with ChaCha20 in one call.
 *
 * @details Identical to noxtls_chacha20_encrypt: the stream cipher is its own inverse.
 * @param[in] key 32-byte (256-bit) key. Not retained.
 * @param[in] nonce 12-byte nonce used for encryption.
 * @param[in] counter Initial block counter used for encryption.
 * @param[in] input Ciphertext, input_len bytes. Must not be NULL.
 * @param[in] input_len Ciphertext length in bytes.
 * @param[out] output Caller-allocated buffer of input_len bytes. May be exactly input (in place).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, nonce, input or output is
 *        NULL. NOXTLS_RETURN_INVALID_PARAM if counter exceeds UINT32_MAX or the block counter is
 *        exhausted.
 */
noxtls_return_t noxtls_chacha20_decrypt(const uint8_t *key,
                     const uint8_t *nonce,
                     uint64_t counter,
                     const uint8_t *input,
                     uint32_t input_len,
                     uint8_t *output);

/**
 * @brief Run the ChaCha20 known-answer self-test (RFC 7539 / RFC 8439 vectors).
 * @return NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.
 */
noxtls_return_t noxtls_chacha20_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CHACHA20_H_ */


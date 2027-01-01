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
 * @brief Initialize ChaCha20 context
 *
 * @param ctx ChaCha20 context to initialize
 * @param key Encryption key (32 bytes)
 * @param nonce Nonce (12 bytes)
 * @param counter Initial counter value (default: 0)
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL on failure
 */
noxtls_return_t noxtls_chacha20_init(noxtls_chacha20_context_t *ctx, 
                  const uint8_t *key, 
                  const uint8_t *nonce, 
                  uint64_t counter);

/**
 * @brief Encrypt/Decrypt data using ChaCha20
 *
 * ChaCha20 is a stream cipher, so encryption and decryption are identical
 * operations (XOR with keystream).
 *
 * @param ctx ChaCha20 context (must be initialized)
 * @param input Input data (plaintext for encryption, ciphertext for decryption)
 * @param output Output buffer (must be at least input_len bytes)
 * @param input_len Length of input data in bytes
 * @return NOXTLS_RETURN_SUCCESS on success
 */
noxtls_return_t noxtls_chacha20_process(noxtls_chacha20_context_t *ctx,
                     const uint8_t *input,
                     uint8_t *output,
                     uint32_t input_len);

/**
 * @brief Encrypt data using ChaCha20 (convenience function)
 *
 * @param key Encryption key (32 bytes)
 * @param nonce Nonce (12 bytes)
 * @param counter Initial counter value (default: 0)
 * @param input Plaintext data
 * @param input_len Length of plaintext in bytes
 * @param output Output buffer for ciphertext (must be at least input_len bytes)
 * @return NOXTLS_RETURN_SUCCESS on success
 */
noxtls_return_t noxtls_chacha20_encrypt(const uint8_t *key,
                     const uint8_t *nonce,
                     uint64_t counter,
                     const uint8_t *input,
                     uint32_t input_len,
                     uint8_t *output);

/**
 * @brief Decrypt data using ChaCha20 (convenience function)
 *
 * @param key Encryption key (32 bytes)
 * @param nonce Nonce (12 bytes)
 * @param counter Initial counter value (default: 0)
 * @param input Ciphertext data
 * @param input_len Length of ciphertext in bytes
 * @param output Output buffer for plaintext (must be at least input_len bytes)
 * @return NOXTLS_RETURN_SUCCESS on success
 */
noxtls_return_t noxtls_chacha20_decrypt(const uint8_t *key,
                     const uint8_t *nonce,
                     uint64_t counter,
                     const uint8_t *input,
                     uint32_t input_len,
                     uint8_t *output);

#if NOXTLS_FEATURE_XCHACHA20_POLY1305
/**
 * @brief HChaCha20 (draft-irtf-cfrg-xchacha-03 section 2.2): derive a 32-byte
 *        subkey from a key and a 16-byte nonce.
 *
 * @param key 32-byte key.
 * @param nonce 16-byte nonce.
 * @param subkey 32-byte output (may equal @p key).
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_NULL.
 */
noxtls_return_t noxtls_hchacha20(const uint8_t *key, const uint8_t *nonce, uint8_t *subkey);
#endif

/**
 * @brief Self-test function
 *
 * @return NOXTLS_RETURN_SUCCESS on success (all tests passed)
 */
noxtls_return_t noxtls_chacha20_self_test(void);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CHACHA20_H_ */


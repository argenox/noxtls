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
* File:    noxtls_rc4.h
* Summary: RC4 Stream Cipher Algorithm
*
* Implementation of RC4 (Rivest Cipher 4). Key length 1 to 256 bytes.
* Security note: RC4 is deprecated and weak; use only for legacy compatibility.
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_RC4_H_
#define NOXTLS_RC4_H_

/* Standard Includes */
#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_RC4_DEBUG (0)

/* RC4 key length: 1 to 256 bytes (typically 16 for 128-bit) */
#define NOXTLS_RC4_KEY_MIN_BYTES  1
#define NOXTLS_RC4_KEY_MAX_BYTES  256

/* RC4 Context Structure */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint8_t S[256];   /* State (permutation of 0..255) */
    uint8_t i;       /* Index i for PRGA */
    uint8_t j;       /* Index j for PRGA */
} noxtls_rc4_context_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Initialize an RC4 context with the key schedule (KSA).
 *
 * @details RC4 is broken and prohibited in TLS (RFC 7465). Use it only to interoperate with legacy
 *        data formats. The context state is key-equivalent: wipe it with noxtls_secure_zero when
 *        done.
 * @param[out] ctx Caller-allocated context.
 * @param[in] key Key bytes, key_len bytes. Not retained.
 * @param[in] key_len Key length in bytes, NOXTLS_RC4_KEY_MIN_BYTES (1) to NOXTLS_RC4_KEY_MAX_BYTES
 *        (256).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL.
 *        NOXTLS_RETURN_FAILED if key_len is out of range.
 */
noxtls_return_t noxtls_rc4_init(noxtls_rc4_context_t *ctx, const uint8_t *key, uint32_t key_len);

/**
 * @brief Encrypt or decrypt data by XOR with the RC4 keystream.
 *
 * @details Encryption and decryption are the same operation. Calls can be chained; the keystream
 *        position is kept in ctx.
 * @param[in,out] ctx Context initialized with noxtls_rc4_init.
 * @param[in] input Input bytes, input_len bytes. Must not be NULL.
 * @param[out] output Caller-allocated buffer of input_len bytes. May be exactly input (in place).
 * @param[in] input_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx, input or output is NULL.
 */
noxtls_return_t noxtls_rc4_process(noxtls_rc4_context_t *ctx,
                            const uint8_t *input,
                            uint8_t *output,
                            uint32_t input_len);

/**
 * @brief Encrypt a buffer with RC4 in one call.
 *
 * @details Runs noxtls_rc4_init and noxtls_rc4_process on a stack context and wipes it. The API
 *        has no nonce: every call with the same key produces the same keystream, so a key must
 *        encrypt one message only.
 * @param[in] key Key bytes, key_len bytes. Not retained.
 * @param[in] key_len Key length in bytes, 1 to 256.
 * @param[in] input Plaintext, input_len bytes. Must not be NULL.
 * @param[in] input_len Plaintext length in bytes.
 * @param[out] output Caller-allocated buffer of input_len bytes. May be exactly input (in place).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, input or output is NULL.
 *        NOXTLS_RETURN_FAILED if key_len is out of range.
 */
noxtls_return_t noxtls_rc4_encrypt(const uint8_t *key, uint32_t key_len,
                            const uint8_t *input, uint32_t input_len,
                            uint8_t *output);

/**
 * @brief Decrypt a buffer with RC4 in one call.
 *
 * @details Identical to noxtls_rc4_encrypt: the stream cipher is its own inverse.
 * @param[in] key Key bytes, key_len bytes. Not retained.
 * @param[in] key_len Key length in bytes, 1 to 256.
 * @param[in] input Ciphertext, input_len bytes. Must not be NULL.
 * @param[in] input_len Ciphertext length in bytes.
 * @param[out] output Caller-allocated buffer of input_len bytes. May be exactly input (in place).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, input or output is NULL.
 *        NOXTLS_RETURN_FAILED if key_len is out of range.
 */
noxtls_return_t noxtls_rc4_decrypt(const uint8_t *key, uint32_t key_len,
                            const uint8_t *input, uint32_t input_len,
                            uint8_t *output);

/**
 * @brief Run the RC4 known-answer self-test (RFC 6229 vectors).
 * @return NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.
 */
noxtls_return_t noxtls_rc4_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_RC4_H_ */

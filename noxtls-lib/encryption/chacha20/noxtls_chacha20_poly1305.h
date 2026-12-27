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
* File:    noxtls_chacha20_poly1305.h
* Summary: ChaCha20-Poly1305 Authenticated Encryption with Associated Data (AEAD)
*
* Implementation of ChaCha20-Poly1305 as specified in RFC 8439
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_CHACHA20_POLY1305_H_
#define NOXTLS_CHACHA20_POLY1305_H_

/* Standard Includes */
#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_chacha20.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_CHACHA20_POLY1305_DEBUG (0)

/* ChaCha20-Poly1305 Constants */
#define NOXTLS_CHACHA20_POLY1305_KEY_SIZE       32  /* 256-bit key */
#define NOXTLS_CHACHA20_POLY1305_NONCE_SIZE     12  /* 96-bit nonce (RFC 8439) */
#define NOXTLS_CHACHA20_POLY1305_TAG_SIZE       16  /* 128-bit authentication tag */

/* Poly1305 Constants */
#define POLY1305_KEY_SIZE                32U  /* 256-bit key */
#define POLY1305_TAG_SIZE                16U  /* 128-bit tag */
#define POLY1305_BLOCK_SIZE              16U  /* 128-bit Poly1305 block (RFC 8439 padding unit, length block) */

/* Poly1305 Context Structure */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint32_t r[5];          /* r clamped, 26-bit limbs */
    uint32_t h[5];          /* Accumulator, 26-bit limbs */
    uint32_t pad[4];        /* s (128 bits, little-endian words) */
    uint8_t buffer[POLY1305_BLOCK_SIZE]; /* Partial block buffer */
    uint32_t buffer_len;    /* Bytes in buffer */
    uint8_t finished;       /* Final block processed */
} noxtls_poly1305_context_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Initialize a Poly1305 one-time authenticator context (RFC 8439 section 2.5).
 * @param[out] ctx Caller-allocated context. Holds the one-time key. Wipe it with
 *        noxtls_secure_zero after noxtls_poly1305_final.
 * @param[in] key 32-byte one-time key (r followed by s). A Poly1305 key must authenticate exactly
 *        one message; reuse allows forgeries. Copied into ctx.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL.
 */
noxtls_return_t noxtls_poly1305_init(noxtls_poly1305_context_t *ctx, const uint8_t *key);

/**
 * @brief Add message bytes to a Poly1305 computation.
 *
 * @details Can be called any number of times with chunks of any size.
 * @param[in,out] ctx Context initialized with noxtls_poly1305_init.
 * @param[in] data Message chunk, data_len bytes. May be NULL only when data_len is 0.
 * @param[in] data_len Chunk length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or data is NULL
 *        with data_len greater than 0.
 */
noxtls_return_t noxtls_poly1305_update(noxtls_poly1305_context_t *ctx, const uint8_t *data, uint32_t data_len);

/**
 * @brief Finish a Poly1305 computation and write the 16-byte tag.
 *
 * @details The context is not wiped and still holds key material: wipe it with noxtls_secure_zero.
 *        Call noxtls_poly1305_init with a fresh key before reuse. Compare tags with
 *        noxtls_ct_memcmp, not memcmp.
 * @param[in,out] ctx Context initialized with noxtls_poly1305_init.
 * @param[out] tag Receives the 16-byte tag. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or tag is NULL.
 */
noxtls_return_t noxtls_poly1305_final(noxtls_poly1305_context_t *ctx, uint8_t *tag);

/**
 * @brief Compute a Poly1305 tag over a complete message in one call.
 * @param[in] key 32-byte one-time key (r followed by s). Use each key for one message only. Not
 *        retained.
 * @param[in] data Message, data_len bytes. May be NULL only when data_len is 0.
 * @param[in] data_len Message length in bytes.
 * @param[out] tag Receives the 16-byte tag. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key or tag is NULL, or data is
 *        NULL with data_len greater than 0. NOXTLS_RETURN_FAILED if an internal step fails.
 */
noxtls_return_t noxtls_poly1305_mac(const uint8_t *key, const uint8_t *data, uint32_t data_len, uint8_t *tag);

/**
 * @brief Encrypt and authenticate with ChaCha20-Poly1305 (RFC 8439 AEAD).
 *
 * @details One-shot AEAD: the Poly1305 key is derived from ChaCha20 block 0, the payload is
 *        encrypted from block 1, and the tag covers the AAD, the ciphertext and both lengths.
 * @param[in] key 32-byte (256-bit) key. Not retained.
 * @param[in] nonce 12-byte nonce. Must never repeat under the same key.
 * @param[in] aad Additional authenticated data, aad_len bytes. Authenticated, not encrypted. May
 *        be NULL when aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] plaintext Plaintext, plaintext_len bytes. May be NULL when plaintext_len is 0.
 * @param[in] plaintext_len Plaintext length in bytes.
 * @param[out] ciphertext Caller-allocated buffer of plaintext_len bytes. May be exactly plaintext
 *        (in place); partially overlapping buffers are not supported. May be NULL when
 *        plaintext_len is 0.
 * @param[out] tag Receives the 16-byte authentication tag. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, nonce or tag is NULL, if
 *        aad, plaintext or ciphertext is NULL with a non-zero length, or if an internal cipher or
 *        MAC step fails.
 */
noxtls_return_t noxtls_chacha20_poly1305_encrypt(const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_len,
                               const uint8_t *plaintext,
                               uint32_t plaintext_len,
                               uint8_t *ciphertext,
                               uint8_t *tag);

/**
 * @brief Verify and decrypt with ChaCha20-Poly1305 (RFC 8439 AEAD).
 *
 * @details The tag is computed over the AAD and ciphertext and compared in constant time before
 *        any byte is decrypted. On mismatch the plaintext buffer is left untouched.
 * @param[in] key 32-byte (256-bit) key. Not retained.
 * @param[in] nonce 12-byte nonce used for encryption.
 * @param[in] aad Additional authenticated data, identical to the encryption call. May be NULL when
 *        aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] ciphertext Ciphertext, ciphertext_len bytes (without the tag). May be NULL when
 *        ciphertext_len is 0.
 * @param[in] ciphertext_len Ciphertext length in bytes.
 * @param[in] tag 16-byte authentication tag to verify.
 * @param[out] plaintext Caller-allocated buffer of ciphertext_len bytes. May be exactly ciphertext
 *        (in place); partially overlapping buffers are not supported. May be NULL when
 *        ciphertext_len is 0.
 * @return NOXTLS_RETURN_SUCCESS when the tag is valid and plaintext is written.
 *        NOXTLS_RETURN_BAD_DATA on tag mismatch. NOXTLS_RETURN_NULL if key, nonce or tag is NULL,
 *        if aad, ciphertext or plaintext is NULL with a non-zero length, or if an internal cipher
 *        or MAC step fails.
 */
noxtls_return_t noxtls_chacha20_poly1305_decrypt(const uint8_t *key,
                               const uint8_t *nonce,
                               const uint8_t *aad,
                               uint32_t aad_len,
                               const uint8_t *ciphertext,
                               uint32_t ciphertext_len,
                               const uint8_t *tag,
                               uint8_t *plaintext);

/**
 * @brief Run the ChaCha20-Poly1305 known-answer self-test (RFC 8439 vectors).
 * @return NOXTLS_RETURN_SUCCESS if every vector matches. Any other value means a failure.
 */
noxtls_return_t noxtls_chacha20_poly1305_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CHACHA20_POLY1305_H_ */


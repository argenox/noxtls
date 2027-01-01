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
#include "noxtls_accel_port.h"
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
    uint32_t r[5];          /* r clamped, four 32-bit limbs (r[4] unused, zero) */
    uint32_t h[5];          /* Accumulator: four 32-bit limbs and the bits above 2^128 */
    uint32_t pad[4];        /* s (128 bits, little-endian words) */
    uint8_t buffer[POLY1305_BLOCK_SIZE]; /* Partial block buffer */
    uint32_t buffer_len;    /* Bytes in buffer */
    uint8_t finished;       /* Final block processed */
} noxtls_poly1305_context_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Initialize Poly1305 context
 *
 * @param ctx Poly1305 context to initialize
 * @param key MAC key (32 bytes)
 * @return NOXTLS_RETURN_SUCCESS on success
 */
noxtls_return_t noxtls_poly1305_init(noxtls_poly1305_context_t *ctx, const uint8_t *key);

/**
 * @brief Update Poly1305 with data
 *
 * @param ctx Poly1305 context (must be initialized)
 * @param data Data to authenticate
 * @param data_len Length of data in bytes
 * @return NOXTLS_RETURN_SUCCESS on success
 */
noxtls_return_t noxtls_poly1305_update(noxtls_poly1305_context_t *ctx, const uint8_t *data, uint32_t data_len);

/**
 * @brief Finalize Poly1305 and generate tag
 *
 * @param ctx Poly1305 context (must be initialized and updated)
 * @param tag Output tag (16 bytes)
 * @return NOXTLS_RETURN_SUCCESS on success
 * @note The context (key r, s and the accumulator) is zeroed on return, also on failure;
 *       call noxtls_poly1305_init() before reusing it.
 */
noxtls_return_t noxtls_poly1305_final(noxtls_poly1305_context_t *ctx, uint8_t *tag);

/**
 * @brief Compute Poly1305 MAC (convenience function)
 *
 * @param key MAC key (32 bytes)
 * @param data Data to authenticate
 * @param data_len Length of data in bytes
 * @param tag Output tag (16 bytes)
 * @return NOXTLS_RETURN_SUCCESS on success
 */
noxtls_return_t noxtls_poly1305_mac(const uint8_t *key, const uint8_t *data, uint32_t data_len, uint8_t *tag);

/**
 * @brief Encrypt and authenticate data using ChaCha20-Poly1305
 *
 * @param key Encryption key (32 bytes)
 * @param nonce Nonce (12 bytes)
 * @param aad Additional authenticated data (can be NULL if aad_len is 0)
 * @param aad_len Length of AAD in bytes
 * @param plaintext Plaintext to encrypt (can be NULL if plaintext_len is 0)
 * @param plaintext_len Length of plaintext in bytes
 * @param ciphertext Output buffer for ciphertext (must be at least plaintext_len bytes).
 *                   May be exactly the plaintext buffer (in-place encryption,
 *                   ciphertext == plaintext); partially overlapping buffers are
 *                   not supported. The tag is computed over the ciphertext after
 *                   it has been written.
 * @param tag Output buffer for authentication tag (must be at least 16 bytes)
 * @return NOXTLS_RETURN_SUCCESS on success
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
 * @brief Decrypt and verify data using ChaCha20-Poly1305
 *
 * @param key Encryption key (32 bytes)
 * @param nonce Nonce (12 bytes)
 * @param aad Additional authenticated data (can be NULL if aad_len is 0)
 * @param aad_len Length of AAD in bytes
 * @param ciphertext Ciphertext to decrypt (can be NULL if ciphertext_len is 0)
 * @param ciphertext_len Length of ciphertext in bytes
 * @param tag Authentication tag to verify (16 bytes)
 * @param plaintext Output buffer for plaintext (must be at least ciphertext_len bytes).
 *                  May be exactly the ciphertext buffer (in-place decryption,
 *                  plaintext == ciphertext); partially overlapping buffers are not
 *                  supported. The tag is verified over the ciphertext before any
 *                  byte is decrypted; on mismatch the buffer is left untouched.
 * @return NOXTLS_RETURN_SUCCESS on success (authentication verified), NOXTLS_RETURN_BAD_DATA on auth failure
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
 * @brief Self-test function
 *
 * @return NOXTLS_RETURN_SUCCESS on success (all tests passed)
 */
noxtls_return_t noxtls_chacha20_poly1305_self_test(void);

#if NOXTLS_PORT_CHACHA20_POLY1305_ACCEL
/**
 * @brief Optional platform hardware hook for one-shot ChaCha20-Poly1305 encryption.
 */
noxtls_return_t noxtls_chacha20_poly1305_encrypt_accel_port(const uint8_t *key,
                                                            const uint8_t *nonce,
                                                            const uint8_t *aad,
                                                            uint32_t aad_len,
                                                            const uint8_t *plaintext,
                                                            uint32_t plaintext_len,
                                                            uint8_t *ciphertext,
                                                            uint8_t *tag);

/**
 * @brief Optional platform hardware hook for one-shot ChaCha20-Poly1305 decryption.
 */
noxtls_return_t noxtls_chacha20_poly1305_decrypt_accel_port(const uint8_t *key,
                                                            const uint8_t *nonce,
                                                            const uint8_t *aad,
                                                            uint32_t aad_len,
                                                            const uint8_t *ciphertext,
                                                            uint32_t ciphertext_len,
                                                            const uint8_t *tag,
                                                            uint8_t *plaintext);
#endif /* NOXTLS_PORT_CHACHA20_POLY1305_ACCEL */

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CHACHA20_POLY1305_H_ */


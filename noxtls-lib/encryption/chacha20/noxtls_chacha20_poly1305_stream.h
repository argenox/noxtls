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
* File:    noxtls_chacha20_poly1305_stream.h
* Summary: Incremental ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305
*          (draft-irtf-cfrg-xchacha)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_CHACHA20_POLY1305_STREAM_H_
#define NOXTLS_CHACHA20_POLY1305_STREAM_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_aead_common.h"
#include "noxtls_chacha20_poly1305.h"

#ifdef __cplusplus
extern "C" {
#endif

/** XChaCha20-Poly1305 nonce length in bytes. */
#define NOXTLS_XCHACHA20_POLY1305_NONCE_SIZE 24U

#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING
/**
 * Incremental ChaCha20-Poly1305 operation. Treat the members as private. The
 * context holds key material until finish(), verify_finish() or abort().
 */
typedef struct
{
    noxtls_chacha20_context_t chacha;
    noxtls_poly1305_context_t poly;
    uint64_t aad_len;
    uint64_t data_len;
    noxtls_aead_sink_t sink;
    noxtls_aead_dir_t dir;
    uint32_t state;
} noxtls_chacha20_poly1305_context_t;

/**
 * @brief Start an operation.
 *
 * @param ctx Context to initialize.
 * @param key 32-byte key.
 * @param nonce Nonce; never reuse it with the same key.
 * @param nonce_len 12 (ChaCha20-Poly1305) or, with
 *        NOXTLS_FEATURE_XCHACHA20_POLY1305, 24 (XChaCha20-Poly1305).
 * @param dir NOXTLS_AEAD_ENCRYPT, NOXTLS_AEAD_DECRYPT or NOXTLS_AEAD_DECRYPT_UNVERIFIED.
 */
noxtls_return_t noxtls_chacha20_poly1305_init(noxtls_chacha20_poly1305_context_t *ctx,
                                              const uint8_t *key,
                                              const uint8_t *nonce, uint32_t nonce_len,
                                              noxtls_aead_dir_t dir);

/** @brief Add associated data, before the first noxtls_chacha20_poly1305_update(). */
noxtls_return_t noxtls_chacha20_poly1305_update_aad(noxtls_chacha20_poly1305_context_t *ctx,
                                                    const uint8_t *aad, uint32_t aad_len);

/**
 * @brief Encrypt or decrypt the next @p len bytes (@p out may equal @p in).
 *        With NOXTLS_AEAD_DECRYPT the @p out pointers must form one contiguous
 *        buffer whose content must not be used before verification succeeds.
 */
noxtls_return_t noxtls_chacha20_poly1305_update(noxtls_chacha20_poly1305_context_t *ctx,
                                                const uint8_t *in, uint32_t len, uint8_t *out);

/** @brief Finish an encryption and write the 16-byte tag. */
noxtls_return_t noxtls_chacha20_poly1305_finish(noxtls_chacha20_poly1305_context_t *ctx, uint8_t *tag);

/**
 * @brief Finish a decryption with a constant-time comparison of the 16-byte tag.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.
 */
noxtls_return_t noxtls_chacha20_poly1305_verify_finish(noxtls_chacha20_poly1305_context_t *ctx,
                                                       const uint8_t *tag);

/** @brief Abandon an operation: wipe the context and unverified plaintext. */
void noxtls_chacha20_poly1305_abort(noxtls_chacha20_poly1305_context_t *ctx);
#endif /* NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_AEAD_STREAMING */

#if NOXTLS_FEATURE_CHACHA20_POLY1305 && NOXTLS_FEATURE_XCHACHA20_POLY1305
/**
 * @brief One-shot XChaCha20-Poly1305 encryption (24-byte nonce). Buffer rules
 *        are those of noxtls_chacha20_poly1305_encrypt().
 */
noxtls_return_t noxtls_xchacha20_poly1305_encrypt(const uint8_t *key, const uint8_t *nonce,
                                                  const uint8_t *aad, uint32_t aad_len,
                                                  const uint8_t *plaintext, uint32_t plaintext_len,
                                                  uint8_t *ciphertext, uint8_t *tag);

/** @brief One-shot XChaCha20-Poly1305 decryption; the tag is checked first. */
noxtls_return_t noxtls_xchacha20_poly1305_decrypt(const uint8_t *key, const uint8_t *nonce,
                                                  const uint8_t *aad, uint32_t aad_len,
                                                  const uint8_t *ciphertext, uint32_t ciphertext_len,
                                                  const uint8_t *tag, uint8_t *plaintext);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CHACHA20_POLY1305_STREAM_H_ */

/** @} */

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
* File:    noxtls_gcm.h
* Summary: GCM and GMAC (NIST SP 800-38D): incremental and one-shot, over any
*          128-bit block cipher of the library
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_GCM_H_
#define NOXTLS_GCM_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_aead_common.h"
#include "noxtls_block128.h"
#include "noxtls_ghash.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_AEAD_HAVE_GCM

/** Largest plaintext of one GCM invocation in bytes (2^39 - 256 bits). */
#define NOXTLS_GCM_MAX_DATA_BYTES 0xFFFFFFFE0ULL

/**
 * Incremental GCM operation. Treat the members as private. The context holds
 * key material until finish(), verify_finish() or abort() wipes it.
 */
typedef struct
{
    noxtls_block_key_t cipher;
    noxtls_ghash_key_t ghash;
    uint8_t x[16];          /* GHASH accumulator */
    uint8_t gbuf[16];       /* partial GHASH block */
    uint8_t ctr[16];        /* next counter block */
    uint8_t ks[16];         /* current keystream block */
    uint8_t ek_j0[16];      /* E(K, J0): tag mask */
    uint64_t aad_len;
    uint64_t data_len;
    noxtls_aead_sink_t sink;
    noxtls_aead_dir_t dir;
    uint32_t gbuf_len;
    uint32_t ks_used;
    uint32_t state;
} noxtls_gcm_context_t;

/**
 * @brief Start a GCM operation.
 *
 * @param ctx Context to initialize (any previous content is discarded).
 * @param cipher Block cipher, NOXTLS_CIPHER_*.
 * @param key Cipher key.
 * @param key_len Key length in bytes (16, 24 or 32; SM4: 16).
 * @param dir NOXTLS_AEAD_ENCRYPT, NOXTLS_AEAD_DECRYPT or
 *            NOXTLS_AEAD_DECRYPT_UNVERIFIED (read the description of each).
 * @param iv Initialization vector. Never reuse an IV with the same key.
 *           12 bytes is recommended; other lengths are hashed into J0.
 * @param iv_len IV length in bytes, at least 1.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL,
 *         NOXTLS_RETURN_INVALID_PARAM, NOXTLS_RETURN_INVALID_KEY_SIZE or
 *         NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_gcm_init(noxtls_gcm_context_t *ctx, noxtls_cipher_id_t cipher,
                                const uint8_t *key, uint32_t key_len, noxtls_aead_dir_t dir,
                                const uint8_t *iv, uint32_t iv_len);

/**
 * @brief Add associated data. May be called any number of times, only before
 *        the first noxtls_gcm_update(). On error the operation is aborted.
 */
noxtls_return_t noxtls_gcm_update_aad(noxtls_gcm_context_t *ctx, const uint8_t *aad, uint32_t aad_len);

/**
 * @brief Encrypt or decrypt the next @p len bytes. Exactly @p len bytes are
 *        written to @p out; @p out may equal @p in.
 *
 * With NOXTLS_AEAD_DECRYPT the @p out pointers must form one contiguous buffer
 * and its content must not be used before noxtls_gcm_verify_finish() returns
 * success. On error the operation is aborted (and that buffer wiped).
 */
noxtls_return_t noxtls_gcm_update(noxtls_gcm_context_t *ctx, const uint8_t *in, uint32_t len, uint8_t *out);

/**
 * @brief Finish an encryption and write the tag (4, 8 or 12..16 bytes).
 *        The context is wiped.
 */
noxtls_return_t noxtls_gcm_finish(noxtls_gcm_context_t *ctx, uint8_t *tag, uint32_t tag_len);

/**
 * @brief Finish a decryption: compare the tag in constant time. The context is
 *        wiped. On failure a NOXTLS_AEAD_DECRYPT output buffer is wiped too.
 *
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.
 */
noxtls_return_t noxtls_gcm_verify_finish(noxtls_gcm_context_t *ctx, const uint8_t *tag, uint32_t tag_len);

/** @brief Abandon an operation: wipe the context and unverified plaintext. */
void noxtls_gcm_abort(noxtls_gcm_context_t *ctx);

/**
 * @brief One-shot GCM encryption with any IV length and tag length 4, 8 or
 *        12..16. AES with a 12-byte IV and 16-byte tag uses
 *        noxtls_aes_gcm_encrypt() and therefore the hardware ports.
 */
noxtls_return_t noxtls_gcm_encrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *iv, uint32_t iv_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *plaintext, uint32_t plaintext_len,
                                   uint8_t *ciphertext,
                                   uint8_t *tag, uint32_t tag_len);

/**
 * @brief One-shot GCM decryption. The tag is verified before any plaintext is
 *        written; on failure the output is wiped.
 *
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.
 */
noxtls_return_t noxtls_gcm_decrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *iv, uint32_t iv_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *ciphertext, uint32_t ciphertext_len,
                                   const uint8_t *tag, uint32_t tag_len,
                                   uint8_t *plaintext);

/**
 * @brief GMAC (SP 800-38D): GCM over authenticated data only. For incremental
 *        GMAC use noxtls_gcm_init(), noxtls_gcm_update_aad() and noxtls_gcm_finish().
 */
noxtls_return_t noxtls_gmac(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                            const uint8_t *iv, uint32_t iv_len,
                            const uint8_t *data, uint32_t data_len,
                            uint8_t *tag, uint32_t tag_len);

/** @brief Verify a GMAC tag in constant time. */
noxtls_return_t noxtls_gmac_verify(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *iv, uint32_t iv_len,
                                   const uint8_t *data, uint32_t data_len,
                                   const uint8_t *tag, uint32_t tag_len);

#endif /* NOXTLS_AEAD_HAVE_GCM */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_GCM_H_ */

/** @} */

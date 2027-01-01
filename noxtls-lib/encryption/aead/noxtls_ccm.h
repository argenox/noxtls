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
* File:    noxtls_ccm.h
* Summary: CCM (NIST SP 800-38C) and CCM* (IEEE 802.15.4): incremental and
*          one-shot, over any 128-bit block cipher of the library
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_CCM_H_
#define NOXTLS_CCM_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_aead_common.h"
#include "noxtls_block128.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_AEAD_HAVE_CCM

/**
 * Incremental CCM operation. Treat the members as private. The context holds
 * key material until finish(), verify_finish() or abort() wipes it.
 */
typedef struct
{
    noxtls_block_key_t cipher;
    uint8_t mac[16];        /* CBC-MAC chaining value */
    uint8_t ctr[16];        /* next counter block */
    uint8_t ks[16];         /* current keystream block */
    uint8_t s0[16];         /* E(K, A0): tag mask */
    noxtls_aead_sink_t sink;
    noxtls_aead_dir_t dir;
    uint32_t aad_left;
    uint32_t data_left;
    uint32_t tag_len;
    uint32_t l;             /* size of the length field, 15 - nonce_len */
    uint32_t mac_fill;
    uint32_t ks_used;
    uint32_t state;
} noxtls_ccm_context_t;

/**
 * @brief Start a CCM operation. CCM needs all lengths before processing.
 *
 * @param ctx Context to initialize.
 * @param cipher Block cipher, NOXTLS_CIPHER_*.
 * @param key Cipher key.
 * @param key_len Key length in bytes (16, 24 or 32; SM4: 16).
 * @param dir NOXTLS_AEAD_ENCRYPT, NOXTLS_AEAD_DECRYPT or NOXTLS_AEAD_DECRYPT_UNVERIFIED.
 * @param nonce Nonce. Never reuse a nonce with the same key.
 * @param nonce_len Nonce length, 7..13 bytes.
 * @param aad_len Total associated data length that update_aad() will supply.
 * @param data_len Total payload length that update() will supply; must fit in
 *        15 - nonce_len bytes.
 * @param tag_len Tag length: 4, 6, 8, 10, 12, 14 or 16 bytes.
 */
noxtls_return_t noxtls_ccm_init(noxtls_ccm_context_t *ctx, noxtls_cipher_id_t cipher,
                                const uint8_t *key, uint32_t key_len, noxtls_aead_dir_t dir,
                                const uint8_t *nonce, uint32_t nonce_len,
                                uint32_t aad_len, uint32_t data_len, uint32_t tag_len);

/** @brief Add associated data, before the first noxtls_ccm_update(). */
noxtls_return_t noxtls_ccm_update_aad(noxtls_ccm_context_t *ctx, const uint8_t *aad, uint32_t aad_len);

/**
 * @brief Encrypt or decrypt the next @p len bytes (@p out may equal @p in).
 *        With NOXTLS_AEAD_DECRYPT the @p out pointers must form one contiguous
 *        buffer whose content must not be used before verification succeeds.
 */
noxtls_return_t noxtls_ccm_update(noxtls_ccm_context_t *ctx, const uint8_t *in, uint32_t len, uint8_t *out);

/** @brief Finish an encryption; @p tag_len must equal the value given to init. */
noxtls_return_t noxtls_ccm_finish(noxtls_ccm_context_t *ctx, uint8_t *tag, uint32_t tag_len);

/**
 * @brief Finish a decryption with a constant-time tag comparison.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.
 */
noxtls_return_t noxtls_ccm_verify_finish(noxtls_ccm_context_t *ctx, const uint8_t *tag, uint32_t tag_len);

/** @brief Abandon an operation: wipe the context and unverified plaintext. */
void noxtls_ccm_abort(noxtls_ccm_context_t *ctx);

/** @brief One-shot CCM encryption (tag length 4..16, even). */
noxtls_return_t noxtls_ccm_encrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *nonce, uint32_t nonce_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *plaintext, uint32_t plaintext_len,
                                   uint8_t *ciphertext,
                                   uint8_t *tag, uint32_t tag_len);

/** @brief One-shot CCM decryption; the output is wiped unless the tag verifies. */
noxtls_return_t noxtls_ccm_decrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                   const uint8_t *nonce, uint32_t nonce_len,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *ciphertext, uint32_t ciphertext_len,
                                   const uint8_t *tag, uint32_t tag_len,
                                   uint8_t *plaintext);

/**
 * @brief CCM* encryption (IEEE 802.15.4 annex B): tag length 0, 4, 8 or 16.
 *
 * tag_len 0 is encryption only: no integrity protection at all, and @p aad is
 * ignored. Use it only where a protocol demands it (802.15.4 security level 4)
 * and authenticity is established by other means.
 */
noxtls_return_t noxtls_ccm_star_encrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                        const uint8_t *nonce, uint32_t nonce_len,
                                        const uint8_t *aad, uint32_t aad_len,
                                        const uint8_t *plaintext, uint32_t plaintext_len,
                                        uint8_t *ciphertext,
                                        uint8_t *tag, uint32_t tag_len);

/** @brief CCM* decryption; with tag_len 0 nothing is verified. */
noxtls_return_t noxtls_ccm_star_decrypt(noxtls_cipher_id_t cipher, const uint8_t *key, uint32_t key_len,
                                        const uint8_t *nonce, uint32_t nonce_len,
                                        const uint8_t *aad, uint32_t aad_len,
                                        const uint8_t *ciphertext, uint32_t ciphertext_len,
                                        const uint8_t *tag, uint32_t tag_len,
                                        uint8_t *plaintext);

#endif /* NOXTLS_AEAD_HAVE_CCM */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CCM_H_ */

/** @} */

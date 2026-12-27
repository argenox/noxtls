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
* File:    noxtls_aes_gcm.h
* Summary: AES-GCM mode implementation
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_AES_GCM_H_
#define NOXTLS_AES_GCM_H_

#include <stdint.h>
#include "noxtls_aes.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Encrypt and authenticate with AES-GCM (NIST SP 800-38D), 96-bit nonce and 128-bit tag.
 *
 * @details One-shot AEAD: the whole message is processed in one call. The output buffer may be
 *        exactly the input buffer (in place, as used for TLS records). Partially overlapping
 *        buffers are not supported. Platform accelerator hooks must keep this guarantee. On any
 *        failure ciphertext and tag are wiped.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] nonce 12-byte nonce (IV). Must never repeat under the same key: one repeat exposes
 *        the authentication key.
 * @param[in] aad Additional authenticated data, aad_len bytes. Authenticated, not encrypted. May
 *        be NULL when aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] plaintext Plaintext, plaintext_len bytes. Must not be NULL, even when plaintext_len
 *        is 0.
 * @param[in] plaintext_len Plaintext length in bytes.
 * @param[out] ciphertext Caller-allocated buffer of plaintext_len bytes. Must not be NULL. May be
 *        exactly plaintext.
 * @param[out] tag Receives the 16-byte authentication tag. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, nonce, plaintext,
 *        ciphertext or tag is NULL, or aad is NULL with aad_len greater than 0.
 *        NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build,
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type. An accelerator hook error is passed
 *        through.
 */
noxtls_return_t noxtls_aes_gcm_encrypt(const uint8_t *key, noxtls_aes_type_t type,
                    const uint8_t *nonce,
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *plaintext, uint32_t plaintext_len,
                    uint8_t *ciphertext,
                    uint8_t *tag);

/**
 * @brief Verify and decrypt with AES-GCM (NIST SP 800-38D), 96-bit nonce and 128-bit tag.
 *
 * @details The tag over the AAD and the whole ciphertext is verified in constant time before any
 *        plaintext is written. The output buffer may be exactly the input buffer (in place, as
 *        used for TLS records). Partially overlapping buffers are not supported. Platform
 *        accelerator hooks must keep this guarantee. On any failure the output is wiped, so with
 *        in-place use a rejected ciphertext is destroyed; no unauthenticated plaintext is ever
 *        returned.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] nonce 12-byte nonce used for encryption.
 * @param[in] aad Additional authenticated data, aad_len bytes, identical to the encryption call.
 *        May be NULL when aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] ciphertext Ciphertext, ciphertext_len bytes (without the tag). Must not be NULL, even
 *        when ciphertext_len is 0.
 * @param[in] ciphertext_len Ciphertext length in bytes.
 * @param[in] tag 16-byte authentication tag to verify.
 * @param[out] plaintext Caller-allocated buffer of ciphertext_len bytes. Must not be NULL. May be
 *        exactly ciphertext.
 * @return NOXTLS_RETURN_SUCCESS when the tag is valid and plaintext is written.
 *        NOXTLS_RETURN_BAD_DATA on tag mismatch (plaintext wiped). NOXTLS_RETURN_NULL if key,
 *        nonce, ciphertext, plaintext or tag is NULL, or aad is NULL with aad_len greater than 0.
 *        NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build,
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_gcm_decrypt(const uint8_t *key, noxtls_aes_type_t type,
                    const uint8_t *nonce,
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *ciphertext, uint32_t ciphertext_len,
                    const uint8_t *tag,
                    uint8_t *plaintext);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AES_GCM_H_ */

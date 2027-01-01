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
* File:    noxtls_aes_eax.h
* Summary: AES-EAX authenticated encryption (Bellare, Rogaway, Wagner)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_AES_EAX_H_
#define NOXTLS_AES_EAX_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_EAX
/**
 * @brief AES-EAX encryption.
 *
 * @param key AES key.
 * @param key_len 16, 24 or 32.
 * @param nonce Nonce of any length >= 1; never repeat it with one key.
 * @param nonce_len Nonce length in bytes.
 * @param aad Associated data (may be NULL when @p aad_len is 0).
 * @param aad_len Associated data length.
 * @param plaintext Plaintext.
 * @param len Plaintext length.
 * @param ciphertext Output of @p len bytes; may equal @p plaintext.
 * @param tag Output tag.
 * @param tag_len Tag length, 8..16 bytes.
 */
noxtls_return_t noxtls_aes_eax_encrypt(const uint8_t *key, uint32_t key_len,
                                       const uint8_t *nonce, uint32_t nonce_len,
                                       const uint8_t *aad, uint32_t aad_len,
                                       const uint8_t *plaintext, uint32_t len,
                                       uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len);

/**
 * @brief AES-EAX decryption. The tag is verified before any plaintext is written.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.
 */
noxtls_return_t noxtls_aes_eax_decrypt(const uint8_t *key, uint32_t key_len,
                                       const uint8_t *nonce, uint32_t nonce_len,
                                       const uint8_t *aad, uint32_t aad_len,
                                       const uint8_t *ciphertext, uint32_t len,
                                       const uint8_t *tag, uint32_t tag_len,
                                       uint8_t *plaintext);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AES_EAX_H_ */

/** @} */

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
* File:    noxtls_aes_gcm_siv.h
* Summary: AES-GCM-SIV nonce-misuse resistant AEAD (RFC 8452)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_AES_GCM_SIV_H_
#define NOXTLS_AES_GCM_SIV_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM_SIV
#define NOXTLS_AES_GCM_SIV_NONCE_BYTES  12U
#define NOXTLS_AES_GCM_SIV_TAG_BYTES    16U

/**
 * @brief AES-GCM-SIV encryption.
 *
 * @param key Key-generating key, 16 or 32 bytes.
 * @param key_len Its length.
 * @param nonce 12-byte nonce.
 * @param aad Associated data (may be NULL when @p aad_len is 0).
 * @param aad_len Associated data length.
 * @param plaintext Plaintext.
 * @param len Plaintext length.
 * @param ciphertext Output of @p len bytes; may equal @p plaintext.
 * @param tag 16-byte tag.
 */
noxtls_return_t noxtls_aes_gcm_siv_encrypt(const uint8_t *key, uint32_t key_len, const uint8_t *nonce,
                                           const uint8_t *aad, uint32_t aad_len,
                                           const uint8_t *plaintext, uint32_t len,
                                           uint8_t *ciphertext, uint8_t *tag);

/**
 * @brief AES-GCM-SIV decryption. The plaintext is wiped unless the tag verifies.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.
 */
noxtls_return_t noxtls_aes_gcm_siv_decrypt(const uint8_t *key, uint32_t key_len, const uint8_t *nonce,
                                           const uint8_t *aad, uint32_t aad_len,
                                           const uint8_t *ciphertext, uint32_t len,
                                           const uint8_t *tag, uint8_t *plaintext);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AES_GCM_SIV_H_ */

/** @} */

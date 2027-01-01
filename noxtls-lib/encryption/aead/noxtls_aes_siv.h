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
* File:    noxtls_aes_siv.h
* Summary: AES-SIV deterministic / nonce-misuse resistant AEAD (RFC 5297)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_AES_SIV_H_
#define NOXTLS_AES_SIV_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_SIV
#define NOXTLS_AES_SIV_IV_BYTES     16U
/** RFC 5297 section 7: at most 126 associated data components. */
#define NOXTLS_AES_SIV_MAX_AD       126U

/** One associated data string of the S2V vector. */
typedef struct
{
    const uint8_t *data;  /**< May be NULL when len is 0. */
    uint32_t len;
} noxtls_aes_siv_ad_t;

/**
 * @brief AES-SIV encryption.
 *
 * @param key K1 || K2: 32, 48 or 64 bytes (AES-128/192/256).
 * @param key_len Its length.
 * @param ad Associated data strings (may be NULL when @p ad_count is 0). For
 *        nonce-based use (RFC 5297 section 3) pass the nonce as the LAST one.
 * @param ad_count Number of strings.
 * @param plaintext Plaintext.
 * @param len Plaintext length.
 * @param siv Receives the 16-byte synthetic IV (the authentication tag).
 * @param ciphertext Receives @p len bytes; may equal @p plaintext.
 */
noxtls_return_t noxtls_aes_siv_encrypt(const uint8_t *key, uint32_t key_len,
                                       const noxtls_aes_siv_ad_t *ad, uint32_t ad_count,
                                       const uint8_t *plaintext, uint32_t len,
                                       uint8_t *siv, uint8_t *ciphertext);

/**
 * @brief AES-SIV decryption. The plaintext is wiped unless the synthetic IV
 *        verifies.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on mismatch, or an error.
 */
noxtls_return_t noxtls_aes_siv_decrypt(const uint8_t *key, uint32_t key_len,
                                       const noxtls_aes_siv_ad_t *ad, uint32_t ad_count,
                                       const uint8_t *siv,
                                       const uint8_t *ciphertext, uint32_t len,
                                       uint8_t *plaintext);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AES_SIV_H_ */

/** @} */

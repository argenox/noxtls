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
* File:    noxtls_aes_ccm.h
* Summary: AES-CCM (Counter with CBC-MAC) mode - NIST SP 800-38C / RFC 3610
*
* CCM provides authenticated encryption. Supported:
*   - Nonce length 7..13 bytes (L = 15 - nonce_len; L in 2..8).
*   - Tag length 4, 6, 8, 10, 12, 14, or 16 bytes.
*   - Optional associated data (AAD).
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_AES_CCM_H_
#define NOXTLS_AES_CCM_H_

#include <stdint.h>
#include "noxtls_aes.h"
#include "noxtls_common.h"

#define NOXTLS_AES_BLOCK 16U

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Encrypt and authenticate with AES-CCM (NIST SP 800-38C, RFC 3610).
 *
 * @details One-shot AEAD with a selectable nonce and tag length. The length field size is L = 15 -
 *        nonce_len, which bounds the message to 2^(8*L) - 1 bytes. The output buffer may be
 *        exactly the input buffer (in place, as used for TLS records). Partially overlapping
 *        buffers are not supported. Platform accelerator hooks must keep this guarantee. On any
 *        failure ciphertext and tag are wiped.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] nonce Nonce, nonce_len bytes. Must never repeat under the same key.
 * @param[in] nonce_len Nonce length in bytes, 7 to 13. TLS and DTLS use 12; Bluetooth LE and IEEE
 *        802.15.4 use 13.
 * @param[in] aad Additional authenticated data, aad_len bytes. May be NULL when aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] plaintext Plaintext, plaintext_len bytes. Must not be NULL, even when plaintext_len
 *        is 0.
 * @param[in] plaintext_len Plaintext length in bytes. At most 65535 for a 13-byte nonce and
 *        16777215 for a 12-byte nonce.
 * @param[out] ciphertext Caller-allocated buffer of plaintext_len bytes. Must not be NULL. May be
 *        exactly plaintext.
 * @param[out] tag Receives tag_len bytes of authentication tag. Caller-allocated.
 * @param[in] tag_len Tag length in bytes: 4, 6, 8, 10, 12, 14 or 16. Use 16 unless the protocol
 *        fixes a shorter tag.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, nonce, plaintext,
 *        ciphertext or tag is NULL, or aad is NULL with aad_len not 0. NOXTLS_RETURN_INVALID_PARAM
 *        for an invalid nonce_len or tag_len, or a plaintext_len or aad_len beyond the limits.
 *        NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build,
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_ccm_encrypt(const uint8_t *key, noxtls_aes_type_t type,
                    const uint8_t *nonce, uint32_t nonce_len,
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *plaintext, uint32_t plaintext_len,
                    uint8_t *ciphertext,
                    uint8_t *tag, uint32_t tag_len);

/**
 * @brief Verify and decrypt with AES-CCM (NIST SP 800-38C, RFC 3610).
 *
 * @details CCM authenticates the plaintext, so the buffer is decrypted first and the tag is then
 *        compared in constant time. On mismatch, and on any other failure, the output is wiped
 *        before return, so no unauthenticated plaintext is returned and with in-place use the
 *        rejected ciphertext is destroyed. The output buffer may be exactly the input buffer (in
 *        place, as used for TLS records). Partially overlapping buffers are not supported.
 *        Platform accelerator hooks must keep this guarantee.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] nonce Nonce used for encryption, nonce_len bytes.
 * @param[in] nonce_len Nonce length in bytes, 7 to 13.
 * @param[in] aad Additional authenticated data, identical to the encryption call. May be NULL when
 *        aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] ciphertext Ciphertext, ciphertext_len bytes (without the tag). Must not be NULL.
 * @param[in] ciphertext_len Ciphertext length in bytes. Same limits as plaintext_len for
 *        noxtls_aes_ccm_encrypt.
 * @param[in] tag Authentication tag to verify, tag_len bytes.
 * @param[in] tag_len Tag length in bytes: 4, 6, 8, 10, 12, 14 or 16.
 * @param[out] plaintext Caller-allocated buffer of ciphertext_len bytes. Must not be NULL. May be
 *        exactly ciphertext.
 * @return NOXTLS_RETURN_SUCCESS when the tag is valid and plaintext is written.
 *        NOXTLS_RETURN_BAD_DATA on tag mismatch (plaintext wiped). NOXTLS_RETURN_NULL for a NULL
 *        pointer. NOXTLS_RETURN_INVALID_PARAM for an invalid nonce_len, tag_len or length.
 *        NOXTLS_RETURN_NOT_SUPPORTED or NOXTLS_RETURN_INVALID_KEY_SIZE for an unusable key size.
 */
noxtls_return_t noxtls_aes_ccm_decrypt(const uint8_t *key, noxtls_aes_type_t type,
                    const uint8_t *nonce, uint32_t nonce_len,
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *ciphertext, uint32_t ciphertext_len,
                    const uint8_t *tag, uint32_t tag_len,
                    uint8_t *plaintext);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AES_CCM_H_ */

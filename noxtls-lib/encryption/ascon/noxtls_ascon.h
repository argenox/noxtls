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
* File:    noxtls_ascon.h
* Summary: Ascon AEAD, hash and XOFs (NIST SP 800-232)
*
*****************************************************************************/

/**
 * @file noxtls_ascon.h
 * @brief Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128
 *        (NIST SP 800-232). Small-code, constant-time implementation: no
 *        secret-dependent branches or table lookups.
 * @ingroup noxtls_encryption
 */

#ifndef NOXTLS_ASCON_H_
#define NOXTLS_ASCON_H_

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_ASCON_AEAD128_KEY_SIZE    (16U)
#define NOXTLS_ASCON_AEAD128_NONCE_SIZE  (16U)
#define NOXTLS_ASCON_AEAD128_TAG_SIZE    (16U)
#define NOXTLS_ASCON_HASH256_SIZE        (32U)
/** Longest CXOF customization string (2048 bits). */
#define NOXTLS_ASCON_CXOF_MAX_CUSTOM     (256U)

/** @brief Streaming context of Ascon-Hash256 / XOF128 / CXOF128. */
typedef struct
{
    uint64_t s[5];
    uint8_t pos;     /**< private */
    uint8_t state;   /**< private */
} noxtls_ascon_ctx_t;

/**
 * @brief Ascon-AEAD128 encryption.
 *
 * A (key, nonce) pair must never encrypt two different messages. @p ciphertext
 * may equal @p plaintext; partial overlap is not supported.
 *
 * @param[out] ciphertext plaintext_len bytes.
 * @param[out] tag        16-byte tag.
 */
noxtls_return_t noxtls_ascon_aead128_encrypt(const uint8_t key[NOXTLS_ASCON_AEAD128_KEY_SIZE],
                                             const uint8_t nonce[NOXTLS_ASCON_AEAD128_NONCE_SIZE],
                                             const uint8_t *aad, uint32_t aad_len,
                                             const uint8_t *plaintext, uint32_t plaintext_len,
                                             uint8_t *ciphertext,
                                             uint8_t tag[NOXTLS_ASCON_AEAD128_TAG_SIZE]);

/**
 * @brief Ascon-AEAD128 decryption.
 *
 * @return SUCCESS, or BAD_DATA on a tag mismatch, in which case @p plaintext is
 *         wiped. @p plaintext may equal @p ciphertext.
 */
noxtls_return_t noxtls_ascon_aead128_decrypt(const uint8_t key[NOXTLS_ASCON_AEAD128_KEY_SIZE],
                                             const uint8_t nonce[NOXTLS_ASCON_AEAD128_NONCE_SIZE],
                                             const uint8_t *aad, uint32_t aad_len,
                                             const uint8_t *ciphertext, uint32_t ciphertext_len,
                                             const uint8_t tag[NOXTLS_ASCON_AEAD128_TAG_SIZE],
                                             uint8_t *plaintext);

/** @brief Start Ascon-Hash256. */
noxtls_return_t noxtls_ascon_hash256_init(noxtls_ascon_ctx_t *ctx);
/** @brief Start Ascon-XOF128. */
noxtls_return_t noxtls_ascon_xof128_init(noxtls_ascon_ctx_t *ctx);
/** @brief Start Ascon-CXOF128 with a customization string of at most 256 bytes. */
noxtls_return_t noxtls_ascon_cxof128_init(noxtls_ascon_ctx_t *ctx, const uint8_t *custom, uint32_t custom_len);
/** @brief Absorb data; not allowed after output has been produced. */
noxtls_return_t noxtls_ascon_update(noxtls_ascon_ctx_t *ctx, const uint8_t *data, uint32_t len);
/** @brief Produce XOF128 / CXOF128 output; may be called repeatedly. */
noxtls_return_t noxtls_ascon_squeeze(noxtls_ascon_ctx_t *ctx, uint8_t *out, uint32_t out_len);
/** @brief Write the 32-byte Ascon-Hash256 digest and wipe the context. */
noxtls_return_t noxtls_ascon_hash256_final(noxtls_ascon_ctx_t *ctx, uint8_t digest[NOXTLS_ASCON_HASH256_SIZE]);
/** @brief Copy a hash/XOF context, including absorbed data. */
noxtls_return_t noxtls_ascon_clone(noxtls_ascon_ctx_t *dst, const noxtls_ascon_ctx_t *src);
/** @brief One-shot Ascon-Hash256. */
noxtls_return_t noxtls_ascon_hash256(const uint8_t *data, uint32_t len,
                                     uint8_t digest[NOXTLS_ASCON_HASH256_SIZE]);

/** @brief Known-answer test (Ascon-AEAD128 and Ascon-Hash256). */
noxtls_return_t noxtls_ascon_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ASCON_H_ */

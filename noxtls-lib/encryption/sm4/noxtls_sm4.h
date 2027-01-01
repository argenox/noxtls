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
* File:    noxtls_sm4.h
* Summary: SM4 block cipher (GB/T 32907-2016) with ECB, CBC and CTR
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_SM4_H_
#define NOXTLS_SM4_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_SM4_BLOCK_BYTES  16U
#define NOXTLS_SM4_KEY_BYTES    16U
#define NOXTLS_SM4_ROUNDS       32U

#if NOXTLS_FEATURE_SM4
/** SM4 round keys (in encryption order). Holds secrets: wipe when done. */
typedef struct
{
    uint32_t rk[NOXTLS_SM4_ROUNDS];
} noxtls_sm4_key_t;

/** @brief Expand a 16-byte key. */
noxtls_return_t noxtls_sm4_set_key(noxtls_sm4_key_t *key, const uint8_t *user_key);

/** @brief Encrypt one block (@p out may equal @p in). */
noxtls_return_t noxtls_sm4_encrypt_block(const noxtls_sm4_key_t *key, const uint8_t *in, uint8_t *out);

/** @brief Decrypt one block (@p out may equal @p in). */
noxtls_return_t noxtls_sm4_decrypt_block(const noxtls_sm4_key_t *key, const uint8_t *in, uint8_t *out);

/**
 * @brief ECB encryption; @p len must be a multiple of 16. ECB leaks repeated
 *        blocks: use it only as a building block.
 */
noxtls_return_t noxtls_sm4_encrypt_ecb(const uint8_t *user_key, const uint8_t *in, uint32_t len, uint8_t *out);

/** @brief ECB decryption; @p len must be a multiple of 16. */
noxtls_return_t noxtls_sm4_decrypt_ecb(const uint8_t *user_key, const uint8_t *in, uint32_t len, uint8_t *out);

/**
 * @brief CBC encryption without padding; @p len must be a multiple of 16.
 *        @p iv is 16 bytes and is not modified. @p out may equal @p in.
 */
noxtls_return_t noxtls_sm4_encrypt_cbc(const uint8_t *user_key, const uint8_t *iv,
                                       const uint8_t *in, uint32_t len, uint8_t *out);

/** @brief CBC decryption without padding (@p out may equal @p in). */
noxtls_return_t noxtls_sm4_decrypt_cbc(const uint8_t *user_key, const uint8_t *iv,
                                       const uint8_t *in, uint32_t len, uint8_t *out);

/**
 * @brief CTR encryption and decryption (same operation). @p counter is the
 *        16-byte initial counter block, incremented as a 128-bit big-endian
 *        integer; it is not modified.
 */
noxtls_return_t noxtls_sm4_crypt_ctr(const uint8_t *user_key, const uint8_t *counter,
                                     const uint8_t *in, uint32_t len, uint8_t *out);
#endif /* NOXTLS_FEATURE_SM4 */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SM4_H_ */

/** @} */

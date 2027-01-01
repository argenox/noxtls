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
* File:    noxtls_block128.h
* Summary: Prepared key of a 128-bit block cipher, and CMAC/OMAC over it
*          (internal to the encryption module)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_BLOCK128_H_
#define NOXTLS_BLOCK128_H_

#include <stdint.h>
#include "noxtls_aead_common.h"

#if NOXTLS_FEATURE_AES
#include "noxtls_aes.h"
#endif
#if NOXTLS_AEAD_HAVE_ARIA
#include "noxtls_aria.h"
#endif
#if NOXTLS_AEAD_HAVE_CAMELLIA
#include "noxtls_camellia.h"
#endif
#if NOXTLS_FEATURE_SM4
#include "noxtls_sm4.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_BLOCK128_BYTES 16U

#if NOXTLS_AEAD_HAVE_CAMELLIA
/** Expanded Camellia subkeys. */
typedef struct
{
    uint64_t kw[4];
    uint64_t ke[6];
    uint64_t k[24];
    noxtls_camellia_type_t type;
} noxtls_camellia_schedule_t;
#endif

/** Expanded key of one block cipher. Holds secrets: wipe when done. */
typedef struct
{
    noxtls_cipher_id_t cipher;
    union
    {
#if NOXTLS_FEATURE_AES
        noxtls_aes_context_t aes;
#endif
#if NOXTLS_AEAD_HAVE_ARIA
        noxtls_aria_key_t aria;
#endif
#if NOXTLS_AEAD_HAVE_CAMELLIA
        noxtls_camellia_schedule_t camellia;
#endif
#if NOXTLS_FEATURE_SM4
        noxtls_sm4_key_t sm4;
#endif
        uint32_t unused;
    } u;
} noxtls_block_key_t;

/**
 * @brief Expand @p key for block encryption with @p cipher.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL,
 *         NOXTLS_RETURN_INVALID_KEY_SIZE, or NOXTLS_RETURN_NOT_SUPPORTED when
 *         the cipher or key size is not built in.
 */
noxtls_return_t noxtls_block_key_init(noxtls_block_key_t *bk, noxtls_cipher_id_t cipher,
                                      const uint8_t *key, uint32_t key_len);

/** @brief Encrypt one 16-byte block; @p out may equal @p in. */
noxtls_return_t noxtls_block_encrypt(const noxtls_block_key_t *bk, const uint8_t *in, uint8_t *out);

/** @brief XOR @p len bytes: out = a ^ b (out may equal a or b). */
void noxtls_block_xor(uint8_t *out, const uint8_t *a, const uint8_t *b, uint32_t len);

/** @brief Multiply a 16-byte value by x in GF(2^128), big-endian (CMAC "dbl"). */
void noxtls_block_dbl(uint8_t *block);

#if NOXTLS_FEATURE_AES_SIV || NOXTLS_FEATURE_AES_EAX
/** Incremental CMAC (RFC 4493) over a prepared block key. */
typedef struct
{
    const noxtls_block_key_t *bk;
    uint8_t state[NOXTLS_BLOCK128_BYTES];
    uint8_t last[NOXTLS_BLOCK128_BYTES];
    uint32_t fill;
} noxtls_omac_t;

/** @brief Start a CMAC computation. */
void noxtls_omac_init(noxtls_omac_t *omac, const noxtls_block_key_t *bk);

/** @brief Absorb @p len bytes (data may be NULL when len is 0). */
noxtls_return_t noxtls_omac_update(noxtls_omac_t *omac, const uint8_t *data, uint32_t len);

/** @brief Produce the 16-byte CMAC and wipe the state. */
noxtls_return_t noxtls_omac_final(noxtls_omac_t *omac, uint8_t *mac);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_BLOCK128_H_ */

/** @} */

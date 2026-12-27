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
* File:    noxtls_aes_cmac.h
* Summary: AES-CMAC (RFC 4493 / NIST SP 800-38B) for noxtls_message authentication.
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#ifndef NOXTLS_AES_CMAC_H_
#define NOXTLS_AES_CMAC_H_

#include <stdint.h>
#include "noxtls_aes.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_AES_CMAC

/* The subkeys K1/K2 are derived from L = E_K(0^128) in final, not stored. */
typedef struct
{
    uint8_t key[32];
    uint8_t state[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t partial[NOXTLS_AES_BLOCK_LENGTH];
    uint64_t total_len;
    noxtls_aes_type_t type;
    uint8_t key_len;
    uint8_t partial_len;
    uint8_t initialized;
} noxtls_aes_cmac_context_t;

/**
 * @brief Start a streaming AES-CMAC computation (NIST SP 800-38B, RFC 4493).
 * @param[out] ctx Caller-allocated context. The key is copied into it and stays there until
 *        noxtls_aes_cmac_final wipes it. If you abandon the computation, wipe ctx with
 *        noxtls_secure_zero.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Copied into ctx.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM for an unknown type.
 */
noxtls_return_t noxtls_aes_cmac_init(noxtls_aes_cmac_context_t *ctx,
                                     const uint8_t *key,
                                     noxtls_aes_type_t type);

/**
 * @brief Add message bytes to a streaming AES-CMAC computation.
 *
 * @details Can be called any number of times with chunks of any size.
 * @param[in,out] ctx Context initialized with noxtls_aes_cmac_init.
 * @param[in] msg Message chunk, msg_len bytes. May be NULL only when msg_len is 0.
 * @param[in] msg_len Chunk length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or msg is NULL with
 *        msg_len greater than 0. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. A block
 *        cipher error (for example NOXTLS_RETURN_NOT_SUPPORTED for a key size disabled in this
 *        build) is passed through.
 */
noxtls_return_t noxtls_aes_cmac_update(noxtls_aes_cmac_context_t *ctx,
                                       const uint8_t *msg,
                                       uint32_t msg_len);

/**
 * @brief Finish a streaming AES-CMAC computation and write the 16-byte MAC.
 *
 * @details The context, including the key copy, is wiped on success and on a cipher failure. Call
 *        noxtls_aes_cmac_init again before reuse. On failure mac is zeroed.
 * @param[in,out] ctx Context initialized with noxtls_aes_cmac_init.
 * @param[out] mac Receives the 16-byte MAC. Caller-allocated. Protocols that use a truncated MAC
 *        take the leading bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or mac is NULL.
 *        NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. A block cipher error is passed
 *        through.
 */
noxtls_return_t noxtls_aes_cmac_final(noxtls_aes_cmac_context_t *ctx,
                                      uint8_t *mac);

/**
 * @brief Compute AES-CMAC over a complete message in one call (NIST SP 800-38B, RFC 4493).
 *
 * @details Works with AES-128, AES-192 and AES-256 keys. The output is always the full 16-byte
 *        MAC; for Bluetooth LE signed writes use the first 12 bytes as the specification directs.
 *        To verify a MAC, compute it and compare with noxtls_ct_memcmp, not memcmp.
 * @param[in] key AES key: 16, 24 or 32 bytes as selected by type. Not retained.
 * @param[in] msg Message, msg_len bytes. May be NULL only when msg_len is 0.
 * @param[in] msg_len Message length in bytes.
 * @param[out] mac Receives the 16-byte MAC. Caller-allocated. Must not be NULL. Zeroed on failure.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL, or msg is NULL with
 *        msg_len greater than 0. NOXTLS_RETURN_INVALID_PARAM for an unknown type. A block cipher
 *        error is passed through.
 */
noxtls_return_t noxtls_aes_cmac(const uint8_t *key,
                         const uint8_t *msg,
                         uint32_t msg_len,
                         uint8_t *mac,
                         noxtls_aes_type_t type);

#endif /* NOXTLS_FEATURE_AES_CMAC */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AES_CMAC_H_ */

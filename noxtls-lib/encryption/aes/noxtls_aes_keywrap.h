/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*****************************************************************************/

/**
 * @file noxtls_aes_keywrap.h
 * @brief AES Key Wrap / Unwrap (RFC 3394 §2.2, default IV A6A6A6A6A6A6A6A6).
 * @ingroup noxtls_aes
 *
 * Used by IEEE 802.11 EAPOL-Key Key Data encryption (802.11-2020
 * §12.7.2, AES key wrap with the KEK) and other key-transport protocols.
 */

#ifndef NOXTLS_AES_KEYWRAP_H
#define NOXTLS_AES_KEYWRAP_H

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_aes.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Key wrap semiblock size (RFC 3394: 64-bit blocks). */
#define NOXTLS_AES_KW_SEMIBLOCK 8U

/**
 * @brief Wrap key data with AES Key Wrap (RFC 3394 section 2.2.1, NIST SP 800-38F KW).
 *
 * @details Uses the default initial value A6A6A6A6A6A6A6A6. The output is 8 bytes longer than the
 *        input.
 * @param[in] kek Key-encryption key: 16, 24 or 32 bytes as selected by type. Not retained.
 * @param[in] type AES key size of kek: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT.
 * @param[in] plain Key data to wrap, plain_len bytes.
 * @param[in] plain_len Length of plain in bytes: a multiple of 8, at least 16.
 * @param[out] wrapped Caller-allocated buffer of plain_len + 8 bytes. Must not overlap plain.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM for an unknown type or an invalid plain_len. A block cipher
 *        error is passed through.
 */
noxtls_return_t noxtls_aes_key_wrap(const uint8_t *kek, noxtls_aes_type_t type,
                                    const uint8_t *plain, uint32_t plain_len,
                                    uint8_t *wrapped);

/**
 * @brief Unwrap key data and verify its integrity check value (RFC 3394 section 2.2.2).
 * @param[in] kek Key-encryption key: 16, 24 or 32 bytes as selected by type. Not retained.
 * @param[in] type AES key size of kek: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT.
 * @param[in] wrapped Wrapped key data, wrapped_len bytes.
 * @param[in] wrapped_len Length of wrapped in bytes: a multiple of 8, at least 24.
 * @param[out] plain Caller-allocated buffer of wrapped_len - 8 bytes. Cleared on failure. Must not
 *        overlap wrapped.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM for an unknown type or an invalid wrapped_len.
 *        NOXTLS_RETURN_FAILED when the integrity check fails (wrong KEK or modified data). A block
 *        cipher error is passed through.
 */
noxtls_return_t noxtls_aes_key_unwrap(const uint8_t *kek, noxtls_aes_type_t type,
                                      const uint8_t *wrapped, uint32_t wrapped_len,
                                      uint8_t *plain);

/**
 * @brief Run the RFC 3394 section 4.1 known-answer test (128-bit KEK, 128-bit key data).
 * @return NOXTLS_RETURN_SUCCESS when wrap and unwrap match the vector. NOXTLS_RETURN_FAILED
 *        otherwise.
 */
noxtls_return_t noxtls_aes_keywrap_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AES_KEYWRAP_H */

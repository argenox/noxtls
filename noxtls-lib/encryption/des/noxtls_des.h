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
* File:    noxtls_des.h
* Summary: Data Encryption Standard (DES) and Triple-DES (3DES) Algorithm
*
* The DES and 3DES Algorithms are broken and should not be used for new systems.
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_DES_H_
#define NOXTLS_DES_H_

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_DES_BLOCK_LENGTH  8U
#define NOXTLS_DES_KEY_LENGTH    8   /* 56-bit key in 8 bytes (parity bits in low bit of each byte) */
#define NOXTLS_DES3_KEY_LENGTH   24  /* 168-bit key: K1||K2||K3 (each 8 bytes). 2-key: K1||K2||K1. */

typedef uint32_t noxtls_des_type_t;
#define NOXTLS_DES_56_BIT ((noxtls_des_type_t)0U)  /* Single DES: 8-byte key */
#define NOXTLS_DES3_2KEY  ((noxtls_des_type_t)1U)  /* 3DES with 2 keys: 16 bytes, used as K1,K2,K1 */
#define NOXTLS_DES3_3KEY  ((noxtls_des_type_t)2U)  /* 3DES with 3 keys: 24 bytes */

/**
 * @brief Encrypt one 8-byte block with DES.
 * @param[in] key 8-byte DES key (56 effective bits; the low bit of each byte is parity and is
 *        ignored). Not retained.
 * @param[in] data Input block, 8 bytes.
 * @param[out] output Output block, 8 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 */
noxtls_return_t noxtls_des_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output);

/**
 * @brief Decrypt one 8-byte block with DES.
 * @param[in] key 8-byte DES key (56 effective bits; the low bit of each byte is parity and is
 *        ignored). Not retained.
 * @param[in] data Input block, 8 bytes.
 * @param[out] output Output block, 8 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 */
noxtls_return_t noxtls_des_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output);

/**
 * @brief Encrypt one 8-byte block with 3DES (EDE: K1, K2, K3).
 * @param[in] key 3DES key, key_len bytes: K1, K2 (16 bytes, K3 = K1) or K1, K2, K3 (24 bytes).
 *        Parity bits are ignored. Not retained.
 * @param[in] key_len Key length in bytes: 16 or 24.
 * @param[in] data Input block, 8 bytes.
 * @param[out] output Output block, 8 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if a pointer is NULL or
 *        key_len is not 16 or 24.
 */
noxtls_return_t noxtls_des3_encrypt_block(const uint8_t *key, uint32_t key_len, const uint8_t *data, uint8_t *output);

/**
 * @brief Decrypt one 8-byte block with 3DES (EDE: K1, K2, K3).
 * @param[in] key 3DES key, key_len bytes: K1, K2 (16 bytes, K3 = K1) or K1, K2, K3 (24 bytes).
 *        Parity bits are ignored. Not retained.
 * @param[in] key_len Key length in bytes: 16 or 24.
 * @param[in] data Input block, 8 bytes.
 * @param[out] output Output block, 8 bytes. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if a pointer is NULL or
 *        key_len is not 16 or 24.
 */
noxtls_return_t noxtls_des3_decrypt_block(const uint8_t *key, uint32_t key_len, const uint8_t *data, uint8_t *output);

/**
 * @brief Encrypt with DES-CBC.
 *
 * @details No padding is added: the length must be a whole number of 8-byte blocks. Single DES is
 *        broken: use it only to interoperate with legacy systems.
 * @param[in] key 8-byte DES key (56 effective bits; the low bit of each byte is parity and is
 *        ignored). Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length in bytes, a multiple of NOXTLS_DES_BLOCK_LENGTH (8).
 * @param[in] iv 8-byte IV. NULL selects an all-zero IV.
 * @param[out] output Caller-allocated buffer of data_len bytes. Use a buffer separate from data:
 *        in-place CBC decryption corrupts the chaining.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data or output is
 *        NULL, data_len is not a multiple of 8.
 */
noxtls_return_t noxtls_des_encrypt_cbc(const uint8_t *key,
                    const uint8_t *data,
                    uint32_t data_len,
                    const uint8_t *iv,
                    uint8_t *output);

/**
 * @brief Decrypt with DES-CBC.
 *
 * @details No padding is removed: the length must be a whole number of 8-byte blocks. Single DES
 *        is broken: use it only to interoperate with legacy systems.
 * @param[in] key 8-byte DES key (56 effective bits; the low bit of each byte is parity and is
 *        ignored). Not retained.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length in bytes, a multiple of NOXTLS_DES_BLOCK_LENGTH (8).
 * @param[in] iv 8-byte IV. NULL selects an all-zero IV.
 * @param[out] output Caller-allocated buffer of data_len bytes. Use a buffer separate from data:
 *        in-place CBC decryption corrupts the chaining.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data or output is
 *        NULL, data_len is not a multiple of 8.
 */
noxtls_return_t noxtls_des_decrypt_cbc(const uint8_t *key,
                    const uint8_t *data,
                    uint32_t data_len,
                    const uint8_t *iv,
                    uint8_t *output);

/**
 * @brief Encrypt with 3DES-CBC.
 *
 * @details No padding is added: the length must be a whole number of 8-byte blocks. 3DES uses
 *        encrypt-decrypt-encrypt (EDE) per block.
 * @param[in] key 3DES key, key_len bytes: K1, K2 (16 bytes, K3 = K1) or K1, K2, K3 (24 bytes).
 *        Parity bits are ignored. Not retained.
 * @param[in] key_len Key length in bytes: 16 or 24.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length in bytes, a multiple of NOXTLS_DES_BLOCK_LENGTH (8).
 * @param[in] iv 8-byte IV. NULL selects an all-zero IV.
 * @param[out] output Caller-allocated buffer of data_len bytes. Use a buffer separate from data:
 *        in-place CBC decryption corrupts the chaining.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data or output is
 *        NULL, data_len is not a multiple of 8, or key_len is not 16 or 24.
 */
noxtls_return_t des3_encrypt_cbc(const uint8_t *key,
                     uint32_t key_len,
                     const uint8_t *data,
                     uint32_t data_len,
                     const uint8_t *iv,
                     uint8_t *output);

/**
 * @brief Decrypt with 3DES-CBC.
 *
 * @details No padding is removed: the length must be a whole number of 8-byte blocks. 3DES uses
 *        encrypt-decrypt-encrypt (EDE) per block.
 * @param[in] key 3DES key, key_len bytes: K1, K2 (16 bytes, K3 = K1) or K1, K2, K3 (24 bytes).
 *        Parity bits are ignored. Not retained.
 * @param[in] key_len Key length in bytes: 16 or 24.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length in bytes, a multiple of NOXTLS_DES_BLOCK_LENGTH (8).
 * @param[in] iv 8-byte IV. NULL selects an all-zero IV.
 * @param[out] output Caller-allocated buffer of data_len bytes. Use a buffer separate from data:
 *        in-place CBC decryption corrupts the chaining.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data or output is
 *        NULL, data_len is not a multiple of 8, or key_len is not 16 or 24.
 */
noxtls_return_t des3_decrypt_cbc(const uint8_t *key,
                     uint32_t key_len,
                     const uint8_t *data,
                     uint32_t data_len,
                     const uint8_t *iv,
                     uint8_t *output);

/**
 * @brief Run the DES and 3DES known-answer self-test.
 * @return NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.
 */
noxtls_return_t noxtls_des_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DES_H_ */
/** @} */

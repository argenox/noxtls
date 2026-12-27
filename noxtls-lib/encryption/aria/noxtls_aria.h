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
* File:    noxtls_aria.h
* Summary: ARIA Block Cipher Algorithm
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_ARIA_H_
#define NOXTLS_ARIA_H_

/* Standard Includes */
#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_ARIA_DEBUG (0)

#define NOXTLS_ARIA_128_ROUNDS 12
#define NOXTLS_ARIA_192_ROUNDS 14
#define NOXTLS_ARIA_256_ROUNDS 16

#define NOXTLS_ARIA_BLOCK_LENGTH 16U

/* Unsigned identifiers (MISRA C:2025 Rule 10.3); values match historical enums. */
typedef uint32_t noxtls_aria_type_t;
#define NOXTLS_ARIA_128_BIT ((noxtls_aria_type_t)0U)
#define NOXTLS_ARIA_192_BIT ((noxtls_aria_type_t)1U)
#define NOXTLS_ARIA_256_BIT ((noxtls_aria_type_t)2U)

typedef uint32_t noxtls_aria_mode_t;
#define NOXTLS_ARIA_ECB ((noxtls_aria_mode_t)0U)
#define NOXTLS_ARIA_CBC ((noxtls_aria_mode_t)1U)
#define NOXTLS_ARIA_CTR ((noxtls_aria_mode_t)2U)
#define NOXTLS_ARIA_CFB ((noxtls_aria_mode_t)3U)
#define NOXTLS_ARIA_OFB ((noxtls_aria_mode_t)4U)

typedef uint32_t noxtls_aria_operation_t;
#define NOXTLS_ARIA_OP_ENCRYPT ((noxtls_aria_operation_t)0U)
#define NOXTLS_ARIA_OP_DECRYPT ((noxtls_aria_operation_t)1U)

/* ARIA Key Schedule Structure */
typedef struct
{
	uint8_t round_key[17][16];  /* Round keys (max 16 rounds + 1 initial key) */
	int rounds;                  /* Number of rounds */
	noxtls_aria_type_t key_type;        /* Key size type */
} noxtls_aria_key_t;

/*
 * Streaming context. Only the key schedule the selected mode/operation needs
 * is kept: the decryption schedule for ECB/CBC decryption, the encryption
 * schedule otherwise (CTR/CFB/OFB decrypt with the forward cipher). The raw
 * key is not stored.
 */
typedef struct
{
    noxtls_aria_key_t sched;
    uint8_t feedback[NOXTLS_ARIA_BLOCK_LENGTH];
    uint8_t partial[NOXTLS_ARIA_BLOCK_LENGTH];
    noxtls_aria_type_t type;
    noxtls_aria_mode_t mode;
    noxtls_aria_operation_t op;
    uint8_t key_len;
    uint8_t partial_len;
    uint8_t initialized;
} noxtls_aria_context_t;

/* Core ARIA Functions */
/**
 * @brief Expand an ARIA key into an encryption key schedule (RFC 5794 section 2.2).
 * @param[in] user_key ARIA key: 16, 24 or 32 bytes as selected by key_type. Not retained.
 * @param[in] key_type NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.
 * @param[out] key Caller-allocated schedule. Holds key material: wipe it with noxtls_secure_zero
 *        after use.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if user_key or key is NULL.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown key_type.
 */
noxtls_return_t noxtls_aria_set_encrypt_key(const uint8_t *user_key, noxtls_aria_type_t key_type, noxtls_aria_key_t *key);
/**
 * @brief Expand an ARIA key into a decryption key schedule for noxtls_aria_decrypt_block.
 * @param[in] user_key ARIA key: 16, 24 or 32 bytes as selected by key_type. Not retained.
 * @param[in] key_type NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or NOXTLS_ARIA_256_BIT.
 * @param[out] key Caller-allocated schedule. Holds key material: wipe it with noxtls_secure_zero
 *        after use.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if user_key or key is NULL.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown key_type.
 */
noxtls_return_t noxtls_aria_set_decrypt_key(const uint8_t *user_key, noxtls_aria_type_t key_type, noxtls_aria_key_t *key);
/**
 * @brief Encrypt one 16-byte block with an expanded ARIA encryption schedule.
 *
 * @details Raw block primitive. Returns without writing if any pointer is NULL.
 * @param[in] key Schedule from noxtls_aria_set_encrypt_key.
 * @param[in] in Input block, 16 bytes.
 * @param[out] out Output block, 16 bytes. May be exactly in.
 */
void noxtls_aria_encrypt_block(const noxtls_aria_key_t *key, const uint8_t *in, uint8_t *out);
/**
 * @brief Decrypt one 16-byte block with an expanded ARIA decryption schedule.
 *
 * @details Raw block primitive. Returns without writing if any pointer is NULL.
 * @param[in] key Schedule from noxtls_aria_set_decrypt_key.
 * @param[in] in Input block, 16 bytes.
 * @param[out] out Output block, 16 bytes. May be exactly in.
 */
void noxtls_aria_decrypt_block(const noxtls_aria_key_t *key, const uint8_t *in, uint8_t *out);

/* High-level ARIA Functions */
/**
 * @brief Encrypt a buffer with ARIA in the mode selected at run time.
 *
 * @details Dispatches to noxtls_aria_encrypt_ecb, noxtls_aria_encrypt_cbc,
 *        noxtls_aria_encrypt_ctr, noxtls_aria_encrypt_cfb or noxtls_aria_encrypt_ofb. Length,
 *        padding, IV and aliasing rules are those of the selected function.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Input, data_len bytes.
 * @param[in] data_len Input length in bytes.
 * @param[in] iv 16-byte IV or initial counter block, as the mode requires. Ignored for ECB.
 * @param[out] output Caller-allocated output buffer, sized as the selected mode requires.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @param[in] mode NOXTLS_ARIA_ECB, NOXTLS_ARIA_CBC, NOXTLS_ARIA_CTR, NOXTLS_ARIA_CFB or
 *        NOXTLS_ARIA_OFB.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_MODE for an unknown mode.
 *        Otherwise the error of the selected mode function.
 */
noxtls_return_t noxtls_aria_encrypt_data(const uint8_t* key,
                      const uint8_t* data,
                      uint32_t data_len,
                      const uint8_t * iv,
                      uint8_t* output,
                      noxtls_aria_type_t type,
                      noxtls_aria_mode_t mode);

/**
 * @brief Decrypt a buffer with ARIA in the mode selected at run time.
 *
 * @details Dispatches to noxtls_aria_decrypt_ecb, noxtls_aria_decrypt_cbc,
 *        noxtls_aria_decrypt_ctr, noxtls_aria_decrypt_cfb or noxtls_aria_decrypt_ofb. Length,
 *        padding, IV and aliasing rules are those of the selected function.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Input, data_len bytes.
 * @param[in] data_len Input length in bytes.
 * @param[in] iv 16-byte IV or initial counter block, as the mode requires. Ignored for ECB.
 * @param[out] output Caller-allocated output buffer, sized as the selected mode requires.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @param[in] mode NOXTLS_ARIA_ECB, NOXTLS_ARIA_CBC, NOXTLS_ARIA_CTR, NOXTLS_ARIA_CFB or
 *        NOXTLS_ARIA_OFB.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_MODE for an unknown mode.
 *        Otherwise the error of the selected mode function.
 */
noxtls_return_t noxtls_aria_decrypt_data(const uint8_t* key,
                      const uint8_t* data,
                      uint32_t data_len,
                      const uint8_t * iv,
                      uint8_t* output,
                      noxtls_aria_type_t type,
                      noxtls_aria_mode_t mode);

/**
 * @brief Run the ARIA known-answer self-test (RFC 5794 test vectors).
 * @return NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.
 */
noxtls_return_t noxtls_aria_self_test(void);

/* ARIA Mode-Specific Functions */
/**
 * @brief Encrypt with ARIA-ECB.
 *
 * @details Each 16-byte block is encrypted independently. If data_len is not a multiple of 16, the
 *        final partial block is filled with bytes equal to the number of missing bytes and one
 *        full ciphertext block is written for it. An input that is already a whole number of
 *        blocks gets no padding block, so this is not complete PKCS#7 padding: pad the data
 *        yourself and pass whole blocks when the receiver must recover the exact length.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv Unused. Pass NULL.
 * @param[out] output Caller-allocated buffer of data_len rounded up to a multiple of 16 bytes. May
 *        be exactly data when data_len is a multiple of 16.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL.
 *        NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is within 15 bytes of UINT32_MAX.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_encrypt_ecb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Decrypt whole blocks with ARIA-ECB.
 *
 * @details No padding is removed.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv Unused. Pass NULL.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL.
 *        NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_decrypt_ecb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Encrypt with ARIA-CBC.
 *
 * @details If data_len is not a multiple of 16, the final partial block is padded with zero bytes
 *        and one full ciphertext block is written for it. The padding length is not recorded:
 *        apply an unambiguous padding yourself and pass whole blocks when the receiver must
 *        recover the exact length.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV. Must be unpredictable and unique per message under one key. NULL
 *        selects an all-zero IV, which is only acceptable for single-use keys and test vectors.
 * @param[out] output Caller-allocated buffer of data_len rounded up to a multiple of 16 bytes. May
 *        be exactly data when data_len is a multiple of 16.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL.
 *        NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is within 15 bytes of UINT32_MAX.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_encrypt_cbc(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Decrypt with ARIA-CBC.
 *
 * @details No padding is removed: the caller strips and validates padding. CBC gives no integrity
 *        protection, so authenticate the ciphertext before decrypting.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV used for encryption. NULL selects an all-zero IV.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data or output is NULL.
 *        NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_decrypt_cbc(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Encrypt with ARIA-CTR.
 *
 * @details The 16-byte counter block is incremented as one 128-bit big-endian integer after each
 *        block. Any length is accepted and no padding is used.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte initial counter block. Required. A (key, counter block) pair must never be
 *        reused.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data, output or iv
 *        is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_encrypt_ctr(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Decrypt with ARIA-CTR.
 *
 * @details CTR is its own inverse: this function calls noxtls_aria_encrypt_ctr with the same
 *        arguments.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte initial counter block used for encryption.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data, output or iv
 *        is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_decrypt_ctr(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Encrypt with ARIA-CFB128 (128-bit feedback).
 *
 * @details Any length is accepted and no padding is used.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV. Required. Must be unique per message under one key.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data, output or iv
 *        is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_encrypt_cfb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Decrypt with ARIA-CFB128 (128-bit feedback).
 *
 * @details Inverse of noxtls_aria_encrypt_cfb.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV used for encryption. Required.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data, output or iv
 *        is NULL. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_decrypt_cfb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Encrypt with ARIA-OFB.
 *
 * @details Any length is accepted and no padding is used.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV. Required. Must be unique per message under one key.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data, output or iv is NULL.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_encrypt_ofb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Decrypt with ARIA-OFB.
 *
 * @details OFB is its own inverse: this function calls noxtls_aria_encrypt_ofb with the same
 *        arguments.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT. Not retained.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV used for encryption.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, data, output or iv is NULL.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aria_decrypt_ofb(const uint8_t* key,
                     const uint8_t* data,
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output,
                     noxtls_aria_type_t type);

/**
 * @brief Initialize a streaming ARIA context for ECB, CBC, CTR, CFB or OFB.
 *
 * @details The context is zeroed first. The key is expanded into ctx; the raw key is not stored.
 *        The IV is copied, so the caller's buffers can be released after the call.
 * @param[out] ctx Caller-allocated context. Holds key material until noxtls_aria_final wipes it.
 *        If you abandon the operation, wipe ctx with noxtls_secure_zero. One context serves one
 *        operation and must not be shared between threads.
 * @param[in] key ARIA key: 16, 24 or 32 bytes for NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @param[in] iv 16-byte IV or initial counter block. Required for CTR, CFB and OFB. For CBC, NULL
 *        selects an all-zero IV. Ignored for ECB.
 * @param[in] type Key size selector: NOXTLS_ARIA_128_BIT, NOXTLS_ARIA_192_BIT or
 *        NOXTLS_ARIA_256_BIT.
 * @param[in] mode NOXTLS_ARIA_ECB, NOXTLS_ARIA_CBC, NOXTLS_ARIA_CTR, NOXTLS_ARIA_CFB or
 *        NOXTLS_ARIA_OFB.
 * @param[in] op NOXTLS_ARIA_OP_ENCRYPT or NOXTLS_ARIA_OP_DECRYPT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type. NOXTLS_RETURN_INVALID_PARAM if iv is
 *        NULL for CTR, CFB or OFB. NOXTLS_RETURN_INVALID_MODE for an unknown mode.
 */
noxtls_return_t noxtls_aria_init(noxtls_aria_context_t *ctx,
              const uint8_t *key,
              const uint8_t *iv,
              noxtls_aria_type_t type,
              noxtls_aria_mode_t mode,
              noxtls_aria_operation_t op);

/**
 * @brief Feed data through a streaming ARIA context.
 *
 * @details CTR, CFB and OFB write exactly input_len bytes. ECB and CBC buffer up to 15 bytes
 *        internally and write only complete 16-byte blocks, so a call can write up to 15 bytes
 *        more than input_len, or fewer. Size the output buffer as input_len + 15 for ECB and CBC.
 * @param[in,out] ctx Context initialized with noxtls_aria_init.
 * @param[in] input Input bytes. May be NULL only when input_len is 0.
 * @param[in] input_len Input length in bytes.
 * @param[out] output Caller-allocated output buffer: input_len bytes for CTR, CFB and OFB,
 *        input_len + 15 bytes for ECB and CBC. Use a buffer separate from input.
 * @param[out] output_len Receives the number of bytes written to output.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or
 *        input or output is NULL with input_len greater than 0. NOXTLS_RETURN_NOT_INITIALIZED if
 *        ctx is not initialized. NOXTLS_RETURN_INVALID_MODE if the context holds an unknown mode.
 */
noxtls_return_t noxtls_aria_update(noxtls_aria_context_t *ctx,
                const uint8_t *input,
                uint32_t input_len,
                uint8_t *output,
                uint32_t *output_len);

/**
 * @brief Finish a streaming ARIA operation and wipe the context.
 *
 * @details CTR, CFB and OFB write nothing. ECB and CBC encryption write one final block if a
 *        partial block is buffered; the partial block is filled with bytes equal to the number of
 *        missing bytes (no padding block is added to block-aligned input). ECB and CBC decryption
 *        fail if the total ciphertext length was not a multiple of 16. On success the context is
 *        wiped; call noxtls_aria_init again before reuse. On an error return the context is not
 *        wiped: wipe it with noxtls_secure_zero.
 * @param[in,out] ctx Context initialized with noxtls_aria_init.
 * @param[out] output Caller-allocated buffer of at least 16 bytes for the final block. May be NULL
 *        when no partial block is pending.
 * @param[out] output_len Receives 0 or 16: the number of bytes written to output.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or
 *        output is NULL while a final block is pending. NOXTLS_RETURN_NOT_INITIALIZED if ctx is
 *        not initialized. NOXTLS_RETURN_INVALID_BLOCK_SIZE when decrypting ECB or CBC input that
 *        is not a whole number of blocks. NOXTLS_RETURN_INVALID_MODE if the context holds an
 *        unknown mode.
 */
noxtls_return_t noxtls_aria_final(noxtls_aria_context_t *ctx,
               uint8_t *output,
               uint32_t *output_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ARIA_H_ */


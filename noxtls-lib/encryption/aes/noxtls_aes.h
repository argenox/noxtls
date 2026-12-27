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
* File:    aes.h
* Summary: Advanced Encryption Standard (AES) Algorithm
*
*****************************************************************************/

/**
 * @defgroup noxtls_encryption Encryption
 * @brief AES, ARIA, Camellia, ChaCha20-Poly1305 block and stream ciphers.
 * @addtogroup noxtls
 */
/** @{ */

#ifndef AES_H_
#define AES_H_

/* Standard Includes */
#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_AES_DEBUG (0)

#define NOXTLS_AES_128_ROUNDS 10U
#define NOXTLS_AES_192_ROUNDS 12U
#define NOXTLS_AES_256_ROUNDS 14U

/** Max key schedule size in 32-bit words (AES-256: (14+1)*4 = 60) */
#define NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS  (4U * (NOXTLS_AES_256_ROUNDS + 1U))

#define NOXTLS_AES_BLOCK_LENGTH 16U

#define NOXTLS_AES_ROTR(X, N)      (((X) >> (N)) | ((X) << (32U - (N))))
#define NOXTLS_AES_ROTL(X, N)      (((X) << ((uint32_t)(N) & 31U)) | ((X) >> ((32U - (uint32_t)(N)) & 31U)))

/* Unsigned identifiers (MISRA C:2025 Rule 10.3); values match historical enums. */
typedef uint32_t noxtls_aes_type_t;
#define NOXTLS_AES_128_BIT ((noxtls_aes_type_t)0U)
#define NOXTLS_AES_192_BIT ((noxtls_aes_type_t)1U)
#define NOXTLS_AES_256_BIT ((noxtls_aes_type_t)2U)

typedef uint32_t noxtls_aes_mode_t;
#define NOXTLS_AES_ECB ((noxtls_aes_mode_t)0U)
#define NOXTLS_AES_CBC ((noxtls_aes_mode_t)1U)
#define NOXTLS_AES_CTR ((noxtls_aes_mode_t)2U)
#define NOXTLS_AES_CFB ((noxtls_aes_mode_t)3U)
#define NOXTLS_AES_OFB ((noxtls_aes_mode_t)4U)
#define NOXTLS_AES_XTS ((noxtls_aes_mode_t)5U)
#define NOXTLS_AES_GCM ((noxtls_aes_mode_t)6U)

typedef uint32_t noxtls_aes_operation_t;
#define NOXTLS_AES_OP_ENCRYPT ((noxtls_aes_operation_t)0U)
#define NOXTLS_AES_OP_DECRYPT ((noxtls_aes_operation_t)1U)

/*
 * Context layout switches (every translation unit must see the same values):
 * NOXTLS_AES_CTX_SOFTWARE_SCHEDULE: keep the expanded key schedule (240 B);
 *   derived: 0 only for hardware-only builds without a software AES fallback.
 * NOXTLS_AES_CTX_RAW_KEY: keep a copy of the raw key (32 B) for block backends
 *   that take key bytes; see noxtls_config.h (default 1).
 */
#ifndef NOXTLS_AES_CTX_SOFTWARE_SCHEDULE
#if (NOXTLS_FEATURE_STM32_HW_AES_ONLY || NOXTLS_FEATURE_NRF52_HW_AES_ONLY)
#define NOXTLS_AES_CTX_SOFTWARE_SCHEDULE 0
#else
#define NOXTLS_AES_CTX_SOFTWARE_SCHEDULE 1
#endif
#endif
#ifndef NOXTLS_AES_CTX_RAW_KEY
#define NOXTLS_AES_CTX_RAW_KEY 1
#endif

typedef struct
{
#if NOXTLS_AES_CTX_SOFTWARE_SCHEDULE
    uint32_t round_keys[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS]; /* expanded encryption schedule */
#endif
#if NOXTLS_AES_CTX_RAW_KEY
    uint8_t key[32];                                       /* raw key for key-taking backends */
#endif
    uint8_t feedback[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t partial[NOXTLS_AES_BLOCK_LENGTH];
    uint8_t partial_len;
    uint8_t rounds;
    uint8_t round_keys_ready;
    uint8_t type;         /* noxtls_aes_type_t value */
    uint8_t mode;         /* noxtls_aes_mode_t value */
    uint8_t op;           /* noxtls_aes_operation_t value */
    uint8_t initialized;
} noxtls_aes_context_t;

/**
 * @brief Encrypt a buffer with AES in the mode selected at run time.
 *
 * @details Dispatches to the one-shot function for the mode (noxtls_aes_encrypt_ecb,
 *        noxtls_aes_encrypt_cbc, noxtls_aes_encrypt_ctr, noxtls_aes_encrypt_cfb,
 *        noxtls_aes_encrypt_ofb or noxtls_aes_encrypt_xts). Length, padding, IV and aliasing rules
 *        are those of the selected function. There is no matching decrypt dispatcher: call the
 *        per-mode decrypt function, or use noxtls_aes_init with NOXTLS_AES_OP_DECRYPT.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Plaintext length in bytes.
 * @param[in] iv 16-byte IV, initial counter block or XTS tweak, as the mode requires. Ignored for
 *        ECB.
 * @param[out] output Caller-allocated ciphertext buffer. Size as required by the selected mode
 *        (data_len bytes, rounded up to a multiple of 16 for CBC).
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] mode NOXTLS_AES_ECB, NOXTLS_AES_CBC, NOXTLS_AES_CTR, NOXTLS_AES_CFB, NOXTLS_AES_OFB
 *        or NOXTLS_AES_XTS.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED if the mode is compiled
 *        out or is NOXTLS_AES_GCM (use noxtls_aes_gcm_encrypt). NOXTLS_RETURN_INVALID_MODE for an
 *        unknown mode. Otherwise the error of the selected mode function.
 */
noxtls_return_t noxtls_aes_encrypt_data(const uint8_t* key, 
                     const uint8_t* data, 
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output, 
                     noxtls_aes_type_t type,
                     noxtls_aes_mode_t mode);

/**
 * @brief Apply the AES SubBytes transform to a state matrix (low-level building block).
 * @param[in,out] state 4x4 AES state, updated in place.
 */
void noxtls_aes_sub_bytes(uint8_t state[4][4]);
/**
 * @brief Apply the AES ShiftRows transform to a state matrix (low-level building block).
 * @param[in,out] state 4x4 AES state, updated in place.
 */
void noxtls_aes_shift_rows(uint8_t state[4][4]);
/**
 * @brief Apply the AES MixColumns transform to a state matrix (low-level building block).
 * @param[in,out] state 4x4 AES state, updated in place.
 */
void noxtls_aes_mix_columns(uint8_t state[4][4]);
/**
 * @brief XOR one round key into an AES state matrix (low-level building block).
 * @param[in,out] state 4x4 AES state, updated in place.
 * @param[in] w Four 32-bit round-key words for this round, taken from the expanded key schedule.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if state or w is NULL.
 */
noxtls_return_t noxtls_aes_add_round_key(uint8_t state[4][4], const uint32_t * w);
/**
 * @brief Expand an AES key into the encryption key schedule (FIPS 197 section 5.2).
 * @param[in] key AES key, 4 * nk bytes.
 * @param[out] w Caller-allocated schedule of 4 * (rounds + 1) 32-bit words.
 *        NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS (60) words hold any key size. Contains key material:
 *        wipe it with noxtls_secure_zero after use.
 * @param[in] nk Key length in 32-bit words: 4, 6 or 8.
 * @param[in] rounds Number of rounds: NOXTLS_AES_128_ROUNDS, NOXTLS_AES_192_ROUNDS or
 *        NOXTLS_AES_256_ROUNDS.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key or w is NULL, or nk
 *        or rounds is not positive.
 */
noxtls_return_t noxtls_aes_key_expansion(const uint8_t* key, uint32_t* w, int nk, int rounds);
/**
 * @brief Load a 16-byte block into an AES state matrix in column-major order.
 * @param[out] state 4x4 AES state to fill.
 * @param[in] data Input block of NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 */
noxtls_return_t noxtls_aes_init_block(uint8_t state[4][4], const uint8_t* data);
/**
 * @brief Print an AES state matrix through the debug output (diagnostics only).
 * @param[in] state 4x4 AES state to print. The state can hold key-dependent data: do not call this
 *        in production builds.
 */
void noxtls_print_state_matrix(const uint8_t state[4][4]);

/* AES Mode-Specific Functions */
/**
 * @brief Encrypt whole blocks with AES-ECB (NIST SP 800-38A section 6.1).
 *
 * @details Each 16-byte block is encrypted independently. No padding is added. The expanded key is
 *        wiped from the stack before return. If the block cipher fails after processing started,
 *        output is zeroed.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv Unused. Pass NULL.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data
 *        or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16.
 *        NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build,
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_encrypt_ecb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
/**
 * @brief Decrypt whole blocks with AES-ECB (NIST SP 800-38A section 6.1).
 *
 * @details Inverse of noxtls_aes_encrypt_ecb. No padding is removed. The expanded key is wiped
 *        from the stack before return. If the block cipher fails after processing started, output
 *        is zeroed.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv Unused. Pass NULL.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data
 *        or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16.
 *        NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build,
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_decrypt_ecb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
/**
 * @brief Encrypt with AES-CBC (NIST SP 800-38A section 6.2).
 *
 * @details If data_len is not a multiple of 16, the final partial block is padded with zero bytes
 *        and one full ciphertext block is written for it. The padding length is not recorded, so
 *        apply PKCS#7 or another unambiguous padding yourself and pass whole blocks when the
 *        receiver must recover the exact length. The expanded key is wiped from the stack before
 *        return. If the block cipher fails after processing started, output is zeroed.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV. Must be unpredictable and unique per message under one key. NULL
 *        selects an all-zero IV, which is only acceptable for single-use keys and test vectors.
 * @param[out] output Caller-allocated buffer of data_len rounded up to a multiple of 16 bytes. May
 *        be exactly data (in place) when data_len is a multiple of 16.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data
 *        or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is within 15 bytes of
 *        UINT32_MAX. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build,
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_encrypt_cbc(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);

/**
 * @brief Decrypt with AES-CBC (NIST SP 800-38A section 6.2).
 *
 * @details No padding is removed: the caller strips and validates padding. CBC gives no integrity
 *        protection, so authenticate the ciphertext (for example with HMAC) before decrypting. The
 *        expanded key is wiped from the stack before return. If the block cipher fails after
 *        processing started, output is zeroed.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Ciphertext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV used for encryption. NULL selects an all-zero IV.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in-place
 *        decryption, as used for TLS 1.2 CBC records). Partially overlapping buffers are not
 *        supported.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data
 *        or output is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is not a multiple of 16.
 *        NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this build,
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_decrypt_cbc(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);

/**
 * @brief Encrypt or decrypt with AES-CTR (NIST SP 800-38A section 6.5).
 *
 * @details CTR is its own inverse: call the same function with the same key and counter block to
 *        decrypt. The whole 16-byte counter block is incremented as one 128-bit big-endian integer
 *        after each block. Any length is accepted and no padding is used. The expanded key is
 *        wiped from the stack before return. If the block cipher fails after processing started,
 *        output is zeroed.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input (plaintext or ciphertext), data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte initial counter block. Required. A (key, counter block) pair must never be
 *        reused, including the counter ranges consumed by earlier messages.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data,
 *        output or iv is NULL. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this
 *        build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_encrypt_ctr(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);

#if NOXTLS_FEATURE_AES_CFB
/**
 * @brief Encrypt with AES-CFB128 (NIST SP 800-38A section 6.3, 128-bit feedback).
 *
 * @details Any length is accepted and no padding is used. There is no one-shot CFB decrypt
 *        function: decrypt with the streaming API (noxtls_aes_init with NOXTLS_AES_CFB and
 *        NOXTLS_AES_OP_DECRYPT). The expanded key is wiped from the stack before return. If the
 *        block cipher fails after processing started, output is zeroed.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Plaintext, data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV. Required. Must be unique per message under one key.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data
 *        or output is NULL. NOXTLS_RETURN_INVALID_PARAM if iv is NULL. NOXTLS_RETURN_NOT_SUPPORTED
 *        if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown
 *        type.
 */
noxtls_return_t noxtls_aes_encrypt_cfb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
#endif

#if NOXTLS_FEATURE_AES_OFB
/**
 * @brief Encrypt or decrypt with AES-OFB (NIST SP 800-38A section 6.4).
 *
 * @details OFB is its own inverse: call the same function with the same key and IV to decrypt. Any
 *        length is accepted and no padding is used. The expanded key is wiped from the stack
 *        before return. If the block cipher fails after processing started, output is zeroed.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input (plaintext or ciphertext), data_len bytes.
 * @param[in] data_len Length of data in bytes.
 * @param[in] iv 16-byte IV. Required. Must be unique per message under one key.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 *        Partially overlapping buffers are not supported.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success (also for data_len 0). NOXTLS_RETURN_NULL if key, data
 *        or output is NULL. NOXTLS_RETURN_INVALID_PARAM if iv is NULL. NOXTLS_RETURN_NOT_SUPPORTED
 *        if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown
 *        type.
 */
noxtls_return_t noxtls_aes_encrypt_ofb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
#endif

#if NOXTLS_FEATURE_AES_XTS
/**
 * @brief Encrypt one data unit with XTS-AES (IEEE Std 1619-2007, NIST SP 800-38E).
 *
 * @details Lengths that are not a multiple of 16 use ciphertext stealing, so the output is always
 *        data_len bytes. A data unit is at least 16 bytes. IEEE 1619 limits it to 2^20 blocks; the
 *        function does not enforce that limit. The two keys must differ (SP 800-38E, FIPS 140-3 IG
 *        C.I): equal keys are rejected with a constant-time comparison.
 * @param[in] data_key Key1, encrypts the data. One AES key of the size selected by type (16, 24 or
 *        32 bytes). Not retained.
 * @param[in] tweak_key Key2, encrypts the tweak. Same size as data_key and different from it. Not
 *        retained.
 * @param[in] data Plaintext data unit, data_len bytes.
 * @param[in] data_len Data unit length in bytes, at least NOXTLS_AES_BLOCK_LENGTH (16).
 * @param[in] tweak 16-byte tweak: the data unit (sector) number, little-endian as in IEEE 1619.
 *        Must be unique per data unit under one key pair.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a key, data or output is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM if the tweak is NULL or data_key equals tweak_key.
 *        NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is less than 16. NOXTLS_RETURN_NOT_SUPPORTED
 *        if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown
 *        type. On a block cipher failure output is zeroed.
 */
noxtls_return_t noxtls_aes_xts_encrypt(const uint8_t *data_key,
                                       const uint8_t *tweak_key,
                                       const uint8_t *data,
                                       uint32_t data_len,
                                       const uint8_t *tweak,
                                       uint8_t *output,
                                       noxtls_aes_type_t type);

/**
 * @brief Decrypt one data unit with XTS-AES (IEEE Std 1619-2007, NIST SP 800-38E).
 *
 * @details Lengths that are not a multiple of 16 use ciphertext stealing, so the output is always
 *        data_len bytes. A data unit is at least 16 bytes. IEEE 1619 limits it to 2^20 blocks; the
 *        function does not enforce that limit. The two keys must differ (SP 800-38E, FIPS 140-3 IG
 *        C.I): equal keys are rejected with a constant-time comparison. Inverse of
 *        noxtls_aes_xts_encrypt.
 * @param[in] data_key Key1, encrypts the data. One AES key of the size selected by type (16, 24 or
 *        32 bytes). Not retained.
 * @param[in] tweak_key Key2, encrypts the tweak. Same size as data_key and different from it. Not
 *        retained.
 * @param[in] data Ciphertext data unit, data_len bytes.
 * @param[in] data_len Data unit length in bytes, at least NOXTLS_AES_BLOCK_LENGTH (16).
 * @param[in] tweak 16-byte tweak: the data unit (sector) number, little-endian as in IEEE 1619.
 *        Must be unique per data unit under one key pair.
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a key, data or output is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM if the tweak is NULL or data_key equals tweak_key.
 *        NOXTLS_RETURN_INVALID_BLOCK_SIZE if data_len is less than 16. NOXTLS_RETURN_NOT_SUPPORTED
 *        if the key size is disabled in this build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown
 *        type. On a block cipher failure output is zeroed.
 */
noxtls_return_t noxtls_aes_xts_decrypt(const uint8_t *data_key,
                                       const uint8_t *tweak_key,
                                       const uint8_t *data,
                                       uint32_t data_len,
                                       const uint8_t *tweak,
                                       uint8_t *output,
                                       noxtls_aes_type_t type);

/**
 * @brief Encrypt one data unit with XTS-AES using a single key as both Key1 and Key2.
 *
 * @details Equivalent to noxtls_aes_xts_encrypt with the same key in both positions, without the
 *        distinct-key check. Reads exactly one AES key of the size selected by type; it does not
 *        split a double-length key. Kept for compatibility only: SP 800-38E requires distinct data
 *        and tweak keys, so new code should call noxtls_aes_xts_encrypt.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Plaintext data unit, data_len bytes.
 * @param[in] data_len Data unit length in bytes, at least NOXTLS_AES_BLOCK_LENGTH (16).
 * @param[in] iv 16-byte tweak (data unit number, little-endian).
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a key, data or output is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM if the tweak is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if
 *        data_len is less than 16. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this
 *        build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type. On a block cipher failure
 *        output is zeroed.
 */
noxtls_return_t noxtls_aes_encrypt_xts(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);

/**
 * @brief Decrypt one data unit with XTS-AES using a single key as both Key1 and Key2.
 *
 * @details Equivalent to noxtls_aes_xts_decrypt with the same key in both positions, without the
 *        distinct-key check. Reads exactly one AES key of the size selected by type; it does not
 *        split a double-length key. Kept for compatibility only: SP 800-38E requires distinct data
 *        and tweak keys, so new code should call noxtls_aes_xts_decrypt.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Ciphertext data unit, data_len bytes.
 * @param[in] data_len Data unit length in bytes, at least NOXTLS_AES_BLOCK_LENGTH (16).
 * @param[in] iv 16-byte tweak (data unit number, little-endian).
 * @param[out] output Caller-allocated buffer of data_len bytes. May be exactly data (in place).
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a key, data or output is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM if the tweak is NULL. NOXTLS_RETURN_INVALID_BLOCK_SIZE if
 *        data_len is less than 16. NOXTLS_RETURN_NOT_SUPPORTED if the key size is disabled in this
 *        build, NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type. On a block cipher failure
 *        output is zeroed.
 */
noxtls_return_t noxtls_aes_decrypt_xts(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
#endif

/**
 * @brief Initialize a streaming AES context for ECB, CBC, CTR, CFB or OFB.
 *
 * @details The context is zeroed, then the key is expanded into it. The key and IV are copied, so
 *        the caller's buffers can be released or wiped after the call. On any error the context is
 *        wiped and left uninitialized. XTS, GCM and CCM have no streaming interface.
 * @param[out] ctx Caller-allocated context. Holds key material until noxtls_aes_final or
 *        noxtls_aes_free wipes it. One context serves one operation and must not be shared between
 *        threads.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Copied into ctx.
 * @param[in] iv 16-byte IV or initial counter block. Required for CTR, CFB and OFB. For CBC, NULL
 *        selects an all-zero IV. Ignored for ECB.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] mode NOXTLS_AES_ECB, NOXTLS_AES_CBC, NOXTLS_AES_CTR, NOXTLS_AES_CFB or
 *        NOXTLS_AES_OFB.
 * @param[in] op NOXTLS_AES_OP_ENCRYPT or NOXTLS_AES_OP_DECRYPT. For CTR and OFB both values give
 *        the same keystream.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL.
 *        NOXTLS_RETURN_INVALID_PARAM if iv is NULL for CTR, CFB or OFB. NOXTLS_RETURN_INVALID_MODE
 *        for any other mode value, including NOXTLS_AES_XTS and NOXTLS_AES_GCM.
 *        NOXTLS_RETURN_NOT_SUPPORTED if the mode or key size is compiled out.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_init(noxtls_aes_context_t *ctx,
             const uint8_t *key,
             const uint8_t *iv,
             noxtls_aes_type_t type,
             noxtls_aes_mode_t mode,
             noxtls_aes_operation_t op);

/**
 * @brief Feed data through a streaming AES context.
 *
 * @details CTR, CFB and OFB write exactly input_len bytes. ECB and CBC buffer up to 15 bytes
 *        internally and write only complete 16-byte blocks, so a call can write up to 15 bytes
 *        more than input_len, or fewer. Size the output buffer as input_len + 15 for ECB and CBC.
 * @param[in,out] ctx Context initialized with noxtls_aes_init.
 * @param[in] input Input bytes. May be NULL only when input_len is 0.
 * @param[in] input_len Input length in bytes.
 * @param[out] output Caller-allocated output buffer. CTR, CFB, OFB: input_len bytes, may be
 *        exactly input. ECB, CBC: input_len + 15 bytes; may be exactly input only while no partial
 *        block is buffered (feed multiples of 16 bytes), because a buffered block makes the output
 *        run ahead of the input.
 * @param[out] output_len Receives the number of bytes written to output. Set to 0 on error.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or
 *        input or output is NULL with input_len greater than 0. NOXTLS_RETURN_NOT_INITIALIZED if
 *        ctx was not initialized or was already finalized. NOXTLS_RETURN_INVALID_BLOCK_SIZE if the
 *        context is corrupted or the total length overflows 32 bits. NOXTLS_RETURN_INVALID_MODE if
 *        the context holds an unknown mode. A block cipher error is passed through.
 */
noxtls_return_t noxtls_aes_update(noxtls_aes_context_t *ctx,
               const uint8_t *input,
               uint32_t input_len,
               uint8_t *output,
               uint32_t *output_len);

/**
 * @brief Finish a streaming AES operation and wipe the context.
 *
 * @details CTR, CFB and OFB write nothing. ECB and CBC encryption write one final block if a
 *        partial block is buffered; the partial block is padded with zero bytes (the padding
 *        length is not recorded). ECB and CBC decryption fail if the total ciphertext length was
 *        not a multiple of 16. The whole context (key schedule, raw key, feedback) is wiped on
 *        success and on every error except a NULL ctx or output_len. Call noxtls_aes_init again
 *        before reuse.
 * @param[in,out] ctx Context initialized with noxtls_aes_init.
 * @param[out] output Caller-allocated buffer of at least 16 bytes for the final block. May be NULL
 *        when no partial block is pending.
 * @param[out] output_len Receives 0 or 16: the number of bytes written to output.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or
 *        output is NULL while a final block is pending. NOXTLS_RETURN_NOT_INITIALIZED if ctx is
 *        not initialized. NOXTLS_RETURN_INVALID_BLOCK_SIZE when decrypting ECB or CBC input that
 *        is not a whole number of blocks. NOXTLS_RETURN_INVALID_MODE if the context holds an
 *        unknown mode.
 */
noxtls_return_t noxtls_aes_final(noxtls_aes_context_t *ctx,
              uint8_t *output,
              uint32_t *output_len);

/**
 * @brief Wipe an AES streaming context without finishing the operation.
 *
 * @details Use this when you abandon a context, for example after an error from noxtls_aes_update.
 *        A failed noxtls_aes_init and every noxtls_aes_final already wipe the context; calling
 *        this afterwards is harmless. The function does not free memory: the caller owns the
 *        context storage.
 * @param[in,out] ctx Context to wipe. NULL is ignored.
 */
void noxtls_aes_free(noxtls_aes_context_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* AES_H_ */

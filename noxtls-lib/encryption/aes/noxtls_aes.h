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
#if (NOXTLS_FEATURE_AES_ACCEL_NI || NOXTLS_FEATURE_AES_ACCEL_APPLE)
    uint64_t hw_enc_keys[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS / 2U]; /* cached HW encryption round keys (15 x 16B) */
    uint64_t hw_dec_keys[NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS / 2U]; /* cached HW decryption round keys (15 x 16B) */
    uint8_t hw_keys_ready;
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
 * @brief Encrypt data using a selected AES mode.
 * @param key AES key bytes for the selected key size.
 * @param data Input plaintext buffer.
 * @param data_len Input length in bytes.
 * @param iv Initialization vector, nonce, or tweak material required by the selected mode.
 * @param output Output ciphertext buffer.
 * @param type AES key size selector.
 * @param mode AES operation mode selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_data(const uint8_t* key, 
                     const uint8_t* data, 
                     uint32_t data_len,
                     const uint8_t * iv,
                     uint8_t* output, 
                     noxtls_aes_type_t type,
                     noxtls_aes_mode_t mode);

/**
 * @brief Apply the AES SubBytes transform to a state matrix.
 * @param state AES state matrix to update in place.
 * @return None.
 */
void noxtls_aes_sub_bytes(uint8_t state[4][4]);
/**
 * @brief Apply the AES ShiftRows transform to a state matrix.
 * @param state AES state matrix to update in place.
 * @return None.
 */
void noxtls_aes_shift_rows(uint8_t state[4][4]);
/**
 * @brief Apply the AES MixColumns transform to a state matrix.
 * @param state AES state matrix to update in place.
 * @return None.
 */
void noxtls_aes_mix_columns(uint8_t state[4][4]);
/**
 * @brief XOR a round key into an AES state matrix.
 * @param state AES state matrix to update in place.
 * @param w Round-key words to add to the state.
 * @return NOXTLS_RETURN_SUCCESS on success.
 */
noxtls_return_t noxtls_aes_add_round_key(uint8_t state[4][4], const uint32_t * w);
/**
 * @brief Expand an AES key into key schedule words.
 * @param key AES key bytes.
 * @param w Output key schedule words.
 * @param nk Number of 32-bit words in the AES key.
 * @param rounds Number of AES rounds for the selected key size.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_key_expansion(const uint8_t* key, uint32_t* w, int nk, int rounds);
/**
 * @brief Initialize an AES state matrix from a 16-byte block.
 * @param state AES state matrix to initialize.
 * @param data Input block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @return NOXTLS_RETURN_SUCCESS on success.
 */
noxtls_return_t noxtls_aes_init_block(uint8_t state[4][4], const uint8_t* data);
/**
 * @brief Print an AES state matrix for debugging.
 * @param state AES state matrix to print.
 * @return None.
 */
void noxtls_print_state_matrix(const uint8_t state[4][4]);

/* AES Mode-Specific Functions */
/**
 * @brief Encrypt data with AES-ECB.
 * @param key AES key bytes for the selected key size.
 * @param data Input plaintext buffer.
 * @param data_len Input length in bytes.
 * @param iv Unused for ECB; accepted for API consistency.
 * @param output Output ciphertext buffer.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_ecb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
/**
 * @brief Decrypt data with AES-ECB.
 * @param key AES key bytes for the selected key size.
 * @param data Input ciphertext buffer.
 * @param data_len Input length in bytes.
 * @param iv Unused for ECB; accepted for API consistency.
 * @param output Output plaintext buffer.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_decrypt_ecb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
/**
 * @brief Encrypt data with AES-CBC.
 * @param key AES key bytes for the selected key size.
 * @param data Input plaintext buffer.
 * @param data_len Input length in bytes.
 * @param iv Initialization vector of NOXTLS_AES_BLOCK_LENGTH bytes. NULL is rejected
 *           with NOXTLS_RETURN_NULL; earlier releases treated NULL as a zero IV,
 *           so callers that relied on that must pass an explicit zero IV.
 * @param output Output ciphertext buffer.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_cbc(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);

/**
 * @brief Decrypt data with AES-CBC.
 * @param key AES key bytes for the selected key size.
 * @param data Input ciphertext buffer.
 * @param data_len Input length in bytes.
 * @param iv Initialization vector of NOXTLS_AES_BLOCK_LENGTH bytes. NULL is rejected
 *           with NOXTLS_RETURN_NULL; earlier releases treated NULL as a zero IV,
 *           so callers that relied on that must pass an explicit zero IV.
 * @param output Output plaintext buffer; may be exactly @p data (in-place
 *               decryption, e.g. TLS 1.2 CBC records). Partially overlapping
 *               buffers are not supported. The same exact-aliasing guarantee
 *               holds for every one-shot and streaming AES mode.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_decrypt_cbc(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);

/**
 * @brief Encrypt data with AES-CTR.
 * @param key AES key bytes for the selected key size.
 * @param data Input plaintext buffer.
 * @param data_len Input length in bytes.
 * @param iv Initial counter block of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output ciphertext buffer.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_ctr(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);

#if NOXTLS_FEATURE_AES_CFB
/**
 * @brief Encrypt data with AES-CFB.
 * @param key AES key bytes for the selected key size.
 * @param data Input plaintext buffer.
 * @param data_len Input length in bytes.
 * @param iv Initialization vector of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output ciphertext buffer.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_cfb(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
#endif

#if NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_CBC_PKCS7
/**
 * @brief AES-CBC encryption with PKCS#7 padding (RFC 5652 section 6.3).
 *
 * CBC gives no integrity protection: authenticate the ciphertext separately
 * (encrypt-then-MAC).
 *
 * @param key AES key bytes for the selected key size.
 * @param type AES key size selector.
 * @param iv 16-byte IV, unpredictable per message.
 * @param data Plaintext (may be NULL when @p data_len is 0).
 * @param data_len Plaintext length in bytes.
 * @param output Ciphertext buffer; may be exactly @p data.
 * @param output_cap Capacity of @p output; at least data_len rounded up to
 *        the next multiple of 16 (a full block is added to aligned input).
 * @param output_len Receives the ciphertext length.
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
noxtls_return_t noxtls_aes_encrypt_cbc_pkcs7(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *iv,
                                             const uint8_t *data, uint32_t data_len,
                                             uint8_t *output, uint32_t output_cap, uint32_t *output_len);

/**
 * @brief AES-CBC decryption with PKCS#7 padding removal.
 *
 * The padding is checked in constant time. The success/failure result is still
 * a padding oracle when the ciphertext is attacker controlled: verify a MAC
 * over IV and ciphertext before calling this function.
 *
 * @param key AES key bytes for the selected key size.
 * @param type AES key size selector.
 * @param iv 16-byte IV.
 * @param data Ciphertext, a non-zero multiple of 16 bytes.
 * @param data_len Ciphertext length in bytes.
 * @param output Plaintext buffer; may be exactly @p data.
 * @param output_cap Capacity of @p output; at least @p data_len.
 * @param output_len Receives the plaintext length (0 on failure).
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA for invalid padding
 *         (the output is wiped), or an error code.
 */
noxtls_return_t noxtls_aes_decrypt_cbc_pkcs7(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *iv,
                                             const uint8_t *data, uint32_t data_len,
                                             uint8_t *output, uint32_t output_cap, uint32_t *output_len);
#endif

#if NOXTLS_FEATURE_AES_CFB && NOXTLS_FEATURE_AES_CFB_SEGMENT
/**
 * @brief AES-CFB8 encryption (SP 800-38A, 8-bit segments).
 * @param key AES key bytes.
 * @param data Plaintext.
 * @param data_len Length in bytes.
 * @param iv 16-byte IV (not modified).
 * @param output Ciphertext; may be exactly @p data.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
noxtls_return_t noxtls_aes_encrypt_cfb8(const uint8_t *key, const uint8_t *data, uint32_t data_len,
                                        const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type);
/** @brief AES-CFB8 decryption; parameters as for noxtls_aes_encrypt_cfb8(). */
noxtls_return_t noxtls_aes_decrypt_cfb8(const uint8_t *key, const uint8_t *data, uint32_t data_len,
                                        const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type);
/**
 * @brief AES-CFB1 encryption (SP 800-38A, 1-bit segments).
 *
 * Bits are processed most significant first. Unused low bits of the last
 * output byte are set to zero.
 *
 * @param key AES key bytes.
 * @param data Plaintext, (bit_len + 7) / 8 bytes.
 * @param bit_len Length in BITS.
 * @param iv 16-byte IV (not modified).
 * @param output Ciphertext; may be exactly @p data.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
noxtls_return_t noxtls_aes_encrypt_cfb1(const uint8_t *key, const uint8_t *data, uint32_t bit_len,
                                        const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type);
/** @brief AES-CFB1 decryption; parameters as for noxtls_aes_encrypt_cfb1(). */
noxtls_return_t noxtls_aes_decrypt_cfb1(const uint8_t *key, const uint8_t *data, uint32_t bit_len,
                                        const uint8_t *iv, uint8_t *output, noxtls_aes_type_t type);
#endif

#if NOXTLS_FEATURE_AES_OFB
/**
 * @brief Encrypt data with AES-OFB.
 * @param key AES key bytes for the selected key size.
 * @param data Input plaintext buffer.
 * @param data_len Input length in bytes.
 * @param iv Initialization vector of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output ciphertext buffer.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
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
 * @brief Encrypt a data unit with XTS-AES (IEEE Std 1619-2007, NIST SP 800-38E).
 *
 * Lengths that are not a multiple of 16 use ciphertext stealing. A data unit
 * must be at least 16 bytes; IEEE 1619 limits it to 2^20 blocks. NIST
 * SP 800-38E requires @p data_key != @p tweak_key. @p data and @p output may
 * be the same buffer.
 *
 * @param data_key Key1 (encrypts the data), one AES key of size @p type.
 * @param tweak_key Key2 (encrypts the tweak), one AES key of size @p type.
 * @param data Input plaintext buffer.
 * @param data_len Input length in bytes (>= NOXTLS_AES_BLOCK_LENGTH).
 * @param tweak 128-bit tweak (data unit sequence number, little-endian as in IEEE 1619).
 * @param output Output ciphertext buffer of @p data_len bytes.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL for a NULL key/data/output;
 *         NOXTLS_RETURN_INVALID_PARAM for a NULL tweak;
 *         NOXTLS_RETURN_INVALID_BLOCK_SIZE when @p data_len < 16; or a
 *         key-size / block cipher error (output is zeroed on failure).
 */
noxtls_return_t noxtls_aes_xts_encrypt(const uint8_t *data_key,
                                       const uint8_t *tweak_key,
                                       const uint8_t *data,
                                       uint32_t data_len,
                                       const uint8_t *tweak,
                                       uint8_t *output,
                                       noxtls_aes_type_t type);

/**
 * @brief Decrypt a data unit with XTS-AES (IEEE Std 1619-2007, NIST SP 800-38E).
 *
 * Inverse of noxtls_aes_xts_encrypt(); same parameters and return codes, with
 * @p data holding the ciphertext and @p output receiving the plaintext.
 */
noxtls_return_t noxtls_aes_xts_decrypt(const uint8_t *data_key,
                                       const uint8_t *tweak_key,
                                       const uint8_t *data,
                                       uint32_t data_len,
                                       const uint8_t *tweak,
                                       uint8_t *output,
                                       noxtls_aes_type_t type);

/**
 * @brief Encrypt data with AES-XTS using one key as both Key1 and Key2.
 *
 * Equivalent to noxtls_aes_xts_encrypt(key, key, ...). Reads exactly one AES
 * key of size @p type. Kept for compatibility: SP 800-38E (FIPS) requires
 * distinct data and tweak keys, so new code should use noxtls_aes_xts_encrypt().
 *
 * @param key AES key bytes for the selected key size (used for data and tweak).
 * @param data Input plaintext buffer.
 * @param data_len Input length in bytes (at least one block).
 * @param iv Tweak value of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output ciphertext buffer.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_encrypt_xts(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);

/**
 * @brief Decrypt data with AES-XTS using one key as both Key1 and Key2.
 *
 * Inverse of noxtls_aes_encrypt_xts(); equivalent to
 * noxtls_aes_xts_decrypt(key, key, ...).
 *
 * @param key AES key bytes for the selected key size (used for data and tweak).
 * @param data Input ciphertext buffer.
 * @param data_len Input length in bytes (at least one block).
 * @param iv Tweak value of NOXTLS_AES_BLOCK_LENGTH bytes.
 * @param output Output plaintext buffer.
 * @param type AES key size selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_decrypt_xts(const uint8_t* key,
                    const uint8_t* data,
                    uint32_t data_len,
                    const uint8_t * iv,
                    uint8_t* output,
                    noxtls_aes_type_t type);
#endif

/**
 * @brief Initialize a streaming AES context.
 * @param ctx AES context to initialize.
 * @param key AES key bytes for the selected key size.
 * @param iv Initialization vector, nonce, or feedback block required by the mode.
 * @param type AES key size selector.
 * @param mode AES operation mode selector.
 * @param op AES encrypt/decrypt operation selector.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_init(noxtls_aes_context_t *ctx,
             const uint8_t *key,
             const uint8_t *iv,
             noxtls_aes_type_t type,
             noxtls_aes_mode_t mode,
             noxtls_aes_operation_t op);

/**
 * @brief Process data through a streaming AES context.
 * @param ctx Initialized AES context.
 * @param input Input buffer.
 * @param input_len Input length in bytes.
 * @param output Output buffer. CTR/CFB/OFB: may be exactly @p input. ECB/CBC:
 *               may be exactly @p input only while no partial block is
 *               buffered (feed multiples of 16 bytes), because a buffered
 *               block makes the output run ahead of the input.
 * @param output_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_update(noxtls_aes_context_t *ctx,
               const uint8_t *input,
               uint32_t input_len,
               uint8_t *output,
               uint32_t *output_len);

/**
 * @brief Finalize a streaming AES operation. The whole context (key schedule,
 *        raw key, feedback) is wiped on success and on every error except a
 *        NULL @p ctx or @p output_len; call noxtls_aes_init() again before reuse.
 * @param ctx Initialized AES context.
 * @param output Output buffer for any final bytes.
 * @param output_len Output length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_aes_final(noxtls_aes_context_t *ctx,
              uint8_t *output,
              uint32_t *output_len);

/**
 * @brief Wipe an AES streaming context without finishing the operation.
 *
 * For callers that abandon a context (for example after an error from
 * noxtls_aes_update()). noxtls_aes_init() failures and noxtls_aes_final()
 * already wipe the context; calling this afterwards is harmless.
 *
 * @param ctx AES context to wipe (NULL is ignored).
 * @return None.
 */
void noxtls_aes_free(noxtls_aes_context_t *ctx);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* AES_H_ */

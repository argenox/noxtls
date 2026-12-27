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
* File:    noxtls_aes_accel.h
* Summary: Optional AES hardware acceleration backends
*
*****************************************************************************/

#ifndef NOXTLS_AES_ACCEL_H_
#define NOXTLS_AES_ACCEL_H_

#include <stdint.h>

#include "noxtls_aes.h"
#include "noxtls_common.h"

#ifndef NOXTLS_FEATURE_AES_ACCEL_NI
#define NOXTLS_FEATURE_AES_ACCEL_NI 0
#endif
#ifndef NOXTLS_FEATURE_AES_ACCEL_APPLE
#define NOXTLS_FEATURE_AES_ACCEL_APPLE 0
#endif
#ifndef NOXTLS_FEATURE_STM32_HW_AES_ONLY
#define NOXTLS_FEATURE_STM32_HW_AES_ONLY 0
#endif

#if NOXTLS_FEATURE_AES_ACCEL_NI
/**
 * @brief Encrypt one 16-byte AES block with the x86 AES-NI backend.
 *
 * @details Raw single-block primitive used by the mode implementations. Applications should call a
 *        mode function instead.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @param[out] output Output block, 16 bytes. Caller-allocated.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when the CPU has no AES-NI; the caller then uses the software
 *        implementation.
 */
noxtls_return_t noxtls_aes_accel_ni_encrypt_block(const uint8_t *key,
                                                   const uint8_t *data,
                                                   uint8_t *output,
                                                   noxtls_aes_type_t type);
/**
 * @brief Decrypt one 16-byte AES block with the x86 AES-NI backend.
 *
 * @details Raw single-block primitive used by the mode implementations. Applications should call a
 *        mode function instead.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @param[out] output Output block, 16 bytes. Caller-allocated.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when the CPU has no AES-NI; the caller then uses the software
 *        implementation.
 */
noxtls_return_t noxtls_aes_accel_ni_decrypt_block(const uint8_t *key,
                                                   const uint8_t *data,
                                                   uint8_t *output,
                                                   noxtls_aes_type_t type);
#endif /* NOXTLS_FEATURE_AES_ACCEL_NI */

#if NOXTLS_FEATURE_AES_ACCEL_APPLE
/**
 * @brief Encrypt one 16-byte AES block with the Apple Silicon ARMv8 AES backend.
 *
 * @details Raw single-block primitive used by the mode implementations. Applications should call a
 *        mode function instead.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @param[out] output Output block, 16 bytes. Caller-allocated.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when ARMv8 AES instructions are unavailable; the caller then
 *        uses the software implementation.
 */
noxtls_return_t noxtls_aes_accel_apple_encrypt_block(const uint8_t *key,
                                                      const uint8_t *data,
                                                      uint8_t *output,
                                                      noxtls_aes_type_t type);
/**
 * @brief Decrypt one 16-byte AES block with the Apple Silicon ARMv8 AES backend.
 *
 * @details Raw single-block primitive used by the mode implementations. Applications should call a
 *        mode function instead.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @param[out] output Output block, 16 bytes. Caller-allocated.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when ARMv8 AES instructions are unavailable; the caller then
 *        uses the software implementation.
 */
noxtls_return_t noxtls_aes_accel_apple_decrypt_block(const uint8_t *key,
                                                      const uint8_t *data,
                                                      uint8_t *output,
                                                      noxtls_aes_type_t type);
#endif /* NOXTLS_FEATURE_AES_ACCEL_APPLE */

#if NOXTLS_FEATURE_STM32_HW_AES_ONLY
/**
 * @brief Encrypt one 16-byte AES block with the STM32 CRYP/AES peripheral (builds with
 *        NOXTLS_FEATURE_STM32_HW_AES_ONLY).
 *
 * @details Raw single-block primitive used by the mode implementations. Applications should call a
 *        mode function instead.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @param[out] output Output block, 16 bytes. Caller-allocated.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when the peripheral cannot serve the request; the caller then
 *        uses the software implementation.
 */
noxtls_return_t noxtls_aes_accel_stm32_encrypt_block(const uint8_t *key,
                                                      const uint8_t *data,
                                                      uint8_t *output,
                                                      noxtls_aes_type_t type);
/**
 * @brief Decrypt one 16-byte AES block with the STM32 CRYP/AES peripheral (builds with
 *        NOXTLS_FEATURE_STM32_HW_AES_ONLY).
 *
 * @details Raw single-block primitive used by the mode implementations. Applications should call a
 *        mode function instead.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @param[out] output Output block, 16 bytes. Caller-allocated.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when the peripheral cannot serve the request; the caller then
 *        uses the software implementation.
 */
noxtls_return_t noxtls_aes_accel_stm32_decrypt_block(const uint8_t *key,
                                                      const uint8_t *data,
                                                      uint8_t *output,
                                                      noxtls_aes_type_t type);

#endif /* NOXTLS_FEATURE_STM32_HW_AES_ONLY */

/**
 * @brief Encrypt one 16-byte AES block with the platform acceleration hook.
 *
 * @details Raw single-block primitive used by the mode implementations. Applications should call a
 *        mode function instead.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @param[out] output Output block, 16 bytes. Caller-allocated.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when the port has no AES backend; the caller then uses the
 *        software implementation.
 */
noxtls_return_t noxtls_aes_accel_port_encrypt_block(const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type);

/**
 * @brief Decrypt one 16-byte AES block with the platform acceleration hook.
 *
 * @details Raw single-block primitive used by the mode implementations. Applications should call a
 *        mode function instead.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] data Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
 * @param[out] output Output block, 16 bytes. Caller-allocated.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when the port has no AES backend; the caller then uses the
 *        software implementation.
 */
noxtls_return_t noxtls_aes_accel_port_decrypt_block(const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type);

/**
 * @brief Encrypt a run of contiguous 16-byte AES blocks (ECB order) with one platform setup.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] input Input blocks, block_count * 16 bytes.
 * @param[out] output Output blocks, block_count * 16 bytes. Caller-allocated.
 * @param[in] block_count Number of 16-byte blocks.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.
 *        NOXTLS_RETURN_NOT_SUPPORTED when the port has no AES backend.
 *        NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.
 */
noxtls_return_t noxtls_aes_accel_port_encrypt_blocks(const uint8_t *key,
                                                      const uint8_t *input,
                                                      uint8_t *output,
                                                      uint32_t block_count,
                                                      noxtls_aes_type_t type);

/**
 * @brief Platform hook: whole AES-GCM encryption in hardware.
 *
 * @details Called first by noxtls_aes_gcm_encrypt with the same arguments (12-byte nonce, 16-byte
 *        tag). A port implementation must accept ciphertext equal to plaintext (in place).
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] nonce 12-byte nonce.
 * @param[in] aad Additional authenticated data, or NULL when aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] plaintext Plaintext, plaintext_len bytes.
 * @param[in] plaintext_len Plaintext length in bytes.
 * @param[out] ciphertext Receives plaintext_len bytes.
 * @param[out] tag Receives the 16-byte tag.
 * @return NOXTLS_RETURN_SUCCESS when the hardware path produced ciphertext and tag.
 *        NOXTLS_RETURN_NOT_SUPPORTED to make the caller run software GCM. Any other code is
 *        returned to the application.
 */
noxtls_return_t noxtls_aes_gcm_encrypt_accel_port(const uint8_t *key,
                                                   noxtls_aes_type_t type,
                                                   const uint8_t *nonce,
                                                   const uint8_t *aad,
                                                   uint32_t aad_len,
                                                   const uint8_t *plaintext,
                                                   uint32_t plaintext_len,
                                                   uint8_t *ciphertext,
                                                   uint8_t *tag);

/**
 * @brief Platform hook: whole AES-GCM verification and decryption in hardware.
 *
 * @details Called first by noxtls_aes_gcm_decrypt with the same arguments. A port implementation
 *        must accept plaintext equal to ciphertext (in place) and must not leave unauthenticated
 *        plaintext in the output on failure.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] nonce 12-byte nonce.
 * @param[in] aad Additional authenticated data, or NULL when aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] ciphertext Ciphertext, ciphertext_len bytes.
 * @param[in] ciphertext_len Ciphertext length in bytes.
 * @param[in] tag 16-byte tag to verify.
 * @param[out] plaintext Receives ciphertext_len bytes.
 * @return NOXTLS_RETURN_SUCCESS when the tag is valid. NOXTLS_RETURN_BAD_DATA on tag mismatch.
 *        NOXTLS_RETURN_NOT_SUPPORTED to make the caller run software GCM. Any other code is
 *        returned to the application.
 */
noxtls_return_t noxtls_aes_gcm_decrypt_accel_port(const uint8_t *key,
                                                   noxtls_aes_type_t type,
                                                   const uint8_t *nonce,
                                                   const uint8_t *aad,
                                                   uint32_t aad_len,
                                                   const uint8_t *ciphertext,
                                                   uint32_t ciphertext_len,
                                                   const uint8_t *tag,
                                                   uint8_t *plaintext);

/** Cipher modes routed through noxtls_aes_mode_accel_port(). */
typedef enum
{
    NOXTLS_AES_ACCEL_MODE_ECB = 0, /**< ECB (NIST SP 800-38A §6.1). */
    NOXTLS_AES_ACCEL_MODE_CBC = 1, /**< CBC (NIST SP 800-38A §6.2). */
    NOXTLS_AES_ACCEL_MODE_CTR = 2  /**< CTR with a 128-bit big-endian counter (NIST SP 800-38A §6.5, B.1). */
} noxtls_aes_accel_mode_t;

/**
 * @brief Platform hook: a whole ECB, CBC or CTR request in hardware.
 *
 * @details Called by the one-shot ECB, CBC and CTR functions when NOXTLS_PORT_AES_MODE_ACCEL is
 *        set (see common/noxtls_accel_port.h).
 * @param[in] mode NOXTLS_AES_ACCEL_MODE_ECB, NOXTLS_AES_ACCEL_MODE_CBC or
 *        NOXTLS_AES_ACCEL_MODE_CTR.
 * @param[in] decrypt Non-zero to decrypt. Ignored for CTR.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] iv 16-byte IV or initial counter block. NULL for ECB, or for an all-zero CBC IV.
 * @param[in] input Input, len bytes.
 * @param[in] len Length in bytes.
 * @param[out] output Receives len bytes. May be exactly input.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED to run the mode in
 *        software. NOXTLS_RETURN_FAILED on a hardware error after output was written.
 */
noxtls_return_t noxtls_aes_mode_accel_port(noxtls_aes_accel_mode_t mode,
                                            uint8_t decrypt,
                                            const uint8_t *key,
                                            noxtls_aes_type_t type,
                                            const uint8_t *iv,
                                            const uint8_t *input,
                                            uint32_t len,
                                            uint8_t *output);

/**
 * @brief Platform hook: AES-CCM encryption in hardware (NIST SP 800-38C).
 *
 * @details Called by noxtls_aes_ccm_encrypt after argument validation when
 *        NOXTLS_PORT_AES_CCM_ACCEL is set. Parameters have the meaning documented for
 *        noxtls_aes_ccm_encrypt.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] nonce Nonce, nonce_len bytes.
 * @param[in] nonce_len Nonce length in bytes, 7 to 13.
 * @param[in] aad Additional authenticated data, or NULL when aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] plaintext Plaintext, plaintext_len bytes.
 * @param[in] plaintext_len Plaintext length in bytes.
 * @param[out] ciphertext Receives plaintext_len bytes. May be exactly plaintext.
 * @param[out] tag Receives tag_len bytes.
 * @param[in] tag_len Tag length in bytes (even, 4 to 16).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED to use the software
 *        implementation. Any other code is returned to the application after ciphertext and tag
 *        are wiped.
 */
noxtls_return_t noxtls_aes_ccm_encrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type,
                                                  const uint8_t *nonce, uint32_t nonce_len,
                                                  const uint8_t *aad, uint32_t aad_len,
                                                  const uint8_t *plaintext, uint32_t plaintext_len,
                                                  uint8_t *ciphertext,
                                                  uint8_t *tag, uint32_t tag_len);

/**
 * @brief Platform hook: AES-CCM verification and decryption in hardware (NIST SP 800-38C).
 *
 * @details Called by noxtls_aes_ccm_decrypt after argument validation when
 *        NOXTLS_PORT_AES_CCM_ACCEL is set. Parameters have the meaning documented for
 *        noxtls_aes_ccm_decrypt.
 * @param[in] key AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or
 *        NOXTLS_AES_256_BIT. Not retained.
 * @param[in] type Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
 * @param[in] nonce Nonce, nonce_len bytes.
 * @param[in] nonce_len Nonce length in bytes, 7 to 13.
 * @param[in] aad Additional authenticated data, or NULL when aad_len is 0.
 * @param[in] aad_len AAD length in bytes.
 * @param[in] ciphertext Ciphertext, ciphertext_len bytes.
 * @param[in] ciphertext_len Ciphertext length in bytes.
 * @param[in] tag Tag to verify, tag_len bytes.
 * @param[in] tag_len Tag length in bytes (even, 4 to 16).
 * @param[out] plaintext Receives ciphertext_len bytes. May be exactly ciphertext.
 * @return NOXTLS_RETURN_SUCCESS when the tag is valid. NOXTLS_RETURN_BAD_DATA on tag mismatch,
 *        with plaintext wiped. NOXTLS_RETURN_NOT_SUPPORTED to use the software implementation. Any
 *        other code is returned to the application.
 */
noxtls_return_t noxtls_aes_ccm_decrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type,
                                                  const uint8_t *nonce, uint32_t nonce_len,
                                                  const uint8_t *aad, uint32_t aad_len,
                                                  const uint8_t *ciphertext, uint32_t ciphertext_len,
                                                  const uint8_t *tag, uint32_t tag_len,
                                                  uint8_t *plaintext);

#endif /* NOXTLS_AES_ACCEL_H_ */

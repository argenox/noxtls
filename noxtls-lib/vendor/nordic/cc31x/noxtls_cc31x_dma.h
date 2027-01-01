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
* File:    noxtls_cc31x_dma.h
* Summary: Clean-room Nordic CryptoCell-310 / 312 bulk DMA AES & SHA-256 driver
*
*****************************************************************************/

/**
 * @file noxtls_cc31x_dma.h
 * @brief Low-level clean-room CC310/CC312 bulk DMA primitives for AES
 *        (ECB, CBC, CTR, CBC-MAC, CMAC, CCM, GCM-CTR) and SHA-224/256.
 */

#ifndef NOXTLS_CC31X_DMA_H
#define NOXTLS_CC31X_DMA_H

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief AES block size in bytes. */
#define NOXTLS_CC31X_AES_BLOCK_BYTES        16U
/** @brief SHA-256 block size in bytes. */
#define NOXTLS_CC31X_SHA256_BLOCK_BYTES     64U
/** @brief SHA-256 chaining state words. */
#define NOXTLS_CC31X_SHA256_STATE_WORDS     8U

/** @brief Minimum payload bytes for bulk AES DMA dispatch (below this, Cortex-M SW wins). */
#ifndef NOXTLS_CC31X_AES_MIN_BYTES
#define NOXTLS_CC31X_AES_MIN_BYTES          64U
#endif

/** @brief Minimum 64-byte blocks for bulk SHA-256 DMA dispatch (below this, Cortex-M SW wins). */
#ifndef NOXTLS_CC31X_SHA256_MIN_BLOCKS
#define NOXTLS_CC31X_SHA256_MIN_BLOCKS      2U
#endif

/** @brief AES DMA cipher mode selector. */
typedef uint32_t noxtls_cc31x_aes_op_t;
#define NOXTLS_CC31X_AES_OP_ECB             ((noxtls_cc31x_aes_op_t)0U)
#define NOXTLS_CC31X_AES_OP_CBC             ((noxtls_cc31x_aes_op_t)1U)
#define NOXTLS_CC31X_AES_OP_CTR             ((noxtls_cc31x_aes_op_t)2U)

/** @brief Shared Nordic CryptoCell peripheral ownership lock (shared with CC31x PKA). */
int noxtls_nordic_crypto_try_acquire(void);
void noxtls_nordic_crypto_release(void);

/**
 * @brief Run bulk AES ECB, CBC, or CTR via CC310/CC312 DMA.
 *
 * Handles Flash/non-SRAM inputs and partial-overlap buffers safely via an
 * aligned stack SRAM bounce buffer, and zeroizes all hardware key/IV/CTR
 * registers and stack temporaries before returning.
 *
 * @param[in]  op       Cipher mode (ECB, CBC, CTR).
 * @param[in]  decrypt  Non-zero to decrypt (ignored for CTR).
 * @param[in]  key      AES key bytes.
 * @param[in]  key_len  Key length in bytes (16 on CC310; 16/24/32 on CC312).
 * @param[in]  iv       16-byte IV or initial counter (NULL for ECB).
 * @param[in]  input    Input buffer (SRAM or Flash).
 * @param[out] output   Output buffer (SRAM; may equal @p input).
 * @param[in]  len      Payload length in bytes.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED (nothing written;
 *         caller falls back to software), or NOXTLS_RETURN_FAILED (HW error).
 */
noxtls_return_t noxtls_cc31x_aes_crypt_dma(noxtls_cc31x_aes_op_t op,
                                           uint8_t decrypt,
                                           const uint8_t *key,
                                           uint32_t key_len,
                                           const uint8_t *iv,
                                           const uint8_t *input,
                                           uint8_t *output,
                                           uint32_t len);

/**
 * @brief Compute AES-CMAC (RFC 4493) via CC310/CC312 hardware CMAC DMA.
 *
 * @param[in]  key      AES key bytes.
 * @param[in]  key_len  Key length in bytes.
 * @param[in]  msg      Message bytes (SRAM or Flash).
 * @param[in]  msg_len  Message length in bytes.
 * @param[out] mac      16-byte output MAC.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED, or NOXTLS_RETURN_FAILED.
 */
noxtls_return_t noxtls_cc31x_aes_cmac_dma(const uint8_t *key,
                                          uint32_t key_len,
                                          const uint8_t *msg,
                                          uint32_t msg_len,
                                          uint8_t mac[NOXTLS_CC31X_AES_BLOCK_BYTES]);

/**
 * @brief Compute AES-CCM encrypt or decrypt via CC310/CC312 hardware CBC-MAC + CTR DMA.
 *
 * @param[in]     decrypt       0 for encrypt, non-zero for decrypt + verify.
 * @param[in]     key           AES key bytes.
 * @param[in]     key_len       Key length in bytes.
 * @param[in]     nonce         Nonce bytes (7..13 bytes).
 * @param[in]     nonce_len     Nonce length in bytes.
 * @param[in]     aad           Associated data (may be NULL if aad_len == 0).
 * @param[in]     aad_len       Associated data length in bytes.
 * @param[in]     input         Plaintext (encrypt) or ciphertext (decrypt).
 * @param[out]    output        Ciphertext (encrypt) or plaintext (decrypt).
 * @param[in]     payload_len   Payload length in bytes.
 * @param[in,out] tag           Output tag (encrypt) or expected tag (decrypt).
 * @param[in]     tag_len       Tag length in bytes (4, 6, 8, 10, 12, 14, or 16).
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA (decrypt tag mismatch),
 *         NOXTLS_RETURN_NOT_SUPPORTED, or NOXTLS_RETURN_FAILED.
 */
noxtls_return_t noxtls_cc31x_aes_ccm_dma(uint8_t decrypt,
                                         const uint8_t *key,
                                         uint32_t key_len,
                                         const uint8_t *nonce,
                                         uint32_t nonce_len,
                                         const uint8_t *aad,
                                         uint32_t aad_len,
                                         const uint8_t *input,
                                         uint8_t *output,
                                         uint32_t payload_len,
                                         uint8_t *tag,
                                         uint32_t tag_len);

/**
 * @brief Compute AES-GCM keystream + H/S0 blocks via CC310/CC312 DMA.
 *
 * Generates H = E_K(0^128) and S0 = E_K(J0), and optionally CTR-transforms
 * @p payload_len bytes starting at counter J0 + 1 in a single lock window.
 *
 * @param[in]  key          AES key bytes.
 * @param[in]  key_len      Key length in bytes.
 * @param[in]  j0           16-byte J0 block (nonce || 0x00000001).
 * @param[out] h_out        16-byte GHASH subkey H = E_K(0^128) (optional if NULL).
 * @param[out] s0_out       16-byte tag mask S0 = E_K(J0) (optional if NULL).
 * @param[in]  input        Input payload (may be NULL if payload_len == 0).
 * @param[out] output       Output payload (may be NULL if payload_len == 0).
 * @param[in]  payload_len  Payload length in bytes.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED, or NOXTLS_RETURN_FAILED.
 */
noxtls_return_t noxtls_cc31x_aes_gcm_ctr_dma(const uint8_t *key,
                                             uint32_t key_len,
                                             const uint8_t j0[NOXTLS_CC31X_AES_BLOCK_BYTES],
                                             uint8_t *h_out,
                                             uint8_t *s0_out,
                                             const uint8_t *input,
                                             uint8_t *output,
                                             uint32_t payload_len);

/**
 * @brief Compress @p block_count 64-byte SHA-224/256 blocks via CC310/CC312 DMA.
 *
 * Loads @p state[0..7] into HASH_H[7..0] (descending order), streams
 * `block_count * 64` bytes via DIN DMA (using a stack SRAM bounce buffer if
 * @p input is in Flash), reads back updated @p state[0..7], and zeroizes the
 * HASH_H registers before returning.
 *
 * @param[in,out] state       8-word SHA-224/256 chaining value h[0..7].
 * @param[in]     input       Contiguous input blocks (`block_count * 64` bytes).
 * @param[in]     block_count Number of 64-byte blocks to compress.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_cc31x_sha256_blocks_dma(uint32_t state[NOXTLS_CC31X_SHA256_STATE_WORDS],
                                               const uint8_t *input,
                                               uint32_t block_count);

/** @brief Telemetry counters (useful for host unit tests and diagnostics). */
uint32_t noxtls_cc31x_dma_aes_op_count(void);
uint32_t noxtls_cc31x_dma_sha256_block_count(void);
void noxtls_cc31x_dma_reset_stats(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CC31X_DMA_H */

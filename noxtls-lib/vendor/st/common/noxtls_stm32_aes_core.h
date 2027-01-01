/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_stm32_aes_core.h
* Summary: In-house STM32 AES register-level backend helpers.
*****************************************************************************/

#ifndef NOXTLS_STM32_AES_CORE_H_
#define NOXTLS_STM32_AES_CORE_H_

#include "encryption/aes/noxtls_aes_accel.h"
#include "vendor/st/noxtls_stm32_accel.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_STM32_AES_POLL_LIMIT           1000000u
#define NOXTLS_STM32_AES_CR_OFF               0x00u
#define NOXTLS_STM32_AES_SR_OFF               0x04u
#define NOXTLS_STM32_AES_DIN_OFF              0x08u
#define NOXTLS_STM32_AES_DOUT_OFF             0x0Cu
#define NOXTLS_STM32_AES_K0LR_OFF             0x20u
#define NOXTLS_STM32_AES_IV0LR_OFF            0x40u
#define NOXTLS_STM32_AES_CR_ALGODIR           (1u << 2)
/* AES peripheral (L4/U5/...): DATATYPE at bits 2:1. */
#define NOXTLS_STM32_AES_CR_DATATYPE_8B       (2u << 1)
/* Classic CRYP (F2/F4/F7/H7): DATATYPE at bits 7:6, ALGOMODE at bits 5:3. */
#define NOXTLS_STM32_CRYP_CR_DATATYPE_8B      (2u << 6)
#define NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_ECB (4u << 3)
#define NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_CBC (5u << 3)
#define NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_CTR (6u << 3)
#define NOXTLS_STM32_CRYP_CR_ALGOMODE_KEYPREP (7u << 3)
#define NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT     8u
#define NOXTLS_STM32_AES_CR_FFLUSH            (1u << 14)
#define NOXTLS_STM32_AES_CR_EN                (1u << 15)
#define NOXTLS_STM32_AES_SR_IFNF              (1u << 1)
#define NOXTLS_STM32_AES_SR_OFNE              (1u << 2)
#define NOXTLS_STM32_AES_SR_BUSY              (1u << 4)
#define NOXTLS_STM32_WORDS_PER_BLOCK          4u
#define NOXTLS_STM32_AES_WORD_BYTES           4u
#define NOXTLS_STM32_REG32(addr)              (*(volatile uint32_t *)(uintptr_t)(addr))

/* Default bases; may be overridden at compile time for board-specific maps. */
#ifndef NOXTLS_STM32_F2_AES_BASE
#define NOXTLS_STM32_F2_AES_BASE 0x50060000u
#endif
#ifndef NOXTLS_STM32_F4_AES_BASE
#define NOXTLS_STM32_F4_AES_BASE 0x50060000u
#endif
#ifndef NOXTLS_STM32_F7_AES_BASE
#define NOXTLS_STM32_F7_AES_BASE 0x50060000u
#endif
#ifndef NOXTLS_STM32_H7_AES_BASE
#define NOXTLS_STM32_H7_AES_BASE 0x48021000u
#endif
#ifndef NOXTLS_STM32_L4_AES_BASE
#define NOXTLS_STM32_L4_AES_BASE 0x50060000u
#endif
#ifndef NOXTLS_STM32_U3_AES_BASE
#define NOXTLS_STM32_U3_AES_BASE 0x420C0000u
#endif
#ifndef NOXTLS_STM32_U5_AES_BASE
#define NOXTLS_STM32_U5_AES_BASE 0x420C0000u
#endif
#ifndef NOXTLS_STM32_WB_AES_BASE
#define NOXTLS_STM32_WB_AES_BASE 0x58001000u
#endif

noxtls_return_t noxtls_stm32_aes_core_encrypt_block(noxtls_stm32_accel_family_t family,
                                                     const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type);

noxtls_return_t noxtls_stm32_aes_core_decrypt_block(noxtls_stm32_accel_family_t family,
                                                     const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type);

noxtls_return_t noxtls_stm32_classic_aes_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_stm32_classic_aes_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_stm32_aes_core_encrypt_blocks(noxtls_stm32_accel_family_t family,
                                                      const uint8_t *key,
                                                      const uint8_t *input,
                                                      uint8_t *output,
                                                      uint32_t block_count,
                                                      noxtls_aes_type_t type);

noxtls_return_t noxtls_stm32_aes_core_crypt_mode(noxtls_stm32_accel_family_t family,
                                                  noxtls_aes_accel_mode_t mode,
                                                  uint8_t decrypt,
                                                  const uint8_t *key,
                                                  noxtls_aes_type_t type,
                                                  const uint8_t *iv,
                                                  const uint8_t *input,
                                                  uint32_t len,
                                                  uint8_t *output);

noxtls_return_t noxtls_stm32_aes_core_cmac(noxtls_stm32_accel_family_t family,
                                            const uint8_t *key,
                                            noxtls_aes_type_t type,
                                            const uint8_t *msg,
                                            uint32_t msg_len,
                                            uint8_t *mac);

noxtls_return_t noxtls_stm32_aes_core_ccm(noxtls_stm32_accel_family_t family,
                                           uint8_t decrypt,
                                           const uint8_t *key,
                                           noxtls_aes_type_t type,
                                           const uint8_t *nonce,
                                           uint32_t nonce_len,
                                           const uint8_t *aad,
                                           uint32_t aad_len,
                                           const uint8_t *input,
                                           uint32_t len,
                                           uint8_t *output,
                                           uint8_t *tag,
                                           uint32_t tag_len);

/**
 * @brief Probe whether classic CRYP register space is live for @p family.
 *
 * Uses read/write CRYP_IV0LR and CRYP_CR (since CRYP_K0LR..K3RR are write-only
 * per RM0090 §23.6.7). Detects fuse-disabled parts where registers are RAZ/WI.
 *
 * @return 1 if CRYP registers are live, 0 otherwise.
 */
int noxtls_stm32_cryp_ip_present(noxtls_stm32_accel_family_t family);

/**
 * @brief Non-blocking atomic lock for the STM32 CRYP peripheral shared by ECB/CBC/CTR/CCM/CMAC/GCM.
 * @return 1 if acquired, 0 if contended (caller should return NOXTLS_RETURN_NOT_SUPPORTED).
 */
int noxtls_stm32_cryp_try_lock(void);

/**
 * @brief Release the STM32 CRYP peripheral lock.
 */
void noxtls_stm32_cryp_unlock(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_STM32_AES_CORE_H_ */

/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_stm32_accel.h
* Summary: STM32 acceleration dispatch API and family backend contracts.
*
*/

#ifndef NOXTLS_STM32_ACCEL_H_
#define NOXTLS_STM32_ACCEL_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "encryption/aes/noxtls_aes.h"
#include "mdigest/noxtls_sha.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t noxtls_stm32_accel_family_t;
#define NOXTLS_STM32_ACCEL_F2 ((noxtls_stm32_accel_family_t)0U)
#define NOXTLS_STM32_ACCEL_F4 ((noxtls_stm32_accel_family_t)1U)
#define NOXTLS_STM32_ACCEL_F7 ((noxtls_stm32_accel_family_t)2U)
#define NOXTLS_STM32_ACCEL_H7 ((noxtls_stm32_accel_family_t)3U)
#define NOXTLS_STM32_ACCEL_L4 ((noxtls_stm32_accel_family_t)4U)
#define NOXTLS_STM32_ACCEL_U3 ((noxtls_stm32_accel_family_t)5U)
#define NOXTLS_STM32_ACCEL_U5 ((noxtls_stm32_accel_family_t)6U)
#define NOXTLS_STM32_ACCEL_WB ((noxtls_stm32_accel_family_t)7U)

noxtls_return_t noxtls_aes_accel_stm32_encrypt_block(const uint8_t *key,
                                                      const uint8_t *data,
                                                      uint8_t *output,
                                                      noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32_decrypt_block(const uint8_t *key,
                                                      const uint8_t *data,
                                                      uint8_t *output,
                                                      noxtls_aes_type_t type);

noxtls_return_t noxtls_sha256_accel_stm32_round(noxtls_sha_ctx_t *ctx, const uint8_t *input);
noxtls_return_t noxtls_sha256_accel_stm32_blocks(noxtls_sha_ctx_t *ctx,
                                                  const uint8_t *input,
                                                  uint32_t block_count);
noxtls_return_t noxtls_sha256_accel_stm32_update(noxtls_sha_ctx_t *ctx,
                                                  const uint8_t *data,
                                                  uint32_t len);
noxtls_return_t noxtls_sha256_accel_stm32_finish(noxtls_sha_ctx_t *ctx, uint8_t *hash);
void noxtls_sha256_accel_stm32_release(const void *ctx);
noxtls_return_t noxtls_hmac_sha256_accel_stm32(noxtls_hash_algos_t algo,
                                                const uint8_t *key,
                                                uint32_t key_len,
                                                const uint8_t *data,
                                                uint32_t data_len,
                                                uint8_t *mac);

/* Family backend API (implemented only in matching family source). */
noxtls_return_t noxtls_aes_accel_stm32f2_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32f2_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_aes_accel_stm32f4_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32f4_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_aes_accel_stm32f7_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32f7_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_aes_accel_stm32h7_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32h7_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_aes_accel_stm32l4_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32l4_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_aes_accel_stm32u3_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32u3_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_aes_accel_stm32u5_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32u5_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

noxtls_return_t noxtls_aes_accel_stm32wb_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);
noxtls_return_t noxtls_aes_accel_stm32wb_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_STM32_ACCEL_H_ */

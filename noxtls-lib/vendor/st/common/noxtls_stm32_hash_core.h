/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_stm32_hash_core.h
* Summary: In-house STM32 hardware HASH (SHA-224/256) register-level helpers.
*****************************************************************************/

#ifndef NOXTLS_STM32_HASH_CORE_H_
#define NOXTLS_STM32_HASH_CORE_H_

#include "vendor/st/noxtls_stm32_accel.h"

#ifdef __cplusplus
extern "C" {
#endif

noxtls_return_t noxtls_stm32_hash_core_sha256_round(noxtls_sha_ctx_t *ctx,
                                                     const uint8_t *input);

noxtls_return_t noxtls_stm32_hash_core_sha256_blocks(noxtls_sha_ctx_t *ctx,
                                                      const uint8_t *input,
                                                      uint32_t block_count);

noxtls_return_t noxtls_stm32_hash_core_sha256_update(noxtls_sha_ctx_t *ctx,
                                                      const uint8_t *data,
                                                      uint32_t len);

noxtls_return_t noxtls_stm32_hash_core_sha256_finish(noxtls_sha_ctx_t *ctx,
                                                      uint8_t *hash);

void noxtls_stm32_hash_core_sha256_release(const void *ctx);

noxtls_return_t noxtls_stm32_hash_core_hmac_sha256(noxtls_hash_algos_t algo,
                                                    const uint8_t *key,
                                                    uint32_t key_len,
                                                    const uint8_t *data,
                                                    uint32_t data_len,
                                                    uint8_t *mac);

uint32_t noxtls_stm32_hash_get_hw_blocks(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_STM32_HASH_CORE_H_ */

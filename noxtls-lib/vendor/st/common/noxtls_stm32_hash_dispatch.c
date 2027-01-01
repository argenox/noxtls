/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_stm32_hash_dispatch.c
* Summary: STM32 family dispatch for SHA-224/256 hardware HASH backend.
*****************************************************************************/

#include "vendor/st/noxtls_stm32_accel.h"
#include "vendor/st/common/noxtls_stm32_hash_core.h"

/**
 * @brief Sha256 accel stm32 round.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_accel_stm32_round(noxtls_sha_ctx_t *ctx, const uint8_t *input)
{
    return noxtls_stm32_hash_core_sha256_round(ctx, input);
}

/**
 * @brief Sha256 accel stm32 blocks.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @param block_count Parameter block_count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_accel_stm32_blocks(noxtls_sha_ctx_t *ctx,
                                                  const uint8_t *input,
                                                  uint32_t block_count)
{
    return noxtls_stm32_hash_core_sha256_blocks(ctx, input, block_count);
}

/**
 * @brief Sha256 accel stm32 update.
 * @param ctx Parameter ctx.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_accel_stm32_update(noxtls_sha_ctx_t *ctx,
                                                  const uint8_t *data,
                                                  uint32_t len)
{
    return noxtls_stm32_hash_core_sha256_update(ctx, data, len);
}

/**
 * @brief Sha256 accel stm32 finish.
 * @param ctx Parameter ctx.
 * @param hash Parameter hash.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_accel_stm32_finish(noxtls_sha_ctx_t *ctx, uint8_t *hash)
{
    return noxtls_stm32_hash_core_sha256_finish(ctx, hash);
}

/**
 * @brief Sha256 accel stm32 release.
 * @param ctx Parameter ctx.
 */
void noxtls_sha256_accel_stm32_release(const void *ctx)
{
    noxtls_stm32_hash_core_sha256_release(ctx);
}

/**
 * @brief Hmac sha256 accel stm32.
 * @param algo Parameter algo.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param data Parameter data.
 * @param data_len Parameter data_len.
 * @param mac Parameter mac.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_hmac_sha256_accel_stm32(noxtls_hash_algos_t algo,
                                                const uint8_t *key,
                                                uint32_t key_len,
                                                const uint8_t *data,
                                                uint32_t data_len,
                                                uint8_t *mac)
{
    return noxtls_stm32_hash_core_hmac_sha256(algo, key, key_len, data, data_len, mac);
}

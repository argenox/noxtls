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
* File:    noxtls_sha256_accel_port.c
* Summary: Platform SHA-224/256 acceleration hook (default fallback)
*
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_sha.h"
#include "noxtls_sha256_accel_port.h"
#include "noxtls_common.h"
#if (NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
#include "common/noxtls_cc13xx_crypto.h"
#endif
#include "vendor/st/noxtls_hw_accel_autoconfig.h"
#include "vendor/st/noxtls_stm32_accel.h"

/**
 * @brief SHA-256 round acceleration port
 * 
 * @param ctx The SHA-256 context
 * @param input The input data
 * @return The return value
 */
noxtls_return_t noxtls_sha256_round_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input)
{
#if (NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
    return ctx != NULL ? noxtls_cc13xx_sha256_blocks(ctx->u.md32.h, input, 1U) : NOXTLS_RETURN_NULL;
#elif NOXTLS_FEATURE_HASH_ACCEL_STM32
    return noxtls_sha256_accel_stm32_round(ctx, input);
#else
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if(ctx != NULL) { ctx->algo = ctx->algo; }
    (void)input;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief SHA-256 blocks acceleration port
 * 
 * @param ctx The SHA-256 context
 * @param input The input data
 * @param block_count The number of blocks
 * @return The return value
 */
noxtls_return_t noxtls_sha256_blocks_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input, uint32_t block_count)
{
#if (NOXTLS_FEATURE_CC13XX_HW_ACCEL || NOXTLS_FEATURE_CC13XX_AES_ACCEL)
    return ctx != NULL ? noxtls_cc13xx_sha256_blocks(ctx->u.md32.h, input, block_count) : NOXTLS_RETURN_NULL;
#elif NOXTLS_FEATURE_HASH_ACCEL_STM32
    return noxtls_sha256_accel_stm32_blocks(ctx, input, block_count);
#else
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if(ctx != NULL) { ctx->algo = ctx->algo; }
    (void)input;
    (void)block_count;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}


#if NOXTLS_FEATURE_HASH_ACCEL_STM32
noxtls_return_t noxtls_sha256_stm32_update_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    return noxtls_sha256_accel_stm32_update(ctx, data, len);
}

noxtls_return_t noxtls_sha256_stm32_finish_accel_port(noxtls_sha_ctx_t *ctx, uint8_t *hash)
{
    return noxtls_sha256_accel_stm32_finish(ctx, hash);
}

void noxtls_sha256_stm32_release_accel_port(const void *ctx)
{
    noxtls_sha256_accel_stm32_release(ctx);
}

noxtls_return_t noxtls_hmac_sha256_stm32_accel_port(noxtls_hash_algos_t algo,
                                                     const uint8_t *key,
                                                     uint32_t key_len,
                                                     const uint8_t *data,
                                                     uint32_t data_len,
                                                     uint8_t *mac)
{
    return noxtls_hmac_sha256_accel_stm32(algo, key, key_len, data, data_len, mac);
}
#endif

/* MISRA 8.6: STM32 accel host stubs when hardware backends are not in this build. */
#if (NOXTLS_FEATURE_AES_ACCEL_STM32 == 0) && (!defined(NOXTLS_FEATURE_STM32_HW_ACCEL) || !NOXTLS_FEATURE_STM32_HW_ACCEL)
static noxtls_return_t noxtls_stm32_aes_stub(const uint8_t *key,
                                             const uint8_t *data,
                                             uint8_t *output,
                                             noxtls_aes_type_t type)
{
    (void)key;
    (void)data;
    (void)output;
    (void)type;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

noxtls_return_t noxtls_aes_accel_stm32_encrypt_block(const uint8_t *key,
                                                      const uint8_t *data,
                                                      uint8_t *output,
                                                      noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32_decrypt_block(const uint8_t *key,
                                                      const uint8_t *data,
                                                      uint8_t *output,
                                                      noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32f2_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32f2_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32f4_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32f4_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32f7_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32f7_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32h7_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32h7_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32l4_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32l4_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32u3_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32u3_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32u5_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32u5_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32wb_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

noxtls_return_t noxtls_aes_accel_stm32wb_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_stub(key, data, output, type);
}

#endif /* NOXTLS_FEATURE_AES_ACCEL_STM32 == 0 */

#if (NOXTLS_FEATURE_HASH_ACCEL_STM32 == 0)
noxtls_return_t noxtls_sha256_accel_stm32_round(noxtls_sha_ctx_t *ctx, const uint8_t *input)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if(ctx != NULL) { ctx->algo = ctx->algo; }
    (void)input;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

noxtls_return_t noxtls_sha256_accel_stm32_blocks(noxtls_sha_ctx_t *ctx,
                                                  const uint8_t *input,
                                                  uint32_t block_count)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if(ctx != NULL) { ctx->algo = ctx->algo; }
    (void)input;
    (void)block_count;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

noxtls_return_t noxtls_sha256_accel_stm32_update(noxtls_sha_ctx_t *ctx,
                                                  const uint8_t *data,
                                                  uint32_t len)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if(ctx != NULL) { ctx->algo = ctx->algo; }
    (void)data;
    (void)len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

noxtls_return_t noxtls_sha256_accel_stm32_finish(noxtls_sha_ctx_t *ctx, uint8_t *hash)
{
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if(ctx != NULL) { ctx->algo = ctx->algo; }
    (void)hash;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

void noxtls_sha256_accel_stm32_release(const void *ctx)
{
    (void)ctx;
}

noxtls_return_t noxtls_hmac_sha256_accel_stm32(noxtls_hash_algos_t algo,
                                                const uint8_t *key,
                                                uint32_t key_len,
                                                const uint8_t *data,
                                                uint32_t data_len,
                                                uint8_t *mac)
{
    (void)algo;
    (void)key;
    (void)key_len;
    (void)data;
    (void)data_len;
    (void)mac;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}
#endif /* NOXTLS_FEATURE_HASH_ACCEL_STM32 == 0 */

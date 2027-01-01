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
* File:    noxtls_sha256_accel_port.h
* Summary: SHA-224/256 platform acceleration port declarations
*
*****************************************************************************/

#ifndef NOXTLS_SHA256_ACCEL_PORT_H
#define NOXTLS_SHA256_ACCEL_PORT_H

#include <stdint.h>
#include "noxtls_accel_port.h"
#include "noxtls_sha.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

noxtls_return_t noxtls_sha256_round_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input);
noxtls_return_t noxtls_sha256_blocks_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input, uint32_t block_count);
#if NOXTLS_PORT_SHA2_FINISH_ACCEL
noxtls_return_t noxtls_sha256_finish_accel_port(noxtls_sha_ctx_t *ctx, uint8_t *hash);
#endif /* NOXTLS_PORT_SHA2_FINISH_ACCEL */

#if defined(NOXTLS_FEATURE_HASH_ACCEL_STM32) && NOXTLS_FEATURE_HASH_ACCEL_STM32
noxtls_return_t noxtls_sha256_stm32_update_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *data, uint32_t len);
noxtls_return_t noxtls_sha256_stm32_finish_accel_port(noxtls_sha_ctx_t *ctx, uint8_t *hash);
void noxtls_sha256_stm32_release_accel_port(const void *ctx);
noxtls_return_t noxtls_hmac_sha256_stm32_accel_port(noxtls_hash_algos_t algo,
                                                     const uint8_t *key,
                                                     uint32_t key_len,
                                                     const uint8_t *data,
                                                     uint32_t data_len,
                                                     uint8_t *mac);
#endif

#if NOXTLS_FEATURE_NOXV_HW_ACCEL
/**
 * @brief Drop the NoxV adapter's continuation state for a finished context.
 *
 * The adapter caches the last hardware chaining value (and the owning context)
 * so that a stream can continue in hardware. noxtls_sha256_finish() calls this
 * so the cached value (the digest of a plain hash, the inner hash of an HMAC)
 * and the engine registers do not outlive the hash.
 *
 * @param ctx Context that has finished (or is being abandoned).
 * @return None.
 */
void noxtls_noxv_sha256_release(const noxtls_sha_ctx_t *ctx);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SHA256_ACCEL_PORT_H */

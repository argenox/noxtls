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
#include "noxtls_sha.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Platform hook: compress one 64-byte SHA-256 block in hardware.
 *
 * @details Called by the SHA-256 core, not by applications. The default implementation returns
 * NOXTLS_RETURN_NOT_SUPPORTED, which makes the core use its software compression function.
 * A port updates only the chaining value in ctx. The core keeps the buffered data and the
 * message length.
 * @param[in,out] ctx SHA-256 or SHA-224 context. The chaining value is ctx->u.md32.h, eight 32-bit words in host order.
 * @param[in] input One block, 64 readable bytes. No alignment guarantee.
 * @return NOXTLS_RETURN_SUCCESS if the block was compressed. NOXTLS_RETURN_NOT_SUPPORTED to request the software path.
 * NOXTLS_RETURN_NULL or a hardware error code on failure.
 */
noxtls_return_t noxtls_sha256_round_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input);
/**
 * @brief Platform hook: compress several whole SHA-256 blocks in hardware.
 *
 * @details Called by the SHA-256 core, not by applications. The default implementation returns
 * NOXTLS_RETURN_NOT_SUPPORTED, which makes the core use its software compression function.
 * A port updates only the chaining value in ctx. The core keeps the buffered data and the
 * message length.
 * @param[in,out] ctx SHA-256 or SHA-224 context. The chaining value is ctx->u.md32.h, eight 32-bit words in host order.
 * @param[in] input Whole blocks, block_count times 64 readable bytes. No alignment guarantee.
 * @param[in] block_count Number of 64-byte blocks in input.
 * @return NOXTLS_RETURN_SUCCESS if all blocks were compressed. NOXTLS_RETURN_NOT_SUPPORTED to request the software path.
 * NOXTLS_RETURN_NULL or a hardware error code on failure.
 */
noxtls_return_t noxtls_sha256_blocks_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input, uint32_t block_count);

#if NOXTLS_FEATURE_NOXV_HW_ACCEL
/**
 * @brief Drop the NoxV adapter's continuation state for a finished context.
 *
 * @details The adapter caches the last hardware chaining value (and the owning context)
 * so that a stream can continue in hardware. noxtls_sha256_finish() calls this
 * so the cached value (the digest of a plain hash, the inner hash of an HMAC)
 * and the engine registers do not outlive the hash. Only built when
 * NOXTLS_FEATURE_NOXV_HW_ACCEL is enabled.
 * @param[in] ctx Context that has finished (or is being abandoned). NULL is ignored.
 */
void noxtls_noxv_sha256_release(const noxtls_sha_ctx_t *ctx);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SHA256_ACCEL_PORT_H */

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
* File:    noxtls_cc31x_port_hash.c
* Summary: NoxTLS SHA-224/256 bulk DMA accelerator port on Nordic CC310 / CC312
*
*****************************************************************************/

/**
 * @file noxtls_cc31x_port_hash.c
 * @brief SHA-224/256 block acceleration port backed by CryptoCell-310/312 DMA.
 *
 * Single-block hashes (< NOXTLS_CC31X_SHA256_MIN_BLOCKS) intentionally return
 * NOXTLS_RETURN_NOT_SUPPORTED so Cortex-M4/M33 Thumb-2 software SHA-256 runs
 * at lower latency (~99 us for 64 B vs ~146 us DMA setup). Multi-block bulk
 * updates stream all blocks in a single CC31x DMA pass.
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_cc31x_dma.h"
#include "noxtls_sha.h"
#include "noxtls_sha256_accel_port.h"

/**
 * @brief Sha256 blocks accel port.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @param block_count Parameter block_count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_blocks_accel_port(noxtls_sha_ctx_t *ctx,
                                                const uint8_t *input,
                                                uint32_t block_count)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((ctx != NULL) && (input != NULL) &&
        ((ctx->algo == NOXTLS_HASH_SHA_256) || (ctx->algo == NOXTLS_HASH_SHA_224)) &&
        (block_count >= NOXTLS_CC31X_SHA256_MIN_BLOCKS)) {
        rc = noxtls_cc31x_sha256_blocks_dma(ctx->u.md32.h, input, block_count);
    }
    return rc;
}

/**
 * @brief Sha256 round accel port.
 * @param ctx Parameter ctx.
 * @param input Parameter input.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_sha256_round_accel_port(noxtls_sha_ctx_t *ctx, const uint8_t *input)
{
    /* Single 64-byte block is faster in Cortex-M Thumb-2 SW than CC31x DMA setup. */
    /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
    if (ctx != NULL) {
        ctx->algo = ctx->algo;
    }
    (void)input;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

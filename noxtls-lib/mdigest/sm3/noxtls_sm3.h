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
* File:    noxtls_sm3.h
* Summary: SM3 hash (GB/T 32905-2016)
*
*****************************************************************************/

/**
 * @file noxtls_sm3.h
 * @brief SM3 256-bit hash (GB/T 32905-2016, ISO/IEC 10118-3).
 * @ingroup noxtls_mdigest
 */

#ifndef NOXTLS_SM3_H_
#define NOXTLS_SM3_H_

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_SM3_DIGEST_SIZE (32U)
#define NOXTLS_SM3_BLOCK_SIZE  (64U)

/** @brief SM3 context. */
typedef struct
{
    uint32_t h[8];
    uint64_t length;                        /**< bytes absorbed */
    uint8_t data[NOXTLS_SM3_BLOCK_SIZE];    /**< partial block */
} noxtls_sm3_ctx_t;

noxtls_return_t noxtls_sm3_init(noxtls_sm3_ctx_t *ctx);
noxtls_return_t noxtls_sm3_update(noxtls_sm3_ctx_t *ctx, const uint8_t *data, uint32_t len);
/** @brief Write the 32-byte digest and wipe the context. */
noxtls_return_t noxtls_sm3_finish(noxtls_sm3_ctx_t *ctx, uint8_t digest[NOXTLS_SM3_DIGEST_SIZE]);
/** @brief Copy a context, including absorbed data. */
noxtls_return_t noxtls_sm3_clone(noxtls_sm3_ctx_t *dst, const noxtls_sm3_ctx_t *src);
/** @brief Known-answer test (GB/T 32905 example 1, "abc"). */
noxtls_return_t noxtls_sm3_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SM3_H_ */

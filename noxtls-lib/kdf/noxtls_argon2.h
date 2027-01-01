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
* File:    noxtls_argon2.h
* Summary: Argon2id password hashing (RFC 9106)
*
*****************************************************************************/

/**
 * @file noxtls_argon2.h
 * @brief Argon2id, version 0x13 (RFC 9106). Needs NOXTLS_FEATURE_BLAKE2.
 * @ingroup noxtls_kdf
 */

#ifndef NOXTLS_ARGON2_H_
#define NOXTLS_ARGON2_H_

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Argon2id inputs (RFC 9106 section 3.1). */
typedef struct
{
    const uint8_t *password;    /**< may be NULL when password_len is 0 */
    uint32_t password_len;
    const uint8_t *salt;
    uint32_t salt_len;          /**< at least 8 bytes */
    const uint8_t *secret;      /**< optional key K (NULL when secret_len is 0) */
    uint32_t secret_len;
    const uint8_t *ad;          /**< optional associated data X (NULL when ad_len is 0) */
    uint32_t ad_len;
    uint32_t passes;            /**< t, at least 1 */
    uint32_t memory_kib;        /**< m, at least 8 * lanes */
    uint32_t lanes;             /**< p, 1..0xFFFFFF; lanes are computed one after another */
} noxtls_argon2id_params_t;

/**
 * @brief Working memory needed for the given memory cost and lane count.
 *
 * @return Bytes: (m' + 3) * 1024 with m' = 4 * p * floor(m / (4 * p)); 0 for
 *         invalid parameters or a size that does not fit size_t.
 */
size_t noxtls_argon2id_work_size(uint32_t memory_kib, uint32_t lanes);

/**
 * @brief Compute an Argon2id tag.
 *
 * @param[in]  params   Inputs and cost parameters.
 * @param[in]  work     Working memory, or NULL to allocate it with noxtls_malloc().
 * @param[in]  work_len Size of @p work in bytes (ignored when work is NULL).
 * @param[out] out      Tag; wiped on failure.
 * @param[in]  out_len  Tag length, at least 4.
 *
 * The working memory is limited to NOXTLS_KDF_MAX_MEMORY_BYTES and the work
 * to NOXTLS_KDF_MAX_WORK_BLOCKS (see noxtls_config.h).
 *
 * @return SUCCESS, NULL, INVALID_PARAM, NOT_SUPPORTED (over a ceiling),
 *         BUFFER_TOO_SMALL (work), or NOT_ENOUGH_MEMORY. The working memory is
 *         wiped before return.
 */
noxtls_return_t noxtls_argon2id(const noxtls_argon2id_params_t *params,
                                uint64_t *work, size_t work_len,
                                uint8_t *out, uint32_t out_len);

/**
 * @brief noxtls_argon2id() with caller-chosen ceilings instead of the configured ones.
 *
 * Use it when the application needs more than the defaults, or wants a tighter
 * bound for cost parameters read from a file or received from a peer. Both
 * ceilings are checked before anything is allocated or computed.
 *
 * @param[in] max_memory Most working memory in bytes, compared with
 *                       noxtls_argon2id_work_size().
 * @param[in] max_work   Most work in 1 KiB block operations: passes * m', with
 *                       m' = 4 * p * floor(m / (4 * p)), plus
 *                       ceil(ceil(out_len / 32) / 8) when out_len is over 64,
 *                       plus floor((password_len + salt_len + secret_len +
 *                       ad_len) / 1024).
 *
 * The other parameters and the return values are those of noxtls_argon2id().
 */
noxtls_return_t noxtls_argon2id_with_limit(const noxtls_argon2id_params_t *params,
                                           size_t max_memory, uint64_t max_work,
                                           uint64_t *work, size_t work_len,
                                           uint8_t *out, uint32_t out_len);

/**
 * @brief Known-answer test (small parameters: m = 32 KiB, t = 3, p = 4, the
 *        inputs of RFC 9106 section 5.3). Allocates about 35 KiB.
 */
noxtls_return_t noxtls_argon2id_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ARGON2_H_ */

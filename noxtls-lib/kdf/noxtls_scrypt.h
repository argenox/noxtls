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
* File:    noxtls_scrypt.h
* Summary: scrypt password-based key derivation (RFC 7914)
*
*****************************************************************************/

/**
 * @file noxtls_scrypt.h
 * @brief scrypt (RFC 7914).
 * @ingroup noxtls_kdf
 *
 * scrypt's memory access pattern depends on the password (by design of the
 * ROMix function), so it offers no protection against an attacker who can
 * observe the cache of the machine running it.
 */

#ifndef NOXTLS_SCRYPT_H_
#define NOXTLS_SCRYPT_H_

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Working memory needed for the given cost parameters.
 *
 * @return 128 * r * (N + p + 2) bytes, or 0 for invalid parameters (including
 *         N >= 2^(128 * r / 8), RFC 7914 section 2) or a size that does not
 *         fit size_t.
 */
size_t noxtls_scrypt_work_size(uint32_t n, uint32_t r, uint32_t p);

/**
 * @brief Derive key material with scrypt.
 *
 * @param[in]  password     Password (may be NULL when password_len is 0).
 * @param[in]  password_len Password length.
 * @param[in]  salt         Salt (may be NULL when salt_len is 0).
 * @param[in]  salt_len     Salt length.
 * @param[in]  n            CPU/memory cost N: a power of two, at least 2 and below 2^(128 * r / 8).
 * @param[in]  r            Block size parameter (non-zero).
 * @param[in]  p            Parallelization parameter (non-zero; lanes run one after another).
 * @param[in]  work         Working memory, or NULL to allocate it with noxtls_malloc().
 * @param[in]  work_len     Size of @p work in bytes (ignored when work is NULL).
 * @param[out] out          Derived key; wiped on failure.
 * @param[in]  out_len      Derived key length (non-zero).
 *
 * The working memory is limited to NOXTLS_KDF_MAX_MEMORY_BYTES and the work
 * to NOXTLS_KDF_MAX_WORK_BLOCKS (see noxtls_config.h).
 *
 * @return SUCCESS, NULL, INVALID_PARAM, NOT_SUPPORTED (over a ceiling),
 *         BUFFER_TOO_SMALL (work), or NOT_ENOUGH_MEMORY. The working memory is
 *         wiped before return.
 */
noxtls_return_t noxtls_scrypt(const uint8_t *password, uint32_t password_len,
                              const uint8_t *salt, uint32_t salt_len,
                              uint32_t n, uint32_t r, uint32_t p,
                              uint64_t *work, size_t work_len,
                              uint8_t *out, uint32_t out_len);

/**
 * @brief noxtls_scrypt() with caller-chosen ceilings instead of the configured ones.
 *
 * Use it when the application needs more than the defaults, or wants a tighter
 * bound for cost parameters read from a file or received from a peer. Both
 * ceilings are checked before anything is allocated or computed.
 *
 * @param[in] max_memory Most working memory in bytes, compared with
 *                       noxtls_scrypt_work_size().
 * @param[in] max_work   Most work in 1 KiB block operations: 128 * r * N * p
 *                       bytes of mixing (rounded up to KiB), plus the PBKDF2
 *                       hashing (rounded up to KiB): 4 * r * p *
 *                       (password_len + salt_len + 128) bytes and
 *                       ceil(out_len / 32) * (128 * r * p + 128) bytes.
 *
 * The other parameters and the return values are those of noxtls_scrypt().
 */
noxtls_return_t noxtls_scrypt_with_limit(const uint8_t *password, uint32_t password_len,
                                         const uint8_t *salt, uint32_t salt_len,
                                         uint32_t n, uint32_t r, uint32_t p,
                                         size_t max_memory, uint64_t max_work,
                                         uint64_t *work, size_t work_len,
                                         uint8_t *out, uint32_t out_len);

/** @brief Known-answer test (RFC 7914 section 12, N=16, r=1, p=1). */
noxtls_return_t noxtls_scrypt_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SCRYPT_H_ */

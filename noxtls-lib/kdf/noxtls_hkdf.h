/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*****************************************************************************/

#ifndef NOXTLS_HKDF_H_
#define NOXTLS_HKDF_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief HKDF-Extract (RFC 5869 section 2.2): PRK = HMAC-Hash(salt, IKM).
 *
 * @details A NULL or empty salt is replaced by HashLen zero bytes, as the RFC specifies.
 * @param[in] hash_algo NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @param[in] salt Optional salt, salt_len readable bytes. May be NULL.
 * @param[in] salt_len Salt length in bytes. 0 selects the all-zero salt.
 * @param[in] ikm Input keying material, ikm_len readable bytes. Must not be NULL.
 * @param[in] ikm_len Length of ikm in bytes.
 * @param[out] prk Receives the pseudorandom key, HashLen bytes (20, 32, 48 or 64). Caller-allocated. Must not be NULL.
 * @param[in,out] prk_len On entry, the size of prk in bytes. On success, HashLen. If too small, set to HashLen. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ikm, prk or prk_len is NULL.
 * NOXTLS_RETURN_INVALID_ALGORITHM if hash_algo is not one of the four listed values.
 * NOXTLS_RETURN_NOT_SUPPORTED if the selected hash is disabled in this build.
 * NOXTLS_RETURN_FAILED if prk is too small or HMAC fails.
 */
noxtls_return_t noxtls_hkdf_extract(noxtls_hash_algos_t hash_algo,
                                    const uint8_t *salt, uint32_t salt_len,
                                    const uint8_t *ikm, uint32_t ikm_len,
                                    uint8_t *prk, uint32_t *prk_len);

/**
 * @brief HKDF-Expand (RFC 5869 section 2.3): derive okm_len bytes from a pseudorandom key.
 *
 * @details Same as noxtls_hkdf_expand_parts() with a single info piece. On failure the output
 * buffer is zeroed.
 * @param[in] hash_algo NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @param[in] prk Pseudorandom key, prk_len readable bytes (normally HashLen bytes from noxtls_hkdf_extract). Must not be NULL.
 * @param[in] prk_len Length of prk in bytes.
 * @param[in] info Optional context and application specific information, info_len readable bytes. May be NULL only when info_len is 0.
 * @param[in] info_len Length of info in bytes.
 * @param[out] okm Receives okm_len bytes of output keying material. Caller-allocated. Must not be NULL.
 * @param[in] okm_len Requested output length in bytes. At most 255 times HashLen. 0 returns success and writes nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if prk or okm is NULL.
 * NOXTLS_RETURN_INVALID_ALGORITHM if hash_algo is not one of the four listed values.
 * NOXTLS_RETURN_NOT_SUPPORTED if the selected hash is disabled in this build.
 * NOXTLS_RETURN_INVALID_PARAM if okm_len is too large or info is NULL with a non-zero length.
 * Otherwise the HMAC error.
 */
noxtls_return_t noxtls_hkdf_expand(noxtls_hash_algos_t hash_algo,
                                   const uint8_t *prk, uint32_t prk_len,
                                   const uint8_t *info, uint32_t info_len,
                                   uint8_t *okm, uint32_t okm_len);

/** One contiguous piece of an HKDF info string (see noxtls_hkdf_expand_parts()). */
typedef struct
{
    const uint8_t *data;  /* may be NULL only when len is 0 */
    uint32_t len;
} noxtls_hkdf_info_part_t;

/**
 * @brief HKDF-Expand (RFC 5869) with info given as the concatenation of
 * part_count pieces, so callers never assemble info in a buffer.
 *
 * @details Same result and limits as noxtls_hkdf_expand() over the concatenated
 * info. The PRK is keyed into one HMAC context once for all output blocks. On failure the
 * output buffer is zeroed.
 * @param[in] hash_algo NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @param[in] prk Pseudorandom key, prk_len readable bytes. Must not be NULL.
 * @param[in] prk_len Length of prk in bytes.
 * @param[in] parts Array of part_count info pieces, concatenated in order. May be NULL only when part_count is 0. A piece may have a NULL data pointer only when its len is 0. Not retained.
 * @param[in] part_count Number of elements in parts.
 * @param[out] okm Receives okm_len bytes of output keying material. Caller-allocated. Must not be NULL.
 * @param[in] okm_len Requested output length in bytes. At most 255 times HashLen. 0 returns success and writes nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if prk or okm is NULL.
 * NOXTLS_RETURN_INVALID_ALGORITHM if hash_algo is not one of the four listed values.
 * NOXTLS_RETURN_NOT_SUPPORTED if the selected hash is disabled in this build.
 * NOXTLS_RETURN_INVALID_PARAM if okm_len is too large or a piece is NULL with a non-zero length.
 * Otherwise the HMAC error.
 */
noxtls_return_t noxtls_hkdf_expand_parts(noxtls_hash_algos_t hash_algo,
                                         const uint8_t *prk, uint32_t prk_len,
                                         const noxtls_hkdf_info_part_t *parts, uint32_t part_count,
                                         uint8_t *okm, uint32_t okm_len);

/* Backward-compatible aliases. */
/**
 * @brief Backward-compatible alias of noxtls_hkdf_extract(). Use noxtls_hkdf_extract() in new code.
 *
 * @details A NULL or empty salt is replaced by HashLen zero bytes, as the RFC specifies.
 * @param[in] hash_algo NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @param[in] salt Optional salt, salt_len readable bytes. May be NULL.
 * @param[in] salt_len Salt length in bytes. 0 selects the all-zero salt.
 * @param[in] ikm Input keying material, ikm_len readable bytes. Must not be NULL.
 * @param[in] ikm_len Length of ikm in bytes.
 * @param[out] prk Receives the pseudorandom key, HashLen bytes (20, 32, 48 or 64). Caller-allocated. Must not be NULL.
 * @param[in,out] prk_len On entry, the size of prk in bytes. On success, HashLen. If too small, set to HashLen. Must not be NULL.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ikm, prk or prk_len is NULL.
 * NOXTLS_RETURN_INVALID_ALGORITHM if hash_algo is not one of the four listed values.
 * NOXTLS_RETURN_NOT_SUPPORTED if the selected hash is disabled in this build.
 * NOXTLS_RETURN_FAILED if prk is too small or HMAC fails.
 */
noxtls_return_t hkdf_extract(noxtls_hash_algos_t hash_algo,
                             const uint8_t *salt, uint32_t salt_len,
                             const uint8_t *ikm, uint32_t ikm_len,
                             uint8_t *prk, uint32_t *prk_len);

/**
 * @brief Backward-compatible alias of noxtls_hkdf_expand(). Use noxtls_hkdf_expand() in new code.
 *
 * @details Same as noxtls_hkdf_expand_parts() with a single info piece. On failure the output
 * buffer is zeroed.
 * @param[in] hash_algo NOXTLS_HASH_SHA1, NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384 or NOXTLS_HASH_SHA_512.
 * @param[in] prk Pseudorandom key, prk_len readable bytes (normally HashLen bytes from noxtls_hkdf_extract). Must not be NULL.
 * @param[in] prk_len Length of prk in bytes.
 * @param[in] info Optional context and application specific information, info_len readable bytes. May be NULL only when info_len is 0.
 * @param[in] info_len Length of info in bytes.
 * @param[out] okm Receives okm_len bytes of output keying material. Caller-allocated. Must not be NULL.
 * @param[in] okm_len Requested output length in bytes. At most 255 times HashLen. 0 returns success and writes nothing.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if prk or okm is NULL.
 * NOXTLS_RETURN_INVALID_ALGORITHM if hash_algo is not one of the four listed values.
 * NOXTLS_RETURN_NOT_SUPPORTED if the selected hash is disabled in this build.
 * NOXTLS_RETURN_INVALID_PARAM if okm_len is too large or info is NULL with a non-zero length.
 * Otherwise the HMAC error.
 */
noxtls_return_t hkdf_expand(noxtls_hash_algos_t hash_algo,
                            const uint8_t *prk, uint32_t prk_len,
                            const uint8_t *info, uint32_t info_len,
                            uint8_t *okm, uint32_t okm_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_HKDF_H_ */

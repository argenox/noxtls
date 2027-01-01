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
* File:    noxtls_drbg_internal.h
* Summary: Helpers shared by the DRBG mechanisms (library internal)
*
*****************************************************************************/

#ifndef NOXTLS_DRBG_INTERNAL_H_
#define NOXTLS_DRBG_INTERNAL_H_

#include <stdint.h>
#include "noxtls_drbg.h"

#ifdef __cplusplus
extern "C" {
#endif

/** One piece of a concatenated input string; data == NULL stands for len zero bytes. */
typedef struct
{
    const uint8_t *data;
    uint32_t len;
} noxtls_drbg_seg_t;

/** getpid() on hosted POSIX builds with NOXTLS_DRBG_FORK_DETECT, else 0. */
uint32_t noxtls_drbg_internal_fork_id(void);

/** noxtls_drbg_get_entropy() plus the stuck-source check; zeroes the buffer on failure. */
noxtls_return_t noxtls_drbg_internal_fetch_entropy(uint8_t *entropy_out, uint32_t entropy_len);

/** The source selected by noxtls_drbg_set_entropy_source(), bypassing the entropy framework. */
noxtls_return_t noxtls_drbg_internal_source_entropy(uint8_t *entropy_out, uint32_t entropy_out_len);

#if NOXTLS_FEATURE_HMAC_DRBG
/**
 * @brief HMAC_DRBG_Update (SP 800-90A 10.1.2.2) on raw K and V of @p outlen bytes.
 *
 * Also the core of RFC 6979 nonce generation, so any HMAC hash is accepted here.
 */
noxtls_return_t noxtls_hmac_drbg_core_update(uint8_t *K, uint8_t *V, noxtls_hash_algos_t hash_algo,
                                             uint32_t outlen, const noxtls_drbg_seg_t *segs,
                                             uint32_t seg_count);

/** V = HMAC(K, V), appended to @p out until @p out_len bytes are produced (10.1.2.5 step 4). */
noxtls_return_t noxtls_hmac_drbg_core_generate(const uint8_t *K, uint8_t *V, noxtls_hash_algos_t hash_algo,
                                               uint32_t outlen, uint8_t *out, uint32_t out_len);

/** Instantiate with an explicit security strength (16, 24 or 32 bytes). */
noxtls_return_t noxtls_hmac_drbg_internal_instantiate(noxtls_hmac_drbg_state_t *state,
                                                      noxtls_hash_algos_t hash_algo, uint32_t strength,
                                                      uint32_t flags,
                                                      const uint8_t *entropy_input, uint32_t entropy_input_len,
                                                      const uint8_t *nonce, uint32_t nonce_len,
                                                      const uint8_t *pers, uint32_t pers_len);
#endif

#if NOXTLS_FEATURE_HASH_DRBG
/** Instantiate with an explicit security strength (16, 24 or 32 bytes). */
noxtls_return_t noxtls_hash_drbg_internal_instantiate(noxtls_hash_drbg_state_t *state,
                                                      noxtls_hash_algos_t hash_algo, uint32_t strength,
                                                      uint32_t flags,
                                                      const uint8_t *entropy_input, uint32_t entropy_input_len,
                                                      const uint8_t *nonce, uint32_t nonce_len,
                                                      const uint8_t *pers, uint32_t pers_len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DRBG_INTERNAL_H_ */

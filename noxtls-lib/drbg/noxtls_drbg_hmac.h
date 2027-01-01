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
* File:    noxtls_drbg_hmac.h
* Summary: HMAC_DRBG per NIST SP 800-90A Rev.1 section 10.1.2
*
*****************************************************************************/

/** @addtogroup noxtls_drbg */
/** @{ */

#ifndef NOXTLS_DRBG_HMAC_H_
#define NOXTLS_DRBG_HMAC_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest HMAC output used by HMAC_DRBG (SHA-512). */
#define NOXTLS_HMAC_DRBG_MAX_OUTLEN  64U

/** HMAC_DRBG instantiation (SP 800-90A 10.1.2.1). Treat the members as private. */
typedef struct
{
    uint8_t K[NOXTLS_HMAC_DRBG_MAX_OUTLEN]; /* Key */
    uint8_t V[NOXTLS_HMAC_DRBG_MAX_OUTLEN]; /* Chaining value */
    uint64_t reseed_counter;                /* SP 800-90A reseed_counter */
    noxtls_hash_algos_t hash_algo;          /* SHA-256, SHA-384 or SHA-512 */
    uint32_t outlen;                        /* Digest length in bytes */
    uint32_t strength;                      /* Requested security strength in bytes */
    uint32_t fork_id;                       /* getpid() at the last (re)seed with fork detection, else 0 */
    uint8_t instantiated;                   /* Non-zero once instantiated */
    uint8_t flags;                          /* DRBG_FLAG_PREDICTION_RESISTANCE */
} noxtls_hmac_drbg_state_t;

/**
 * @brief Instantiate HMAC_DRBG (SP 800-90A 10.1.2.3).
 *
 * @param[out] state State to initialize (zeroed on failure)
 * @param[in] hash_algo NOXTLS_HASH_SHA_256, _384 or _512 (as enabled in the build)
 * @param[in] flags 0 or DRBG_FLAG_PREDICTION_RESISTANCE
 * @param[in] entropy_input Entropy input, or NULL (length 0) to draw 48 bytes (entropy
 *            input and nonce) from noxtls_drbg_get_entropy()
 * @param[in] entropy_input_len At least 32 bytes, at least 48 when no nonce of 16 bytes or more is given
 * @param[in] nonce Nonce (may be NULL)
 * @param[in] nonce_len Nonce length
 * @param[in] personalization_string Personalization string (may be NULL)
 * @param[in] pers_len Length of the personalization string
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL; NOXTLS_RETURN_INVALID_ALGORITHM;
 *         NOXTLS_RETURN_INVALID_PARAM (flags); NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
 *         NOXTLS_RETURN_FAILED (entropy source failure); or the hash error
 */
noxtls_return_t noxtls_hmac_drbg_instantiate(noxtls_hmac_drbg_state_t *state, noxtls_hash_algos_t hash_algo,
                                             uint32_t flags,
                                             const uint8_t *entropy_input, uint32_t entropy_input_len,
                                             const uint8_t *nonce, uint32_t nonce_len,
                                             const uint8_t *personalization_string, uint32_t pers_len);

/**
 * @brief Reseed (SP 800-90A 10.1.2.4).
 *
 * @param entropy_input Entropy input, or NULL (length 0) to draw from noxtls_drbg_get_entropy()
 * @param entropy_input_len At least the security strength in bytes
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL; NOXTLS_RETURN_FAILED (not instantiated
 *         or entropy failure: state unchanged); NOXTLS_RETURN_NOT_ENOUGH_ENTROPY; or the hash
 *         error (state zeroed)
 */
noxtls_return_t noxtls_hmac_drbg_reseed(noxtls_hmac_drbg_state_t *state,
                                        const uint8_t *entropy_input, uint32_t entropy_input_len,
                                        const uint8_t *additional_input, uint32_t add_input_len);

/**
 * @brief Generate (SP 800-90A 10.1.2.5 and 9.3.1). Reseeds first when prediction resistance is
 *        selected, the reseed interval (DRBG_RESEED_INTERVAL) is exhausted or the process forked.
 *
 * @param requested_bits At most DRBG_MAX_BITS_PER_REQUEST; @p output_buffer holds
 *        (requested_bits + 7) / 8 bytes, trailing bits in the most significant bits
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL; NOXTLS_RETURN_INVALID_PARAM;
 *         NOXTLS_RETURN_FAILED (not instantiated, entropy failure); or the hash error
 *         (output and state zeroed)
 */
noxtls_return_t noxtls_hmac_drbg_generate(noxtls_hmac_drbg_state_t *state,
                                          uint8_t *output_buffer, uint32_t requested_bits,
                                          const uint8_t *additional_input, uint32_t add_input_len);

/** @brief Zeroize the state (SP 800-90A 9.4). */
noxtls_return_t noxtls_hmac_drbg_uninstantiate(noxtls_hmac_drbg_state_t *state);

/**
 * @brief Known-answer test for every enabled hash (instantiate, reseed, generate).
 *
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_FAILED
 */
noxtls_return_t noxtls_hmac_drbg_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DRBG_HMAC_H_ */

/** @} */

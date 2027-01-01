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
* File:    noxtls_drbg_hash.h
* Summary: Hash_DRBG per NIST SP 800-90A Rev.1 section 10.1.1
*
*****************************************************************************/

/** @addtogroup noxtls_drbg */
/** @{ */

#ifndef NOXTLS_DRBG_HASH_H_
#define NOXTLS_DRBG_HASH_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/** seedlen in bytes: 440 bits for SHA-256, 888 bits for SHA-384 / SHA-512 (SP 800-90A Table 2). */
#define NOXTLS_HASH_DRBG_SEEDLEN_SHA256  55U
#define NOXTLS_HASH_DRBG_MAX_SEEDLEN     111U

/** Hash_DRBG instantiation (SP 800-90A 10.1.1.1). Treat the members as private. */
typedef struct
{
    uint8_t V[NOXTLS_HASH_DRBG_MAX_SEEDLEN];
    uint8_t C[NOXTLS_HASH_DRBG_MAX_SEEDLEN];
    uint64_t reseed_counter;
    noxtls_hash_algos_t hash_algo;
    uint32_t outlen;
    uint32_t seedlen;
    uint32_t strength;
    uint32_t fork_id;
    uint8_t instantiated;
    uint8_t flags;
} noxtls_hash_drbg_state_t;

/** @brief Instantiate Hash_DRBG (10.1.1.2). Parameters and results as noxtls_hmac_drbg_instantiate(). */
noxtls_return_t noxtls_hash_drbg_instantiate(noxtls_hash_drbg_state_t *state, noxtls_hash_algos_t hash_algo,
                                             uint32_t flags,
                                             const uint8_t *entropy_input, uint32_t entropy_input_len,
                                             const uint8_t *nonce, uint32_t nonce_len,
                                             const uint8_t *personalization_string, uint32_t pers_len);

/** @brief Reseed (10.1.1.3). Parameters and results as noxtls_hmac_drbg_reseed(). */
noxtls_return_t noxtls_hash_drbg_reseed(noxtls_hash_drbg_state_t *state,
                                        const uint8_t *entropy_input, uint32_t entropy_input_len,
                                        const uint8_t *additional_input, uint32_t add_input_len);

/** @brief Generate (10.1.1.4). Parameters and results as noxtls_hmac_drbg_generate(). */
noxtls_return_t noxtls_hash_drbg_generate(noxtls_hash_drbg_state_t *state,
                                          uint8_t *output_buffer, uint32_t requested_bits,
                                          const uint8_t *additional_input, uint32_t add_input_len);

/** @brief Zeroize the state (SP 800-90A 9.4). */
noxtls_return_t noxtls_hash_drbg_uninstantiate(noxtls_hash_drbg_state_t *state);

/**
 * @brief Known-answer test for every enabled hash (instantiate, reseed, generate).
 *
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_FAILED
 */
noxtls_return_t noxtls_hash_drbg_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DRBG_HASH_H_ */

/** @} */

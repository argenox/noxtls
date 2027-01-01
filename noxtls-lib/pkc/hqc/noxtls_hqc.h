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
* File:    noxtls_hqc.h
* Summary: HQC key encapsulation mechanism public API definitions.
*
*
*****************************************************************************/
#ifndef NOXTLS_HQC_H_
#define NOXTLS_HQC_H_

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t noxtls_hqc_param_t;
#define NOXTLS_HQC_128 ((noxtls_hqc_param_t)1U)
#define NOXTLS_HQC_192 ((noxtls_hqc_param_t)3U)
#define NOXTLS_HQC_256 ((noxtls_hqc_param_t)5U)

#define NOXTLS_HQC_MAX_PUBLIC_KEY_LEN 7237U
#define NOXTLS_HQC_SECRET_KEY_LEN 32U
#define NOXTLS_HQC_MAX_CIPHERTEXT_LEN 14421U
#define NOXTLS_HQC_SHARED_SECRET_LEN 32U
#define NOXTLS_HQC_KEY_SEED_LEN 32U
#define NOXTLS_HQC_SALT_LEN 16U

#if NOXTLS_FEATURE_HQC
/* HQC team reference v5.1.0. Length queries return zero for an invalid set. */
/**
 * @brief HQC public key len.
 * @param param Algorithm parameter set identifier.
 * @return Computed result or status value.
 */
uint32_t noxtls_hqc_public_key_len(noxtls_hqc_param_t param);
/**
 * @brief HQC ciphertext len.
 * @param param Algorithm parameter set identifier.
 * @return Computed result or status value.
 */
uint32_t noxtls_hqc_ciphertext_len(noxtls_hqc_param_t param);
/**
 * @brief HQC message len.
 * @param param Algorithm parameter set identifier.
 * @return Computed result or status value.
 */
uint32_t noxtls_hqc_message_len(noxtls_hqc_param_t param);

/* Input lengths must match the parameter set. Output buffers must provide at
 * least the specified capacity. Input and output buffers must not overlap. */
/**
 * @brief HQC keygen.
 * @param param Algorithm parameter set identifier.
 * @param public_key Public key buffer.
 * @param public_key_capacity Public key capacity in bytes.
 * @param secret_key Secret key buffer.
 * @param secret_key_capacity Secret key capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_keygen(noxtls_hqc_param_t param,
                                  uint8_t *public_key, uint32_t public_key_capacity,
                                  uint8_t *secret_key, uint32_t secret_key_capacity);
/**
 * @brief HQC encaps.
 * @param param Algorithm parameter set identifier.
 * @param public_key Public key buffer.
 * @param public_key_len Public key len in bytes.
 * @param ciphertext Ciphertext buffer.
 * @param ciphertext_capacity Ciphertext capacity in bytes.
 * @param shared_secret Shared secret output buffer.
 * @param shared_secret_capacity Shared secret capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_encaps(noxtls_hqc_param_t param,
                                  const uint8_t *public_key, uint32_t public_key_len,
                                  uint8_t *ciphertext, uint32_t ciphertext_capacity,
                                  uint8_t *shared_secret, uint32_t shared_secret_capacity);
/* A ciphertext of the correct length uses implicit rejection. An invalid
 * ciphertext yields a pseudorandom secret and the same success status. */
/**
 * @brief HQC decaps.
 * @param param Algorithm parameter set identifier.
 * @param secret_key Secret key buffer.
 * @param secret_key_len Secret key len in bytes.
 * @param ciphertext Ciphertext buffer.
 * @param ciphertext_len Ciphertext length in bytes.
 * @param shared_secret Shared secret output buffer.
 * @param shared_secret_capacity Shared secret capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_decaps(noxtls_hqc_param_t param,
                                  const uint8_t *secret_key, uint32_t secret_key_len,
                                  const uint8_t *ciphertext, uint32_t ciphertext_len,
                                  uint8_t *shared_secret, uint32_t shared_secret_capacity);

/* Deterministic operations for key provisioning and known-answer tests. The
 * caller supplies independent cryptographically random inputs for real keys. */
/**
 * @brief HQC keygen derand.
 * @param param Algorithm parameter set identifier.
 * @param seed Seed buffer.
 * @param seed_len Seed length in bytes.
 * @param public_key Public key buffer.
 * @param public_key_capacity Public key capacity in bytes.
 * @param secret_key Secret key buffer.
 * @param secret_key_capacity Secret key capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_keygen_derand(noxtls_hqc_param_t param,
                                         const uint8_t *seed, uint32_t seed_len,
                                         uint8_t *public_key, uint32_t public_key_capacity,
                                         uint8_t *secret_key, uint32_t secret_key_capacity);
/**
 * @brief HQC encaps derand.
 * @param param Algorithm parameter set identifier.
 * @param public_key Public key buffer.
 * @param public_key_len Public key len in bytes.
 * @param message Input message buffer.
 * @param message_len Input message length in bytes.
 * @param salt Salt buffer.
 * @param salt_len Salt length in bytes.
 * @param ciphertext Ciphertext buffer.
 * @param ciphertext_capacity Ciphertext capacity in bytes.
 * @param shared_secret Shared secret output buffer.
 * @param shared_secret_capacity Shared secret capacity in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_hqc_encaps_derand(noxtls_hqc_param_t param,
                                         const uint8_t *public_key, uint32_t public_key_len,
                                         const uint8_t *message, uint32_t message_len,
                                         const uint8_t *salt, uint32_t salt_len,
                                         uint8_t *ciphertext, uint32_t ciphertext_capacity,
                                         uint8_t *shared_secret, uint32_t shared_secret_capacity);
#endif

#ifdef __cplusplus
}
#endif
#endif /* NOXTLS_HQC_H_ */

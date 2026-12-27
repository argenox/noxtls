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
* File:    noxtls_ecdsa_accel_port.h
* Summary: Platform ECDSA acceleration hook (optional, per-port implementation)
*
*
*****************************************************************************/

#ifndef NOXTLS_ECDSA_ACCEL_PORT_H_
#define NOXTLS_ECDSA_ACCEL_PORT_H_

#include "noxtls_ecdsa.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Platform hook: produce an ECDSA signature over a digest with a hardware accelerator.
 *
 * @details Implemented by the selected accelerator port. The portable build provides a version
 * that returns NOXTLS_RETURN_NOT_SUPPORTED. Applications call noxtls_ecdsa_sign().
 * @param[in] key ECC key with private scalar and curve.
 * @param[in] hash Message digest.
 * @param[in] hash_len Digest length in bytes.
 * @param[out] signature Receives r and s.
 * @return NOXTLS_RETURN_SUCCESS if the accelerator produced the signature. Any other value,
 *         normally NOXTLS_RETURN_NOT_SUPPORTED, makes the caller sign in software.
 */
noxtls_return_t noxtls_ecdsa_sign_accel_port(const ecc_key_t *key,
                                             const uint8_t *hash,
                                             uint32_t hash_len,
                                             ecdsa_signature_t *signature);

/**
 * @brief Platform hook: verify an ECDSA signature over a digest with a hardware accelerator.
 *
 * @details Implemented by the selected accelerator port. The portable build provides a version
 * that returns NOXTLS_RETURN_NOT_SUPPORTED. Applications call noxtls_ecdsa_verify().
 * @param[in] key ECC key with public point and curve.
 * @param[in] hash Message digest.
 * @param[in] hash_len Digest length in bytes.
 * @param[in] signature Signature to check.
 * @return NOXTLS_RETURN_SUCCESS if the signature is valid. NOXTLS_RETURN_FAILED if it is invalid.
 *         Any other value, normally NOXTLS_RETURN_NOT_SUPPORTED, makes the caller verify in
 *         software.
 */
noxtls_return_t noxtls_ecdsa_verify_accel_port(const ecc_key_t *key,
                                               const uint8_t *hash,
                                               uint32_t hash_len,
                                               const ecdsa_signature_t *signature);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECDSA_ACCEL_PORT_H_ */


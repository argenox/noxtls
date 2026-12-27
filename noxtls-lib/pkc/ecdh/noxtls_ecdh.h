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
* File:    noxtls_ecdh.h
* Summary: Elliptic Curve Diffie-Hellman (ECDH) Key Exchange
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_ECDH_H_
#define NOXTLS_ECDH_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "pkc/ecc/noxtls_ecc.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Non-secret ECDH failure provenance.
 *
 * This is intentionally limited to control-flow information.  It never
 * contains a scalar, a point coordinate, or a shared secret, so callers can
 * safely use it for field diagnostics.
 */
typedef uint32_t noxtls_ecdh_diagnostic_stage_t;
#define NOXTLS_ECDH_DIAGNOSTIC_NONE                  ((noxtls_ecdh_diagnostic_stage_t)0U)
#define NOXTLS_ECDH_DIAGNOSTIC_ARGUMENT              ((noxtls_ecdh_diagnostic_stage_t)1U)
#define NOXTLS_ECDH_DIAGNOSTIC_PRIVATE_KEY           ((noxtls_ecdh_diagnostic_stage_t)2U)
#define NOXTLS_ECDH_DIAGNOSTIC_OUTPUT_BUFFER         ((noxtls_ecdh_diagnostic_stage_t)3U)
#define NOXTLS_ECDH_DIAGNOSTIC_PEER_PUBLIC_KEY       ((noxtls_ecdh_diagnostic_stage_t)4U)
#define NOXTLS_ECDH_DIAGNOSTIC_SCALAR_MULTIPLY       ((noxtls_ecdh_diagnostic_stage_t)5U)
#define NOXTLS_ECDH_DIAGNOSTIC_SHARED_POINT_INFINITY ((noxtls_ecdh_diagnostic_stage_t)6U)
/* TLS ECDHE wrapper could not allocate its output secret buffer. */
#define NOXTLS_ECDH_DIAGNOSTIC_ALLOCATION            ((noxtls_ecdh_diagnostic_stage_t)8U)

/**
 * @brief Optional diagnostic result for an ECDH operation.
 *
 * @p internal_rc is the result from the failing internal operation when
 * applicable.  The public function return value remains authoritative.
 */
typedef struct
{
    noxtls_ecdh_diagnostic_stage_t stage;
    noxtls_return_t internal_rc;
} noxtls_ecdh_diagnostic_t;

/**
 * @brief Compute an ECDH shared secret and report non-secret failure provenance.
 *
 * @details Diagnostic form of noxtls_ecdh_compute_shared_secret(). The peer point is validated
 * (not the point at infinity, coordinates below p, on the curve) before the secret scalar is
 * used. A registered accelerator port is tried first and the portable scalar multiplication is
 * used when it declines. With NOXTLS_FEATURE_ATECC608, a key bound with noxtls_ecc_opaque_bind()
 * is routed to its crypto provider.
 * @param[in] private_key Local ECC key with private scalar d and curve set.
 * @param[in] peer_public_key Peer public point on the same curve. size must equal the curve
 *            coordinate size.
 * @param[out] shared_secret Receives the x coordinate of the shared point, big-endian, curve
 *            coordinate size in bytes (32 for P-256, 48 for P-384, 66 for P-521). Caller-allocated.
 *            Secret: wipe after use. Feed it to a KDF, do not use it directly as a key.
 * @param[in,out] shared_secret_len In: capacity of shared_secret in bytes. Out: bytes written.
 * @param[out] diagnostic Optional. Receives the failing stage (NOXTLS_ECDH_DIAGNOSTIC_*) and the
 *            internal result. May be NULL. Never contains key material.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_ECDH_PRIVATE_KEY_INVALID if the key has no curve.
 *         NOXTLS_RETURN_ECDH_OUTPUT_TOO_SMALL if the buffer is smaller than the coordinate size.
 *         NOXTLS_RETURN_ECDH_PEER_PUBLIC_KEY_INVALID if the peer point fails validation.
 *         NOXTLS_RETURN_ECDH_SCALAR_MULTIPLY_FAILED if the multiplication fails.
 *         NOXTLS_RETURN_ECDH_SHARED_POINT_INFINITY if the result is the point at infinity.
 */
noxtls_return_t noxtls_ecdh_compute_shared_secret_ex(
    ecc_key_t *private_key,
    const ecc_point_t *peer_public_key,
    uint8_t *shared_secret,
    uint32_t *shared_secret_len,
    noxtls_ecdh_diagnostic_t *diagnostic);

/**
 * @brief Compute an ECDH shared secret: the x coordinate of private_key * peer_public_key.
 *
 * @details Equivalent to noxtls_ecdh_compute_shared_secret_ex() with a NULL diagnostic.
 * @param[in] private_key Local ECC key with private scalar d and curve set.
 * @param[in] peer_public_key Peer public point on the same curve. Validated before use.
 * @param[out] shared_secret Receives the x coordinate of the shared point, big-endian, curve
 *            coordinate size in bytes. Caller-allocated. Secret: wipe after use.
 * @param[in,out] shared_secret_len In: capacity of shared_secret in bytes. Out: bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, otherwise the same codes as
 *         noxtls_ecdh_compute_shared_secret_ex().
 */
noxtls_return_t noxtls_ecdh_compute_shared_secret(ecc_key_t *private_key,
                                                  const ecc_point_t *peer_public_key,
                                                  uint8_t *shared_secret,
                                                  uint32_t *shared_secret_len);

/**
 * @brief Platform hook: compute the ECDH shared secret with a hardware accelerator.
 *
 * @details Implemented by the selected accelerator port. The portable build provides a version
 * that returns NOXTLS_RETURN_NOT_SUPPORTED. Applications call
 * noxtls_ecdh_compute_shared_secret() instead of this function.
 * @param[in] private_key Local ECC key.
 * @param[in] peer_public_key Peer public point, already validated by the caller.
 * @param[out] shared_secret Receives the x coordinate of the shared point, big-endian.
 * @param[in,out] shared_secret_len In: capacity of shared_secret in bytes. Out: bytes written.
 * @return NOXTLS_RETURN_SUCCESS if the accelerator produced the secret. Any other value, normally
 *         NOXTLS_RETURN_NOT_SUPPORTED, makes the caller use the portable implementation.
 */
noxtls_return_t noxtls_ecdh_compute_shared_secret_accel_port(
    const ecc_key_t *private_key, const ecc_point_t *peer_public_key,
    uint8_t *shared_secret, uint32_t *shared_secret_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECDH_H_ */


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
* File:    noxtls_x25519.h
* Summary: X25519 key agreement (Curve25519, RFC 7748) definition
*
*
*****************************************************************************/

#ifndef NOXTLS_X25519_H_
#define NOXTLS_X25519_H_

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Key / field element size in bytes (RFC 7748). */
#define NOXTLS_X25519_KEY_SIZE              32U
/** Same as @ref NOXTLS_X25519_KEY_SIZE (Montgomery u-coordinate limb). */
#define NOXTLS_X25519_FE_BYTES              NOXTLS_X25519_KEY_SIZE
/** Bignum product buffer for 32-by-32 multiply modulo p. */
#define NOXTLS_X25519_BN_PRODUCT_BYTES      64U
/** Working buffer for field addition partial sum. */
#define NOXTLS_X25519_BN_SUM_BYTES          64U
/** Montgomery ladder loop: iterate t from this value down to 0 (RFC 7748, 255 bits). */
#define NOXTLS_X25519_SCALAR_LOOP_TOP       254U
/** Clamp first byte of scalar (RFC 7748). */
#define NOXTLS_X25519_CLAMP_BYTE0_MASK      248U
/** Clamp last byte of scalar, AND mask (RFC 7748). */
#define NOXTLS_X25519_CLAMP_BYTE31_AND      127U
/** Clamp last byte of scalar, OR mask (RFC 7748). */
#define NOXTLS_X25519_CLAMP_BYTE31_OR        64U
/** Clear high bit of peer u-coordinate (RFC 7748 decode). */
#define NOXTLS_X25519_U_COORD_HIGH_CLEAR    0x7FU
/** Clear high bit of shared secret / output u-coordinate (RFC 7748). */
#define NOXTLS_X25519_RESULT_HIGH_CLEAR     0x7FU
/** DRBG output length in bits for a 32-byte private key. */
#define NOXTLS_X25519_DRBG_SEED_BITS        256U
/** Entropy seed size for DRBG instantiation (implementation choice). */
#define NOXTLS_X25519_DRBG_ENTROPY_SEED_BYTES 48U

/**
 * @brief Clamp a 32-byte scalar for X25519 in place (RFC 7748 section 5).
 *
 * @details The other functions clamp a private copy of the scalar themselves, so calling this is
 * optional. It is useful when you want to store private keys in clamped form.
 * @param[in,out] k Scalar, NOXTLS_X25519_KEY_SIZE (32) bytes, little-endian. Must not be NULL.
 */
void noxtls_x25519_clamp_scalar(uint8_t *k);

/**
 * @brief Derive the public key from a private key: X25519(private_key, 9) (RFC 7748).
 *
 * @param[in] private_key Private key, 32 bytes, little-endian. Clamped internally; the caller's
 *            buffer is not modified.
 * @param[out] public_key Receives the public u coordinate, 32 bytes, little-endian.
 *            Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. Another error
 *         code if the scalar multiplication fails (the output is wiped).
 */
noxtls_return_t noxtls_x25519_public_key(const uint8_t *private_key,
                                        uint8_t *public_key);

/**
 * @brief Compute the shared secret X25519(private_key, peer_public_key) (RFC 7748).
 *
 * @details The all-zero result that a low-order peer point produces is rejected, as RFC 7748
 * section 6 recommends. Feed the secret to a KDF. Do not use it directly as a key.
 * @param[in] private_key Local private key, 32 bytes, little-endian. Clamped internally.
 * @param[in] peer_public_key Peer public u coordinate, 32 bytes, little-endian.
 * @param[out] shared_secret Receives the shared secret, 32 bytes, little-endian.
 *            Caller-allocated. Secret: wipe after use.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_BAD_DATA if the result is all zero (low-order peer point). Another error
 *         code if the scalar multiplication fails. On failure the output is wiped.
 */
noxtls_return_t noxtls_x25519_shared_secret(const uint8_t *private_key,
                                            const uint8_t *peer_public_key,
                                            uint8_t *shared_secret);

/**
 * @brief Generate a random key pair: draw 256 bits from the PKC DRBG, clamp, derive the public key.
 *
 * @details Requires an entropy source (see noxtls_pkc_rng_generate()).
 * @param[out] private_key Receives the clamped private key, 32 bytes, little-endian.
 *            Caller-allocated. Secret: wipe after use.
 * @param[out] public_key Receives the public u coordinate, 32 bytes, little-endian.
 *            Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers. The DRBG or
 *         entropy error, or NOXTLS_RETURN_FAILED, if random generation or the scalar
 *         multiplication fails. On failure the private key is wiped.
 */
noxtls_return_t noxtls_x25519_generate_key(uint8_t *private_key,
                                           uint8_t *public_key);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X25519_H_ */

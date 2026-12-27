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
* File:    noxtls_dh.h
* Summary: Finite-field Diffie-Hellman (FFDHE) per RFC 7919
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_DH_H_
#define NOXTLS_DH_H_

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Look up the RFC 7919 FFDHE group parameters (p, g) for a TLS named group.
 *
 * @param[in] named_group TLS NamedGroup: TLS_NAMED_GROUP_FFDHE2048, TLS_NAMED_GROUP_FFDHE3072,
 *            TLS_NAMED_GROUP_FFDHE4096, TLS_NAMED_GROUP_FFDHE6144 or TLS_NAMED_GROUP_FFDHE8192
 *            (256 to 260, see noxtls_tls_common.h).
 * @param[out] p Receives a pointer to the prime modulus, *p_len bytes, big-endian. Points at
 *            read-only library data: do not write through it or free it.
 * @param[out] g Receives a pointer to the generator (value 2), *p_len bytes, big-endian,
 *            zero-padded on the left. Read-only library data.
 * @param[out] p_len Receives the length of p and g in bytes (256, 384, 512, 768 or 1024).
 * @return NOXTLS_RETURN_SUCCESS if the group is supported. NOXTLS_RETURN_NULL if an output pointer
 *         is NULL. NOXTLS_RETURN_FAILED for an unknown group.
 */
noxtls_return_t noxtls_dh_ffdhe_params(uint16_t named_group,
                                        const uint8_t **p,
                                        const uint8_t **g,
                                        uint32_t *p_len);

/**
 * @brief Generate an ephemeral key pair for an RFC 7919 FFDHE group using a short private exponent.
 *
 * @details Uses the minimum private exponent length from RFC 7919 for safe-prime groups, which
 * matches common TLS stacks and keeps large-group handshakes practical. The exponent comes from a
 * DRBG seeded by the library entropy source.
 * @param[in] named_group TLS NamedGroup (TLS_NAMED_GROUP_FFDHE2048 to TLS_NAMED_GROUP_FFDHE8192).
 * @param[out] private_out Receives the private exponent, p_len bytes, big-endian, high bytes zero.
 *            Caller-allocated: size it from noxtls_dh_ffdhe_params(). Secret: wipe after use.
 * @param[out] public_out Receives the public value g^x mod p, p_len bytes, big-endian.
 *            Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if an output pointer is NULL.
 *         NOXTLS_RETURN_FAILED for an unknown group or a DRBG or arithmetic failure.
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if a working buffer cannot be allocated. On failure both
 *         outputs are wiped.
 */
noxtls_return_t noxtls_dh_ffdhe_generate_ephemeral(uint16_t named_group,
                                                   uint8_t *private_out,
                                                   uint8_t *public_out);

/**
 * @brief Validate a peer FFDHE public value for a named group before using it.
 *
 * @details Checks the length and that the value lies in the valid range for the group, so
 * degenerate values such as 0, 1 and p - 1 are rejected.
 * @param[in] named_group TLS NamedGroup (TLS_NAMED_GROUP_FFDHE2048 to TLS_NAMED_GROUP_FFDHE8192).
 * @param[in] key_exchange Peer public value, big-endian.
 * @param[in] key_exchange_len Length of key_exchange in bytes. Must equal the group size p_len.
 * @return NOXTLS_RETURN_SUCCESS if the value is acceptable. NOXTLS_RETURN_NULL if key_exchange is
 *         NULL with a non-zero length. NOXTLS_RETURN_FAILED for an unknown group, a wrong length or
 *         an out-of-range value. NOXTLS_RETURN_NOT_ENOUGH_MEMORY if a working buffer cannot be
 *         allocated.
 */
noxtls_return_t noxtls_dh_ffdhe_validate_client_key_share(uint16_t named_group,
                                                        const uint8_t *key_exchange,
                                                        uint32_t key_exchange_len);

/**
 * @brief Generate an ephemeral Diffie-Hellman key pair for caller-supplied group parameters.
 *
 * @details The private exponent is drawn from [2, p-2] by bounded rejection sampling over
 * bitlen(p) bits, and public = g^private mod p. Fails for even p, p below 5, or g outside
 * [2, p-2]. The function does not check that p is prime or a safe prime: use only trusted
 * parameters, preferably the RFC 7919 groups from noxtls_dh_ffdhe_params().
 * @param[in] p Prime modulus, big-endian.
 * @param[in] p_len Length of p in bytes.
 * @param[in] g Generator, big-endian (typically 2).
 * @param[in] g_len Length of g in bytes. May exceed p_len only if the extra leading bytes are zero.
 * @param[out] private_out Receives the private exponent, p_len bytes, big-endian. Caller-allocated.
 *            Secret: wipe after use.
 * @param[out] public_out Receives g^private mod p, p_len bytes, big-endian. Caller-allocated.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED for zero lengths, rejected parameters, or a DRBG or arithmetic
 *         failure. NOXTLS_RETURN_NOT_ENOUGH_MEMORY if a working buffer cannot be allocated.
 */
noxtls_return_t noxtls_dh_generate_key(const uint8_t *p, uint32_t p_len,
                                        const uint8_t *g, uint32_t g_len,
                                        uint8_t *private_out,
                                        uint8_t *public_out);

/**
 * @brief Compute the Diffie-Hellman shared secret Z = peer_public^private mod p.
 *
 * @details The peer value is range-checked before the exponentiation. The result keeps its leading
 * zero bytes (fixed p_len length), which is the form TLS 1.3 expects; TLS 1.2 strips them.
 * @param[in] private_key Local private exponent, big-endian.
 * @param[in] private_len Length of private_key in bytes (normally p_len). Must not be 0.
 * @param[in] peer_public Peer public value, big-endian.
 * @param[in] peer_len Length of peer_public in bytes. If greater than p_len the extra leading bytes
 *            must be zero (the low p_len bytes are used), otherwise the value is rejected.
 * @param[in] p Prime modulus, big-endian.
 * @param[in] p_len Length of p in bytes.
 * @param[out] secret_out Receives the shared secret, p_len bytes, big-endian. Caller-allocated,
 *            at least p_len bytes. Secret: wipe after use.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED for zero lengths, an out-of-range peer value or an arithmetic
 *         failure. NOXTLS_RETURN_NOT_ENOUGH_MEMORY if a working buffer cannot be allocated.
 */
noxtls_return_t noxtls_dh_shared_secret(const uint8_t *private_key,
                                         uint32_t private_len,
                                         const uint8_t *peer_public,
                                         uint32_t peer_len,
                                         const uint8_t *p,
                                         uint32_t p_len,
                                         uint8_t *secret_out);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DH_H_ */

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
* File:    noxtls_ecc_opaque.h
* Summary: Opaque (provider held) ECC private keys for ECDSA signing and ECDH
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_ECC_OPAQUE_H_
#define NOXTLS_ECC_OPAQUE_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "common/noxtls_crypto_provider.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_ATECC608

/**
 * @file noxtls_ecc_opaque.h
 * @brief Binds an ecc_key_t (public key only) to a crypto-provider key handle.
 *
 * A bound key keeps its public point in @c Q so certificate and group checks work, while the private
 * scalar never exists in host memory. noxtls_ecdsa_sign() / noxtls_ecdsa_sign_digest() on a bound key
 * call the provider's @c ecdsa_sign operation, and noxtls_ecdh_compute_shared_secret*() call its
 * @c ecdh_shared operation. TLS (client and server, 1.2 and 1.3) reaches the provider through those
 * two functions, so no TLS code needs to know about opaque keys.
 *
 * The binding is keyed by the address of the ecc_key_t: the key must stay at the same address while
 * it is bound (noxtls_ecc_key_free() unbinds it). The table has NOXTLS_ECC_OPAQUE_MAX entries.
 */

/** Maximum number of simultaneously bound keys. */
#ifndef NOXTLS_ECC_OPAQUE_MAX
#define NOXTLS_ECC_OPAQUE_MAX 8U
#endif

/**
 * @brief Bind a public-only ECC key to a private key held by a crypto provider.
 *
 * @details After binding, noxtls_ecdsa_sign(), noxtls_ecdsa_sign_digest() and
 * noxtls_ecdh_compute_shared_secret() on this key call the provider instead of using key->d. The
 * binding is keyed by the address of the key structure, so the key must stay at the same address
 * while bound. The table holds NOXTLS_ECC_OPAQUE_MAX entries. Rebinding a key that is already
 * bound replaces its entry.
 * @param[in] key Key whose address identifies the binding. Initialize it with
 *            noxtls_ecc_key_init() and load the public point into key->Q.
 * @param[in] provider Provider with an ecdsa_sign operation and optionally an ecdh_shared
 *            operation. Borrowed: it and its ops table must outlive the binding.
 * @param[in] handle Provider key handle. Passed back to the provider unchanged.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key, provider or provider->ops
 *         is NULL. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the binding table is full.
 */
noxtls_return_t noxtls_ecc_opaque_bind(const ecc_key_t *key, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t handle);

/**
 * @brief Remove the binding of a key.
 *
 * @details No effect if the key is not bound. If the provider has an ecdh_release operation it is
 * called for the handle. noxtls_ecc_key_free() calls this function itself.
 * @param[in] key Key to unbind. May be NULL.
 */
void noxtls_ecc_opaque_unbind(const ecc_key_t *key);

/**
 * @brief Report whether a key is bound to a crypto provider.
 *
 * @param[in] key Key to look up. May be NULL.
 * @return Non-zero when the key is bound, 0 otherwise.
 */
int noxtls_ecc_opaque_is_bound(const ecc_key_t *key);

/**
 * @brief ECDSA sign through the provider of a bound key.
 *
 * @details Applications normally call noxtls_ecdsa_sign() or noxtls_ecdsa_sign_digest(), which
 * route here for bound keys. The DER signature returned by the provider is converted to
 * fixed-width r and s.
 * @param[in] key Bound key.
 * @param[in] message Message, or the digest when hash_algo is NOXTLS_CRYPTO_HASH_PREHASHED.
 * @param[in] message_len Length of message in bytes.
 * @param[out] signature Receives r and s, curve coordinate size each, big-endian.
 * @param[in] hash_algo A NOXTLS_HASH_ value, or NOXTLS_CRYPTO_HASH_PREHASHED.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED when the key is not bound
 *         or the provider lacks ecdsa_sign. NOXTLS_RETURN_NULL for NULL pointers or a key without
 *         a curve. Otherwise the provider or DER parsing error.
 */
noxtls_return_t noxtls_ecc_opaque_ecdsa_sign(const ecc_key_t *key, const uint8_t *message, uint32_t message_len, ecdsa_signature_t *signature, uint32_t hash_algo);

/**
 * @brief ECDH through the provider of a bound key.
 *
 * @details Applications normally call noxtls_ecdh_compute_shared_secret(), which routes here for
 * bound keys.
 * @param[in] key Bound key.
 * @param[in] peer Peer public point on the same curve.
 * @param[out] secret Receives the shared secret (x coordinate), big-endian.
 * @param[in,out] secret_len In: capacity of secret in bytes. Out: bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED when the key is not bound
 *         or the provider lacks ecdh_shared. NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or
 *         NOXTLS_RETURN_BAD_DATA for rejected arguments or peer point. Otherwise the provider
 *         result.
 */
noxtls_return_t noxtls_ecc_opaque_ecdh(const ecc_key_t *key, const ecc_point_t *peer, uint8_t *secret, uint32_t *secret_len);

/**
 * @brief Select the provider that generates TLS ECDHE ephemeral keys.
 *
 * @details Process-wide setting. With a provider selected, TLS generates its secp256r1 ECDHE key
 * inside the provider and falls back to software for other groups.
 * @param[in] provider Provider with ecdh_keygen and ecdh_shared operations, or NULL to restore
 *            software key generation. Borrowed: it must stay valid while selected.
 */
void noxtls_ecc_opaque_set_ecdhe_provider(const noxtls_crypto_provider_t *provider);

/**
 * @brief Generate an ephemeral ECDHE key in the selected provider and bind the key to it.
 *
 * @param[in,out] key Key initialized with noxtls_ecc_key_init() for secp256r1. Receives the public
 *            point in key->Q. The private scalar stays in the provider.
 * @param[in] named_group TLS NamedGroup. Only secp256r1 (23) is served.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED when no provider is
 *         selected, the provider lacks the operations or the group is not secp256r1 (the caller
 *         then uses software). NOXTLS_RETURN_INVALID_PARAM for a NULL key or a key on another
 *         curve. Otherwise the provider or binding error.
 */
noxtls_return_t noxtls_ecc_opaque_ecdhe_generate(ecc_key_t *key, uint16_t named_group);

#endif /* NOXTLS_FEATURE_ATECC608 */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECC_OPAQUE_H_ */

/** @} */

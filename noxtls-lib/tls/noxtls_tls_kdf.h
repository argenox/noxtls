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
* File:    noxtls_tls_kdf.h
* Summary: TLS Key Derivation Functions (PRF, HKDF)
*
*
*****************************************************************************/

#ifndef NOXTLS_TLS_KDF_H_
#define NOXTLS_TLS_KDF_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "mdigest/noxtls_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief TLS 1.2 PRF (Pseudo-Random Function)
 *
 * @param[in] secret Secret.
 * @param[in] secret_len Secret length.
 * @param[in] label Label.
 * @param[in] label_len Label length.
 * @param[in] seed Seed.
 * @param[in] seed_len Seed length.
 * @param[out] output Output buffer.
 * @param[in] output_len Length in bytes.
 * @param[in] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_prf(const uint8_t *secret, uint32_t secret_len,
                           const uint8_t *label, uint32_t label_len,
                           const uint8_t *seed, uint32_t seed_len,
                           uint8_t *output, uint32_t output_len,
                           noxtls_hash_algos_t hash_algo);

/**
 * @brief Public TLS 1.2 PRF (RFC 5246 section 5): P_hash(secret, label || seed).
 *
 * For protocols that reuse the TLS 1.2 PRF (EAP-TLS, key export). Only
 * SHA-256 and SHA-384 are accepted, the hashes of the TLS 1.2 cipher suites.
 *
 * @param[in] hash_algo NOXTLS_HASH_SHA_256 or NOXTLS_HASH_SHA_384.
 * @param[in] secret Secret.
 * @param[in] secret_len Secret length.
 * @param[in] label ASCII label without terminator (may be NULL when label_len is 0).
 * @param[in] label_len Label length.
 * @param[in] seed Seed (not NULL).
 * @param[in] seed_len Seed length.
 * @param[out] output Derived bytes; wiped on failure.
 * @param[in] output_len Number of bytes to derive (non-zero).
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_prf(noxtls_hash_algos_t hash_algo,
                                 const uint8_t *secret, uint32_t secret_len,
                                 const uint8_t *label, uint32_t label_len,
                                 const uint8_t *seed, uint32_t seed_len,
                                 uint8_t *output, uint32_t output_len);

/**
 * @brief TLS 1.0/1.1 PRF (uses MD5 and SHA-1)
 *
 * @param[in] secret Secret.
 * @param[in] secret_len Secret length.
 * @param[in] label Label.
 * @param[in] label_len Label length.
 * @param[in] seed Seed.
 * @param[in] seed_len Seed length.
 * @param[out] output Output buffer.
 * @param[in] output_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls10_prf(const uint8_t *secret, uint32_t secret_len,
                           const uint8_t *label, uint32_t label_len,
                           const uint8_t *seed, uint32_t seed_len,
                           uint8_t *output, uint32_t output_len);

/**
 * @brief TLS 1.3 HKDF-Expand-Label (RFC 8446 Section 7.1)
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in] secret Secret.
 * @param[in] secret_len Secret length.
 * @param[in] label Label.
 * @param[in] label_len Label length.
 * @param[in] context Context.
 * @param[in] context_len Context length.
 * @param[out] output Output buffer.
 * @param[in] output_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_hkdf_expand_label(noxtls_hash_algos_t hash_algo,
                                          const uint8_t *secret, uint32_t secret_len,
                                          const uint8_t *label, uint32_t label_len,
                                          const uint8_t *context, uint32_t context_len,
                                          uint8_t *output, uint32_t output_len);

/**
 * @brief DTLS 1.3 HKDF-Expand-Label (RFC 9147 Section 5.9, "dtls13" prefix)
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in] secret Secret.
 * @param[in] secret_len Secret length.
 * @param[in] label Label.
 * @param[in] label_len Label length.
 * @param[in] context Context.
 * @param[in] context_len Context length.
 * @param[out] output Output buffer.
 * @param[in] output_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t dtls13_hkdf_expand_label(noxtls_hash_algos_t hash_algo,
                                          const uint8_t *secret, uint32_t secret_len,
                                          const uint8_t *label, uint32_t label_len,
                                          const uint8_t *context, uint32_t context_len,
                                          uint8_t *output, uint32_t output_len);

/**
 * @brief TLS 1.3 Derive-Secret (RFC 8446 Section 7.1)
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in] secret Secret.
 * @param[in] secret_len Secret length.
 * @param[in] label Label.
 * @param[in] label_len Label length.
 * @param[in] messages Messages.
 * @param[in] messages_len Messages length.
 * @param[out] output Output buffer.
 * @param[in] output_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_derive_secret(noxtls_hash_algos_t hash_algo,
                                      const uint8_t *secret, uint32_t secret_len,
                                      const uint8_t *label, uint32_t label_len,
                                      const uint8_t *messages, uint32_t messages_len,
                                      uint8_t *output, uint32_t output_len);

/**
 * @brief Derive DTLS 1.3 secret.
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in] secret Secret.
 * @param[in] secret_len Secret length.
 * @param[in] label Label.
 * @param[in] label_len Label length.
 * @param[in] messages Messages.
 * @param[in] messages_len Messages length.
 * @param[out] output Output buffer.
 * @param[in] output_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t dtls13_derive_secret(noxtls_hash_algos_t hash_algo,
                                      const uint8_t *secret, uint32_t secret_len,
                                      const uint8_t *label, uint32_t label_len,
                                      const uint8_t *messages, uint32_t messages_len,
                                      uint8_t *output, uint32_t output_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS_KDF_H_ */


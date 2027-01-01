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
* File:    noxtls_ecies.h
* Summary: ECIES public-key encryption (X25519 / P-256, HKDF-SHA256, AES-GCM)
*
*****************************************************************************/

/**
 * @file noxtls_ecies.h
 * @brief Elliptic Curve Integrated Encryption Scheme (SEC 1 section 5.1 structure).
 *
 * Requires NOXTLS_FEATURE_ECIES. One message is encrypted to a recipient public
 * key with a fresh ephemeral key (ECIES-KEM), HKDF-SHA256 and AES-GCM:
 *
 *   (sk_e, enc) = ephemeral key pair; enc is 32 bytes (X25519) or the 65 byte
 *                 uncompressed point (P-256)
 *   z           = X25519(sk_e, pk_r), or the x coordinate of sk_e * pk_r
 *   prk         = HKDF-Extract(salt = empty, ikm = enc || z)
 *   key || iv   = HKDF-Expand(prk, "NoxTLS ECIES v1" || curve || aead || info,
 *                             key length + 12)
 *   output      = enc || AES-GCM(key, iv, aad, plaintext) || tag (16 bytes)
 *
 * curve and aead are the one-byte identifiers below. info is SEC 1 SharedInfo1,
 * aad is SharedInfo2. SEC 1 leaves the KDF, the cipher and the encoding to the
 * profile: peers must use exactly the construction above. ECIES does not
 * authenticate the sender; use HPKE Auth mode or sign the message for that.
 */

#ifndef NOXTLS_ECIES_H_
#define NOXTLS_ECIES_H_

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_ECIES_CURVE_X25519       (1U)
#define NOXTLS_ECIES_CURVE_P256         (2U)

#define NOXTLS_ECIES_AES_128_GCM        (1U)
#define NOXTLS_ECIES_AES_256_GCM        (2U)

/** @brief Private key size of both curves. */
#define NOXTLS_ECIES_PRIVATE_KEY_SIZE   (32U)
/** @brief Largest serialized public key (uncompressed P-256). */
#define NOXTLS_ECIES_MAX_PUBLIC_KEY_SIZE (65U)
#define NOXTLS_ECIES_TAG_SIZE           (16U)

/**
 * @brief Bytes a ciphertext is longer than its plaintext (encapsulated key and
 *        tag): 48 for X25519, 81 for P-256, 0 for a curve that is not built in.
 * @param curve Elliptic curve parameters.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecies_overhead(uint8_t curve);

/**
 * @brief Generate a recipient key pair.
 *
 * @param[in]     curve       NOXTLS_ECIES_CURVE_*.
 * @param[out]    private_key NOXTLS_ECIES_PRIVATE_KEY_SIZE bytes.
 * @param[out]    public_key  32 (X25519) or 65 (P-256) bytes.
 * @param[in,out] public_len  Buffer size in; bytes written out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecies_keygen(uint8_t curve, uint8_t private_key[NOXTLS_ECIES_PRIVATE_KEY_SIZE],
                                    uint8_t *public_key, uint32_t *public_len);

/**
 * @brief Encrypt to @p recipient_public.
 *
 * @param[in]     info       Bound into the key derivation; may be NULL when info_len is 0.
 * @param[in]     aad        Authenticated, not encrypted; may be NULL when aad_len is 0.
 * @param[out]    out        enc || ciphertext || tag; must not overlap @p plaintext.
 * @param[in,out] out_len    Buffer size in; bytes written out (the required size
 *                           with NOXTLS_RETURN_BUFFER_TOO_SMALL).
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param recipient_public Recipient public input.
 * @param recipient_public_len Recipient public len in bytes.
 * @param info_len Info length in bytes.
 * @param aad_len Additional authenticated data length in bytes.
 * @param plaintext Plaintext buffer.
 * @param plaintext_len Plaintext length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecies_encrypt(uint8_t curve, uint8_t aead,
                                     const uint8_t *recipient_public, uint32_t recipient_public_len,
                                     const uint8_t *info, uint32_t info_len,
                                     const uint8_t *aad, uint32_t aad_len,
                                     const uint8_t *plaintext, uint32_t plaintext_len,
                                     uint8_t *out, uint32_t *out_len);

/**
 * @brief Decrypt a message of noxtls_ecies_encrypt().
 *
 * @param[out]    plaintext     Must not overlap @p in.
 * @param[in,out] plaintext_len Buffer size in; bytes written out.
 * @param curve Elliptic curve parameters.
 * @param aead AEAD parameter.
 * @param recipient_private Recipient private input.
 * @param info Context or application info buffer.
 * @param info_len Info length in bytes.
 * @param aad Additional authenticated data buffer.
 * @param aad_len Additional authenticated data length in bytes.
 * @param in Input buffer or value.
 * @param in_len Input length in bytes.
 * @return NOXTLS_RETURN_BAD_DATA for a malformed or forged message (the output
 *         is wiped).
 */
noxtls_return_t noxtls_ecies_decrypt(uint8_t curve, uint8_t aead,
                                     const uint8_t recipient_private[NOXTLS_ECIES_PRIVATE_KEY_SIZE],
                                     const uint8_t *info, uint32_t info_len,
                                     const uint8_t *aad, uint32_t aad_len,
                                     const uint8_t *in, uint32_t in_len,
                                     uint8_t *plaintext, uint32_t *plaintext_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECIES_H_ */

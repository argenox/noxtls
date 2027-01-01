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
* File:    noxtls_tls13_ecmlkem.h
* Summary: TLS 1.3 ECDHE-MLKEM hybrid key share internal declarations
*
*****************************************************************************/
/**
 * @file noxtls_tls13_ecmlkem.h
 * @brief TLS 1.3 SecP256r1MLKEM768 and SecP384r1MLKEM1024 key shares
 *        (draft-ietf-tls-ecdhe-mlkem). Internal to the TLS 1.3 handshake.
 *
 * Encoding order of these two groups differs from X25519MLKEM768: the ECDHE value comes
 * first in the client share (point || ML-KEM encapsulation key), in the server share
 * (point || ciphertext) and in the shared secret (ECDHE secret || ML-KEM secret). The
 * concatenated secret is the (EC)DHE input of the TLS 1.3 key schedule.
 */
#ifndef NOXTLS_TLS13_ECMLKEM_H_
#define NOXTLS_TLS13_ECMLKEM_H_

#include "noxtls_tls13.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 1 when @p group is one of the ECDHE-MLKEM groups of this module, else 0.
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_ecmlkem_group(uint16_t group);
/**
 * @brief Length of the client KeyShareEntry value for @p group (0 if unknown).
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_ecmlkem_client_share_len(uint16_t group);
/**
 * @brief Length of the server KeyShareEntry value for @p group (0 if unknown).
 *
 * @param[in] group IANA TLS named group identifier.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_ecmlkem_server_share_len(uint16_t group);

/**
 * @brief Client: generate the key share for @p group and make it the only offered share. The ECDHE private key is kept in the context's inline ECDHE context, which the caller must have released first.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] group IANA TLS named group identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_ecmlkem_make_client_share(tls13_context_t *ctx, uint16_t group);

/**
 * @brief Server: consume the client share and write the server share value to @p output (tls13_ecmlkem_server_share_len() bytes). The shared secret is stored in the handshake state.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] peer Peer.
 * @param[out] output Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_ecmlkem_server_encaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer,
                                            uint8_t *output);

/**
 * @brief Client: consume the server share and store the shared secret in the handshake state.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] peer Peer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_ecmlkem_client_decaps(tls13_context_t *ctx, const tls13_key_share_entry_t *peer);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS13_ECMLKEM_H_ */

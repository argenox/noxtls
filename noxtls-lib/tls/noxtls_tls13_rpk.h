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
* File:    noxtls_tls13_rpk.h
* Summary: RFC 7250 raw public key internal handshake helpers
*
*****************************************************************************/
/**
 * @file noxtls_tls13_rpk.h
 * @brief RFC 7250 raw public keys in TLS 1.3 / DTLS 1.3. Internal helpers of the handshake;
 *        the application API is declared in noxtls_tls13.h.
 */
#ifndef NOXTLS_TLS13_RPK_H_
#define NOXTLS_TLS13_RPK_H_

#include "noxtls_tls13.h"
#include "certs/noxtls_x509.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Largest size of the two ClientHello certificate type extensions. */
#define TLS13_RPK_CLIENT_HELLO_LEN 12U
/** Largest size of the two EncryptedExtensions certificate type extensions. */
#define TLS13_RPK_ENCRYPTED_EXT_LEN 10U

/**
 * @brief Client: reset the negotiation and write the certificate type extensions.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_rpk_write_client_hello(tls13_context_t *ctx, uint8_t *out, uint32_t out_max);
/**
 * @brief Server: choose the certificate types from the ClientHello.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_rpk_server_process(tls13_context_t *ctx, uint8_t *alert);
/**
 * @brief Server: length of the EncryptedExtensions entries.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_rpk_server_ext_len(const tls13_context_t *ctx);
/**
 * @brief Server: write the EncryptedExtensions entries (tls13_rpk_server_ext_len() bytes).
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 */
void tls13_rpk_write_server_ext(const tls13_context_t *ctx, uint8_t *out);
/**
 * @brief Client: validate the server's choice.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_rpk_client_process(tls13_context_t *ctx, uint8_t *alert);
/**
 * @brief Accept a peer Certificate message that carries a raw public key: the single entry must equal the expected SubjectPublicKeyInfo. Stores it as the peer certificate with a parsed public-key view for CertificateVerify.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] list List.
 * @param[in] list_len List length.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_rpk_recv_certificate(tls13_context_t *ctx, const uint8_t *list, uint32_t list_len,
                                           uint8_t *alert);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS13_RPK_H_ */

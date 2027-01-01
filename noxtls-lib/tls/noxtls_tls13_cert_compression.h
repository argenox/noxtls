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
* File:    noxtls_tls13_cert_compression.h
* Summary: TLS 1.3 certificate compression internal helpers (RFC 8879)
*
*****************************************************************************/
/**
 * @file noxtls_tls13_cert_compression.h
 * @brief TLS 1.3 certificate compression (RFC 8879). Internal helpers of the handshake; the
 *        application API is declared in noxtls_tls13.h.
 */
#ifndef NOXTLS_TLS13_CERT_COMPRESSION_H_
#define NOXTLS_TLS13_CERT_COMPRESSION_H_

#include "noxtls_tls13.h"

#ifdef __cplusplus
extern "C" {
#endif

/** HandshakeType compressed_certificate (RFC 8879 Section 4). */
#define TLS13_HANDSHAKE_COMPRESSED_CERTIFICATE 25U
/** Largest compress_certificate extension. */
#define TLS13_CERT_COMPRESSION_EXT_MAX (4U + 1U + (2U * NOXTLS_TLS13_CERT_COMPRESSION_ALGORITHMS_MAX))

/**
 * @brief Write the compress_certificate extension when a decompressor is set: in the client's ClientHello and in the server's CertificateRequest.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_certcomp_write_offer(const tls13_context_t *ctx, uint8_t *out, uint32_t out_max);
/**
 * @brief 1 or 0 as the extension body lists @p algorithm; -1 when the body is malformed.
 *
 * @param[in] body Body.
 * @param[in] len Length of the input data in bytes.
 * @param[in] algorithm Algorithm.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_certcomp_list_has(const uint8_t *body, uint32_t len, uint16_t algorithm);
/**
 * @brief Server: 1 when the ClientHello lists the configured compression algorithm.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_certcomp_client_hello_offers(const tls13_context_t *ctx);
/**
 * @brief Compress a Certificate message for a peer that offered the configured algorithm (@p offered). *out stays NULL when the message is to be sent as it is; otherwise it is an allocated CompressedCertificate message.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[in] offered Offered.
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_certcomp_compress(const tls13_context_t *ctx, int offered, const uint8_t *msg,
                                        uint32_t msg_len, uint8_t **out, uint32_t *out_len);
/**
 * @brief Replace a received CompressedCertificate message (*msg) with the Certificate message it holds. @p alert receives the alert to send on failure.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] msg Input data buffer.
 * @param[in,out] msg_len Length of the buffer in bytes.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_certcomp_expand(const tls13_context_t *ctx, uint8_t **msg, uint32_t *msg_len,
                                      uint8_t *alert);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS13_CERT_COMPRESSION_H_ */

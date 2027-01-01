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
* File:    noxtls_tls13_stapling.h
* Summary: TLS 1.3 and DTLS 1.3 OCSP stapling internal helpers
*
*****************************************************************************/
/**
 * @file noxtls_tls13_stapling.h
 * @brief TLS 1.3 / DTLS 1.3 OCSP stapling (RFC 8446 Section 4.4.2.1). Internal helpers of
 *        the handshake; the application API is declared in noxtls_tls13.h.
 */
#ifndef NOXTLS_TLS13_STAPLING_H_
#define NOXTLS_TLS13_STAPLING_H_

#include "noxtls_tls13.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Size of the ClientHello status_request extension. */
#define TLS13_STATUS_REQUEST_EXT_LEN 9U

/**
 * @brief Client: write the status_request extension when requested; returns the bytes written.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_stapling_write_client_hello(const tls13_context_t *ctx, uint8_t *out, uint32_t out_max);

/**
 * @brief Server: length of the leaf CertificateEntry extensions (0 when the client did not ask or no response is configured).
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_stapling_server_ext_len(const tls13_context_t *ctx);

/**
 * @brief Server: write the leaf CertificateEntry extensions (tls13_stapling_server_ext_len() bytes).
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 */
void tls13_stapling_write_server_ext(const tls13_context_t *ctx, uint8_t *out);

/**
 * @brief Client: process the leaf's CertificateEntry extensions of a verified certificate_list. A stapled response is verified with noxtls_ocsp_verify_response_find_issuer() and stored. @p alert receives the alert to send on failure.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] list List.
 * @param[in] list_len List length.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_stapling_check_certificate(tls13_context_t *ctx, const uint8_t *list,
                                                 uint32_t list_len, uint8_t *alert);

/**
 * @brief Release the stored peer response.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 */
void tls13_stapling_free(tls13_context_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS13_STAPLING_H_ */

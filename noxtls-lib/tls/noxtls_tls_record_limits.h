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
* File:    noxtls_tls_record_limits.h
* Summary: TLS record size limit extension internal handshake helpers
*
*****************************************************************************/
/**
 * @file noxtls_tls_record_limits.h
 * @brief Version parity of the record size extensions: max_fragment_length (RFC 6066) in
 *        TLS 1.3 / DTLS 1.3 and record_size_limit (RFC 8449) in TLS 1.2 / DTLS 1.2.
 *        Internal helpers of the handshakes; the setters are declared in noxtls_tls13.h and
 *        noxtls_tls12.h.
 */
#ifndef NOXTLS_TLS_RECORD_LIMITS_H_
#define NOXTLS_TLS_RECORD_LIMITS_H_

#include "noxtls_tls_common.h"
#if NOXTLS_FEATURE_TLS13
#include "noxtls_tls13.h"
#endif
#if NOXTLS_FEATURE_TLS12
#include "noxtls_tls12.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** RFC 8449 Section 4: smallest limit a peer may advertise. */
#define TLS_RECORD_SIZE_LIMIT_MINIMUM 64U
/** Largest TLS 1.2 record_size_limit (2^14 plaintext bytes). */
#define TLS12_RECORD_SIZE_LIMIT_MAXIMUM 16384U
/** Size of the max_fragment_length and record_size_limit extensions. */
#define TLS13_MFL_EXT_LEN 5U
#define TLS12_RSL_EXT_LEN 6U

#if NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH
/**
 * @brief Plaintext bytes of an RFC 6066 code (1..4), 0 for other values.
 *
 * @param[in] code Code.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_mfl_payload(uint8_t code);
/**
 * @brief Client: reset the negotiation and write the ClientHello extension.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_mfl_write_client_hello(tls13_context_t *ctx, uint8_t *out, uint32_t out_max);
/**
 * @brief Server: take the client's request unless record_size_limit was negotiated.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] rsl_negotiated Record_size_limit negotiated.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_mfl_server_process(tls13_context_t *ctx, int rsl_negotiated);
/**
 * @brief Server: write the EncryptedExtensions echo; returns the bytes written.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_mfl_write_server(const tls13_context_t *ctx, uint8_t *out, uint32_t out_max);
/**
 * @brief Client: validate and apply the echo of the EncryptedExtensions.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] rsl_negotiated Record_size_limit negotiated.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_mfl_client_process(tls13_context_t *ctx, int rsl_negotiated);
#endif

#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
/**
 * @brief Client: reset the negotiation and write the ClientHello extension.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls12_rsl_write_client_hello(tls12_context_t *ctx, uint8_t *out, uint32_t out_max);
/**
 * @brief Server: negotiate from the parsed ClientHello extensions; drops max_fragment_length.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_rsl_server_process(tls12_context_t *ctx);
/**
 * @brief Server: write the ServerHello extension (TLS12_RSL_EXT_LEN bytes).
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 */
void tls12_rsl_write_server_hello(const tls12_context_t *ctx, uint8_t *out);
/**
 * @brief Client: apply the ServerHello extension body.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_rsl_client_process(tls12_context_t *ctx, const uint8_t *data, uint32_t len);
/**
 * @brief Client downgraded from a TLS 1.3 ClientHello: what that ClientHello offered is what the TLS 1.2 ServerHello may answer. Takes record_size_limit from it.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] client_hello Client hello.
 * @param[in] len Length of the input data in bytes.
 */
void tls12_rsl_note_offered(tls12_context_t *ctx, const uint8_t *client_hello, uint32_t len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS_RECORD_LIMITS_H_ */

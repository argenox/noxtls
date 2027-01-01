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
* File:    noxtls_tls10.h
* Summary: TLS 1.0 Definitions
*
* Note: TLS1.0 is deprecated and should not be used for new deployments.
*       It is left here for legacy reasons but won't be supported
*
*****************************************************************************/

#ifndef NOXTLS_TLS10_H_
#define NOXTLS_TLS10_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls12.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_TLS10

/* TLS 1.0 Context: same as TLS 1.2 context (use noxtls_tls12_context_init_with_version for TLS 1.0) */
typedef tls12_context_t tls10_context_t;

/**
 * @brief TLS 1.0 Functions
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_context_init(tls10_context_t *ctx, tls_role_t role);
/**
 * @brief Handle TLS 1.0 context Release.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_context_free(tls10_context_t *ctx);
/**
 * @brief Connect TLS 1.0 state.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_connect(tls10_context_t *ctx);
/**
 * @brief Accept TLS 1.0 state.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_accept(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 state.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send(tls10_context_t *ctx, const uint8_t *data, uint32_t len);
/**
 * @brief Receive TLS 1.0 state.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv(tls10_context_t *ctx, uint8_t *data, uint32_t *len);
/**
 * @brief Close TLS 1.0 state.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_close(tls10_context_t *ctx);

/**
 * @brief TLS 1.0 Client Handshake Functions
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_client_hello(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 server hello.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_server_hello(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 certificate.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_certificate(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 server key exchange.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_server_key_exchange(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 server hello done.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_server_hello_done(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 client key exchange.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_client_key_exchange(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 change cipher spec.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_change_cipher_spec(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 finished.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_finished(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 change cipher spec.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_change_cipher_spec(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 finished.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_finished(tls10_context_t *ctx);

/**
 * @brief TLS 1.0 Server Handshake Functions
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_client_hello(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 server hello.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_server_hello(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 certificate.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_certificate(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 server key exchange.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_server_key_exchange(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 server hello done.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_server_hello_done(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 client key exchange.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_client_key_exchange(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 change cipher spec client.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_change_cipher_spec_client(tls10_context_t *ctx);
/**
 * @brief Receive TLS 1.0 finished client.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_recv_finished_client(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 change cipher spec server.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_change_cipher_spec_server(tls10_context_t *ctx);
/**
 * @brief Send TLS 1.0 finished server.
 *
 * @param[in,out] ctx TLS 1.0 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls10_send_finished_server(tls10_context_t *ctx);

#endif /* NOXTLS_FEATURE_TLS10 */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS10_H_ */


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
* File:    noxtls_tls.h
* Summary: Transport Layer Security (TLS) Main Header
*
*
*****************************************************************************/

/**
 * @defgroup noxtls_tls Transport Layer Security (TLS / DTLS)
 * @brief TLS 1.0, 1.1, 1.2, 1.3 and DTLS 1.2, 1.3 protocol APIs.
 * @ingroup noxtls
 */

#ifndef NOXTLS_TLS_H_
#define NOXTLS_TLS_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#if NOXTLS_FEATURE_TLS10
#include "noxtls_tls10.h"
#endif
#if NOXTLS_FEATURE_TLS11
#include "noxtls_tls11.h"
#endif
#include "noxtls_tls12.h"
#include "noxtls_tls13.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Unified TLS Accept Function with Automatic Version Negotiation */
/* This function automatically detects TLS version (1.0, 1.1, 1.2, or 1.3) and routes to the appropriate handler */
/* The caller must provide tls12_ctx; tls10_ctx and tls11_ctx are optional (can be NULL). */
/* tls13_ctx may be NULL to disable TLS 1.3: clients that offer TLS 1.2 in supported_versions negotiate TLS 1.2. */
/* Non-blocking transport (base_ctx io_mode): after WANT_READ / WANT_WRITE, call again with the same */
/* arguments to continue the handshake, TLS 1.3 included (noxtls_tls12_accept_poll() or */
/**
 * @brief noxtls_tls13_accept() on the context also work).
 *
 * @param[in,out] base_ctx Connection or operation context.
 * @param[in] tls10_ctx TLS 1.0 context.
 * @param[in] tls11_ctx TLS 1.1 context.
 * @param[in,out] tls12_ctx TLS 1.2 connection context.
 * @param[in,out] tls13_ctx TLS 1.3 connection context.
 * @param[out] negotiated_version Negotiated version.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls_accept_auto(tls_context_t *base_ctx,
                                   const void *tls10_ctx,
                                   const void *tls11_ctx,
                                   tls12_context_t *tls12_ctx, 
                                   tls13_context_t *tls13_ctx,
                                   uint16_t *negotiated_version);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS_H_ */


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
* File:    noxtls_tls12_psk_internal.h
* Summary: Hooks between noxtls_tls12.c and the TLS 1.2 PSK key exchanges
*
*****************************************************************************/

/**
 * @file noxtls_tls12_psk_internal.h
 * @brief TLS 1.2 / DTLS 1.2 PSK key exchange hooks (RFC 4279, RFC 5489).
 * @ingroup noxtls_tls
 *
 * Not part of the public API. Message hooks work on handshake bodies only; the
 * TLS 1.2 engine owns record I/O, alerts, the transcript and the key schedule.
 */

#ifndef NOXTLS_TLS12_PSK_INTERNAL_H_
#define NOXTLS_TLS12_PSK_INTERNAL_H_

#include <stdint.h>

#include "noxtls_tls12.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_TLS12_PSK

/* Key exchange of a suite (0: not a PSK suite of this build). */
#define TLS12_PSK_KX_NONE    0U
#define TLS12_PSK_KX_PSK     1U
#define TLS12_PSK_KX_DHE     2U
#define TLS12_PSK_KX_ECDHE   3U
#define TLS12_PSK_KX_RSA     4U

/* Record protection of a PSK suite. */
#define TLS12_PSK_BULK_GCM     1U
#define TLS12_PSK_BULK_CCM     2U
#define TLS12_PSK_BULK_CCM8    3U
#define TLS12_PSK_BULK_CHACHA  4U
#define TLS12_PSK_BULK_CBC     5U

/** Upper bound on the number of PSK cipher suites of any build. */
#define TLS12_PSK_MAX_SUITES  40U

typedef struct
{
    uint16_t suite;
    uint8_t kx;       /* TLS12_PSK_KX_* */
    uint8_t bulk;     /* TLS12_PSK_BULK_* */
    uint8_t key_len;  /* Bulk cipher key length */
    uint8_t sha384;   /* 1: PRF (and CBC MAC) use SHA-384, else SHA-256 */
} tls12_psk_suite_t;

/**
 * @brief Handle TLS 1.2 PSK suite find.
 *
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @return Table entry of @p cipher_suite, or NULL when it is not a PSK suite of this build.
 */
const tls12_psk_suite_t *tls12_psk_suite_find(uint16_t cipher_suite);
/**
 * @brief Handle TLS 1.2 PSK kx.
 *
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @return TLS12_PSK_KX_* of @p cipher_suite.
 */
uint8_t tls12_psk_kx(uint16_t cipher_suite);
/**
 * @brief Handle TLS 1.2 PSK negotiated.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return TLS12_PSK_KX_* of the negotiated suite of @p ctx.
 */
uint8_t tls12_psk_negotiated(const tls12_context_t *ctx);
/**
 * @brief Handle TLS 1.2 PSK configured.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return 1 when @p ctx holds what its role needs to run a PSK handshake.
 */
int tls12_psk_configured(const tls12_context_t *ctx);
/**
 * @brief Handle TLS 1.2 PSK suite id.
 *
 * @param[in] position Position.
 * @return PSK suite number @p position of this build in preference order, 0 past the end.
 */
uint16_t tls12_psk_suite_id(uint32_t position);
/**
 * @brief Handle TLS 1.2 PSK offer.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] list List.
 * @return Length of the PSK suite list stored in @p ctx (returned in @p list) for a ClientHello.
 */
uint32_t tls12_psk_offer(const tls12_context_t *ctx, const uint16_t **list);
/**
 * @brief Wipe and free the PSK state of a context.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
void tls12_psk_release(tls12_context_t *ctx);
/**
 * @brief Client: forget the identity hint of an earlier handshake.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
void tls12_psk_client_reset_hint(tls12_context_t *ctx);
/**
 * @brief Handle TLS 1.2 PSK alert.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Alert to send after the last failed hook (0 when none).
 */
uint8_t tls12_psk_alert(const tls12_context_t *ctx);

/**
 * @brief Server: write the ServerKeyExchange body (identity hint, ephemeral parameters).
 *
 * @p out_len is 0 when the message must be omitted (PSK / RSA_PSK without a hint).
 * For DHE_PSK and ECDHE_PSK ctx->dhe_ctx / ctx->ecdhe_ctx hold the group.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_cap Out capacity.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_server_write_ske(tls12_context_t *ctx, uint8_t *out, uint32_t out_cap, uint32_t *out_len);

/**
 * @brief Client: parse the ServerKeyExchange body and compute the ephemeral shared secret.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] body Body.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_client_read_ske(tls12_context_t *ctx, const uint8_t *body, uint32_t len);

/**
 * @brief Client: choose identity and key and write the ClientKeyExchange body.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_cap Out capacity.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_client_write_cke(tls12_context_t *ctx, uint8_t *out, uint32_t out_cap, uint32_t *out_len);

/**
 * @brief Server: parse the ClientKeyExchange body, look up the key and derive the other secret.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] body Body.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_server_read_cke(tls12_context_t *ctx, const uint8_t *body, uint32_t len);

/**
 * @brief Build the RFC 4279 premaster secret and wipe the handshake copy of the key.
 *
 * premaster = uint16(len(other_secret)) || other_secret || uint16(len(psk)) || psk.
 * The result is allocated; the caller wipes and frees it with noxtls_free().
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] other Other.
 * @param[in] other_len Other length.
 * @param[out] out Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_psk_premaster(tls12_context_t *ctx, const uint8_t *other, uint32_t other_len,
                                    uint8_t **out, uint32_t *out_len);

#endif /* NOXTLS_FEATURE_TLS12_PSK */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS12_PSK_INTERNAL_H_ */

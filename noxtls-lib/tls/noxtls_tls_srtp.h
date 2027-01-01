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
* File:    noxtls_tls_srtp.h
* Summary: DTLS-SRTP negotiation and key derivation helpers (RFC 5764)
*
*****************************************************************************/
/**
 * @file noxtls_tls_srtp.h
 * @brief DTLS-SRTP (RFC 5764): use_srtp negotiation and SRTP keying material, for DTLS 1.2
 *        and DTLS 1.3. The library negotiates keys only; SRTP itself is the application's.
 */
#ifndef NOXTLS_TLS_SRTP_H_
#define NOXTLS_TLS_SRTP_H_

#include "noxtls_tls_common.h"
#if NOXTLS_FEATURE_TLS12
#include "noxtls_tls12.h"
#endif
#if NOXTLS_FEATURE_TLS13
#include "noxtls_tls13.h"
#endif

#if NOXTLS_FEATURE_DTLS_SRTP

#ifdef __cplusplus
extern "C" {
#endif

/** SRTPProtectionProfile code points (RFC 5764 Section 4.1.2, RFC 7714 Section 14.2). */
#define NOXTLS_SRTP_AES128_CM_HMAC_SHA1_80  0x0001U
#define NOXTLS_SRTP_AES128_CM_HMAC_SHA1_32  0x0002U
#define NOXTLS_SRTP_AEAD_AES_128_GCM        0x0007U
#define NOXTLS_SRTP_AEAD_AES_256_GCM        0x0008U
/** Largest keying material: two AES-256 keys and two 96-bit salts. */
#define NOXTLS_SRTP_KEYING_MATERIAL_MAX     88U

/**
 * @brief Length of client_key || server_key || client_salt || server_salt, 0 if unknown.
 *
 * @param[in] profile Profile.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_srtp_keying_material_len(uint16_t profile);

#if NOXTLS_FEATURE_TLS12
/**
 * @brief Offer (client) or accept (server) these SRTP profiles, most preferred first, on a DTLS 1.2 context; 0 profiles disables use_srtp. The server picks its first profile the client offers; with none in common the handshake continues without SRTP, which the application must check.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] profiles Profiles.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_INVALID_PARAM for an unknown profile or too many profiles.
 */
noxtls_return_t noxtls_tls12_set_srtp_profiles(tls12_context_t *ctx, const uint16_t *profiles, uint32_t count);
/**
 * @brief Negotiated profile after the handshake, 0 when SRTP was not negotiated.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
uint16_t noxtls_tls12_get_srtp_profile(const tls12_context_t *ctx);
/**
 * @brief RFC 5764 Section 4.2 keying material of the negotiated profile: client_write_SRTP_master_key, server key, client salt, server salt.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in,out] out_len Capacity of @p out on input, bytes written on success.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_export_srtp_keying_material(const tls12_context_t *ctx, uint8_t *out,
                                                         uint32_t *out_len);
#endif
#if NOXTLS_FEATURE_TLS13
/**
 * @brief As noxtls_tls12_set_srtp_profiles(), for a DTLS 1.3 context.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] profiles Profiles.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls13_set_srtp_profiles(tls13_context_t *ctx, const uint16_t *profiles, uint32_t count);
/**
 * @brief Negotiated profile, 0 when SRTP was not negotiated.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Computed value.
 */
uint16_t noxtls_tls13_get_srtp_profile(const tls13_context_t *ctx);
/**
 * @brief As noxtls_tls12_export_srtp_keying_material(), for a DTLS 1.3 context.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls13_export_srtp_keying_material(tls13_context_t *ctx, uint8_t *out, uint32_t *out_len);
#endif

/* Internal handshake helpers. */

/** Largest use_srtp extension (4-byte ext hdr + 2-byte list len + profiles + 1-byte MKI len). */
#define TLS_SRTP_EXT_MAX (7U + (2U * NOXTLS_SRTP_PROFILES_MAX))

/**
 * @brief ClientHello extension for @p list; returns the bytes written.
 *
 * @param[in] list List.
 * @param[in] count Count.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls_srtp_write_offer(const uint16_t *list, uint32_t count, uint8_t *out, uint32_t out_max);
/**
 * @brief Server extension with the selected profile; returns the bytes written (0 if none).
 *
 * @param[in] profile Profile.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls_srtp_write_selected(uint16_t profile, uint8_t *out, uint32_t out_max);
/**
 * @brief Server: choose from a ClientHello extension body; *selected stays 0 without overlap.
 *
 * @param[in] list List.
 * @param[in] count Count.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] selected Selected.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls_srtp_select(const uint16_t *list, uint32_t count, const uint8_t *data, uint32_t len,
                                uint16_t *selected);
/**
 * @brief Client: check the server's extension body against the offer.
 *
 * @param[in] list List.
 * @param[in] count Count.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] selected Selected.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls_srtp_accept(const uint16_t *list, uint32_t count, const uint8_t *data, uint32_t len,
                                uint16_t *selected);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_FEATURE_DTLS_SRTP */

#endif /* NOXTLS_TLS_SRTP_H_ */

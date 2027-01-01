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
* File:    noxtls_tls_srtp.c
* Summary: DTLS-SRTP extension negotiation and key export (RFC 5764)
*
*****************************************************************************/
/**
 * @file noxtls_tls_srtp.c
 * @brief DTLS-SRTP (RFC 5764).
 */
#include "noxtls_tls_srtp.h"

#if NOXTLS_FEATURE_DTLS_SRTP
#include "common/noxtls_memory.h"

/* "EXTRACTOR-dtls_srtp" (RFC 5764 Section 4.2). */
static const uint8_t s_srtp_label[] = {
    0x45U, 0x58U, 0x54U, 0x52U, 0x41U, 0x43U, 0x54U, 0x4FU, 0x52U, 0x2DU, 0x64U, 0x74U, 0x6CU, 0x73U,
    0x5FU, 0x73U, 0x72U, 0x74U, 0x70U
};

/**
 * @brief Length of client_key || server_key || client_salt || server_salt, 0 if unknown.
 *
 * @param[in] profile Profile.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_srtp_keying_material_len(uint16_t profile)
{
    uint32_t len = 0U;

    switch(profile) {
        case NOXTLS_SRTP_AES128_CM_HMAC_SHA1_80:
        case NOXTLS_SRTP_AES128_CM_HMAC_SHA1_32:
            len = 2U * (16U + 14U);
            break;
        case NOXTLS_SRTP_AEAD_AES_128_GCM:
            len = 2U * (16U + 12U);
            break;
        case NOXTLS_SRTP_AEAD_AES_256_GCM:
            len = 2U * (32U + 12U);
            break;
        default:
            /* Intentional: unknown profile. */
            break;
    }
    return len;
}

/**
 * @brief Handle SRTP listed.
 * @internal
 *
 * @param[in] list List.
 * @param[in] count Count.
 * @param[in] profile Profile.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int srtp_listed(const uint16_t *list, uint32_t count, uint16_t profile)
{
    uint32_t i;
    int found = 0;

    for(i = 0U; i < count; i++) {
        if(list[i] == profile) {
            found = 1;
        }
    }
    return found;
}

/**
 * @brief Store SRTP state.
 * @internal
 *
 * @param[in,out] list List.
 * @param[in,out] stored Stored.
 * @param[in] profiles Profiles.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t srtp_store(uint16_t *list, uint8_t *stored, const uint16_t *profiles, uint32_t count)
{
    uint32_t i;

    if(count > NOXTLS_SRTP_PROFILES_MAX) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((count != 0U) && (profiles == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    for(i = 0U; i < count; i++) {
        if(noxtls_srtp_keying_material_len(profiles[i]) == 0U) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    for(i = 0U; i < count; i++) {
        list[i] = profiles[i];
    }
    *stored = (uint8_t)count;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Encode and write SRTP 16-bit.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] v V.
 */
static void srtp_put_u16(uint8_t *out, uint32_t v)
{
    out[0] = (uint8_t)((v >> 8U) & 0xFFU);
    out[1] = (uint8_t)(v & 0xFFU);
}

/**
 * @brief Handle SRTP 16-bit.
 * @internal
 *
 * @param[in] p P.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t srtp_u16(const uint8_t *p)
{
    return ((uint32_t)p[0] << 8U) | (uint32_t)p[1];
}

/**
 * @brief ClientHello extension for @p list; returns the bytes written.
 *
 * @param[in] list List.
 * @param[in] count Count.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls_srtp_write_offer(const uint16_t *list, uint32_t count, uint8_t *out, uint32_t out_max)
{
    uint32_t n = 2U * count;
    uint32_t i;

    if((list == NULL) || (out == NULL) || (count == 0U) || (out_max < (7U + n))) {
        return 0U;
    }
    srtp_put_u16(&out[0], (uint32_t)TLS_EXTENSION_USE_SRTP);
    srtp_put_u16(&out[2], n + 3U);
    srtp_put_u16(&out[4], n);
    for(i = 0U; i < count; i++) {
        srtp_put_u16(&out[6U + (2U * i)], (uint32_t)list[i]);
    }
    out[6U + n] = 0U; /* no srtp_mki */
    return 7U + n;
}

/**
 * @brief Server extension with the selected profile; returns the bytes written (0 if none).
 *
 * @param[in] profile Profile.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls_srtp_write_selected(uint16_t profile, uint8_t *out, uint32_t out_max)
{
    return (profile == 0U) ? 0U : tls_srtp_write_offer(&profile, 1U, out, out_max);
}

/* Profile list length of a use_srtp body, 0 when malformed. */
/**
 * @brief Handle SRTP body profiles.
 * @internal
 *
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t srtp_body_profiles(const uint8_t *data, uint32_t len)
{
    uint32_t n;

    if((data == NULL) || (len < 5U)) {
        return 0U;
    }
    n = srtp_u16(data);
    if((n == 0U) || ((n % 2U) != 0U) || ((n + 3U) > len) || (((uint32_t)data[2U + n] + n + 3U) != len)) {
        return 0U;
    }
    return n;
}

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
                                uint16_t *selected)
{
    const uint32_t n = srtp_body_profiles(data, len);
    uint32_t i;
    uint32_t j;

    if((list == NULL) || (selected == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *selected = 0U;
    if(n == 0U) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    for(i = 0U; (i < count) && (*selected == 0U); i++) {
        for(j = 0U; j < n; j += 2U) {
            if(srtp_u16(&data[2U + j]) == (uint32_t)list[i]) {
                *selected = list[i];
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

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
                                uint16_t *selected)
{
    const uint32_t n = srtp_body_profiles(data, len);
    uint16_t profile;

    if((list == NULL) || (selected == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *selected = 0U;
    if(n == 0U) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    profile = (uint16_t)srtp_u16(&data[2]);
    /* Exactly one offered profile; we sent no MKI, so none may come back. */
    if((n != 2U) || (data[4] != 0U) || (srtp_listed(list, count, profile) == 0)) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    *selected = profile;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS12
/**
 * @brief Offer (client) or accept (server) these SRTP profiles, most preferred first, on a DTLS 1.2 context; 0 profiles disables use_srtp. The server picks its first profile the client offers; with none in common the handshake continues without SRTP, which the application must check.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] profiles Profiles.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_INVALID_PARAM for an unknown profile or too many profiles.
 */
noxtls_return_t noxtls_tls12_set_srtp_profiles(tls12_context_t *ctx, const uint16_t *profiles, uint32_t count)
{
    return (ctx == NULL) ? NOXTLS_RETURN_NULL :
           srtp_store(ctx->srtp_profiles, &ctx->srtp_profile_count, profiles, count);
}

/**
 * @brief Negotiated profile after the handshake, 0 when SRTP was not negotiated.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
uint16_t noxtls_tls12_get_srtp_profile(const tls12_context_t *ctx)
{
    return ((ctx == NULL) || (ctx->base.base.state != TLS_STATE_CONNECTED)) ? 0U : ctx->srtp_profile;
}

/**
 * @brief RFC 5764 Section 4.2 keying material of the negotiated profile: client_write_SRTP_master_key, server key, client salt, server salt.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in,out] out_len Capacity of @p out on input, bytes written on success.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_export_srtp_keying_material(const tls12_context_t *ctx, uint8_t *out,
                                                         uint32_t *out_len)
{
    uint32_t len;
    noxtls_return_t rc;

    if((ctx == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    len = noxtls_srtp_keying_material_len(noxtls_tls12_get_srtp_profile(ctx));
    if(len == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if(*out_len < len) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_tls12_export_keying_material(ctx, s_srtp_label, (uint32_t)sizeof(s_srtp_label), NULL, 0U, 0,
                                             out, len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = len;
    }
    return rc;
}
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
noxtls_return_t noxtls_tls13_set_srtp_profiles(tls13_context_t *ctx, const uint16_t *profiles, uint32_t count)
{
    return (ctx == NULL) ? NOXTLS_RETURN_NULL :
           srtp_store(ctx->srtp_profiles, &ctx->srtp_profile_count, profiles, count);
}

/**
 * @brief Negotiated profile, 0 when SRTP was not negotiated.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Computed value.
 */
uint16_t noxtls_tls13_get_srtp_profile(const tls13_context_t *ctx)
{
    return ((ctx == NULL) || (ctx->base.base.state != TLS_STATE_CONNECTED)) ? 0U : ctx->srtp_profile;
}

/**
 * @brief As noxtls_tls12_export_srtp_keying_material(), for a DTLS 1.3 context.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls13_export_srtp_keying_material(tls13_context_t *ctx, uint8_t *out, uint32_t *out_len)
{
    uint32_t len;
    noxtls_return_t rc;

    if((ctx == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    len = noxtls_srtp_keying_material_len(noxtls_tls13_get_srtp_profile(ctx));
    if(len == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if(*out_len < len) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_tls13_export_keying_material(ctx, s_srtp_label, (uint32_t)sizeof(s_srtp_label), NULL, 0U,
                                             out, len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = len;
    }
    return rc;
}
#endif
#else
/* ISO C requires a translation unit to hold at least one declaration. */
typedef int noxtls_tls_srtp_unused_t;
#endif /* NOXTLS_FEATURE_DTLS_SRTP */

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
* File:    noxtls_tls_record_limits.c
* Summary: TLS 1.3 max_fragment_length and TLS 1.2 record_size_limit
*
*****************************************************************************/
/**
 * @file noxtls_tls_record_limits.c
 * @brief max_fragment_length in TLS 1.3 and record_size_limit in TLS 1.2.
 */
#include "noxtls_tls_record_limits.h"

#if NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH && NOXTLS_FEATURE_TLS13

/**
 * @brief Plaintext bytes of an RFC 6066 code (1..4), 0 for other values.
 *
 * @param[in] code Code.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_mfl_payload(uint8_t code)
{
    return ((code >= 1U) && (code <= 4U)) ? ((uint32_t)256U << code) : 0U;
}

/**
 * @brief Client: request RFC 6066 max_fragment_length in TLS 1.3 / DTLS 1.3 (@p code 1=512, 2=1024, 3=2048, 4=4096 bytes, 0 disables). A server always honors the request unless record_size_limit is negotiated, which replaces it (RFC 8449 Section 5). The limit applies to both directions.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] code Code.
 * @return NOXTLS_RETURN_INVALID_PARAM for a code above 4.
 */
noxtls_return_t noxtls_tls13_set_max_fragment_length(tls13_context_t *ctx, uint8_t code)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(code > 4U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->max_fragment_length_code = code;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Negotiated max_fragment_length in bytes, 0 when none.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls13_get_max_fragment_length(const tls13_context_t *ctx)
{
    return (ctx == NULL) ? 0U : (uint32_t)ctx->max_fragment_payload;
}

/* TLSInnerPlaintext adds the content type octet to the fragment. */
/**
 * @brief Apply TLS 1.3 max_fragment_length state.
 * @internal
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] code Code.
 */
static void tls13_mfl_apply(tls13_context_t *ctx, uint8_t code)
{
    ctx->max_fragment_payload = (uint16_t)tls13_mfl_payload(code);
    ctx->record_size_limit_send = (uint16_t)(ctx->max_fragment_payload + 1U);
}

/**
 * @brief Write TLS 1.3 max_fragment_length state.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] code Code.
 */
static void tls13_mfl_write(uint8_t *out, uint8_t code)
{
    out[0] = 0x00U;
    out[1] = (uint8_t)TLS_EXTENSION_MAX_FRAGMENT_LENGTH;
    out[2] = 0x00U;
    out[3] = 0x01U;
    out[4] = code;
}

/**
 * @brief Client: reset the negotiation and write the ClientHello extension.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_mfl_write_client_hello(tls13_context_t *ctx, uint8_t *out, uint32_t out_max)
{
    if(ctx == NULL) {
        return 0U;
    }
    ctx->max_fragment_payload = 0U;
    if((ctx->max_fragment_length_code == 0U) || (out_max < TLS13_MFL_EXT_LEN)) {
        return 0U;
    }
    tls13_mfl_write(out, ctx->max_fragment_length_code);
    return TLS13_MFL_EXT_LEN;
}

/**
 * @brief Server: take the client's request unless record_size_limit was negotiated.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] rsl_negotiated Record_size_limit negotiated.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_mfl_server_process(tls13_context_t *ctx, int rsl_negotiated)
{
    tls_extension_t *ext = NULL;

    if((ctx == NULL) || (ctx->hs == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->max_fragment_payload = 0U;
    /* RFC 8449 Section 5: max_fragment_length is ignored when record_size_limit is present. */
    int reject = (rsl_negotiated != 0) ? 1 : 0;
    if(reject == 0) {
        reject = ((noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_MAX_FRAGMENT_LENGTH, &ext) !=
                   NOXTLS_RETURN_SUCCESS) ||
                  (ext == NULL)) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((ext->length != 1U) || (ext->data == NULL)) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    if(tls13_mfl_payload(ext->data[0]) == 0U) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER; /* RFC 6066 Section 4 */
    }
    tls13_mfl_apply(ctx, ext->data[0]);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: write the EncryptedExtensions echo; returns the bytes written.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_mfl_write_server(const tls13_context_t *ctx, uint8_t *out, uint32_t out_max)
{
    uint8_t code = 1U;

    if((ctx == NULL) || (ctx->max_fragment_payload == 0U) || (out_max < TLS13_MFL_EXT_LEN)) {
        return 0U;
    }
    while((code < 4U) && (tls13_mfl_payload(code) != (uint32_t)ctx->max_fragment_payload)) {
        code++;
    }
    tls13_mfl_write(out, code);
    return TLS13_MFL_EXT_LEN;
}

/**
 * @brief Client: validate and apply the echo of the EncryptedExtensions.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] rsl_negotiated Record_size_limit negotiated.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_mfl_client_process(tls13_context_t *ctx, int rsl_negotiated)
{
    tls_extension_t *ext = NULL;

    if((ctx == NULL) || (ctx->hs == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_MAX_FRAGMENT_LENGTH, &ext) !=
        NOXTLS_RETURN_SUCCESS) || (ext == NULL)) {
        return NOXTLS_RETURN_SUCCESS; /* declined */
    }
    /* RFC 6066: the echo must equal the request; RFC 8449: never together with RSL. */
    if((rsl_negotiated != 0) || (ext->length != 1U) || (ext->data == NULL) ||
       (ext->data[0] != ctx->max_fragment_length_code)) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    tls13_mfl_apply(ctx, ext->data[0]);
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH */

#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT && NOXTLS_FEATURE_TLS12

/**
 * @brief RFC 8449 record_size_limit for TLS 1.2 / DTLS 1.2: largest plaintext this endpoint wants to receive (64..16384). A client offers the extension when the limit is set (0 disables). A server built with NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT answers every offer, with this value or the largest record it can receive, and then ignores max_fragment_length (RFC 8449 Section 5).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] limit Limit.
 * @return NOXTLS_RETURN_INVALID_PARAM for a value out of range.
 */
noxtls_return_t noxtls_tls12_set_record_size_limit(tls12_context_t *ctx, uint16_t limit)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((limit != 0U) && (((uint32_t)limit < TLS_RECORD_SIZE_LIMIT_MINIMUM) ||
                         ((uint32_t)limit > TLS12_RECORD_SIZE_LIMIT_MAXIMUM))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->record_size_limit = limit;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief 1 when record_size_limit was negotiated on the connection, else 0.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
uint8_t noxtls_tls12_record_size_limit_negotiated(const tls12_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->record_size_limit_rx != 0U)) ? 1U : 0U;
}

/* The limit this endpoint advertises: the configured one, within what it can receive. */
/**
 * @brief Handle TLS 1.2 record_size_limit own.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
static uint16_t tls12_rsl_own(const tls12_context_t *ctx)
{
    uint32_t limit = noxtls_tls_record_max(&ctx->base.base);

    if(limit > TLS12_RECORD_SIZE_LIMIT_MAXIMUM) {
        limit = TLS12_RECORD_SIZE_LIMIT_MAXIMUM;
    }
    if((ctx->record_size_limit != 0U) && ((uint32_t)ctx->record_size_limit < limit)) {
        limit = (uint32_t)ctx->record_size_limit;
    }
    return (uint16_t)limit;
}

/**
 * @brief Write TLS 1.2 record_size_limit state.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] limit Limit.
 */
static void tls12_rsl_write(uint8_t *out, uint16_t limit)
{
    out[0] = 0x00U;
    out[1] = (uint8_t)TLS_EXTENSION_RECORD_SIZE_LIMIT;
    out[2] = 0x00U;
    out[3] = 0x02U;
    out[4] = (uint8_t)(limit >> 8U);
    out[5] = (uint8_t)(limit & 0xFFU);
}

/**
 * @brief Client: reset the negotiation and write the ClientHello extension.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls12_rsl_write_client_hello(tls12_context_t *ctx, uint8_t *out, uint32_t out_max)
{
    if(ctx == NULL) {
        return 0U;
    }
    ctx->record_size_limit_rx = 0U;
    if((ctx->record_size_limit == 0U) || (out_max < TLS12_RSL_EXT_LEN)) {
        return 0U;
    }
    tls12_rsl_write(out, tls12_rsl_own(ctx));
    return TLS12_RSL_EXT_LEN;
}

/* Limit what is sent to the peer's value and what is accepted to the advertised one. */
/**
 * @brief Apply TLS 1.2 record_size_limit state.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_rsl_apply(tls12_context_t *ctx, const uint8_t *data, uint32_t len)
{
    uint32_t peer;

    if((data == NULL) || (len != 2U)) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    peer = ((uint32_t)data[0] << 8U) | (uint32_t)data[1];
    if(peer < TLS_RECORD_SIZE_LIMIT_MINIMUM) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    if(peer > noxtls_tls_record_max(&ctx->base.base)) {
        peer = noxtls_tls_record_max(&ctx->base.base);
    }
    ctx->max_record_payload = (uint16_t)peer;
    ctx->record_size_limit_rx = tls12_rsl_own(ctx);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: negotiate from the parsed ClientHello extensions; drops max_fragment_length.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_rsl_server_process(tls12_context_t *ctx)
{
    tls_extension_t *ext = NULL;
    noxtls_return_t rc;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->record_size_limit_rx = 0U;
    if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_RECORD_SIZE_LIMIT, &ext) !=
        NOXTLS_RETURN_SUCCESS) || (ext == NULL)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    rc = tls12_rsl_apply(ctx, ext->data, (uint32_t)ext->length);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* RFC 8449 Section 5: a max_fragment_length offered next to it is ignored. */
        ctx->max_fragment_length_code = 0U;
    }
    return rc;
}

/**
 * @brief Server: write the ServerHello extension (TLS12_RSL_EXT_LEN bytes).
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 */
void tls12_rsl_write_server_hello(const tls12_context_t *ctx, uint8_t *out)
{
    tls12_rsl_write(out, ctx->record_size_limit_rx);
}

/**
 * @brief Client downgraded from a TLS 1.3 ClientHello: what that ClientHello offered is what the TLS 1.2 ServerHello may answer. Takes record_size_limit from it.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] client_hello Client hello.
 * @param[in] len Length of the input data in bytes.
 */
void tls12_rsl_note_offered(tls12_context_t *ctx, const uint8_t *client_hello, uint32_t len)
{
    uint32_t off = 4U + 2U + 32U; /* handshake header, legacy_version, random */
    uint32_t n;

    if((ctx == NULL) || (client_hello == NULL) || (len < (off + 1U))) {
        return;
    }
    off += 1U + (uint32_t)client_hello[off]; /* legacy_session_id */
    if((off + 2U) > len) {
        return;
    }
    n = ((uint32_t)client_hello[off] << 8U) | (uint32_t)client_hello[off + 1U];
    off += 2U + n; /* cipher_suites */
    if((off + 1U) > len) {
        return;
    }
    off += 1U + (uint32_t)client_hello[off]; /* compression methods */
    off += 2U; /* extensions length */
    while((off + 4U) <= len) {
        const uint32_t type = ((uint32_t)client_hello[off] << 8U) | (uint32_t)client_hello[off + 1U];
        n = ((uint32_t)client_hello[off + 2U] << 8U) | (uint32_t)client_hello[off + 3U];
        off += 4U;
        if(n > (len - off)) {
            return;
        }
        if((type == (uint32_t)TLS_EXTENSION_RECORD_SIZE_LIMIT) && (n == 2U)) {
            uint32_t limit = ((uint32_t)client_hello[off] << 8U) | (uint32_t)client_hello[off + 1U];
            if(limit > TLS12_RECORD_SIZE_LIMIT_MAXIMUM) {
                limit = TLS12_RECORD_SIZE_LIMIT_MAXIMUM;
            }
            ctx->record_size_limit = (uint16_t)limit;
        }
        off += n;
    }
}

/**
 * @brief Client: apply the ServerHello extension body.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_rsl_client_process(tls12_context_t *ctx, const uint8_t *data, uint32_t len)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return tls12_rsl_apply(ctx, data, len);
}
#endif /* NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT */

/* ISO C requires a translation unit to hold at least one declaration. */
typedef int noxtls_tls_record_limits_unit_t;

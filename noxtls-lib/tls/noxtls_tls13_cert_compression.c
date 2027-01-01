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
* File:    noxtls_tls13_cert_compression.c
* Summary: TLS 1.3 certificate compression (RFC 8879)
*
*****************************************************************************/
/**
 * @file noxtls_tls13_cert_compression.c
 * @brief TLS 1.3 certificate compression (RFC 8879) with application-supplied algorithms.
 */
#include "noxtls_tls13_cert_compression.h"

#if NOXTLS_FEATURE_TLS13_CERT_COMPRESSION && NOXTLS_FEATURE_TLS13
#include "common/noxtls_memory.h"
#include "noxtls_tls_common.h"

/* Handshake header (4), algorithm (2), uncompressed_length (3), compressed length (3). */
#define CERTCOMP_HEADER_LEN 12U

/**
 * @brief Handle certificate compression 24-bit.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] v V.
 */
static void certcomp_u24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 16U) & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)(v & 0xFFU);
}

/**
 * @brief Read certificate compression 24-bit.
 * @internal
 *
 * @param[in] p P.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t certcomp_read_u24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16U) | ((uint32_t)p[1] << 8U) | (uint32_t)p[2];
}

/**
 * @brief Accept a compressed peer Certificate (RFC 8879) with the listed algorithms, decompressed by @p decompress. A client offers them in its ClientHello, a server in its CertificateRequest. @p count 0 disables. TLS 1.3 and DTLS 1.3.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] algorithms Algorithms.
 * @param[in] count Count.
 * @param[in] decompress Decompress.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls13_set_certificate_decompression(tls13_context_t *ctx, const uint16_t *algorithms,
                                                           uint32_t count,
                                                           noxtls_tls13_cert_decompress_cb_t decompress,
                                                           void *user_data)
{
    uint32_t i;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(count > NOXTLS_TLS13_CERT_COMPRESSION_ALGORITHMS_MAX) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((count != 0U) && ((algorithms == NULL) || (decompress == NULL))) {
        return NOXTLS_RETURN_NULL;
    }
    for(i = 0U; i < count; i++) {
        if(algorithms[i] == 0U) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        ctx->cert_decompress_algorithms[i] = algorithms[i];
    }
    ctx->cert_decompress_count = (uint8_t)count;
    ctx->cert_decompress = (count != 0U) ? decompress : NULL;
    ctx->cert_decompress_data = user_data;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Compress the own Certificate with @p compress when the peer offers @p algorithm: the server's in answer to the ClientHello, the client's in answer to a CertificateRequest (also post-handshake). NULL disables.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] algorithm Algorithm.
 * @param[in] compress Compress.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls13_set_certificate_compression(tls13_context_t *ctx, uint16_t algorithm,
                                                         noxtls_tls13_cert_compress_cb_t compress,
                                                         void *user_data)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((compress != NULL) && (algorithm == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->cert_compress_algorithm = (compress != NULL) ? algorithm : 0U;
    ctx->cert_compress = compress;
    ctx->cert_compress_data = user_data;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Write the compress_certificate extension when a decompressor is set: in the client's ClientHello and in the server's CertificateRequest.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_certcomp_write_offer(const tls13_context_t *ctx, uint8_t *out, uint32_t out_max)
{
    uint32_t n;
    uint32_t i;

    if((ctx == NULL) || (ctx->cert_decompress == NULL)) {
        return 0U;
    }
    n = 2U * (uint32_t)ctx->cert_decompress_count;
    if(out_max < (5U + n)) {
        return 0U;
    }
    out[0] = 0x00U;
    out[1] = (uint8_t)TLS_EXTENSION_COMPRESS_CERTIFICATE;
    out[2] = 0x00U;
    out[3] = (uint8_t)(1U + n);
    out[4] = (uint8_t)n;
    for(i = 0U; i < (uint32_t)ctx->cert_decompress_count; i++) {
        out[5U + (2U * i)] = (uint8_t)(ctx->cert_decompress_algorithms[i] >> 8U);
        out[6U + (2U * i)] = (uint8_t)(ctx->cert_decompress_algorithms[i] & 0xFFU);
    }
    return 5U + n;
}

/**
 * @brief 1 or 0 as the extension body lists @p algorithm; -1 when the body is malformed.
 *
 * @param[in] body Body.
 * @param[in] len Length of the input data in bytes.
 * @param[in] algorithm Algorithm.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_certcomp_list_has(const uint8_t *body, uint32_t len, uint16_t algorithm)
{
    uint32_t i;
    int found = 0;

    /* CertificateCompressionAlgorithm algorithms<2..2^8-2> (RFC 8879 3). */
    if((body == NULL) || (len < 3U) || ((uint32_t)body[0] != (len - 1U)) || ((body[0] % 2U) != 0U)) {
        return -1;
    }
    for(i = 1U; (i + 1U) < len; i += 2U) {
        if((uint16_t)(((uint16_t)body[i] << 8U) | (uint16_t)body[i + 1U]) == algorithm) {
            found = 1;
        }
    }
    return found;
}

/**
 * @brief Server: 1 when the ClientHello lists the configured compression algorithm.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_certcomp_client_hello_offers(const tls13_context_t *ctx)
{
    tls_extension_t *ext = NULL;

    if((ctx == NULL) || (ctx->hs == NULL)) {
        return 0;
    }
    if((noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_COMPRESS_CERTIFICATE, &ext) !=
        NOXTLS_RETURN_SUCCESS) || (ext == NULL)) {
        return 0;
    }
    return (tls13_certcomp_list_has(ext->data, (uint32_t)ext->length, ctx->cert_compress_algorithm) == 1) ? 1 : 0;
}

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
                                        uint32_t msg_len, uint8_t **out, uint32_t *out_len)
{
    uint8_t *buf;
    uint32_t body_len;
    uint32_t produced = 0U;
    noxtls_return_t rc;

    if((ctx == NULL) || (msg == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out = NULL;
    *out_len = 0U;
    if((ctx->cert_compress == NULL) || (offered == 0) || (msg_len <= CERTCOMP_HEADER_LEN)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    body_len = msg_len - 4U;
    /* The output is only used when it is shorter than the message it replaces. */
    buf = (uint8_t *)NOXTLS_MALLOC(msg_len);
    if(buf == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = ctx->cert_compress(ctx->cert_compress_data, &msg[4], body_len, &buf[CERTCOMP_HEADER_LEN],
                            msg_len - CERTCOMP_HEADER_LEN, &produced);
    if((rc != NOXTLS_RETURN_SUCCESS) || (produced == 0U) || (produced >= (msg_len - CERTCOMP_HEADER_LEN))) {
        (void)noxtls_free(buf);
        return NOXTLS_RETURN_SUCCESS; /* send uncompressed */
    }
    buf[0] = TLS13_HANDSHAKE_COMPRESSED_CERTIFICATE;
    certcomp_u24(&buf[1], (CERTCOMP_HEADER_LEN - 4U) + produced);
    buf[4] = (uint8_t)(ctx->cert_compress_algorithm >> 8U);
    buf[5] = (uint8_t)(ctx->cert_compress_algorithm & 0xFFU);
    certcomp_u24(&buf[6], body_len);
    certcomp_u24(&buf[9], produced);
    *out = buf;
    *out_len = CERTCOMP_HEADER_LEN + produced;
    return NOXTLS_RETURN_SUCCESS;
}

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
                                      uint8_t *alert)
{
    const uint8_t *in;
    uint16_t algorithm;
    uint32_t plain_len;
    uint32_t in_len;
    uint32_t produced = 0U;
    uint8_t *plain;
    uint32_t i;
    int offered = 0;

    if((ctx == NULL) || (msg == NULL) || (*msg == NULL) || (msg_len == NULL) || (alert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    in = *msg;
    /* RFC 8879 4: an unexpected or undecodable message is bad_certificate. */
    *alert = TLS_ALERT_BAD_CERTIFICATE;
    if((ctx->cert_decompress == NULL) || (*msg_len <= CERTCOMP_HEADER_LEN)) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    algorithm = (uint16_t)(((uint16_t)in[4] << 8U) | (uint16_t)in[5]);
    for(i = 0U; i < (uint32_t)ctx->cert_decompress_count; i++) {
        if(ctx->cert_decompress_algorithms[i] == algorithm) {
            offered = 1;
        }
    }
    if(offered == 0) {
        *alert = TLS_ALERT_ILLEGAL_PARAMETER;
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    plain_len = certcomp_read_u24(&in[6]);
    in_len = certcomp_read_u24(&in[9]);
    /* Bounded before any allocation: the declared size is chosen by the peer. */
    if((in_len == 0U) || (in_len != (*msg_len - CERTCOMP_HEADER_LEN)) || (plain_len == 0U) ||
       (plain_len > ((uint32_t)TLS_MAX_HANDSHAKE_SIZE - 4U))) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    plain = (uint8_t *)NOXTLS_MALLOC(plain_len + 4U);
    if(plain == NULL) {
        *alert = TLS_ALERT_INTERNAL_ERROR;
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if((ctx->cert_decompress(ctx->cert_decompress_data, algorithm, &in[CERTCOMP_HEADER_LEN], in_len, &plain[4],
                             plain_len, &produced) != NOXTLS_RETURN_SUCCESS) || (produced != plain_len)) {
        (void)noxtls_free(plain);
        return NOXTLS_RETURN_BAD_DATA;
    }
    plain[0] = TLS_HANDSHAKE_CERTIFICATE;
    certcomp_u24(&plain[1], plain_len);
    (void)noxtls_free(*msg);
    *msg = plain;
    *msg_len = plain_len + 4U;
    return NOXTLS_RETURN_SUCCESS;
}
#else
/* ISO C requires a translation unit to hold at least one declaration. */
typedef int noxtls_tls13_cert_compression_unused_t;
#endif /* NOXTLS_FEATURE_TLS13_CERT_COMPRESSION && NOXTLS_FEATURE_TLS13 */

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
* File:    noxtls_tls13_stapling.c
* Summary: TLS 1.3 and DTLS 1.3 OCSP stapling
*
*****************************************************************************/
/**
 * @file noxtls_tls13_stapling.c
 * @brief TLS 1.3 / DTLS 1.3 OCSP stapling.
 */
#include "noxtls_tls13_stapling.h"

#if NOXTLS_FEATURE_TLS13_OCSP_STAPLING && NOXTLS_FEATURE_TLS13
#include "certs/noxtls_ocsp.h"
#include "certs/noxtls_x509.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "noxtls_tls_common.h"

/* CertificateStatusType ocsp (RFC 6066 Section 8). */
#define TLS13_STATUS_TYPE_OCSP 1U

/**
 * @brief Handle stapling 24-bit.
 * @internal
 *
 * @param[in] p P.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t stapling_u24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16U) | ((uint32_t)p[1] << 8U) | (uint32_t)p[2];
}

/**
 * @brief Handle stapling 16-bit.
 * @internal
 *
 * @param[in] p P.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t stapling_u16(const uint8_t *p)
{
    return ((uint32_t)p[0] << 8U) | (uint32_t)p[1];
}

/**
 * @brief Client: ask the server to staple an OCSP response (status_request, RFC 8446 Section 4.4.2.1). A stapled response is verified against the server certificate with noxtls_ocsp_verify_response_find_issuer(); a revoked or unverifiable response fails the handshake. A server that sends no response is accepted. Call before connect. Also applies to DTLS 1.3 (NOXTLS_FEATURE_TLS13_OCSP_STAPLING).
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 */
void noxtls_tls13_set_client_request_ocsp_status(tls13_context_t *ctx, int enable)
{
    if(ctx != NULL) {
        ctx->client_request_ocsp_status = (enable != 0) ? 1U : 0U;
    }
}

/**
 * @brief Server: OCSPResponse DER stapled to the leaf CertificateEntry when the client asks. The buffer is not copied and must outlive the handshake; NULL/0 clears it. The response must belong to the certificate the connection presents.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] ocsp_der OCSP DER.
 * @param[in] ocsp_len OCSP length.
 * @return NOXTLS_RETURN_INVALID_PARAM when the response does not fit the extension.
 */
noxtls_return_t noxtls_tls13_set_server_ocsp_response(tls13_context_t *ctx, const uint8_t *ocsp_der,
                                                      uint32_t ocsp_len)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    /* The extension body (status type, 24-bit length, response) has a 16-bit length, and so
     * does the CertificateEntry extensions block around it. */
    if(((ocsp_der == NULL) && (ocsp_len != 0U)) || (ocsp_len > (0xFFFFU - 8U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->server_ocsp_response = ocsp_der;
    ctx->server_ocsp_response_len = ocsp_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: the verified stapled response of the current connection.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[in,out] ocsp_der OCSP DER.
 * @param[in,out] ocsp_len OCSP length.
 * @return NOXTLS_RETURN_FAILED when the server stapled none.
 */
noxtls_return_t noxtls_tls13_get_peer_ocsp_response(const tls13_context_t *ctx, const uint8_t **ocsp_der,
                                                    uint32_t *ocsp_len)
{
    if((ctx == NULL) || (ocsp_der == NULL) || (ocsp_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *ocsp_der = ctx->peer_ocsp_response;
    *ocsp_len = ctx->peer_ocsp_response_len;
    return (ctx->peer_ocsp_response != NULL) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

/**
 * @brief Release the stored peer response.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 */
void tls13_stapling_free(tls13_context_t *ctx)
{
    if(ctx != NULL) {
        (void)noxtls_free(ctx->peer_ocsp_response);
        ctx->peer_ocsp_response = NULL;
        ctx->peer_ocsp_response_len = 0U;
    }
}

/**
 * @brief Client: write the status_request extension when requested; returns the bytes written.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_stapling_write_client_hello(const tls13_context_t *ctx, uint8_t *out, uint32_t out_max)
{
    /* status_request(5), length 5: ocsp, empty responder_id_list, empty request_extensions. */
    static const uint8_t ext[TLS13_STATUS_REQUEST_EXT_LEN] = {
        0x00U, 0x05U, 0x00U, 0x05U, TLS13_STATUS_TYPE_OCSP, 0x00U, 0x00U, 0x00U, 0x00U
    };

    if((ctx == NULL) || (ctx->client_request_ocsp_status == 0U) || (out_max < TLS13_STATUS_REQUEST_EXT_LEN)) {
        return 0U;
    }
    noxtls_copy_u8(out, (size_t)out_max, ext, sizeof(ext));
    return TLS13_STATUS_REQUEST_EXT_LEN;
}

/* 1 when the ClientHello carried status_request of type ocsp. */
/**
 * @brief Handle stapling client asked.
 * @internal
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int stapling_client_asked(const tls13_context_t *ctx)
{
    tls_extension_t *ext = NULL;

    int matched = (ctx->hs != NULL) ? 1 : 0;
    if(matched != 0) {
        matched = ((noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_STATUS_REQUEST, &ext) ==
                    NOXTLS_RETURN_SUCCESS) &&
                   (ext != NULL) &&
                   (ext->data != NULL) &&
                   (ext->length >= 5U) &&
                   (ext->data[0] == TLS13_STATUS_TYPE_OCSP)) ? 1 : 0;
    }
    return matched;
}

/**
 * @brief Server: length of the leaf CertificateEntry extensions (0 when the client did not ask or no response is configured).
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_stapling_server_ext_len(const tls13_context_t *ctx)
{
    int reject = ((ctx == NULL) ||
                  (ctx->server_ocsp_response == NULL) ||
                  (ctx->server_ocsp_response_len == 0U)) ? 1 : 0;
    if(reject == 0) {
        reject = (stapling_client_asked(ctx) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return 0U;
    }
    /* Extension header (4), status_type (1), response length (3). */
    return ctx->server_ocsp_response_len + 8U;
}

/**
 * @brief Server: write the leaf CertificateEntry extensions (tls13_stapling_server_ext_len() bytes).
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 */
void tls13_stapling_write_server_ext(const tls13_context_t *ctx, uint8_t *out)
{
    const uint32_t len = ctx->server_ocsp_response_len;

    out[0] = 0x00U;
    out[1] = (uint8_t)TLS_EXTENSION_STATUS_REQUEST;
    out[2] = (uint8_t)(((len + 4U) >> 8U) & 0xFFU);
    out[3] = (uint8_t)((len + 4U) & 0xFFU);
    out[4] = TLS13_STATUS_TYPE_OCSP;
    out[5] = (uint8_t)((len >> 16U) & 0xFFU);
    out[6] = (uint8_t)((len >> 8U) & 0xFFU);
    out[7] = (uint8_t)(len & 0xFFU);
    noxtls_copy_u8(&out[8], (size_t)len, ctx->server_ocsp_response, (size_t)len);
}

/* Verify the response for the leaf; @p issuer_der is the second certificate of the list. */
/**
 * @brief Verify stapling state.
 * @internal
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[in] ocsp OCSP.
 * @param[in] ocsp_len OCSP length.
 * @param[in] issuer_der Issuer DER.
 * @param[in] issuer_len Issuer length.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t stapling_verify(const tls13_context_t *ctx, const uint8_t *ocsp, uint32_t ocsp_len,
                                       const uint8_t *issuer_der, uint32_t issuer_len, uint8_t *alert)
{
    const x509_certificate_t *leaf = (const x509_certificate_t *)ctx->server_cert_parsed;
    x509_certificate_t *issuer = NULL;
    noxtls_ocsp_result_t result;
    noxtls_return_t rc;

    if((leaf == NULL) || (leaf->parsed == 0U)) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(issuer_der != NULL) {
        issuer = (x509_certificate_t *)NOXTLS_MALLOC(sizeof(*issuer));
        if(issuer == NULL) {
            *alert = TLS_ALERT_INTERNAL_ERROR;
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        (void)noxtls_x509_certificate_init(issuer);
        if(noxtls_x509_certificate_parse_der_nocopy(issuer, issuer_der, issuer_len) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_x509_certificate_free(issuer);
            (void)noxtls_free(issuer);
            issuer = NULL;
        }
    }
    rc = noxtls_ocsp_verify_response_find_issuer(ocsp, ocsp_len, leaf, issuer, NULL, &result);
    if(issuer != NULL) {
        (void)noxtls_x509_certificate_free(issuer);
        (void)noxtls_free(issuer);
    }
    if(rc == NOXTLS_RETURN_CERT_REVOKED) {
        *alert = TLS_ALERT_CERTIFICATE_REVOKED;
    } else if(rc != NOXTLS_RETURN_SUCCESS) {
        rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
    } else {
        /* MISRA 15.7: verified good */
    }
    return rc;
}

/*
 * The server need not send the trust anchor (RFC 8446 4.4.2), so for a leaf an anchor issued
 * directly the issuer is only in the client's own trust configuration: the verify policy or the
 * global store, and the CA lookup callback. @p issuer_der receives a copy to be freed.
 */
/**
 * @brief Handle stapling trusted issuer.
 * @internal
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] issuer_der Issuer DER.
 * @param[in,out] issuer_len Issuer length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t stapling_trusted_issuer(const tls13_context_t *ctx, uint8_t **issuer_der,
                                               uint32_t *issuer_len)
{
    const x509_certificate_t *leaf = (const x509_certificate_t *)ctx->server_cert_parsed;
    noxtls_x509_verify_params_t params;
    noxtls_x509_path_t *path;
    noxtls_return_t rc;

    if((leaf == NULL) || (leaf->parsed == 0U)) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    path = (noxtls_x509_path_t *)NOXTLS_CALLOC(1U, sizeof(noxtls_x509_path_t));
    if(path == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_secure_zero(&params, sizeof(params));
    params.policy = ctx->server_verify_policy;
    params.required_eku = X509_EKU_SERVER_AUTH;
    params.crl = ctx->verify_crl;
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    if(ctx->app_hooks != NULL) {
        params.ca_lookup = &ctx->app_hooks->ca_lookup;
    }
#endif
    params.path = path;
    rc = noxtls_x509_verify_cert_path_issuer(leaf, NULL, &params, issuer_der, issuer_len);
    noxtls_x509_path_free(path);
    (void)noxtls_free(path);
    return rc;
}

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
                                                 uint32_t list_len, uint8_t *alert)
{
    uint32_t off;
    uint32_t end;
    uint32_t cert_len;
    uint32_t ext_len;
    const uint8_t *ocsp = NULL;
    uint32_t ocsp_len = 0U;
    const uint8_t *issuer = NULL;
    uint32_t issuer_len = 0U;
    noxtls_return_t rc;

    if((ctx == NULL) || (list == NULL) || (alert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *alert = TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;
    tls13_stapling_free(ctx);
    if(list_len < 5U) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    cert_len = stapling_u24(list);
    if((cert_len > (list_len - 5U))) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    off = 3U + cert_len;
    ext_len = stapling_u16(&list[off]);
    off += 2U;
    if(ext_len > (list_len - off)) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    end = off + ext_len;
    while(off < end) {
        uint32_t type;
        uint32_t len;
        if((end - off) < 4U) {
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        type = stapling_u16(&list[off]);
        len = stapling_u16(&list[off + 2U]);
        off += 4U;
        if(len > (end - off)) {
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        if(type == (uint32_t)TLS_EXTENSION_STATUS_REQUEST) {
            /* RFC 8446 4.4.2: only in answer to our status_request, and only once. */
            if((ctx->client_request_ocsp_status == 0U) || (ocsp != NULL)) {
                *alert = (ocsp != NULL) ? (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER :
                         (uint8_t)TLS_ALERT_UNSUPPORTED_EXTENSION;
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            if((len < 5U) || (list[off] != TLS13_STATUS_TYPE_OCSP) || (stapling_u24(&list[off + 1U]) != (len - 4U))) {
                *alert = TLS_ALERT_DECODE_ERROR;
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            ocsp = &list[off + 4U];
            ocsp_len = len - 4U;
        }
        off += len;
    }
    if(ocsp == NULL) {
        return NOXTLS_RETURN_SUCCESS; /* The server may omit the response. */
    }
    if((list_len - end) >= 3U) {
        issuer_len = stapling_u24(&list[end]);
        if((issuer_len > 0U) && (issuer_len <= (list_len - end - 3U))) {
            issuer = &list[end + 3U];
        }
    }
    rc = stapling_verify(ctx, ocsp, ocsp_len, issuer, issuer_len, alert);
    if(rc == NOXTLS_RETURN_CERT_VERIFY_FAILED) {
        uint8_t *anchor = NULL;
        uint32_t anchor_len = 0U;
        noxtls_return_t path_rc = stapling_trusted_issuer(ctx, &anchor, &anchor_len);

        if(path_rc == NOXTLS_RETURN_SUCCESS) {
            rc = stapling_verify(ctx, ocsp, ocsp_len, anchor, anchor_len, alert);
            (void)noxtls_free(anchor);
        } else if(path_rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
            *alert = TLS_ALERT_INTERNAL_ERROR;
            rc = path_rc;
        } else {
            /* MISRA 15.7: no trusted issuer; the response stays unverified */
        }
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->peer_ocsp_response = (uint8_t *)NOXTLS_MALLOC(ocsp_len);
    if(ctx->peer_ocsp_response == NULL) {
        *alert = TLS_ALERT_INTERNAL_ERROR;
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(ctx->peer_ocsp_response, (size_t)ocsp_len, ocsp, (size_t)ocsp_len);
    ctx->peer_ocsp_response_len = ocsp_len;
    return NOXTLS_RETURN_SUCCESS;
}
#else
/* ISO C requires a translation unit to hold at least one declaration. */
typedef int noxtls_tls13_stapling_unused_t;
#endif /* NOXTLS_FEATURE_TLS13_OCSP_STAPLING && NOXTLS_FEATURE_TLS13 */

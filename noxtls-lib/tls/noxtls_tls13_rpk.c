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
* File:    noxtls_tls13_rpk.c
* Summary: RFC 7250 raw public keys in TLS 1.3 and DTLS 1.3
*
*****************************************************************************/
/**
 * @file noxtls_tls13_rpk.c
 * @brief RFC 7250 raw public keys in TLS 1.3 / DTLS 1.3.
 *
 * A raw public key carries no chain or name, so it is only accepted when the application
 * configured the exact SubjectPublicKeyInfo it expects from the peer.
 */
#include "noxtls_tls13_rpk.h"

#if NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY && NOXTLS_FEATURE_TLS13
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "noxtls_tls_common.h"

/* Server extension_data: the selected CertificateType. */
/**
 * @brief Write RPK selected.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] type Type.
 */
static void rpk_write_selected(uint8_t *out, uint16_t type)
{
    out[0] = 0x00U;
    out[1] = (uint8_t)type;
    out[2] = 0x00U;
    out[3] = 0x01U;
    out[4] = TLS_CERT_TYPE_RAW_PUBLIC_KEY;
}

/* Client extension_data: a list holding only RawPublicKey. */
/**
 * @brief Write RPK offer.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] type Type.
 */
static void rpk_write_offer(uint8_t *out, uint16_t type)
{
    out[0] = 0x00U;
    out[1] = (uint8_t)type;
    out[2] = 0x00U;
    out[3] = 0x02U;
    out[4] = 0x01U;
    out[5] = TLS_CERT_TYPE_RAW_PUBLIC_KEY;
}

/* 1: the extension offers RawPublicKey, 0: absent or not offered, -1: malformed. */
/**
 * @brief Handle RPK client offers.
 * @internal
 *
 * @param[in,out] extensions Extensions.
 * @param[in] type Type.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int rpk_client_offers(tls_extensions_t *extensions, uint16_t type)
{
    tls_extension_t *ext = NULL;
    uint32_t i;
    int offered = 0;

    if((noxtls_tls_find_extension(extensions, type, &ext) != NOXTLS_RETURN_SUCCESS) || (ext == NULL)) {
        return 0;
    }
    if((ext->data == NULL) || (ext->length < 2U) || ((uint32_t)ext->data[0] != ((uint32_t)ext->length - 1U))) {
        return -1;
    }
    for(i = 1U; i < (uint32_t)ext->length; i++) {
        if(ext->data[i] == TLS_CERT_TYPE_RAW_PUBLIC_KEY) {
            offered = 1;
        }
    }
    return offered;
}

/**
 * @brief RFC 7250: this endpoint authenticates with a raw public key. The certificate buffer given to the server or client certificate setters then holds the DER SubjectPublicKeyInfo (no chain); the private key setters are unchanged. A server so configured refuses clients that do not offer raw public keys. A client uses it for client authentication, only with a server that asks for a raw key.
 *
 * This setting does not lift the server-name requirement: only a raw-public-key client with
 * a pinned peer key needs no server name (noxtls_tls13_set_expected_peer_raw_public_key()).
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls13_set_use_raw_public_key(tls13_context_t *ctx, int enable)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->rpk_use_own = (enable != 0) ? 1U : 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief RFC 7250: accept a raw public key from the peer only if it equals this DER SubjectPublicKeyInfo (compared exactly; not copied, keep it alive; NULL/0 clears).
 *
 * A client offers only RawPublicKey as server certificate type and fails the handshake if
 * the server answers with anything else; hostname and chain checks do not apply. A server
 * that requests client authentication (noxtls_tls13_request_client_auth() /
 * require_client_auth()) asks the client for its raw key.
 *
 * A raw-public-key client with a pinned peer key needs no server name.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] spki SubjectPublicKeyInfo.
 * @param[in] spki_len SubjectPublicKeyInfo length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls13_set_expected_peer_raw_public_key(tls13_context_t *ctx, const uint8_t *spki,
                                                              uint32_t spki_len)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(((spki == NULL) && (spki_len != 0U)) || (spki_len > 0xFFFFU)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->rpk_expected_peer = (spki_len != 0U) ? spki : NULL;
    ctx->rpk_expected_peer_len = spki_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: reset the negotiation and write the certificate type extensions.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_rpk_write_client_hello(tls13_context_t *ctx, uint8_t *out, uint32_t out_max)
{
    uint32_t n = 0U;

    if((ctx == NULL) || (out_max < TLS13_RPK_CLIENT_HELLO_LEN)) {
        return 0U;
    }
    ctx->rpk_own_negotiated = 0U;
    ctx->rpk_peer_negotiated = 0U;
    if(ctx->rpk_use_own != 0U) {
        rpk_write_offer(&out[n], (uint16_t)TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE);
        n += 6U;
    }
    if(ctx->rpk_expected_peer != NULL) {
        rpk_write_offer(&out[n], (uint16_t)TLS_EXTENSION_SERVER_CERTIFICATE_TYPE);
        n += 6U;
    }
    return n;
}

/**
 * @brief Server: choose the certificate types from the ClientHello.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_rpk_server_process(tls13_context_t *ctx, uint8_t *alert)
{
    int server_type;
    int client_type;

    if((ctx == NULL) || (ctx->hs == NULL) || (alert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->rpk_own_negotiated = 0U;
    ctx->rpk_peer_negotiated = 0U;
    server_type = rpk_client_offers(&ctx->hs->client_extensions, TLS_EXTENSION_SERVER_CERTIFICATE_TYPE);
    client_type = rpk_client_offers(&ctx->hs->client_extensions, TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE);
    if((server_type < 0) || (client_type < 0)) {
        *alert = TLS_ALERT_DECODE_ERROR;
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    if(ctx->rpk_use_own != 0U) {
        /* The configured credential is a bare key: it cannot answer an X.509-only client. */
        if((server_type == 0) && (ctx->psk_in_use == 0U)) {
            *alert = TLS_ALERT_UNSUPPORTED_CERTIFICATE;
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        ctx->rpk_own_negotiated = 1U;
        ctx->server_cert_chain_count = 0U;
    }
    if((ctx->rpk_expected_peer != NULL) &&
       ((ctx->require_client_auth != 0U) || (ctx->request_client_auth != 0U))) {
        if(client_type == 0) {
            *alert = TLS_ALERT_UNSUPPORTED_CERTIFICATE;
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        ctx->rpk_peer_negotiated = 1U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: length of the EncryptedExtensions entries.
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t tls13_rpk_server_ext_len(const tls13_context_t *ctx)
{
    uint32_t n = 0U;

    if((ctx != NULL) && (ctx->psk_in_use == 0U)) {
        n += (ctx->rpk_own_negotiated != 0U) ? 5U : 0U;
        n += (ctx->rpk_peer_negotiated != 0U) ? 5U : 0U;
    }
    return n;
}

/**
 * @brief Server: write the EncryptedExtensions entries (tls13_rpk_server_ext_len() bytes).
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @param[out] out Output buffer.
 */
void tls13_rpk_write_server_ext(const tls13_context_t *ctx, uint8_t *out)
{
    uint32_t n = 0U;

    if(tls13_rpk_server_ext_len(ctx) == 0U) {
        return;
    }
    if(ctx->rpk_own_negotiated != 0U) {
        rpk_write_selected(&out[n], (uint16_t)TLS_EXTENSION_SERVER_CERTIFICATE_TYPE);
        n += 5U;
    }
    if(ctx->rpk_peer_negotiated != 0U) {
        rpk_write_selected(&out[n], (uint16_t)TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE);
    }
}

/* The server's choice in EncryptedExtensions: 1 RawPublicKey, 0 absent, -1 anything else. */
/**
 * @brief Handle RPK server selected.
 * @internal
 *
 * @param[in,out] extensions Extensions.
 * @param[in] type Type.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int rpk_server_selected(tls_extensions_t *extensions, uint16_t type)
{
    tls_extension_t *ext = NULL;

    if((noxtls_tls_find_extension(extensions, type, &ext) != NOXTLS_RETURN_SUCCESS) || (ext == NULL)) {
        return 0;
    }
    return ((ext->data != NULL) && (ext->length == 1U) && (ext->data[0] == TLS_CERT_TYPE_RAW_PUBLIC_KEY)) ? 1 : -1;
}

/**
 * @brief Client: validate the server's choice.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_rpk_client_process(tls13_context_t *ctx, uint8_t *alert)
{
    int server_type;
    int client_type;

    if((ctx == NULL) || (ctx->hs == NULL) || (alert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    server_type = rpk_server_selected(&ctx->hs->server_extensions, TLS_EXTENSION_SERVER_CERTIFICATE_TYPE);
    client_type = rpk_server_selected(&ctx->hs->server_extensions, TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE);
    if((server_type < 0) || (client_type < 0) || ((server_type != 0) && (ctx->rpk_expected_peer == NULL)) ||
       ((client_type != 0) && (ctx->rpk_use_own == 0U))) {
        *alert = TLS_ALERT_ILLEGAL_PARAMETER;
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    /* A pinned raw key was asked for: an X.509 answer is not accepted in its place. */
    if((ctx->rpk_expected_peer != NULL) && (server_type == 0) && (ctx->psk_in_use == 0U)) {
        *alert = TLS_ALERT_UNSUPPORTED_CERTIFICATE;
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    ctx->rpk_peer_negotiated = (server_type != 0) ? 1U : 0U;
    ctx->rpk_own_negotiated = (client_type != 0) ? 1U : 0U;
    if(ctx->rpk_own_negotiated != 0U) {
        ctx->client_cert_chain_count = 0U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Accept a peer Certificate message that carries a raw public key: the single entry must equal the expected SubjectPublicKeyInfo. Stores it as the peer certificate with a parsed public-key view for CertificateVerify.
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in] list List.
 * @param[in] list_len List length.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls13_rpk_recv_certificate(tls13_context_t *ctx, const uint8_t *list, uint32_t list_len,
                                           uint8_t *alert)
{
    int server;
    x509_certificate_t *parsed;
    uint8_t *copy;
    uint32_t spki_len;
    uint32_t ext_len;
    noxtls_return_t rc;

    if((ctx == NULL) || (list == NULL) || (alert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    server = (ctx->base.base.role == TLS_ROLE_SERVER) ? 1 : 0;
    *alert = TLS_ALERT_DECODE_ERROR;
    if(list_len < 5U) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    spki_len = ((uint32_t)list[0] << 16U) | ((uint32_t)list[1] << 8U) | (uint32_t)list[2];
    if((spki_len == 0U) || (spki_len > (list_len - 5U))) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    ext_len = ((uint32_t)list[3U + spki_len] << 8U) | (uint32_t)list[4U + spki_len];
    /* RFC 8446 4.4.2: one CertificateEntry for a raw public key. */
    if((5U + spki_len + ext_len) != list_len) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    *alert = TLS_ALERT_BAD_CERTIFICATE;
    int reject = ((ctx->rpk_expected_peer == NULL) ||
                  (spki_len != ctx->rpk_expected_peer_len)) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_ct_equal(&list[3], ctx->rpk_expected_peer, (size_t)spki_len) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    copy = (uint8_t *)NOXTLS_MALLOC(spki_len);
    parsed = (x509_certificate_t *)NOXTLS_MALLOC(sizeof(x509_certificate_t));
    if((copy == NULL) || (parsed == NULL)) {
        (void)noxtls_free(copy);
        (void)noxtls_free(parsed);
        *alert = TLS_ALERT_INTERNAL_ERROR;
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(copy, (size_t)spki_len, &list[3], (size_t)spki_len);
    rc = noxtls_x509_certificate_parse_spki(parsed, copy, spki_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(copy);
        (void)noxtls_free(parsed);
        return rc;
    }
    if(server != 0) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = copy;
        ctx->client_cert_len = spki_len;
        ctx->client_cert_parsed = parsed;
    } else {
        (void)noxtls_free(ctx->server_cert);
        ctx->server_cert = copy;
        ctx->server_cert_len = spki_len;
        ctx->server_cert_parsed = parsed;
    }
    return NOXTLS_RETURN_SUCCESS;
}
#else
/* ISO C requires a translation unit to hold at least one declaration. */
typedef int noxtls_tls13_rpk_unused_t;
#endif /* NOXTLS_FEATURE_TLS13_RAW_PUBLIC_KEY && NOXTLS_FEATURE_TLS13 */

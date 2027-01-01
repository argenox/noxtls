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
* File:    noxtls_tls_app.c
* Summary: Application callbacks and ALPN helpers shared by TLS 1.2 / 1.3
*
*****************************************************************************/

#include <stddef.h>

#include "noxtls_tls_app.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_time.h"

/** ALPN extension header: type, length and list length. */
#define TLS_APP_ALPN_HDR_LEN 6U

/**
 * @brief Internal: size of the client's ALPN extension (type and length included).
 *
 * @param[in] protocols NUL-terminated protocol names.
 * @param[in] count Number of names.
 * @param[out] ext_len Extension size; 0 when @p count is 0.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_INVALID_PARAM for a NULL or empty name, a name over 255 bytes or a list over NOXTLS_TLS_CLIENT_ALPN_MAX_LIST.
 */
noxtls_return_t noxtls_tls_app_client_alpn_size(const uint8_t * const *protocols, uint32_t count,
                                                uint32_t *ext_len)
{
    uint32_t i = 0U;
    uint32_t list_len = 0U;

    if(ext_len == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    *ext_len = 0U;
    if(count == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(protocols == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    for(i = 0U; i < count; i += 1U) {
        uint32_t len = 0U;
        if(protocols[i] == NULL) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        while((len <= NOXTLS_TLS_ALPN_MAX_PROTOCOL_LEN) && (protocols[i][len] != 0U)) {
            len += 1U;
        }
        if((len == 0U) || (len > NOXTLS_TLS_ALPN_MAX_PROTOCOL_LEN)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        list_len += 1U + len;
        if(list_len > NOXTLS_TLS_CLIENT_ALPN_MAX_LIST) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    *ext_len = TLS_APP_ALPN_HDR_LEN + list_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Internal: write the client's ALPN extension.
 *
 * @param[in,out] protocols Protocols.
 * @param[in] count Count.
 * @param[out] out Output buffer.
 * @param[in] cap Maximum capacity of the output buffer in bytes.
 * @return Bytes written; 0 when nothing is configured or @p cap is too small.
 */
uint32_t noxtls_tls_app_write_client_alpn(const uint8_t * const *protocols, uint32_t count,
                                          uint8_t *out, uint32_t cap)
{
    uint32_t total = 0U;
    uint32_t pos = TLS_APP_ALPN_HDR_LEN;
    uint32_t i = 0U;

    if(out == NULL) {
        return 0U;
    }
    if(noxtls_tls_app_client_alpn_size(protocols, count, &total) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    if((total == 0U) || (total > cap)) {
        return 0U;
    }
    out[0] = 0x00U;
    out[1] = (uint8_t)TLS_EXTENSION_APPLICATION_LAYER_PROTOCOL_NEGOTIATION;
    out[2] = (uint8_t)(((total - 4U) >> 8U) & 0xFFU);
    out[3] = (uint8_t)((total - 4U) & 0xFFU);
    out[4] = (uint8_t)(((total - TLS_APP_ALPN_HDR_LEN) >> 8U) & 0xFFU);
    out[5] = (uint8_t)((total - TLS_APP_ALPN_HDR_LEN) & 0xFFU);
    for(i = 0U; i < count; i += 1U) {
        uint32_t len = 0U;
        /* Bounded by the size computed above, even if the strings changed meanwhile. */
        while(((pos + 1U + len) < total) && (protocols[i][len] != 0U)) {
            out[pos + 1U + len] = protocols[i][len];
            len += 1U;
        }
        if(pos < total) {
            out[pos] = (uint8_t)len;
            pos += 1U + len;
        }
    }
    return (pos == total) ? total : 0U;
}

/**
 * @brief 1 when the NUL-terminated @p name is exactly @p len bytes equal to @p bytes.
 * @internal
 *
 * @param[in] name Name.
 * @param[in] bytes Bytes.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_app_name_equals(const uint8_t *name, const uint8_t *bytes, uint32_t len)
{
    uint32_t i = 0U;

    if(name == NULL) {
        return 0;
    }
    for(i = 0U; i < len; i += 1U) {
        if((name[i] == 0U) || (name[i] != bytes[i])) {
            return 0;
        }
    }
    return (name[len] == 0U) ? 1 : 0;
}

/**
 * @brief Internal: check the server's ALPN extension data and record the selected protocol. RFC 7301 3.1: exactly one protocol name, and it must be one the client offered.
 *
 * @param[in,out] protocols Protocols.
 * @param[in] count Count.
 * @param[in] ext_data Extension data.
 * @param[in] ext_len Extension length.
 * @param[out] selected Selected.
 * @param[in] selected_cap Selected capacity.
 * @param[in,out] selected_len Selected length.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR or NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER.
 */
noxtls_return_t noxtls_tls_app_check_server_alpn(const uint8_t * const *protocols, uint32_t count,
                                                 const uint8_t *ext_data, uint32_t ext_len,
                                                 uint8_t *selected, uint32_t selected_cap,
                                                 uint16_t *selected_len)
{
    uint32_t list_len = 0U;
    uint32_t name_len = 0U;
    uint32_t i = 0U;

    if((ext_data == NULL) || (selected == NULL) || (selected_len == NULL) || (ext_len < 4U)) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    *selected_len = 0U;
    list_len = ((uint32_t)ext_data[0] << 8U) | (uint32_t)ext_data[1];
    name_len = (uint32_t)ext_data[2];
    if(((list_len + 2U) != ext_len) || (name_len == 0U) || ((name_len + 1U) != list_len) ||
       (name_len > selected_cap)) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    for(i = 0U; (protocols != NULL) && (i < count); i += 1U) {
        if(tls_app_name_equals(protocols[i], &ext_data[3], name_len) != 0) {
            (void)noxtls_copy_u8(selected, (size_t)selected_cap, &ext_data[3], (size_t)name_len);
            *selected_len = (uint16_t)name_len;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
}

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS

/**
 * @brief Internal: 1 when @p hooks changes certificate verification.
 *
 * @param[in] hooks Hooks.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_app_has_verify_hooks(const noxtls_tls_app_hooks_t *hooks)
{
    return ((hooks != NULL) && ((hooks->verify_callback != NULL) || (hooks->ca_lookup.callback != NULL) ||
                                (hooks->spki_pins != NULL))) ? 1 : 0;
}

/**
 * @brief Report one certificate to the verify callback.
 * @internal
 *
 * @param[in] hooks Hooks.
 * @param[in] in Input data buffer.
 * @param[in] cert X.509 certificate structure.
 * @param[in] depth Depth.
 * @param[in] result Result.
 * @param[in] in_path In path.
 * @return Result of the operation.
 */
static noxtls_tls_verify_action_t tls_app_report(const noxtls_tls_app_hooks_t *hooks,
                                                 const noxtls_tls_app_verify_t *in,
                                                 const x509_certificate_t *cert, uint32_t depth,
                                                 noxtls_return_t result, uint8_t in_path)
{
    noxtls_tls_verify_info_t info;
    noxtls_tls_verify_action_t action = NOXTLS_TLS_VERIFY_CONTINUE;

    if(hooks->verify_callback != NULL) {
        info.connection = in->connection;
        info.depth = depth;
        info.cert = cert;
        info.result = result;
        info.in_verified_path = in_path;
        /* Checks made elsewhere (CNSA strict) use an explicit time. */
        info.time_not_checked = ((in->external == 0U) &&
                                 ((in->policy == NULL) || (in->policy->time_mode == NOXTLS_X509_TIME_SYSTEM)) &&
                                 (noxtls_time_source_configured() == 0)) ? 1U : 0U;
        action = hooks->verify_callback(hooks->verify_user_data, &info);
        if((action != NOXTLS_TLS_VERIFY_CONTINUE) && (action != NOXTLS_TLS_VERIFY_ACCEPT_FAILURE)) {
            action = NOXTLS_TLS_VERIFY_REJECT;
        }
    }
    return action;
}

/**
 * @brief Report the whole chain, leaf last.
 * @internal
 *
 * @param[in] hooks Hooks.
 * @param[in] in Input data buffer.
 * @param[in] path Path.
 * @param[in] result Result.
 * @param[out] leaf_action Answer for depth 0.
 * @return 1 when any call rejected.
 */
static int tls_app_report_chain(const noxtls_tls_app_hooks_t *hooks, const noxtls_tls_app_verify_t *in,
                                const noxtls_x509_path_t *path, noxtls_return_t result,
                                noxtls_tls_verify_action_t *leaf_action)
{
    int rejected = 0;
    uint32_t i = 0U;

    if((result == NOXTLS_RETURN_SUCCESS) && (path->count > 0U)) {
        for(i = path->count - 1U; i > 0U; i -= 1U) {
            if(tls_app_report(hooks, in, path->certs[i], i, result, 1U) ==
               NOXTLS_TLS_VERIFY_REJECT) {
                rejected = 1;
            }
        }
    } else if(in->presented != NULL) {
        for(i = in->presented->count; i > 0U; i -= 1U) {
            if(tls_app_report(hooks, in, &in->presented->certs[i - 1U], i, result, 0U) ==
               NOXTLS_TLS_VERIFY_REJECT) {
                rejected = 1;
            }
        }
    } else {
        /* MISRA 15.7: leaf only. */
    }
    *leaf_action = tls_app_report(hooks, in, in->leaf, 0U, result,
                                  ((result == NOXTLS_RETURN_SUCCESS) && (path->count > 0U)) ? 1U : 0U);
    if(*leaf_action == NOXTLS_TLS_VERIFY_REJECT) {
        rejected = 1;
    }
    return rejected;
}

/**
 * @brief Revocation and leaf purpose checks before an untrusted chain is accepted.
 * @internal
 *
 * @param[in] in Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_app_check_untrusted(const noxtls_tls_app_verify_t *in)
{
    noxtls_x509_verify_params_t params;

    noxtls_secure_zero(&params, sizeof(params));
    params.policy = in->policy;
    params.required_eku = in->required_eku;
    params.crl = in->crl;
    return noxtls_x509_check_untrusted_chain(in->leaf, in->presented, &params);
}

/**
 * @brief Build and validate the path, with on-demand anchors.
 * @internal
 *
 * @param[in] hooks Hooks.
 * @param[in] in Input data buffer.
 * @param[in] ignore_validity Ignore validity.
 * @param[in,out] path Path.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_app_run_path(const noxtls_tls_app_hooks_t *hooks,
                                        const noxtls_tls_app_verify_t *in,
                                        uint8_t ignore_validity, noxtls_x509_path_t *path)
{
    noxtls_x509_verify_params_t params;

    noxtls_secure_zero(&params, sizeof(params));
    params.policy = in->policy;
    params.required_eku = in->required_eku;
    params.crl = in->crl;
    params.ca_lookup = &hooks->ca_lookup;
    params.ignore_validity_period = ignore_validity;
    params.path = path;
    return noxtls_x509_verify_cert_path(in->leaf, in->presented, &params, NULL);
}

/**
 * @brief Internal: chain verification, verify callback, host name and pins.
 *
 * @param[in] hooks Hooks.
 * @param[in] in Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_app_verify_peer(const noxtls_tls_app_hooks_t *hooks,
                                           const noxtls_tls_app_verify_t *in)
{
    noxtls_x509_path_t path;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;
    noxtls_tls_verify_action_t leaf_action = NOXTLS_TLS_VERIFY_CONTINUE;
    uint32_t round = 0U;

    if((hooks == NULL) || (in == NULL) || (in->leaf == NULL)) {
        return rc;
    }
    noxtls_secure_zero(&path, sizeof(path));
    rc = (in->external != 0U) ? in->external_result : tls_app_run_path(hooks, in, 0U, &path);

    /* At most: failed validity period, then the chain without it, then the accepted path. */
    for(round = 0U; round < 3U; round += 1U) {
        if(tls_app_report_chain(hooks, in, &path, rc, &leaf_action) != 0) {
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
            }
            break;
        }
        if((rc == NOXTLS_RETURN_SUCCESS) || (leaf_action != NOXTLS_TLS_VERIFY_ACCEPT_FAILURE) ||
           (in->external != 0U)) {
            break;
        }
        if((rc == NOXTLS_RETURN_CERT_EXPIRED) || (rc == NOXTLS_RETURN_CERT_NOT_YET_VALID)) {
            /* Accepting a date must not accept an untrusted chain: verify the rest. */
            rc = tls_app_run_path(hooks, in, 1U, &path);
        } else if(rc == NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED) {
            /* The application takes over trust: no path exists. */
            noxtls_x509_path_free(&path);
            rc = tls_app_check_untrusted(in);
            break;
        } else {
            /* Revocation and other failures cannot be overridden. */
            break;
        }
    }

    if((rc == NOXTLS_RETURN_SUCCESS) && (in->hostname != NULL) && (in->hostname_len > 0U)) {
        noxtls_return_t host_rc = noxtls_x509_certificate_matches_hostname(in->leaf, in->hostname,
                                                                           in->hostname_len);
        if(host_rc != NOXTLS_RETURN_SUCCESS) {
            leaf_action = tls_app_report(hooks, in, in->leaf, 0U, host_rc,
                                         (path.count > 0U) ? 1U : 0U);
            if((leaf_action != NOXTLS_TLS_VERIFY_ACCEPT_FAILURE) || (in->external != 0U) ||
               (host_rc != NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH)) {
                rc = host_rc;
            }
        }
    }

    if((rc == NOXTLS_RETURN_SUCCESS) && (hooks->spki_pins != NULL)) {
        /* Without a validated path only the leaf is bound to the handshake. */
        const x509_certificate_t *leaf_only = in->leaf;
        if(path.count > 0U) {
            rc = noxtls_x509_spki_pin_check_path(path.certs, path.count, hooks->spki_pins);
        } else {
            rc = noxtls_x509_spki_pin_check_path(&leaf_only, 1U, hooks->spki_pins);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
    }

    noxtls_x509_path_free(&path);
    return rc;
}

/**
 * @brief Internal: run the certificate selection callback.
 *
 * @param[in] hooks Hooks.
 * @param[in,out] connection Connection.
 * @param[in] version Version.
 * @param[in] extensions Extensions.
 * @param[out] identity Zeroed, then filled by the callback.
 * @return NOXTLS_RETURN_SUCCESS (also without a callback), or the callback's refusal.
 */
noxtls_return_t noxtls_tls_app_select_identity(const noxtls_tls_app_hooks_t *hooks,
                                               tls_context_t *connection,
                                               uint16_t version,
                                               const tls_extensions_t *extensions,
                                               noxtls_tls_server_identity_t *identity)
{
    noxtls_tls_client_hello_info_t hello;

    if(identity == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(identity, sizeof(*identity));
    if((hooks == NULL) || (hooks->cert_select_callback == NULL) || (connection == NULL)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    noxtls_secure_zero(&hello, sizeof(hello));
    hello.connection = connection;
    hello.version = version;
    if(extensions != NULL) {
        if((extensions->sni != NULL) && (extensions->sni->hostname != NULL) &&
           (extensions->sni->name_len > 0U)) {
            hello.server_name = extensions->sni->hostname;
            hello.server_name_len = extensions->sni->name_len;
        }
        if(extensions->signature_algorithms != NULL) {
            hello.signature_schemes = extensions->signature_algorithms->algorithms;
            hello.signature_scheme_count = extensions->signature_algorithms->count;
        }
    }
    return hooks->cert_select_callback(hooks->cert_select_user_data, &hello, identity);
}

/**
 * @brief Internal: noxtls_tls_alpn_server_process(), or the selection callback when one is set.
 *
 * @param[in] hooks Hooks.
 * @param[in,out] extensions Extensions.
 * @param[in,out] server_protocols Server protocols.
 * @param[in] server_count Server count.
 * @param[out] selected Selected.
 * @param[in] selected_cap Selected capacity.
 * @param[in,out] selected_len Selected length.
 * @return Result of the operation.
 */
noxtls_tls_alpn_status_t noxtls_tls_app_alpn_server(const noxtls_tls_app_hooks_t *hooks,
                                                    tls_extensions_t *extensions,
                                                    const uint8_t * const *server_protocols,
                                                    uint32_t server_count,
                                                    uint8_t *selected, uint32_t selected_cap,
                                                    uint16_t *selected_len)
{
    tls_extension_t *ext = NULL;
    const uint8_t *list = NULL;
    const uint8_t *choice = NULL;
    uint32_t list_len = 0U;
    uint32_t off = 0U;
    uint8_t choice_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    int offered = 0;

    if((hooks == NULL) || (hooks->alpn_select_callback == NULL)) {
        return noxtls_tls_alpn_server_process(extensions, server_protocols, server_count,
                                              selected, selected_cap, selected_len);
    }
    if((selected == NULL) || (selected_len == NULL)) {
        return NOXTLS_TLS_ALPN_STATUS_DECODE_ERROR;
    }
    *selected_len = 0U;
    if(extensions == NULL) {
        return NOXTLS_TLS_ALPN_STATUS_NONE;
    }
    rc = noxtls_tls_find_extension(extensions, TLS_EXTENSION_APPLICATION_LAYER_PROTOCOL_NEGOTIATION, &ext);
    if((rc != NOXTLS_RETURN_SUCCESS) || (ext == NULL)) {
        return NOXTLS_TLS_ALPN_STATUS_NONE;
    }
    if((ext->data == NULL) || (ext->length < 4U) ||
       (((((uint32_t)ext->data[0] << 8U) | (uint32_t)ext->data[1]) + 2U) != (uint32_t)ext->length)) {
        return NOXTLS_TLS_ALPN_STATUS_DECODE_ERROR;
    }
    list = &ext->data[2];
    list_len = (uint32_t)ext->length - 2U;
    for(off = 0U; off < list_len; off += 1U + (uint32_t)list[off]) {
        if((list[off] == 0U) || ((uint32_t)list[off] > (list_len - off - 1U))) {
            return NOXTLS_TLS_ALPN_STATUS_DECODE_ERROR;
        }
    }

    rc = hooks->alpn_select_callback(hooks->alpn_select_user_data, list, (uint16_t)list_len,
                                     &choice, &choice_len);
    if(rc == NOXTLS_RETURN_NOT_SUPPORTED) {
        return NOXTLS_TLS_ALPN_STATUS_NONE;
    }
    if((rc != NOXTLS_RETURN_SUCCESS) || (choice == NULL) || (choice_len == 0U) ||
       ((uint32_t)choice_len > selected_cap)) {
        return NOXTLS_TLS_ALPN_STATUS_NO_OVERLAP;
    }
    for(off = 0U; (off < list_len) && (offered == 0); off += 1U + (uint32_t)list[off]) {
        if(list[off] == choice_len) {
            if(noxtls_ct_memcmp(&list[off + 1U], choice, (size_t)choice_len) == 0) {
                offered = 1;
            }
        }
    }
    if(offered == 0) {
        return NOXTLS_TLS_ALPN_STATUS_NO_OVERLAP;
    }
    (void)noxtls_copy_u8(selected, (size_t)selected_cap, choice, (size_t)choice_len);
    *selected_len = (uint16_t)choice_len;
    return NOXTLS_TLS_ALPN_STATUS_NEGOTIATED;
}

#endif /* NOXTLS_FEATURE_TLS_APP_CALLBACKS */

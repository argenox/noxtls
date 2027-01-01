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
* File:    noxtls_tls_app.h
* Summary: Application callbacks and ALPN helpers shared by TLS 1.2 / 1.3
*
*****************************************************************************/

#ifndef NOXTLS_TLS_APP_H_
#define NOXTLS_TLS_APP_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_config.h"
#include "noxtls_tls_common.h"
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
#include "certs/noxtls_x509.h"
#include "certs/noxtls_x509_pin.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** Largest client ALPN protocol_name_list (RFC 7301 wire form) that can be offered. */
#define NOXTLS_TLS_CLIENT_ALPN_MAX_LIST 256U

/**
 * @brief Internal: size of the client's ALPN extension (type and length included).
 *
 * @param[in] protocols NUL-terminated protocol names.
 * @param[in] count Number of names.
 * @param[out] ext_len Extension size; 0 when @p count is 0.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_INVALID_PARAM for a NULL or empty name, a name over 255 bytes or a list over NOXTLS_TLS_CLIENT_ALPN_MAX_LIST.
 */
noxtls_return_t noxtls_tls_app_client_alpn_size(const uint8_t * const *protocols, uint32_t count,
                                                uint32_t *ext_len);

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
                                          uint8_t *out, uint32_t cap);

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
                                                 uint16_t *selected_len);

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS

/* ---- Certificate verification ------------------------------------------ */

/** Answer of a verify callback. */
typedef uint32_t noxtls_tls_verify_action_t;
/** Keep the library's result. */
#define NOXTLS_TLS_VERIFY_CONTINUE       ((noxtls_tls_verify_action_t)0U)
/** Fail the handshake. */
#define NOXTLS_TLS_VERIFY_REJECT         ((noxtls_tls_verify_action_t)1U)
/** Accept the failure reported in noxtls_tls_verify_info_t::result. Read only at depth 0. */
#define NOXTLS_TLS_VERIFY_ACCEPT_FAILURE ((noxtls_tls_verify_action_t)2U)

/** One certificate reported to the verify callback. */
typedef struct
{
    /** The TLS 1.2 or TLS 1.3 context (base member) performing the handshake. */
    tls_context_t *connection;
    /** 0 is the peer's leaf. */
    uint32_t depth;
    /** Parsed certificate, valid only during the call. */
    const x509_certificate_t *cert;
    /** Result of the built-in checks for the whole chain, or of the host name check. */
    noxtls_return_t result;
    /**
     * 1: @ref cert is part of the validated path (depth counts up to the trust anchor).
     * 0: it is only something the peer sent; nothing links it to the leaf.
     */
    uint8_t in_verified_path;
    /**
     * 1: the built-in checks did not judge validity periods, because the verification uses
     * the current clock and there is none (see noxtls_time_source_configured()). An
     * expired certificate passes in that case: return NOXTLS_TLS_VERIFY_REJECT to refuse it.
     */
    uint8_t time_not_checked;
} noxtls_tls_verify_info_t;

/**
 * Certificate verify callback, called after the built-in checks: once per certificate, highest
 * depth first and the leaf (depth 0) last.
 *
 * Any NOXTLS_TLS_VERIFY_REJECT fails the handshake. NOXTLS_TLS_VERIFY_ACCEPT_FAILURE at depth 0
 * overrides exactly the reported failure, and only these: NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED
 * (untrusted or unacceptable chain), NOXTLS_RETURN_CERT_EXPIRED,
 * NOXTLS_RETURN_CERT_NOT_YET_VALID (the chain is then verified again without validity periods,
 * and any further failure is reported in a new round of calls) and a host name mismatch.
 * Revocation failures, signature failures of the handshake itself and CNSA strict policy
 * failures cannot be overridden. An unknown return value rejects.
 *
 * A leaf that may not be used for TLS in this role (basic constraints, extended key usage or
 * key usage) is reported as NOXTLS_RETURN_CERT_VERIFY_PURPOSE and cannot be overridden either, and before an untrusted chain is accepted every
 * presented certificate is looked up, by issuer name and serial number, in the configured CRLs.
 * When CRL coverage is required, an untrusted chain is accepted only if those CRLs also cover it
 * (see noxtls_x509_check_untrusted_chain()).
 *
 * The handshake signature (CertificateVerify / ServerKeyExchange) is checked separately against
 * the leaf key and is never affected by this callback.
 */
typedef noxtls_tls_verify_action_t (*noxtls_tls_verify_callback_t)(void *user_data,
                                                                   const noxtls_tls_verify_info_t *info);

/* ---- Server certificate selection -------------------------------------- */

/** ClientHello properties offered to the certificate selection callback. */
typedef struct
{
    /**
     * The tls12_context_t or tls13_context_t of this connection (base member), selected by
     * @ref version. Key setters of that API may be used on it (for example Ed25519 or ML-DSA).
     */
    tls_context_t *connection;
    /** TLS_VERSION_1_3, DTLS_VERSION_1_3, TLS_VERSION_1_2, ... */
    uint16_t version;
    /** SNI host_name (not NUL-terminated), or NULL. */
    const uint8_t *server_name;
    uint16_t server_name_len;
    /** signature_algorithms of the ClientHello, or NULL. */
    const uint16_t *signature_schemes;
    uint32_t signature_scheme_count;
} noxtls_tls_client_hello_info_t;

/**
 * Identity chosen for one connection. All pointers are borrowed and must stay valid until the
 * handshake ends. Leave @ref cert_der NULL to keep the statically configured identity.
 */
typedef struct
{
    uint8_t *cert_der;               /**< Leaf certificate (DER). */
    uint32_t cert_len;
    const uint8_t **chain;           /**< Intermediate certificates (DER), or NULL. */
    const uint32_t *chain_lens;
    uint32_t chain_count;
    void *rsa_key;                   /**< rsa_key_t*, or NULL. */
    void *ecdsa_key;                 /**< ecc_key_t*, or NULL. */
} noxtls_tls_server_identity_t;

/**
 * Server certificate selection (SNI). Called while the ClientHello is processed; with a
 * HelloRetryRequest it is called once per ClientHello.
 *
 * @return NOXTLS_RETURN_SUCCESS to continue; any other value rejects the connection with a fatal
 *         unrecognized_name alert.
 */
typedef noxtls_return_t (*noxtls_tls_cert_select_callback_t)(void *user_data,
                                                             const noxtls_tls_client_hello_info_t *hello,
                                                             noxtls_tls_server_identity_t *identity);

/* ---- Server ALPN selection --------------------------------------------- */

/**
 * Server ALPN selection, used instead of the static protocol list. Called only when the client
 * sent the extension.
 *
 * @param user_data Application context.
 * @param client_list The client's protocol_name_list entries: one length octet followed by the
 *        name, repeated.
 * @param client_list_len Bytes of @p client_list.
 * @param[out] selected Chosen protocol name; must be one the client offered.
 * @param[out] selected_len Length of @p selected.
 * @return NOXTLS_RETURN_SUCCESS with a selection; NOXTLS_RETURN_NOT_SUPPORTED to ignore ALPN;
 *         any other value fails with no_application_protocol.
 */
typedef noxtls_return_t (*noxtls_tls_alpn_select_callback_t)(void *user_data,
                                                             const uint8_t *client_list,
                                                             uint16_t client_list_len,
                                                             const uint8_t **selected,
                                                             uint8_t *selected_len);

/**
 * Application hooks of a connection. Zero-initialize, fill in what is needed and attach with
 * noxtls_tls12_set_app_hooks(), noxtls_tls13_set_app_hooks() or
 * noxtls_tls_connection_set_app_hooks(). The structure is not copied, may be shared by several
 * connections and must outlive their handshakes.
 *
 * Session resumption performs no certificate exchange, so these certificate hooks are not
 * called then. A TLS 1.2 client with certificate hooks does not resume sessions.
 */
typedef struct noxtls_tls_app_hooks
{
    noxtls_tls_verify_callback_t verify_callback;
    void *verify_user_data;
    /** On-demand trust anchors; unused when callback is NULL. */
    noxtls_x509_ca_lookup_t ca_lookup;
    /** Require an SPKI pin match after verification (and after the verify callback), or NULL. */
    const noxtls_x509_spki_pin_set_t *spki_pins;
    noxtls_tls_cert_select_callback_t cert_select_callback;
    void *cert_select_user_data;
    noxtls_tls_alpn_select_callback_t alpn_select_callback;
    void *alpn_select_user_data;
} noxtls_tls_app_hooks_t;

/** Internal: inputs of noxtls_tls_app_verify_peer(). */
typedef struct
{
    tls_context_t *connection;
    const x509_certificate_t *leaf;
    const x509_certificate_chain_t *presented;
    /** Explicit policy (purpose already set), or NULL for the global trust store. */
    const noxtls_x509_verify_policy_t *policy;
    /** Purpose when @ref policy is NULL: X509_EKU_* (the handshake always sets it); 0 = unset, no EKU check. */
    uint32_t required_eku;
    const noxtls_x509_crl_t *crl;
    /** Client: expected host name, or NULL. */
    const uint8_t *hostname;
    uint32_t hostname_len;
    /** 1: the built-in checks ran elsewhere (CNSA strict) or are disabled; see external_result. */
    uint8_t external;
    noxtls_return_t external_result;
} noxtls_tls_app_verify_t;

/**
 * @brief Internal: 1 when @p hooks changes certificate verification.
 *
 * @param[in] hooks Hooks.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_app_has_verify_hooks(const noxtls_tls_app_hooks_t *hooks);

/**
 * @brief Internal: chain verification, verify callback, host name and pins.
 *
 * @param[in] hooks Hooks.
 * @param[in] in Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_app_verify_peer(const noxtls_tls_app_hooks_t *hooks,
                                           const noxtls_tls_app_verify_t *in);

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
                                               noxtls_tls_server_identity_t *identity);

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
                                                    uint16_t *selected_len);

#endif /* NOXTLS_FEATURE_TLS_APP_CALLBACKS */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS_APP_H_ */

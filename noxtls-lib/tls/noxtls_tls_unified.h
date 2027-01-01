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
* File:    noxtls_tls_unified.h
* Summary: Unified TLS API: single connection type for TLS 1.2/1.3
*
*
*****************************************************************************/

#ifndef NOXTLS_TLS_UNIFIED_H_
#define NOXTLS_TLS_UNIFIED_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_tls_common.h"

#if (NOXTLS_FEATURE_TLS12 || NOXTLS_FEATURE_TLS13)
#include "noxtls_tls12.h"
#include "noxtls_tls13.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#if (NOXTLS_FEATURE_TLS12 || NOXTLS_FEATURE_TLS13)

/** 1 when the unified API offers PSK configuration. */
#if NOXTLS_FEATURE_TLS12_PSK || NOXTLS_FEATURE_TLS13_PSK_CALLBACK
#define NOXTLS_TLS_UNIFIED_PSK 1
/* PSK settings of a unified connection (private to noxtls_tls_unified.c). */
struct noxtls_tls_unified_psk_s;
#else
#define NOXTLS_TLS_UNIFIED_PSK 0
#endif

/**
 * Storage of the protocol context of a unified connection. Exactly one member is in use:
 * before the handshake starts only @c pending_session (client resumption state set with
 * noxtls_tls_connection_set_tls13_session()); afterwards the version context selected by
 * @c is_tls13 (TLS 1.2 or TLS 1.3). The client downgrade path frees the TLS 1.3 context
 * before it initializes the TLS 1.2 one in the same storage.
 */
/* MISRA C:2025 Rule 19.2 (advisory) deviation: the members are never live at the same time. */
typedef union
{
#if NOXTLS_FEATURE_TLS12
    tls12_context_t tls12;
#endif
#if NOXTLS_FEATURE_TLS13
    tls13_context_t tls13;
    noxtls_tls13_session_t pending_session;
#endif
} noxtls_tls_version_context_t;

/**
 * Unified TLS connection: one context type for TLS 1.2 or 1.3 with automatic
 * version negotiation. Server uses accept(); client uses connect() (tries 1.3 then 1.2).
 * Only one of ver.tls12 or ver.tls13 is active per connection.
 */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    tls_context_t base;            /* I/O and first-record recv for server version detection */
    uint16_t negotiated_version;   /* 0 before handshake; TLS_VERSION_1_2 or TLS_VERSION_1_3 after */
    uint16_t min_version;          /* Minimum allowed TLS version (default TLS_VERSION_1_2) */
    uint16_t max_version;          /* Maximum allowed TLS version */
    uint8_t is_tls13;              /* 1 if active context is TLS 1.3 */
    uint8_t fixed_version;         /* 1 if init_version was used (only that version is used) */
    /** 1 if TLS 1.3 may be negotiated on this connection (auto init, or init_version(TLS 1.3)). Used for RFC 8446 TLS 1.2 downgrade random. */
    uint8_t config_offers_tls13;
    /** Internal: protocol context has been initialized and may be resumed. */
    uint8_t handshake_started;
    /** Internal: handshake has completed successfully and authenticated state may be queried. */
    uint8_t handshake_complete;
    /* Config applied when version is chosen (server cert/key; client SNI) */
    uint8_t *server_cert;
    uint32_t server_cert_len;
    const uint8_t **server_cert_chain;
    const uint32_t *server_cert_chain_len;
    uint32_t server_cert_chain_count;
    void *server_private_rsa;
    /** Server: optional ECDSA private key (ecc_key_t*, non-owning) for ECDHE-ECDSA; uses the server certificate. */
    void *server_private_ecdsa;
    const uint16_t *server_cipher_suites;
    uint32_t server_cipher_suites_count;
    const uint8_t **server_alpn_protocols;
    uint32_t server_alpn_count;
    const uint8_t *server_name;
    uint16_t server_name_len;
    /** Client (RFC 7507): applied to the version context before ClientHello. */
    uint8_t client_send_fallback_scsv;
    /** Client: optional allow-lists (non-owning), applied to both protocol versions where applicable. */
    const uint16_t *client_cipher_suites;
    uint32_t client_cipher_suites_count;
    const uint16_t *client_groups;
    uint32_t client_groups_count;
    const uint16_t *client_sig_algs;
    uint32_t client_sig_algs_count;
    /** Server: request a client certificate (CertificateRequest). */
    uint8_t request_client_auth;
    /** Server: require a client certificate (implies request). */
    uint8_t require_client_auth;
    /** Client: optional client certificate for mutual TLS (non-owning DER + key pointers). */
    const uint8_t *client_cert;
    uint32_t client_cert_len;
    void *client_private_rsa;
    void *client_private_ecdsa;
    /** BoGo: force peer certificate verification to fail. */
    uint8_t force_cert_verify_fail;
    /** Optional CRL chain applied to either negotiated protocol version. */
    const noxtls_x509_crl_t *verify_crl;
    /** Requested maximum plaintext record payload; 0 keeps protocol default. */
    uint16_t maximum_record_payload;
    /** 1 when ver.pending_session holds a TLS 1.3 client session to import at connect. */
    uint8_t tls13_session_configured;
#if NOXTLS_FEATURE_TLS13
    noxtls_tls13_cnsa2_mode_t cnsa2_mode;
#if NOXTLS_FEATURE_HQC
    uint16_t hqc_group;
#endif
    const struct noxtls_x509_verify_policy *tls13_peer_verify_policy;
    const uint8_t **tls13_client_cert_chain;
    const uint32_t *tls13_client_cert_chain_lens;
    uint32_t tls13_client_cert_chain_count;
#if NOXTLS_FEATURE_ML_DSA
    const uint8_t *server_private_mldsa87;
    const uint8_t *client_private_mldsa87;
#endif
#endif
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    /** Application callbacks (non-owning), see noxtls_tls_connection_set_app_hooks(). */
    const noxtls_tls_app_hooks_t *app_hooks;
#endif
    /** Protocol context (TLS 1.2 or TLS 1.3, one at a time). */
    noxtls_tls_version_context_t ver;
#if NOXTLS_TLS_UNIFIED_PSK
    /** PSK settings, applied to the version context at accept / connect. Owned. */
    struct noxtls_tls_unified_psk_s *psk;
#endif
#if NOXTLS_FEATURE_TLS_UNIFIED_DTLS
    uint8_t is_dtls;                                   /* Set by noxtls_dtls_connection_init(). */
    uint8_t dtls_peer_identity_len;
    uint16_t dtls_mtu;                                 /* 0: protocol default */
    uint8_t dtls_peer_identity[DTLS_PEER_IDENTITY_MAX_LEN];
#endif
} noxtls_tls_connection_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief Initialize for auto negotiation (client or server).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_init(noxtls_tls_connection_t *conn, tls_role_t role);

/**
 * @brief Initialize for a fixed TLS version only (TLS_VERSION_1_2 or TLS_VERSION_1_3).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @param[in] version Version.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_init_version(noxtls_tls_connection_t *conn, tls_role_t role, uint16_t version);

/**
 * @brief Restrict or widen the allowed TLS version range before the handshake starts.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] min_version Min version.
 * @param[in] max_version Max version.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_version_range(noxtls_tls_connection_t *conn,
                                                        uint16_t min_version,
                                                        uint16_t max_version);

#if NOXTLS_FEATURE_TLS13
/**
 * @brief Select CNSA 2.0 behavior before starting a TLS 1.3-capable connection.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] mode Mode.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_cnsa2_mode(noxtls_tls_connection_t *conn,
                                                     noxtls_tls13_cnsa2_mode_t mode);
#if NOXTLS_FEATURE_HQC
/**
 * @brief Require the selected private-use HQC group on a TLS 1.3-capable connection.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] group IANA TLS named group identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_hqc_group(noxtls_tls_connection_t *conn, uint16_t group);
#endif
/**
 * @brief Return 1 if an established connection met the CNSA 2.0 TLS profile.
 *
 * @param[in] conn Unified TLS connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_connection_is_cnsa2(const noxtls_tls_connection_t *conn);
/**
 * @brief Set the application-owned peer verification policy (trust anchors, purpose, time source). It applies to TLS 1.3 and TLS 1.2, client and server.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] policy X.509 certificate verification policy.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_tls13_peer_verify_policy(noxtls_tls_connection_t *conn,
    const struct noxtls_x509_verify_policy *policy);
/**
 * @brief Set application-owned client intermediates in leaf-to-root order, excluding the leaf.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[out] certs Certificates.
 * @param[in] cert_lens Certificate lens.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_tls13_client_cert_chain(noxtls_tls_connection_t *conn,
    const uint8_t **certs, const uint32_t *cert_lens, uint32_t count);
#if NOXTLS_FEATURE_ML_DSA
/**
 * @brief Set an application-owned expanded ML-DSA-87 server key before accept.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_server_private_mldsa87(noxtls_tls_connection_t *conn,
    const uint8_t *key, uint32_t key_len);
/**
 * @brief Set an application-owned DER client certificate and expanded ML-DSA-87 key before connect.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_len Certificate length.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_client_cert_mldsa87(noxtls_tls_connection_t *conn,
    const uint8_t *cert_der, uint32_t cert_len, const uint8_t *key, uint32_t key_len);
#endif
#endif

#if NOXTLS_FEATURE_TLS_UNIFIED_DTLS
/**
 * @brief Initialize a DTLS connection with one fixed version (DTLS_VERSION_1_2 or DTLS_VERSION_1_3); there is no version negotiation between the two.
 *
 * The connection then uses the noxtls_tls_connection_*() functions: set_io_callbacks() (one
 * datagram per call), set_time_callback() (required for retransmission), the certificate,
 * PSK and policy setters, handshake(), send(), recv() and close().
 * noxtls_tls_connection_get_version() returns the DTLS version. With
 * TLS_IO_MODE_NON_BLOCKING handshake() returns WANT_READ while no datagram is available and
 * is polled again (for DTLS 1.2 this needs NOXTLS_FEATURE_DTLS12_NONBLOCKING).
 * TLS 1.3 session resumption set with set_tls13_session() is not supported.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @param[in] version Version.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_connection_init(noxtls_tls_connection_t *conn, tls_role_t role, uint16_t version);
/**
 * @brief Path MTU used to size handshake fragments. Call before the handshake.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] mtu MTU.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_connection_set_mtu(noxtls_tls_connection_t *conn, uint16_t mtu);
/**
 * @brief Server: peer transport address bound into the cookie (see noxtls_dtls_set_peer_identity()).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] identity Identity.
 * @param[in] identity_len Identity length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_connection_set_peer_identity(noxtls_tls_connection_t *conn,
                                                         const uint8_t *identity, uint32_t identity_len);
#endif

/**
 * @brief Free connection and clear struct.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_free(noxtls_tls_connection_t *conn);

/**
 * @brief Set I/O callbacks and user_data (required before accept/connect).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] send_cb Send callback.
 * @param[in] recv_cb Receive callback.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_io_callbacks(noxtls_tls_connection_t *conn,
                                                       tls_send_callback_t send_cb,
                                                       tls_recv_callback_t recv_cb,
                                                       void *user_data);

/**
 * @brief Select blocking or caller-polled nonblocking operation.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] mode Mode.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_io_mode(noxtls_tls_connection_t *conn,
                                                  tls_io_mode_t mode);

/**
 * @brief Set the maximum encrypted bytes retained across partial writes.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] limit Limit.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_io_tx_queue_limit(
    noxtls_tls_connection_t *conn, uint32_t limit);

/**
 * @brief Flush pending encrypted output without advancing the handshake.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_flush(noxtls_tls_connection_t *conn);

/**
 * @brief Set optional time callback (e.g. for DTLS).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] time_cb Time callback.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_time_callback(noxtls_tls_connection_t *conn, tls_time_callback_t time_cb);

/**
 * @brief Server: set certificate (DER). Applied to chosen context at accept.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in,out] cert X.509 certificate structure.
 * @param[in] cert_len Certificate length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_server_cert(noxtls_tls_connection_t *conn, uint8_t *cert, uint32_t cert_len);
/**
 * @brief Server: set optional intermediate certificate chain (DER). Applied at accept.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[out] certs Certificates.
 * @param[in] cert_lens Certificate lens.
 * @param[in] cert_count Certificate count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_server_cert_chain(noxtls_tls_connection_t *conn,
                                                            const uint8_t **certs,
                                                            const uint32_t *cert_lens,
                                                            uint32_t cert_count);

/**
 * @brief Server: set RSA private key for Server Key Exchange / CertificateVerify.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in,out] rsa_key RSA key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_server_private_key(noxtls_tls_connection_t *conn, void *rsa_key);
/**
 * @brief Server: set an ECDSA private key (ecc_key_t*) matching the certificate given with noxtls_tls_connection_set_server_cert(). Enables ECDHE-ECDSA suites. Call before accept.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in,out] ecc_key ECC key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_server_private_key_ecdsa(noxtls_tls_connection_t *conn, void *ecc_key);
/**
 * @brief Server: set cipher-suite allowlist (wire IDs).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] suites Suites.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_server_cipher_suites(noxtls_tls_connection_t *conn,
                                                               const uint16_t *suites,
                                                               uint32_t count);
/**
 * @brief Server: set supported ALPN protocol names (non-owning).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in,out] protocols Protocols.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_server_alpn_protocols(noxtls_tls_connection_t *conn,
                                                                const uint8_t **protocols,
                                                                uint32_t count);

/**
 * @brief Client (RFC 7301): protocols to offer in the ClientHello, most preferred first, for both TLS 1.2 and 1.3. The names are not copied. NULL with a zero count offers no ALPN. Returns NOXTLS_RETURN_INVALID_PARAM on a server connection or an invalid list.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in,out] protocols Protocols.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_client_alpn_protocols(noxtls_tls_connection_t *conn,
                                                                const uint8_t **protocols,
                                                                uint32_t count);
/**
 * @brief Negotiated ALPN protocol after the handshake (client or server). @p protocol is not NUL-terminated; it is NULL with @p protocol_len 0 when none was negotiated.
 *
 * @param[in] conn Unified TLS connection context.
 * @param[in,out] protocol Protocol.
 * @param[in,out] protocol_len Protocol length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_get_alpn_protocol(const noxtls_tls_connection_t *conn,
                                                        const uint8_t **protocol,
                                                        uint16_t *protocol_len);
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
/**
 * @brief Attach application callbacks for either protocol version; see noxtls_tls_app_hooks_t.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] hooks Hooks.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_app_hooks(noxtls_tls_connection_t *conn,
                                                    const noxtls_tls_app_hooks_t *hooks);
#endif

/**
 * @brief Client: allow a certificate handshake without a server name. See noxtls_tls13_set_no_hostname_check(). Call before the handshake.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_no_hostname_check(noxtls_tls_connection_t *conn, int enable);
/**
 * @brief Server: let a pre-shared key stand in for a client certificate. See noxtls_tls13_set_psk_satisfies_client_auth() and noxtls_tls12_set_psk_satisfies_client_auth(). Call before the handshake.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] allow Allow.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_psk_satisfies_client_auth(noxtls_tls_connection_t *conn, int allow);
/**
 * @brief Key log callback for either protocol version; see noxtls_tls_set_keylog_callback().
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_keylog_callback(noxtls_tls_connection_t *conn,
                                                          noxtls_tls_keylog_callback_t callback,
                                                          void *user_data);
/**
 * @brief Client: set SNI hostname. Applied at connect.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] name Name.
 * @param[in] name_len Name length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_sni(noxtls_tls_connection_t *conn, const uint8_t *name, uint16_t name_len);
/**
 * @brief Handle TLS connection set client fallback scsv.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_client_fallback_scsv(noxtls_tls_connection_t *conn, int enable);

/**
 * @brief Client: restrict the TLS 1.2 cipher suites offered and accepted (wire IDs, non-owning list kept until the connection is freed). NULL or a zero count restores the defaults. TLS 1.3 has no client cipher-suite selection and ignores this list.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] suites Suites.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_client_cipher_suites(noxtls_tls_connection_t *conn,
                                                               const uint16_t *suites, uint32_t count);
/**
 * @brief Client: restrict supported_groups; the server key-exchange group must be in the list (TLS 1.2 and 1.3).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] groups Groups.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_client_groups(noxtls_tls_connection_t *conn,
                                                        const uint16_t *groups, uint32_t count);
/**
 * @brief Client: restrict signature_algorithms; the server signature scheme must be in the list (TLS 1.2 and 1.3).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] algs Algs.
 * @param[in] count Count.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_client_signature_algorithms(noxtls_tls_connection_t *conn,
                                                                      const uint16_t *algs, uint32_t count);

#if NOXTLS_TLS_UNIFIED_PSK
/*
 * Pre-shared keys. Call before accept / connect. Identity, hint and key are copied into the
 * connection and wiped by noxtls_tls_connection_free(). Limits are
 * NOXTLS_TLS_PSK_MAX_IDENTITY_LEN and NOXTLS_TLS_PSK_MAX_KEY_LEN.
 *
 * TLS 1.3 uses the PSK as an external PSK with (EC)DHE preferred. TLS 1.2 PSK suites need
 * NOXTLS_FEATURE_TLS12_PSK. A client in automatic version mode that has a PSK negotiates
 * TLS 1.3 only and fails instead of downgrading; restrict it with
 * noxtls_tls_connection_init_version() or set_version_range() to use TLS 1.2 PSK.
 */

/**
 * @brief Set the static identity and key (client: offered; server: accepted).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] identity Identity.
 * @param[in] identity_len Identity length.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_psk(noxtls_tls_connection_t *conn,
                                              const uint8_t *identity, uint16_t identity_len,
                                              const uint8_t *key, uint16_t key_len);
/**
 * @brief Server: look up keys for other identities, TLS 1.2 and TLS 1.3. NULL removes.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_psk_server_callback(noxtls_tls_connection_t *conn,
                                                              noxtls_tls_psk_server_callback_t callback,
                                                              void *user_data);
#if NOXTLS_FEATURE_TLS12_PSK
/**
 * @brief Server: TLS 1.2 psk_identity_hint.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] hint Hint.
 * @param[in] hint_len Hint length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_psk_identity_hint(noxtls_tls_connection_t *conn,
                                                            const uint8_t *hint, uint16_t hint_len);
/**
 * @brief Client: choose identity and key. TLS 1.2 calls it with the server's hint; TLS 1.3 has no hint and calls it with NULL before the ClientHello. NULL removes.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_psk_client_callback(noxtls_tls_connection_t *conn,
                                                              noxtls_tls_psk_client_callback_t callback,
                                                              void *user_data);
#endif
#endif /* NOXTLS_TLS_UNIFIED_PSK */

/**
 * @brief Server: request any client certificate (mutual TLS). Call before accept.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_request_client_auth(noxtls_tls_connection_t *conn, int enable);

/**
 * @brief Server: require a client certificate (implies request). Call before accept.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_require_client_auth(noxtls_tls_connection_t *conn, int enable);

/**
 * @brief Client: set RSA client certificate + private key for mutual TLS. Call before connect.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_len Certificate length.
 * @param[in,out] rsa_key RSA key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_client_cert_rsa(noxtls_tls_connection_t *conn,
                                                         const uint8_t *cert_der, uint32_t cert_len,
                                                         void *rsa_key);

/**
 * @brief Client: set ECDSA client certificate + private key for mutual TLS. Call before connect.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_len Certificate length.
 * @param[in,out] ecc_key ECC key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_client_cert_ecdsa(noxtls_tls_connection_t *conn,
                                                           const uint8_t *cert_der, uint32_t cert_len,
                                                           void *ecc_key);

/**
 * @brief Force peer certificate verification to fail (BoGo -verify-fail with -verify-peer).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_force_cert_verify_fail(noxtls_tls_connection_t *conn, int enable);

/**
 * @brief Apply an application-owned CRL chain to TLS 1.2 and TLS 1.3 verification.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] crl X.509 Certificate Revocation List.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_verify_crl(noxtls_tls_connection_t *conn,
                                                     const noxtls_x509_crl_t *crl);

/**
 * @brief Request a bounded plaintext record payload. TLS 1.2 uses RFC 6066 maximum fragment length and therefore accepts 512, 1024, 2048, or 4096. TLS 1.3 uses RFC 8449 record_size_limit. A value of zero restores protocol default.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] payload_bytes Payload bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_maximum_record_payload(
    noxtls_tls_connection_t *conn, uint16_t payload_bytes);

/**
 * @brief Copy TLS 1.3 client resumption state to apply when the context is created.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] session Session.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_set_tls13_session(
    noxtls_tls_connection_t *conn, const noxtls_tls13_session_t *session);

/**
 * @brief Server: receive Client Hello, detect version, complete handshake (TLS 1.2 or 1.3).
 *
 * @param[in,out] conn Unified TLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_accept(noxtls_tls_connection_t *conn);

/**
 * @brief Client: connect with auto (try 1.3 then 1.2) or fixed version.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_connect(noxtls_tls_connection_t *conn);

/**
 * @brief Advance a client or server handshake until it completes or needs I/O. Returns SUCCESS, WANT_READ, WANT_WRITE, or a terminal error. Blocking-mode callers may continue using connect()/accept().
 *
 * @param[in,out] conn Unified TLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_handshake(noxtls_tls_connection_t *conn);

/**
 * @brief Send application data. Call after handshake.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_send(noxtls_tls_connection_t *conn, const uint8_t *data, uint32_t len);

/**
 * @brief Receive application data. len is in/out: max size in, bytes read out.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in,out] buf Output buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_recv(noxtls_tls_connection_t *conn, uint8_t *buf, uint32_t *len);
#if NOXTLS_FEATURE_TLS_PEEK
/**
 * @brief Buffered decrypted bytes, as noxtls_tls13_pending() / noxtls_tls12_pending().
 *
 * @param[in] conn Unified TLS connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls_connection_pending(const noxtls_tls_connection_t *conn);
/**
 * @brief Receive without consuming, as noxtls_tls13_peek() / noxtls_tls12_peek().
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in,out] buf Output buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_peek(noxtls_tls_connection_t *conn, uint8_t *buf, uint32_t *len);
#endif

/**
 * @brief Send close_notify and transition to closing state.
 *
 * @param[in,out] conn Unified TLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_close(noxtls_tls_connection_t *conn);

/**
 * @brief Return negotiated version (TLS_VERSION_1_2, TLS_VERSION_1_3, or 0 if not yet negotiated).
 *
 * @param[in] conn Unified TLS connection context.
 * @return Computed value.
 */
uint16_t noxtls_tls_connection_get_version(const noxtls_tls_connection_t *conn);

/**
 * @brief Last alert received from the peer / generated by this endpoint. Still available after a failed noxtls_tls_connection_connect() or _accept(), until noxtls_tls_connection_free(). The result has valid == 0 when no alert was recorded.
 *
 * @param[in] conn Unified TLS connection context.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_get_last_alert_received(const noxtls_tls_connection_t *conn,
                                                              noxtls_tls_alert_info_t *alert);
/**
 * @brief Handle TLS connection get last alert sent.
 *
 * @param[in] conn Unified TLS connection context.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_get_last_alert_sent(const noxtls_tls_connection_t *conn,
                                                          noxtls_tls_alert_info_t *alert);

/**
 * @brief Borrow the authenticated peer leaf certificate for the connection lifetime.
 *
 * @param[in] conn Unified TLS connection context.
 * @param[out] certificate_der Certificate DER.
 * @param[in,out] certificate_length Certificate length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_get_peer_certificate(
    const noxtls_tls_connection_t *conn, const uint8_t **certificate_der,
    uint32_t *certificate_length);

/**
 * @brief Return the negotiated cipher-suite wire identifier, or zero before handshake.
 *
 * @param[in] conn Unified TLS connection context.
 * @return Computed value.
 */
uint16_t noxtls_tls_connection_get_cipher_suite(const noxtls_tls_connection_t *conn);

/**
 * @brief Return nonzero when the connection used an abbreviated/resumed handshake.
 *
 * @param[in] conn Unified TLS connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_connection_is_resumed(const noxtls_tls_connection_t *conn);

/**
 * @brief Borrow the opaque session identity issued for a future resumption. Applications may use it only as a cache key; it is not an authentication identity by itself.
 *
 * @param[in] conn Unified TLS connection context.
 * @param[out] identity Identity.
 * @param[in,out] identity_length Identity length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_get_session_identity(
    const noxtls_tls_connection_t *conn, const uint8_t **identity,
    uint16_t *identity_length);

/**
 * @brief Borrow the opaque identity that authenticated a resumed session.
 *
 * @param[in] conn Unified TLS connection context.
 * @param[out] identity Identity.
 * @param[in,out] identity_length Identity length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_get_resumption_identity(
    const noxtls_tls_connection_t *conn, const uint8_t **identity,
    uint16_t *identity_length);

/**
 * @brief TLS keying material exporter (RFC 5705 for TLS 1.2, RFC 8446 7.5 for TLS 1.3).
 *
 * Call after the handshake completed. For TLS 1.2 @p use_context selects RFC 5705
 * section 4 context mixing; TLS 1.3 always hashes the (possibly empty) context.
 * Used by the NoxSupplicant EAP-TLS/TTLS/PEAP methods to derive the MSK.
 *
 * @param[in] conn Connected unified connection.
 * @param[in] label Exporter label without NUL.
 * @param[in] label_len Label length.
 * @param[in] context Optional context.
 * @param[in] context_len Context length.
 * @param[in] use_context Non-zero to use @p context (TLS 1.2 only).
 * @param[out] output Keying material.
 * @param[in] output_len Requested length.
 * @return NOXTLS_RETURN_SUCCESS or an error (NOXTLS_RETURN_FAILED before the handshake completes).
 */
noxtls_return_t noxtls_tls_connection_export_keying_material(const noxtls_tls_connection_t *conn,
                                                             const uint8_t *label, uint32_t label_len,
                                                             const uint8_t *context, uint32_t context_len,
                                                             int use_context,
                                                             uint8_t *output, uint32_t output_len);

#endif /* NOXTLS_FEATURE_TLS12 || NOXTLS_FEATURE_TLS13 */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS_UNIFIED_H_ */

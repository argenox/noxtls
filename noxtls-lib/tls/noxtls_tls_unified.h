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
    /** Protocol context (TLS 1.2 or TLS 1.3, one at a time). */
    noxtls_tls_version_context_t ver;
} noxtls_tls_connection_t;
NOXTLS_MSVC_WARNING_POP

/** Initialize for auto negotiation (client or server). */
noxtls_return_t noxtls_tls_connection_init(noxtls_tls_connection_t *conn, tls_role_t role);

/** Initialize for a fixed TLS version only (TLS_VERSION_1_2 or TLS_VERSION_1_3). */
noxtls_return_t noxtls_tls_connection_init_version(noxtls_tls_connection_t *conn, tls_role_t role, uint16_t version);

/** Restrict or widen the allowed TLS version range before the handshake starts. */
noxtls_return_t noxtls_tls_connection_set_version_range(noxtls_tls_connection_t *conn,
                                                        uint16_t min_version,
                                                        uint16_t max_version);

#if NOXTLS_FEATURE_TLS13
/** Select CNSA 2.0 behavior before starting a TLS 1.3-capable connection. */
noxtls_return_t noxtls_tls_connection_set_cnsa2_mode(noxtls_tls_connection_t *conn,
                                                     noxtls_tls13_cnsa2_mode_t mode);
#if NOXTLS_FEATURE_HQC
/** Require the selected private-use HQC group on a TLS 1.3-capable connection. */
noxtls_return_t noxtls_tls_connection_set_hqc_group(noxtls_tls_connection_t *conn, uint16_t group);
#endif
/** Return 1 if an established connection met the CNSA 2.0 TLS profile. */
int noxtls_tls_connection_is_cnsa2(const noxtls_tls_connection_t *conn);
/** Set the application-owned peer verification policy for TLS 1.3. */
noxtls_return_t noxtls_tls_connection_set_tls13_peer_verify_policy(noxtls_tls_connection_t *conn,
    const struct noxtls_x509_verify_policy *policy);
/** Set application-owned client intermediates in leaf-to-root order, excluding the leaf. */
noxtls_return_t noxtls_tls_connection_set_tls13_client_cert_chain(noxtls_tls_connection_t *conn,
    const uint8_t **certs, const uint32_t *cert_lens, uint32_t count);
#if NOXTLS_FEATURE_ML_DSA
/** Set an application-owned expanded ML-DSA-87 server key before accept. */
noxtls_return_t noxtls_tls_connection_set_server_private_mldsa87(noxtls_tls_connection_t *conn,
    const uint8_t *key, uint32_t key_len);
/** Set an application-owned DER client certificate and expanded ML-DSA-87 key before connect. */
noxtls_return_t noxtls_tls_connection_set_client_cert_mldsa87(noxtls_tls_connection_t *conn,
    const uint8_t *cert_der, uint32_t cert_len, const uint8_t *key, uint32_t key_len);
#endif
#endif

/** Free connection and clear struct. */
noxtls_return_t noxtls_tls_connection_free(noxtls_tls_connection_t *conn);

/** Set I/O callbacks and user_data (required before accept/connect). */
noxtls_return_t noxtls_tls_connection_set_io_callbacks(noxtls_tls_connection_t *conn,
                                                       tls_send_callback_t send_cb,
                                                       tls_recv_callback_t recv_cb,
                                                       void *user_data);

/** Select blocking or caller-polled nonblocking operation. */
noxtls_return_t noxtls_tls_connection_set_io_mode(noxtls_tls_connection_t *conn,
                                                  tls_io_mode_t mode);

/** Set the maximum encrypted bytes retained across partial writes. */
noxtls_return_t noxtls_tls_connection_set_io_tx_queue_limit(
    noxtls_tls_connection_t *conn, uint32_t limit);

/** Flush pending encrypted output without advancing the handshake. */
noxtls_return_t noxtls_tls_connection_flush(noxtls_tls_connection_t *conn);

/** Set optional time callback (e.g. for DTLS). */
noxtls_return_t noxtls_tls_connection_set_time_callback(noxtls_tls_connection_t *conn, tls_time_callback_t time_cb);

/** Server: set certificate (DER). Applied to chosen context at accept. */
noxtls_return_t noxtls_tls_connection_set_server_cert(noxtls_tls_connection_t *conn, uint8_t *cert, uint32_t cert_len);
/** Server: set optional intermediate certificate chain (DER). Applied at accept. */
noxtls_return_t noxtls_tls_connection_set_server_cert_chain(noxtls_tls_connection_t *conn,
                                                            const uint8_t **certs,
                                                            const uint32_t *cert_lens,
                                                            uint32_t cert_count);

/** Server: set RSA private key for Server Key Exchange / CertificateVerify. */
noxtls_return_t noxtls_tls_connection_set_server_private_key(noxtls_tls_connection_t *conn, void *rsa_key);
/**
 * Server: set an ECDSA private key (ecc_key_t*) matching the certificate given with
 * noxtls_tls_connection_set_server_cert(). Enables ECDHE-ECDSA suites. Call before accept.
 */
noxtls_return_t noxtls_tls_connection_set_server_private_key_ecdsa(noxtls_tls_connection_t *conn, void *ecc_key);
/** Server: set cipher-suite allowlist (wire IDs). */
noxtls_return_t noxtls_tls_connection_set_server_cipher_suites(noxtls_tls_connection_t *conn,
                                                               const uint16_t *suites,
                                                               uint32_t count);
/** Server: set supported ALPN protocol names (non-owning). */
noxtls_return_t noxtls_tls_connection_set_server_alpn_protocols(noxtls_tls_connection_t *conn,
                                                                const uint8_t **protocols,
                                                                uint32_t count);

/** Client: set SNI hostname. Applied at connect. */
noxtls_return_t noxtls_tls_connection_set_sni(noxtls_tls_connection_t *conn, const uint8_t *name, uint16_t name_len);
noxtls_return_t noxtls_tls_connection_set_client_fallback_scsv(noxtls_tls_connection_t *conn, int enable);

/**
 * Client: restrict the TLS 1.2 cipher suites offered and accepted (wire IDs, non-owning list kept
 * until the connection is freed). NULL or a zero count restores the defaults. TLS 1.3 has no
 * client cipher-suite selection and ignores this list.
 */
noxtls_return_t noxtls_tls_connection_set_client_cipher_suites(noxtls_tls_connection_t *conn,
                                                               const uint16_t *suites, uint32_t count);
/** Client: restrict supported_groups; the server key-exchange group must be in the list (TLS 1.2 and 1.3). */
noxtls_return_t noxtls_tls_connection_set_client_groups(noxtls_tls_connection_t *conn,
                                                        const uint16_t *groups, uint32_t count);
/** Client: restrict signature_algorithms; the server signature scheme must be in the list (TLS 1.2 and 1.3). */
noxtls_return_t noxtls_tls_connection_set_client_signature_algorithms(noxtls_tls_connection_t *conn,
                                                                      const uint16_t *algs, uint32_t count);

/** Server: request any client certificate (mutual TLS). Call before accept. */
noxtls_return_t noxtls_tls_connection_set_request_client_auth(noxtls_tls_connection_t *conn, int enable);

/** Server: require a client certificate (implies request). Call before accept. */
noxtls_return_t noxtls_tls_connection_set_require_client_auth(noxtls_tls_connection_t *conn, int enable);

/** Client: set RSA client certificate + private key for mutual TLS. Call before connect. */
noxtls_return_t noxtls_tls_connection_set_client_cert_rsa(noxtls_tls_connection_t *conn,
                                                         const uint8_t *cert_der, uint32_t cert_len,
                                                         void *rsa_key);

/** Client: set ECDSA client certificate + private key for mutual TLS. Call before connect. */
noxtls_return_t noxtls_tls_connection_set_client_cert_ecdsa(noxtls_tls_connection_t *conn,
                                                           const uint8_t *cert_der, uint32_t cert_len,
                                                           void *ecc_key);

/** Force peer certificate verification to fail (BoGo -verify-fail with -verify-peer). */
noxtls_return_t noxtls_tls_connection_set_force_cert_verify_fail(noxtls_tls_connection_t *conn, int enable);

/** Apply an application-owned CRL chain to TLS 1.2 and TLS 1.3 verification. */
noxtls_return_t noxtls_tls_connection_set_verify_crl(noxtls_tls_connection_t *conn,
                                                     const noxtls_x509_crl_t *crl);

/**
 * Request a bounded plaintext record payload. TLS 1.2 uses RFC 6066 maximum
 * fragment length and therefore accepts 512, 1024, 2048, or 4096. TLS 1.3
 * uses RFC 8449 record_size_limit. A value of zero restores protocol default.
 */
noxtls_return_t noxtls_tls_connection_set_maximum_record_payload(
    noxtls_tls_connection_t *conn, uint16_t payload_bytes);

/** Copy TLS 1.3 client resumption state to apply when the context is created. */
noxtls_return_t noxtls_tls_connection_set_tls13_session(
    noxtls_tls_connection_t *conn, const noxtls_tls13_session_t *session);

/** Server: receive Client Hello, detect version, complete handshake (TLS 1.2 or 1.3). */
noxtls_return_t noxtls_tls_connection_accept(noxtls_tls_connection_t *conn);

/** Client: connect with auto (try 1.3 then 1.2) or fixed version. */
noxtls_return_t noxtls_tls_connection_connect(noxtls_tls_connection_t *conn);

/**
 * Advance a client or server handshake until it completes or needs I/O.
 * Returns SUCCESS, WANT_READ, WANT_WRITE, or a terminal error. Blocking-mode
 * callers may continue using connect()/accept().
 */
noxtls_return_t noxtls_tls_connection_handshake(noxtls_tls_connection_t *conn);

/** Send application data. Call after handshake. */
noxtls_return_t noxtls_tls_connection_send(noxtls_tls_connection_t *conn, const uint8_t *data, uint32_t len);

/** Receive application data. len is in/out: max size in, bytes read out. */
noxtls_return_t noxtls_tls_connection_recv(noxtls_tls_connection_t *conn, uint8_t *buf, uint32_t *len);

/** Send close_notify and transition to closing state. */
noxtls_return_t noxtls_tls_connection_close(noxtls_tls_connection_t *conn);

/** Return negotiated version (TLS_VERSION_1_2, TLS_VERSION_1_3, or 0 if not yet negotiated). */
uint16_t noxtls_tls_connection_get_version(const noxtls_tls_connection_t *conn);

/** Borrow the authenticated peer leaf certificate for the connection lifetime. */
noxtls_return_t noxtls_tls_connection_get_peer_certificate(
    const noxtls_tls_connection_t *conn, const uint8_t **certificate_der,
    uint32_t *certificate_length);

/** Return the negotiated cipher-suite wire identifier, or zero before handshake. */
uint16_t noxtls_tls_connection_get_cipher_suite(const noxtls_tls_connection_t *conn);

/** Return nonzero when the connection used an abbreviated/resumed handshake. */
int noxtls_tls_connection_is_resumed(const noxtls_tls_connection_t *conn);

/**
 * Borrow the opaque session identity issued for a future resumption.
 * Applications may use it only as a cache key; it is not an authentication
 * identity by itself.
 */
noxtls_return_t noxtls_tls_connection_get_session_identity(
    const noxtls_tls_connection_t *conn, const uint8_t **identity,
    uint16_t *identity_length);

/** Borrow the opaque identity that authenticated a resumed session. */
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

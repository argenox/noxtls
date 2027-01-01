/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_port_tls.h
* Summary: TLS session layer shared by the platform ports (lwIP, FreeRTOS,
*          ESP-IDF, Zephyr).
*
*****************************************************************************/

/**
 * @file noxtls_port_tls.h
 * @brief TLS session layer shared by the NoxTLS platform ports.
 *
 * Wraps the unified connection API (noxtls_tls_unified.h) with what every
 * network stack adapter needs: PEM or DER credentials, a per-configuration
 * trust anchor list, a mandatory server name for clients, and read/write
 * calls with end-of-stream and would-block results.
 *
 * The connection is always driven in non-blocking mode. The send and receive
 * callbacks return the number of bytes moved, @c TLS_IO_WOULD_BLOCK when no
 * progress is possible, or another negative value on a transport failure.
 * A closed transport must be reported as a failure, not as zero.
 *
 * Peer verification is on unless noxtls_port_tls_config_set_verify_mode() turns
 * it down. A configuration without trust anchors uses the global trust store
 * (noxtls_x509_trust_store_set()); with neither, the handshake fails unless the
 * peers authenticate with a pre-shared key.
 *
 * The NoxTLS trust store is global. For a configuration with its own anchors
 * the layer installs them for the duration of each handshake step and clears
 * the store afterwards, under the lock set with noxtls_port_tls_set_lock().
 * Do not combine such configurations with application use of the global store.
 */

#ifndef NOXTLS_PORT_TLS_H_
#define NOXTLS_PORT_TLS_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_tls_unified.h"
#include "noxtls_x509.h"
#if NOXTLS_FEATURE_RSA
#include "noxtls_rsa.h"
#endif
#if NOXTLS_FEATURE_ECC
#include "noxtls_ecc.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** Longest server name accepted by noxtls_port_tls_set_hostname(). */
#define NOXTLS_PORT_TLS_HOSTNAME_MAX 253U

/** Largest number of certificates accepted in one trust anchor list. */
#ifndef NOXTLS_PORT_TLS_CA_MAX
#define NOXTLS_PORT_TLS_CA_MAX 32U
#endif

/** Largest number of intermediate certificates sent by a server. */
#ifndef NOXTLS_PORT_TLS_CHAIN_MAX
#define NOXTLS_PORT_TLS_CHAIN_MAX 3U
#endif

/** Peer verification modes of noxtls_port_tls_config_set_verify_mode(). */
#define NOXTLS_PORT_TLS_VERIFY_REQUIRED 0U /**< Default: an unverified peer fails the handshake. */
#define NOXTLS_PORT_TLS_VERIFY_OPTIONAL 1U /**< Verify, record the result, continue (a missing server name is recorded). */
#define NOXTLS_PORT_TLS_VERIFY_NONE     2U /**< Do not require or check a peer certificate. */

#if NOXTLS_FEATURE_TLS13
/** Client resumption state (TLS 1.3). Holds a secret: wipe it after use. */
typedef struct
{
    noxtls_tls13_session_t tls13;     /**< Ticket and resumption PSK. */
    char hostname[NOXTLS_PORT_TLS_HOSTNAME_MAX + 1U]; /**< Server name it was verified for. */
    uint16_t hostname_len;            /**< Length of @c hostname. */
} noxtls_port_tls_session_t;
#endif

/** Credentials and policy shared by any number of sessions. */
typedef struct
{
    tls_role_t role;                  /**< TLS_ROLE_CLIENT or TLS_ROLE_SERVER. */
    uint16_t version;                 /**< 0 (negotiate), TLS_VERSION_1_2 or TLS_VERSION_1_3. */
    uint8_t allow_no_hostname;        /**< Client: 1 permits a chain check without a name check. */
    uint8_t require_client_auth;      /**< Server: 1 requires a client certificate. */
    uint8_t has_ca;                   /**< 1 when @c ca holds at least one anchor. */
    uint8_t key_type;                 /**< Internal: kind of private key loaded. */
    x509_certificate_chain_t ca;      /**< Trust anchors. */
    uint8_t *own_cert;                /**< DER copy of the local certificate. */
    uint32_t own_cert_len;            /**< Length of @c own_cert. */
    uint8_t *chain[NOXTLS_PORT_TLS_CHAIN_MAX];     /**< Server: DER intermediates. */
    uint32_t chain_len[NOXTLS_PORT_TLS_CHAIN_MAX]; /**< Lengths of @c chain. */
    uint32_t chain_count;             /**< Number of intermediates. */
#if NOXTLS_FEATURE_RSA
    rsa_key_t rsa_key;                /**< Local RSA private key. */
#endif
#if NOXTLS_FEATURE_ECC
    ecc_key_t ecc_key;                /**< Local ECC private key. */
#endif
    const uint8_t **alpn;             /**< ALPN names (borrowed). */
    uint32_t alpn_count;              /**< Number of entries in @c alpn. */
    uint8_t verify_mode;              /**< NOXTLS_PORT_TLS_VERIFY_*. */
#if NOXTLS_TLS_UNIFIED_PSK
    uint8_t psk_identity[NOXTLS_TLS_PSK_MAX_IDENTITY_LEN]; /**< PSK identity. */
    uint8_t psk[NOXTLS_TLS_PSK_MAX_KEY_LEN];               /**< Pre-shared key. */
    uint16_t psk_identity_len;        /**< Length of @c psk_identity. */
    uint16_t psk_len;                 /**< Length of @c psk; 0 without a PSK. */
#endif
} noxtls_port_tls_config_t;

/** One TLS session. Large; allocate it from the heap or static storage. */
typedef struct
{
    noxtls_tls_connection_t conn;     /**< Underlying NoxTLS connection. */
    const noxtls_port_tls_config_t *config; /**< Borrowed until noxtls_port_tls_free(). */
    char hostname[NOXTLS_PORT_TLS_HOSTNAME_MAX + 1U]; /**< Name sent in SNI and verified. */
    uint16_t hostname_len;            /**< Length of @c hostname. */
    uint8_t initialized;              /**< 1 between init and free. */
    uint8_t started;                  /**< 1 after the first handshake step. */
    uint8_t connected;                /**< 1 once the handshake has completed. */
    uint8_t eof;                      /**< 1 after the peer sent close_notify. */
    noxtls_return_t error;            /**< Sticky terminal error, or NOXTLS_RETURN_SUCCESS. */
    /** First verification failure that the OPTIONAL or NONE mode let pass, else SUCCESS. */
    noxtls_return_t verify_result;
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    noxtls_tls_app_hooks_t hooks;     /**< Verify callback of the OPTIONAL and NONE modes. */
#endif
#if NOXTLS_FEATURE_TLS13
    noxtls_port_tls_session_t resume; /**< Session offered by the next handshake. */
    uint8_t has_resume;               /**< 1 when @c resume is set. */
#endif
} noxtls_port_tls_t;

/**
 * @brief Set the mutex used around trust store changes and handshake steps.
 * @param[in] lock Lock function, or NULL for single threaded use.
 * @param[in] unlock Unlock function, or NULL.
 * @param[in] user_ctx Passed to both functions.
 * @return None. Call before the first session is created.
 */
void noxtls_port_tls_set_lock(void (*lock)(void *lock_ctx), void (*unlock)(void *lock_ctx), void *user_ctx);

/**
 * @brief Initialize an empty configuration.
 * @param[out] config Configuration to initialize.
 * @param[in] role TLS_ROLE_CLIENT or TLS_ROLE_SERVER.
 * @return NOXTLS_RETURN_SUCCESS, NULL or INVALID_PARAM.
 */
noxtls_return_t noxtls_port_tls_config_init(noxtls_port_tls_config_t *config, tls_role_t role);

/**
 * @brief Release certificates and wipe keys. No session may still use @p config.
 * @param[in,out] config Configuration, or NULL.
 * @return None.
 */
void noxtls_port_tls_config_free(noxtls_port_tls_config_t *config);

/**
 * @brief Add trust anchors.
 * @param[in,out] config Configuration.
 * @param[in] buf One DER certificate, or one or more PEM certificates.
 * @param[in] len Length of @p buf; a trailing NUL of a PEM string may be included.
 * @return NOXTLS_RETURN_SUCCESS or a parse or memory error. On a server,
 *         adding anchors also turns client authentication on.
 */
noxtls_return_t noxtls_port_tls_config_add_ca(noxtls_port_tls_config_t *config,
                                              const uint8_t *buf, uint32_t len);

/**
 * @brief Set the local certificate and private key (PEM or DER).
 *
 * RSA and ECDSA keys work for both roles. In a server configuration, PEM
 * certificates after the first are sent as intermediates, in order.
 *
 * @param[in,out] config Configuration.
 * @param[in] cert Leaf certificate, optionally followed by intermediates.
 * @param[in] cert_len Length of @p cert.
 * @param[in] key Private key.
 * @param[in] key_len Length of @p key.
 * @param[in] password Key password, or NULL.
 * @param[in] password_len Length of @p password.
 * @return NOXTLS_RETURN_SUCCESS or an error.
 */
noxtls_return_t noxtls_port_tls_config_set_own_cert(noxtls_port_tls_config_t *config,
                                                    const uint8_t *cert, uint32_t cert_len,
                                                    const uint8_t *key, uint32_t key_len,
                                                    const uint8_t *password, uint32_t password_len);

/**
 * @brief Set the ALPN protocol names (server: accepted; client: offered).
 * @param[in,out] config Configuration.
 * @param[in] protocols NUL terminated names, borrowed until the configuration is freed.
 * @param[in] count Number of names.
 * @return NOXTLS_RETURN_SUCCESS or NULL.
 */
noxtls_return_t noxtls_port_tls_config_set_alpn(noxtls_port_tls_config_t *config,
                                                const uint8_t **protocols, uint32_t count);

/**
 * @brief Set a pre-shared key (copied). Client: offered; server: accepted.
 *
 * A client that negotiates the version itself offers a PSK with TLS 1.3 only;
 * set @c version to TLS_VERSION_1_2 for a TLS 1.2 PSK suite.
 *
 * @param[in,out] config Configuration.
 * @param[in] identity PSK identity.
 * @param[in] identity_len 1..NOXTLS_TLS_PSK_MAX_IDENTITY_LEN.
 * @param[in] key Pre-shared key.
 * @param[in] key_len 1..NOXTLS_TLS_PSK_MAX_KEY_LEN.
 * @return NOXTLS_RETURN_SUCCESS, NULL, INVALID_PARAM, or NOT_SUPPORTED when the
 *         library has neither NOXTLS_FEATURE_TLS12_PSK nor NOXTLS_FEATURE_TLS13_PSK_CALLBACK.
 */
noxtls_return_t noxtls_port_tls_config_set_psk(noxtls_port_tls_config_t *config,
                                               const uint8_t *identity, uint32_t identity_len,
                                               const uint8_t *key, uint32_t key_len);

/**
 * @brief Set how the peer certificate is verified.
 *
 * OPTIONAL and NONE accept a chain, validity or host name failure; a client then
 * also connects without a server name. A server requests a client certificate in
 * REQUIRED (with @c require_client_auth) and OPTIONAL mode, never in NONE mode.
 *
 * @param[in,out] config Configuration.
 * @param[in] mode NOXTLS_PORT_TLS_VERIFY_*.
 * @return NOXTLS_RETURN_SUCCESS, NULL, INVALID_PARAM, or NOT_SUPPORTED for OPTIONAL
 *         and NONE without NOXTLS_FEATURE_TLS_APP_CALLBACKS.
 */
noxtls_return_t noxtls_port_tls_config_set_verify_mode(noxtls_port_tls_config_t *config, uint8_t mode);

/**
 * @brief Create a session.
 * @param[out] session Session storage.
 * @param[in] config Configuration, borrowed until noxtls_port_tls_free().
 * @param[in] send_cb Transport send.
 * @param[in] recv_cb Transport receive.
 * @param[in] io_ctx Passed to both callbacks.
 * @return NOXTLS_RETURN_SUCCESS or an error.
 */
noxtls_return_t noxtls_port_tls_init(noxtls_port_tls_t *session,
                                     const noxtls_port_tls_config_t *config,
                                     tls_send_callback_t send_cb,
                                     tls_recv_callback_t recv_cb,
                                     void *io_ctx);

/**
 * @brief Set the server name for SNI and certificate matching.
 *
 * Required for clients unless the configuration sets @c allow_no_hostname.
 *
 * @param[in,out] session Session before its first handshake step.
 * @param[in] name Server name, not necessarily NUL terminated.
 * @param[in] len Length of @p name, at most NOXTLS_PORT_TLS_HOSTNAME_MAX.
 * @return NOXTLS_RETURN_SUCCESS, NULL, INVALID_PARAM or FAILED.
 */
noxtls_return_t noxtls_port_tls_set_hostname(noxtls_port_tls_t *session, const char *name, uint32_t len);

#if NOXTLS_FEATURE_TLS13
/**
 * @brief Client: offer a saved session in the next handshake.
 *
 * The session is used only when the server name of @p session matches the one it
 * was saved under; otherwise a full handshake runs. Do not reuse a session with a
 * configuration that trusts different anchors.
 *
 * @param[in,out] session Session before its first handshake step.
 * @param[in] saved State from noxtls_port_tls_get_session(); copied.
 * @return NOXTLS_RETURN_SUCCESS, NULL, INVALID_PARAM or FAILED.
 */
noxtls_return_t noxtls_port_tls_set_session(noxtls_port_tls_t *session, const noxtls_port_tls_session_t *saved);

/**
 * @brief Client: save the resumption state of a verified TLS 1.3 connection.
 *
 * The ticket arrives after the handshake, so call this once data has been read.
 *
 * @param[in] session Established session.
 * @param[out] saved Destination.
 * @return NOXTLS_RETURN_SUCCESS, NULL, or FAILED when there is nothing to save:
 *         no ticket, TLS 1.2, or a connection that was not fully verified.
 */
noxtls_return_t noxtls_port_tls_get_session(const noxtls_port_tls_t *session, noxtls_port_tls_session_t *saved);
#endif

/**
 * @brief Advance the handshake.
 * @param[in,out] session Session.
 * @return SUCCESS when established, WANT_READ, WANT_WRITE, or a terminal error.
 *         A client without a server name returns NOXTLS_RETURN_NOT_INITIALIZED.
 */
noxtls_return_t noxtls_port_tls_handshake(noxtls_port_tls_t *session);

/**
 * @brief Read application data.
 * @param[in,out] session Established session.
 * @param[out] buf Destination.
 * @param[in] cap Size of @p buf.
 * @param[out] out_len Bytes read. SUCCESS with 0 means the peer closed the session.
 * @return SUCCESS, WANT_READ, WANT_WRITE, or a terminal error.
 */
noxtls_return_t noxtls_port_tls_read(noxtls_port_tls_t *session, uint8_t *buf, uint32_t cap, uint32_t *out_len);

/**
 * @brief Write application data, at most one record per call.
 *
 * Accepted bytes may still be queued; call noxtls_port_tls_flush() until it
 * returns SUCCESS before waiting for the peer to answer.
 *
 * @param[in,out] session Established session.
 * @param[in] data Source.
 * @param[in] len Number of bytes offered.
 * @param[out] out_len Number of bytes accepted.
 * @return SUCCESS, WANT_WRITE while earlier output is queued, or a terminal error.
 */
noxtls_return_t noxtls_port_tls_write(noxtls_port_tls_t *session, const uint8_t *data, uint32_t len,
                                      uint32_t *out_len);

/**
 * @brief Send queued output.
 * @param[in,out] session Session.
 * @return SUCCESS, WANT_WRITE, or a terminal error.
 */
noxtls_return_t noxtls_port_tls_flush(noxtls_port_tls_t *session);

/**
 * @brief Plaintext bytes already decrypted and waiting to be read.
 * @param[in] session Session, or NULL.
 * @return Byte count.
 */
uint32_t noxtls_port_tls_pending(const noxtls_port_tls_t *session);

/**
 * @brief Send close_notify if the session is established.
 * @param[in,out] session Session.
 * @return SUCCESS, WANT_WRITE when the alert is still queued, or an error.
 */
noxtls_return_t noxtls_port_tls_close(noxtls_port_tls_t *session);

/**
 * @brief Free the session and wipe its state.
 * @param[in,out] session Session, or NULL.
 * @return None.
 */
void noxtls_port_tls_free(noxtls_port_tls_t *session);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_PORT_TLS_H_ */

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
* File:    noxtls_tls_unified.c
* Summary: Unified TLS API: single connection type for TLS 1.2/1.3
*
*
*****************************************************************************/

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_memory_compat.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls_unified.h"
#include "noxtls_tls12.h"
#include "noxtls_tls13.h"
#if NOXTLS_FEATURE_TLS12
#include "noxtls_x509.h"
#endif
#if NOXTLS_FEATURE_HQC
#include "noxtls_tls13_hqc.h"
#endif
#include "noxtls_ct.h"

#if NOXTLS_FEATURE_TLS12
/* Fail-closed empty policy (zero anchors) used to enforce force_cert_verify_fail on TLS 1.2 server. */
static const noxtls_x509_verify_policy_t s_unified_force_fail_policy = { 0 };
#endif

#if !(NOXTLS_FEATURE_TLS12 || NOXTLS_FEATURE_TLS13)
#error "noxtls_tls_unified.c requires at least NOXTLS_FEATURE_TLS12 or NOXTLS_FEATURE_TLS13"
#endif

/**
 * @brief Copy the I/O callbacks and user data to a version context
 *
 * @param[in] conn The connection to copy the I/O callbacks and user data from
 * @param[out] version_base The version context to copy the I/O callbacks and user data to
 */
static void unified_copy_io_to_version_context(noxtls_tls_connection_t *conn, tls_context_t *version_base)
{
    if(version_base == NULL) { return; }
    version_base->send_callback = conn->base.send_callback;
    version_base->recv_callback = conn->base.recv_callback;
    version_base->user_data = conn->base.user_data;
    version_base->io_mode = conn->base.io_mode;
    version_base->io_tx_queue_limit = conn->base.io_tx_queue_limit;
    version_base->time_callback = conn->base.time_callback;
#if NOXTLS_FEATURE_TLS13
    if(conn->is_tls13 != 0U) {
        noxtls_tls13_set_verify_crl(&conn->ver.tls13, conn->verify_crl);
        if(version_base->role == TLS_ROLE_CLIENT) {
            noxtls_tls13_set_server_verify_policy(&conn->ver.tls13, conn->tls13_peer_verify_policy);
        } else {
            noxtls_tls13_set_client_verify_policy(&conn->ver.tls13, conn->tls13_peer_verify_policy);
        }
        if(conn->maximum_record_payload != 0U) {
            noxtls_tls13_set_record_size_limit(&conn->ver.tls13, conn->maximum_record_payload);
        }
        return;
    }
#endif
#if NOXTLS_FEATURE_TLS12
    noxtls_tls12_set_verify_crl(&conn->ver.tls12, conn->verify_crl);
    /* SECURITY (NX-B16): propagate peer verification policy & force_cert_verify_fail to TLS 1.2 server. */
    if(version_base->role == TLS_ROLE_SERVER) {
        if(conn->force_cert_verify_fail != 0U) {
            noxtls_tls12_set_client_verify_policy(&conn->ver.tls12, &s_unified_force_fail_policy);
        }
#if NOXTLS_FEATURE_TLS13
        else if(conn->tls13_peer_verify_policy != NULL) {
            noxtls_tls12_set_client_verify_policy(&conn->ver.tls12, conn->tls13_peer_verify_policy);
        } else {
            /* Default trust store. */
        }
#endif
    }
    if(conn->maximum_record_payload != 0U) {
        uint8_t code = 0U;
        if(conn->maximum_record_payload == 512U) {
            code = 1U;
        } else if(conn->maximum_record_payload == 1024U) {
            code = 2U;
        } else if(conn->maximum_record_payload == 2048U) {
            code = 3U;
        } else {
            code = 4U;
        }
        noxtls_tls12_set_max_fragment_length(&conn->ver.tls12, code);
    }
#endif
}

static NOXTLS_UNUSED_ATTR int unified_tls12_client_policy_unsupported(const noxtls_tls_connection_t *conn)
{
    if(conn == NULL) {
        return 1;
    }
    if(conn->force_cert_verify_fail != 0U) {
        return 1;
    }
#if NOXTLS_FEATURE_TLS13
    if(conn->tls13_peer_verify_policy != NULL) {
        return 1;
    }
#endif
    return 0;
}

static void unified_abort_active_handshake(noxtls_tls_connection_t *conn)
{
    if((conn == NULL) || (conn->handshake_started == 0U)) {
        return;
    }
    if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        (void)noxtls_tls13_context_free(&conn->ver.tls13);
#endif
    } else {
#if NOXTLS_FEATURE_TLS12
        (void)noxtls_tls12_context_free(&conn->ver.tls12);
#endif
    }
    conn->handshake_started = 0U;
    conn->handshake_complete = 0U;
    if(conn->fixed_version == 0U) {
        conn->negotiated_version = 0U;
        conn->is_tls13 = 0U;
    }
}

#if NOXTLS_FEATURE_TLS12
/** Apply the client allow-lists to a TLS 1.2 context. */
static void unified_apply_client_lists_tls12(noxtls_tls_connection_t *conn)
{
    noxtls_tls12_set_client_cipher_suites(&conn->ver.tls12, conn->client_cipher_suites, conn->client_cipher_suites_count);
    noxtls_tls12_set_client_groups(&conn->ver.tls12, conn->client_groups, conn->client_groups_count);
    noxtls_tls12_set_client_signature_algorithms(&conn->ver.tls12, conn->client_sig_algs, conn->client_sig_algs_count);
}

static void unified_apply_client_auth_tls12(noxtls_tls_connection_t *conn)
{
    if(conn == NULL) {
        return;
    }
    if((conn->client_cert != NULL) && (conn->client_cert_len > 0U)) {
        if(conn->client_private_rsa != NULL) {
            (void)noxtls_tls12_set_client_cert_rsa(&conn->ver.tls12, conn->client_cert, conn->client_cert_len,
                                                   conn->client_private_rsa);
        } else if(conn->client_private_ecdsa != NULL) {
            (void)noxtls_tls12_set_client_cert_ecdsa(&conn->ver.tls12, conn->client_cert, conn->client_cert_len,
                                                     conn->client_private_ecdsa);
        }
         else {
             /* MISRA 15.7: no remaining alternative */
         }
    }
}
#endif

#if NOXTLS_FEATURE_TLS13
/** Apply the client allow-lists to a TLS 1.3 context (groups and signature schemes only). */
static void unified_apply_client_lists_tls13(noxtls_tls_connection_t *conn)
{
    noxtls_tls13_set_client_supported_groups(&conn->ver.tls13, conn->client_groups, conn->client_groups_count);
    noxtls_tls13_set_client_signature_algorithms(&conn->ver.tls13, conn->client_sig_algs, conn->client_sig_algs_count);
}

static noxtls_return_t unified_apply_client_auth_tls13(noxtls_tls_connection_t *conn)
{
    if(conn->force_cert_verify_fail != 0U) {
        noxtls_tls13_set_force_cert_verify_fail(&conn->ver.tls13, 1);
    }
    if((conn->client_cert != NULL) && (conn->client_cert_len > 0U)) {
#if NOXTLS_FEATURE_ML_DSA
        if(conn->client_private_mldsa87 != NULL) {
            return tls13_set_client_cert_mldsa(&conn->ver.tls13, conn->client_cert, conn->client_cert_len,
                                             NOXTLS_MLDSA_87, conn->client_private_mldsa87);
        }
#endif
        if(conn->client_private_rsa != NULL) {
            return noxtls_tls13_set_client_cert(&conn->ver.tls13, conn->client_cert, conn->client_cert_len,
                                               conn->client_private_rsa);
        } else if(conn->client_private_ecdsa != NULL) {
            return noxtls_tls13_set_client_cert_ecdsa(&conn->ver.tls13, conn->client_cert, conn->client_cert_len,
                                                    conn->client_private_ecdsa);
        }
         else {
             /* MISRA 15.7: no remaining alternative */
         }
    }
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t unified_tls13_init(noxtls_tls_connection_t *conn, tls_role_t role)
{
    noxtls_return_t rc = noxtls_tls13_context_init(&conn->ver.tls13, role);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(conn->cnsa2_mode != NOXTLS_TLS13_CNSA2_DISABLED) {
        rc = noxtls_tls13_set_cnsa2_mode(&conn->ver.tls13, conn->cnsa2_mode);
    }
#if NOXTLS_FEATURE_HQC
    if((rc == NOXTLS_RETURN_SUCCESS) && (conn->hqc_group != 0U)) {
        rc = noxtls_tls13_set_hqc_group(&conn->ver.tls13, conn->hqc_group);
    }
#endif
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls13_context_free(&conn->ver.tls13);
    }
    return rc;
}

/**
 * @brief Initialize the TLS 1.3 client context in the version storage.
 *
 * A session set with noxtls_tls_connection_set_tls13_session() lives in the same storage, so
 * it is moved to a local copy first and imported once the context exists.
 */
static noxtls_return_t unified_tls13_client_context_init(noxtls_tls_connection_t *conn)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    noxtls_tls13_session_t session;

    noxtls_secure_zero(&session, sizeof(session));
    if(conn->tls13_session_configured != 0U) {
        session = conn->ver.pending_session;
    }
    rc = unified_tls13_init(conn, TLS_ROLE_CLIENT);
    if((rc == NOXTLS_RETURN_SUCCESS) && (conn->tls13_session_configured != 0U)) {
        rc = noxtls_tls13_session_import(&conn->ver.tls13, &session);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls13_context_free(&conn->ver.tls13);
        }
    }
    /* The ticket now lives in the TLS 1.3 context (or the connect failed). */
    conn->tls13_session_configured = 0U;
    noxtls_secure_zero(&session, sizeof(session));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(conn->tls13_client_cert_chain_count != 0U) {
            rc = noxtls_tls13_set_client_certificate_chain(&conn->ver.tls13, conn->tls13_client_cert_chain,
                conn->tls13_client_cert_chain_lens, conn->tls13_client_cert_chain_count);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = unified_apply_client_auth_tls13(conn);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls13_context_free(&conn->ver.tls13);
        }
    }
    return rc;
}

static void unified_apply_server_client_auth_tls13(noxtls_tls_connection_t *conn)
{
    if(conn == NULL) {
        return;
    }
    if(conn->force_cert_verify_fail != 0U) {
        noxtls_tls13_set_force_cert_verify_fail(&conn->ver.tls13, 1);
    }
    if(conn->require_client_auth != 0U) {
        noxtls_tls13_require_client_auth(&conn->ver.tls13, 1);
    } else if(conn->request_client_auth != 0U) {
        noxtls_tls13_request_client_auth(&conn->ver.tls13, 1);
    }
     else {
         /* MISRA 15.7: no remaining alternative */
     }
}
#endif

static int unified_requires_tls13(const noxtls_tls_connection_t *conn)
{
#if NOXTLS_FEATURE_TLS13
#if NOXTLS_FEATURE_HQC
    if(conn->hqc_group != 0U) {
        return 1;
    }
#endif
    return (conn->cnsa2_mode == NOXTLS_TLS13_CNSA2_STRICT) ? 1 : 0;
#else
    (void)conn;
    return 0;
#endif
}

/**
 * @brief Initialize a TLS connection
 *
 * @param[in] conn The connection to initialize
 * @param[in] role The role of the connection
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_init(noxtls_tls_connection_t *conn, tls_role_t role)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }

    noxtls_secure_zero((conn), sizeof(noxtls_tls_connection_t));
#if NOXTLS_CNSA2_TLS13
    conn->cnsa2_mode = NOXTLS_TLS13_CNSA2_STRICT;
    conn->min_version = TLS_VERSION_1_3;
#elif NOXTLS_FEATURE_TLS12
    /* SECURITY (NX-B16): default minimum version is TLS 1.2 (reject TLS 1.0/1.1 unless opted in). */
    conn->min_version = TLS_VERSION_1_2;
#else
    conn->min_version = TLS_VERSION_1_3;
#endif
#if NOXTLS_FEATURE_TLS13
    conn->max_version = TLS_VERSION_1_3;
    conn->config_offers_tls13 = 1U;
#else
    conn->max_version = TLS_VERSION_1_2;
#endif
    conn->fixed_version = 0U;

    {
        /* Keep the base error (e.g. NOT_SUPPORTED for a role compiled out). */
#if NOXTLS_FEATURE_TLS12
        noxtls_return_t base_rc = noxtls_tls_context_init(&conn->base, role, TLS_VERSION_1_2);
#else
        noxtls_return_t base_rc = noxtls_tls_context_init(&conn->base, role, TLS_VERSION_1_3);
#endif
        if(base_rc != NOXTLS_RETURN_SUCCESS) {
            return base_rc;
        }
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Initialize a TLS connection for a specific version
 *
 * @param[in] conn The connection to initialize
 * @param[in] role The role of the connection
 * @param[in] version The version to initialize the connection for
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_init_version(noxtls_tls_connection_t *conn, tls_role_t role, uint16_t version)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if((version != TLS_VERSION_1_2) && (version != TLS_VERSION_1_3)) { return NOXTLS_RETURN_INVALID_PARAM; }

#if NOXTLS_CNSA2_TLS13
    /* SECURITY (NX-B22): compile-time CNSA 2.0 strict mode forbids fixed TLS 1.2 connections. */
    if(version != TLS_VERSION_1_3) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif

    if(version == TLS_VERSION_1_2) {
#if !NOXTLS_FEATURE_TLS12
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }
    if(version == TLS_VERSION_1_3) {
#if !NOXTLS_FEATURE_TLS13
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }

    noxtls_secure_zero((conn), sizeof(noxtls_tls_connection_t));
#if NOXTLS_CNSA2_TLS13
    conn->cnsa2_mode = NOXTLS_TLS13_CNSA2_STRICT;
#endif
    conn->fixed_version = 1U;
    conn->min_version = version;
    conn->max_version = version;
    conn->negotiated_version = 0U;
    conn->is_tls13 = (version == TLS_VERSION_1_3) ? 1U : 0U;
#if NOXTLS_FEATURE_TLS13
    conn->config_offers_tls13 = (version == TLS_VERSION_1_3) ? 1U : 0U;
#endif

    {
        noxtls_return_t base_rc = noxtls_tls_context_init(&conn->base, role, version);
        if(base_rc != NOXTLS_RETURN_SUCCESS) {
            return base_rc;
        }
    }

    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_version_range(noxtls_tls_connection_t *conn,
                                                        uint16_t min_version,
                                                        uint16_t max_version)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if(conn->handshake_started != 0U) { return NOXTLS_RETURN_FAILED; }
    if((min_version < TLS_VERSION_1_0) || (min_version > TLS_VERSION_1_3) ||
       (max_version < TLS_VERSION_1_0) || (max_version > TLS_VERSION_1_3) ||
       (min_version > max_version)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#if NOXTLS_CNSA2_TLS13
    if((min_version < TLS_VERSION_1_3) || (max_version < TLS_VERSION_1_3)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    if((unified_requires_tls13(conn) != 0) &&
       ((min_version < TLS_VERSION_1_3) || (max_version < TLS_VERSION_1_3))) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#if !NOXTLS_FEATURE_TLS13
    if(min_version >= TLS_VERSION_1_3) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(max_version >= TLS_VERSION_1_3) {
        max_version = TLS_VERSION_1_2;
    }
#endif
#if !NOXTLS_FEATURE_TLS12
    if(max_version <= TLS_VERSION_1_2) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
#if !NOXTLS_FEATURE_TLS10
    if(min_version == TLS_VERSION_1_0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
#if !NOXTLS_FEATURE_TLS11
    if((min_version == TLS_VERSION_1_1) || (max_version == TLS_VERSION_1_1)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    conn->min_version = min_version;
    conn->max_version = max_version;
    conn->fixed_version = (min_version == max_version) ? 1U : 0U;
    conn->is_tls13 = (min_version == TLS_VERSION_1_3) ? 1U : 0U;
#if NOXTLS_FEATURE_TLS13
    conn->config_offers_tls13 = (max_version >= TLS_VERSION_1_3) ? 1U : 0U;
#endif
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS13
noxtls_return_t noxtls_tls_connection_set_cnsa2_mode(noxtls_tls_connection_t *conn,
                                                     noxtls_tls13_cnsa2_mode_t mode)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if((mode != NOXTLS_TLS13_CNSA2_DISABLED) && (mode != NOXTLS_TLS13_CNSA2_PREFER) &&
       (mode != NOXTLS_TLS13_CNSA2_STRICT)) { return NOXTLS_RETURN_INVALID_PARAM; }
    if(conn->handshake_started != 0U) { return NOXTLS_RETURN_FAILED; }
#if NOXTLS_CNSA2_TLS13
    if(mode != NOXTLS_TLS13_CNSA2_STRICT) { return NOXTLS_RETURN_NOT_SUPPORTED; }
#endif
    if(mode != NOXTLS_TLS13_CNSA2_DISABLED) {
#if NOXTLS_FEATURE_HQC
        if(conn->hqc_group != 0U) { return NOXTLS_RETURN_INVALID_PARAM; }
#endif
#if !(NOXTLS_FEATURE_ML_KEM && NOXTLS_FEATURE_ML_DSA && NOXTLS_FEATURE_AES_GCM && \
      NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_SHA384 && NOXTLS_FEATURE_SHA3 && \
      NOXTLS_TLS13_PEER_CERTIFICATES)
        return NOXTLS_RETURN_NOT_SUPPORTED;
#else
        if((conn->config_offers_tls13 == 0U) || (conn->tls13_session_configured != 0U)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
#endif
    }
    conn->cnsa2_mode = mode;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_HQC
noxtls_return_t noxtls_tls_connection_set_hqc_group(noxtls_tls_connection_t *conn, uint16_t group)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if(conn->handshake_started != 0U) { return NOXTLS_RETURN_INVALID_PARAM; }
    if(group != 0U) {
        if((conn->config_offers_tls13 == 0U) || (tls13_hqc_group(group) == NULL)) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if(conn->cnsa2_mode != NOXTLS_TLS13_CNSA2_DISABLED) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    conn->hqc_group = group;
    return NOXTLS_RETURN_SUCCESS;
}
#endif

int noxtls_tls_connection_is_cnsa2(const noxtls_tls_connection_t *conn)
{
    if((conn == NULL) || (conn->handshake_complete == 0U) || (conn->handshake_started == 0U) || (conn->is_tls13 == 0U)) {
        return 0;
    }
    return noxtls_tls13_is_cnsa2(&conn->ver.tls13);
}

noxtls_return_t noxtls_tls_connection_set_tls13_peer_verify_policy(noxtls_tls_connection_t *conn,
    const struct noxtls_x509_verify_policy *policy)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if(conn->handshake_started != 0U) { return NOXTLS_RETURN_FAILED; }
    if(conn->config_offers_tls13 == 0U) { return NOXTLS_RETURN_NOT_SUPPORTED; }
    conn->tls13_peer_verify_policy = policy;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_tls13_client_cert_chain(noxtls_tls_connection_t *conn,
    const uint8_t **certs, const uint32_t *cert_lens, uint32_t count)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if((conn->base.role != TLS_ROLE_CLIENT) || (conn->handshake_started != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(conn->config_offers_tls13 == 0U) { return NOXTLS_RETURN_NOT_SUPPORTED; }
    if((count != 0U) && ((certs == NULL) || (cert_lens == NULL))) { return NOXTLS_RETURN_INVALID_PARAM; }
    conn->tls13_client_cert_chain = certs;
    conn->tls13_client_cert_chain_lens = cert_lens;
    conn->tls13_client_cert_chain_count = count;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_ML_DSA
noxtls_return_t noxtls_tls_connection_set_server_private_mldsa87(noxtls_tls_connection_t *conn,
    const uint8_t *key, uint32_t key_len)
{
    if((conn == NULL) || (key == NULL)) { return NOXTLS_RETURN_NULL; }
    if((conn->base.role != TLS_ROLE_SERVER) || (conn->handshake_started != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(conn->config_offers_tls13 == 0U) { return NOXTLS_RETURN_NOT_SUPPORTED; }
    if(key_len != noxtls_mldsa_secret_key_len(NOXTLS_MLDSA_87)) { return NOXTLS_RETURN_INVALID_KEY_SIZE; }
    conn->server_private_mldsa87 = key;
    conn->server_private_rsa = NULL;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_client_cert_mldsa87(noxtls_tls_connection_t *conn,
    const uint8_t *cert_der, uint32_t cert_len, const uint8_t *key, uint32_t key_len)
{
    if((conn == NULL) || (cert_der == NULL) || (key == NULL)) { return NOXTLS_RETURN_NULL; }
    if((conn->base.role != TLS_ROLE_CLIENT) || (conn->handshake_started != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(conn->config_offers_tls13 == 0U) { return NOXTLS_RETURN_NOT_SUPPORTED; }
    if(cert_len == 0U) { return NOXTLS_RETURN_INVALID_PARAM; }
    if(key_len != noxtls_mldsa_secret_key_len(NOXTLS_MLDSA_87)) { return NOXTLS_RETURN_INVALID_KEY_SIZE; }
    conn->client_cert = cert_der;
    conn->client_cert_len = cert_len;
    conn->client_private_mldsa87 = key;
    conn->client_private_rsa = NULL;
    conn->client_private_ecdsa = NULL;
    return NOXTLS_RETURN_SUCCESS;
}
#endif
#endif

/**
 * @brief Free a TLS connection
 *
 * @param[in] conn The connection to free
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_free(noxtls_tls_connection_t *conn)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }

    if(conn->handshake_started != 0U) {
        if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
            (void)noxtls_tls13_context_free(&conn->ver.tls13);
#endif
        } else {
#if NOXTLS_FEATURE_TLS12
            (void)noxtls_tls12_context_free(&conn->ver.tls12);
#endif
        }
    }

    (void)noxtls_tls_context_free(&conn->base);
    noxtls_secure_zero((conn), sizeof(noxtls_tls_connection_t));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the I/O callbacks for a TLS connection
 *
 * @param[in] conn The connection to set the I/O callbacks for
 * @param[in] send_cb The send callback to set
 * @param[in] recv_cb The recv callback to set
 * @param[in] user_data The user data to set
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_set_io_callbacks(noxtls_tls_connection_t *conn,
                                                      tls_send_callback_t send_cb,
                                                      tls_recv_callback_t recv_cb,
                                                      void *user_data)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    return noxtls_tls_set_io_callbacks(&conn->base, send_cb, recv_cb, user_data);
}

/**
 * @brief Set the time callback for a TLS connection
 *
 * @param[in] conn The connection to set the time callback for
 * @param[in] time_cb The time callback to set
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_set_time_callback(noxtls_tls_connection_t *conn, tls_time_callback_t time_cb)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    return noxtls_tls_set_time_callback(&conn->base, time_cb);
}

/**
 * @brief Set the server certificate for a TLS connection
 *
 * @param[in] conn The connection to set the server certificate for
 * @param[in] cert The server certificate to set
 * @param[in] cert_len The length of the server certificate to set
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_set_server_cert(noxtls_tls_connection_t *conn, uint8_t *cert, uint32_t cert_len)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    conn->server_cert = cert;
    conn->server_cert_len = cert_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the server certificate chain for a TLS connection
 *
 * @param[in] conn The connection to set the server certificate chain for
 * @param[in] certs The server certificate chain to set
 * @param[in] cert_lens The lengths of the server certificate chain to set
 * @param[in] cert_count The count of the server certificate chain to set
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_set_server_cert_chain(noxtls_tls_connection_t *conn,
                                                            const uint8_t **certs,
                                                            const uint32_t *cert_lens,
                                                            uint32_t cert_count)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    conn->server_cert_chain = certs;
    conn->server_cert_chain_len = cert_lens;
    conn->server_cert_chain_count = cert_count;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the server private key for a TLS connection
 *
 * @param[in] conn The connection to set the server private key for
 * @param[in] rsa_key The server private key to set
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_set_server_private_key(noxtls_tls_connection_t *conn, void *rsa_key)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_ML_DSA
    conn->server_private_mldsa87 = NULL;
#endif
    conn->server_private_rsa = rsa_key;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the server cipher suites for a TLS connection
 *
 * @param[in] conn The connection to set the server cipher suites for
 * @param[in] suites The server cipher suites to set
 * @param[in] count The count of the server cipher suites to set
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_set_server_cipher_suites(noxtls_tls_connection_t *conn,
                                                               const uint16_t *suites,
                                                               uint32_t count)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    conn->server_cipher_suites = suites;
    conn->server_cipher_suites_count = count;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the server ALPN protocols for a TLS connection
 *
 * @param[in] conn The connection to set the server ALPN protocols for
 * @param[in] protocols The server ALPN protocols to set
 * @param[in] count The count of the server ALPN protocols to set
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_set_server_alpn_protocols(noxtls_tls_connection_t *conn,
                                                                const uint8_t **protocols,
                                                                uint32_t count)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    conn->server_alpn_protocols = protocols;
    conn->server_alpn_count = count;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the server name for a TLS connection
 *
 * @param[in] conn The connection to set the server name for
 * @param[in] name The server name to set
 * @param[in] name_len The length of the server name to set
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_set_sni(noxtls_tls_connection_t *conn, const uint8_t *name, uint16_t name_len)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    conn->server_name = name;
    conn->server_name_len = name_len;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_server_private_key_ecdsa(noxtls_tls_connection_t *conn, void *ecc_key)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn->server_private_ecdsa = ecc_key;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_client_cipher_suites(noxtls_tls_connection_t *conn,
                                                               const uint16_t *suites, uint32_t count)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn->client_cipher_suites = suites;
    conn->client_cipher_suites_count = (suites != NULL) ? count : 0U;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_client_groups(noxtls_tls_connection_t *conn,
                                                        const uint16_t *groups, uint32_t count)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn->client_groups = groups;
    conn->client_groups_count = (groups != NULL) ? count : 0U;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_client_signature_algorithms(noxtls_tls_connection_t *conn,
                                                                      const uint16_t *algs, uint32_t count)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn->client_sig_algs = algs;
    conn->client_sig_algs_count = (algs != NULL) ? count : 0U;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_client_fallback_scsv(noxtls_tls_connection_t *conn, int enable)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn->client_send_fallback_scsv = (enable != 0) ? 1U : 0U;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_request_client_auth(noxtls_tls_connection_t *conn, int enable)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn->request_client_auth = (enable != 0) ? 1U : 0U;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_require_client_auth(noxtls_tls_connection_t *conn, int enable)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn->require_client_auth = (enable != 0) ? 1U : 0U;
    if(enable != 0) {
        conn->request_client_auth = 1U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_client_cert_rsa(noxtls_tls_connection_t *conn,
                                                         const uint8_t *cert_der, uint32_t cert_len,
                                                         void *rsa_key)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (rsa_key == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    conn->client_cert = cert_der;
    conn->client_cert_len = cert_len;
#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_ML_DSA
    conn->client_private_mldsa87 = NULL;
#endif
    conn->client_private_rsa = rsa_key;
    conn->client_private_ecdsa = NULL;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_client_cert_ecdsa(noxtls_tls_connection_t *conn,
                                                           const uint8_t *cert_der, uint32_t cert_len,
                                                           void *ecc_key)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (ecc_key == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    conn->client_cert = cert_der;
    conn->client_cert_len = cert_len;
#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_ML_DSA
    conn->client_private_mldsa87 = NULL;
#endif
    conn->client_private_ecdsa = ecc_key;
    conn->client_private_rsa = NULL;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_force_cert_verify_fail(noxtls_tls_connection_t *conn, int enable)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn->force_cert_verify_fail = (enable != 0) ? 1U : 0U;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_io_mode(noxtls_tls_connection_t *conn,
                                                  tls_io_mode_t mode)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(conn->handshake_started != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_tls_set_io_mode(&conn->base, mode);
}

noxtls_return_t noxtls_tls_connection_set_io_tx_queue_limit(
    noxtls_tls_connection_t *conn, uint32_t limit)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(conn->handshake_started != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    return noxtls_tls_set_io_tx_queue_limit(&conn->base, limit);
}

static tls_context_t *unified_active_base(noxtls_tls_connection_t *conn)
{
    if((conn == NULL) || (conn->handshake_started == 0U)) {
        return NULL;
    }
    if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        return &conn->ver.tls13.base.base;
#else
        return NULL;
#endif
    }
#if NOXTLS_FEATURE_TLS12
    return &conn->ver.tls12.base.base;
#else
    return NULL;
#endif
}

noxtls_return_t noxtls_tls_connection_flush(noxtls_tls_connection_t *conn)
{
    tls_context_t *active;
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    active = unified_active_base(conn);
    return noxtls_tls_flush((active != NULL) ? active : &conn->base);
}

static noxtls_return_t unified_poll_result(noxtls_tls_connection_t *conn,
                                           noxtls_return_t rc)
{
    noxtls_return_t flush_rc = NOXTLS_RETURN_FAILED;
    if(conn->base.io_mode != TLS_IO_MODE_NON_BLOCKING) {
        return rc;
    }
    if((rc != NOXTLS_RETURN_SUCCESS) && (rc != NOXTLS_RETURN_WANT_READ) &&
       (rc != NOXTLS_RETURN_WANT_WRITE)) {
        return rc;
    }
    flush_rc = noxtls_tls_connection_flush(conn);
    if(flush_rc == NOXTLS_RETURN_WANT_WRITE) {
        return NOXTLS_RETURN_WANT_WRITE;
    }
    if(flush_rc != NOXTLS_RETURN_SUCCESS) {
        return flush_rc;
    }
    return rc;
}

/**
 * @brief True when the active version context already completed its handshake.
 *
 * A caller-polled handshake that returned WANT_WRITE only because encrypted output was still
 * queued must not run the version handshake again on the next call (it would restart it).
 */
static int unified_handshake_complete(noxtls_tls_connection_t *conn)
{
    const tls_context_t *active = unified_active_base(conn);
    return ((active != NULL) && (conn->handshake_complete != 0U) &&
            (conn->negotiated_version != 0U) &&
            (active->state == TLS_STATE_CONNECTED)) ? 1 : 0;
}

noxtls_return_t noxtls_tls_connection_set_verify_crl(noxtls_tls_connection_t *conn,
                                                     const noxtls_x509_crl_t *crl)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((conn->negotiated_version != 0U) && (conn->fixed_version == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    conn->verify_crl = crl;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_maximum_record_payload(
    noxtls_tls_connection_t *conn, uint16_t payload_bytes)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((payload_bytes != 0U) && (payload_bytes != 512U) && (payload_bytes != 1024U) &&
       (payload_bytes != 2048U) && (payload_bytes != 4096U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((conn->negotiated_version != 0U) && (conn->fixed_version == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    conn->maximum_record_payload = payload_bytes;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls_connection_set_tls13_session(
    noxtls_tls_connection_t *conn, const noxtls_tls13_session_t *session)
{
    if((conn == NULL) || (session == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((conn->base.role != TLS_ROLE_CLIENT) || (conn->handshake_started != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_TLS13
    if(conn->cnsa2_mode != NOXTLS_TLS13_CNSA2_DISABLED) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    /* The version context does not exist yet: keep the copy in its (unused) storage. */
    conn->ver.pending_session = *session;
    conn->tls13_session_configured = 1U;
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Accept a TLS connection
 *
 * @param[in] conn The connection to accept
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_accept(noxtls_tls_connection_t *conn)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint16_t detected_version = 0U;
    uint8_t *client_hello_data = NULL;
    uint32_t client_hello_len = 0U;

    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if(conn->base.role != TLS_ROLE_SERVER) { return NOXTLS_RETURN_FAILED; }
    if(conn->base.recv_callback == NULL) { return NOXTLS_RETURN_FAILED; }

    if(unified_handshake_complete(conn) != 0) {
        return unified_poll_result(conn, NOXTLS_RETURN_SUCCESS);
    }
    if(conn->handshake_started != 0U) {
        if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
            rc = noxtls_tls13_accept(&conn->ver.tls13);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else {
#if NOXTLS_FEATURE_TLS12
            rc = (conn->base.io_mode == TLS_IO_MODE_NON_BLOCKING) ?
                noxtls_tls12_accept_poll(&conn->ver.tls12) :
                noxtls_tls12_accept(&conn->ver.tls12);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            conn->handshake_complete = 1U;
            return unified_poll_result(conn, rc);
        }
        if((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
            return unified_poll_result(conn, rc);
        }
        /* SECURITY (NX-B46): clean up version context on terminal non-blocking error. */
        unified_abort_active_handshake(conn);
        return rc;
    }

    rc = noxtls_tls_detect_version(&conn->base, &detected_version, &client_hello_data, &client_hello_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
           (conn->base.send_callback != NULL)) {
            if(rc == NOXTLS_RETURN_NOT_SUPPORTED) {
                (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
            } else if(rc == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) {
                (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
            } else if((rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR) || (rc == NOXTLS_RETURN_BAD_DATA)) {
                (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            } else if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
                (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_RECORD_OVERFLOW);
            } else if(rc == NOXTLS_RETURN_TLS_ERROR) {
                (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            }
             else {
                 /* MISRA 15.7: no remaining alternative */
             }
        }
        return rc;
    }

    /* SECURITY (NX-B16): enforce min_version/max_version and verify supported_versions on TLS 1.2 clamp. */
    if(conn->fixed_version != 0U) {
        if(conn->is_tls13 == 0U) {
            if(detected_version < TLS_VERSION_1_2) {
                if(conn->base.send_callback != NULL) {
                    (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
                }
                if(client_hello_data != NULL) {
                    (void)noxtls_free(client_hello_data);
                }
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            if(detected_version == TLS_VERSION_1_3) {
                if(noxtls_tls_client_hello_supported_versions_has(client_hello_data,
                                                                  client_hello_len,
                                                                  TLS_VERSION_1_2) == 0) {
                    if(conn->base.send_callback != NULL) {
                        (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
                    }
                    if(client_hello_data != NULL) {
                        (void)noxtls_free(client_hello_data);
                    }
                    return NOXTLS_RETURN_NOT_SUPPORTED;
                }
                detected_version = TLS_VERSION_1_2;
            }
        } else if(detected_version != TLS_VERSION_1_3) {
            if(conn->base.send_callback != NULL) {
                (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
            }
            if(client_hello_data != NULL) {
                (void)noxtls_free(client_hello_data);
            }
            return NOXTLS_RETURN_NOT_SUPPORTED;
        } else {
            /* MISRA 15.7: fixed TLS 1.3 and a TLS 1.3 ClientHello. */
        }
    } else {
        if(detected_version < conn->min_version) {
            if(conn->base.send_callback != NULL) {
                (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
            }
            if(client_hello_data != NULL) {
                (void)noxtls_free(client_hello_data);
            }
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if(detected_version > conn->max_version) {
            if((detected_version == TLS_VERSION_1_3) && (conn->max_version == TLS_VERSION_1_2) &&
               (noxtls_tls_client_hello_supported_versions_has(client_hello_data,
                                                               client_hello_len,
                                                               TLS_VERSION_1_2) != 0)) {
                detected_version = TLS_VERSION_1_2;
            } else {
                if(conn->base.send_callback != NULL) {
                    (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
                }
                if(client_hello_data != NULL) {
                    (void)noxtls_free(client_hello_data);
                }
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
    }

    if((unified_requires_tls13(conn) != 0) && (detected_version != TLS_VERSION_1_3)) {
        if(conn->base.send_callback != NULL) {
            (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
        }
        (void)noxtls_free(client_hello_data);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(detected_version == TLS_VERSION_1_3) {
#if NOXTLS_FEATURE_TLS13
        rc = unified_tls13_init(conn, TLS_ROLE_SERVER);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(client_hello_data != NULL) { (void)noxtls_free(client_hello_data); }
            return rc;
        }

        conn->negotiated_version = TLS_VERSION_1_3;
        conn->is_tls13 = 1U;
        conn->ver.tls13.base.base.pending_client_hello = client_hello_data;
        conn->ver.tls13.base.base.pending_client_hello_len = client_hello_len;
        unified_copy_io_to_version_context(conn, &conn->ver.tls13.base.base);
        conn->handshake_started = 1U;

        if(conn->server_cert != NULL) {
            conn->ver.tls13.server_cert = conn->server_cert;
            conn->ver.tls13.server_cert_len = conn->server_cert_len;
        }
        if((conn->server_cert_chain != NULL) && (conn->server_cert_chain_len != NULL) && (conn->server_cert_chain_count > 0U)) {
            noxtls_tls13_set_server_certificate_chain(&conn->ver.tls13,
                                                      conn->server_cert_chain,
                                                      conn->server_cert_chain_len,
                                                      conn->server_cert_chain_count);
        }
        if(conn->server_private_ecdsa != NULL) {
            noxtls_tls13_set_server_private_ecdsa(&conn->ver.tls13, conn->server_private_ecdsa);
        }
        if(conn->server_private_rsa != NULL) {
            noxtls_tls13_set_server_private_rsa(&conn->ver.tls13, conn->server_private_rsa);
        }
        if((conn->server_cipher_suites != NULL) && (conn->server_cipher_suites_count > 0U)) {
            noxtls_tls13_set_server_cipher_suites(&conn->ver.tls13, conn->server_cipher_suites,
                                                  conn->server_cipher_suites_count);
        }
        if((conn->server_alpn_protocols != NULL) && (conn->server_alpn_count > 0U)) {
            noxtls_tls13_set_server_alpn_protocols(&conn->ver.tls13, conn->server_alpn_protocols,
                                                   conn->server_alpn_count);
        }
        unified_apply_server_client_auth_tls13(conn);

        rc = NOXTLS_RETURN_SUCCESS;
#if NOXTLS_FEATURE_ML_DSA
        if(conn->server_private_mldsa87 != NULL) {
            rc = noxtls_tls13_set_server_private_mldsa(&conn->ver.tls13, NOXTLS_MLDSA_87,
                                                     conn->server_private_mldsa87);
        }
#endif
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_tls13_accept(&conn->ver.tls13);
        }

        if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
           (conn->ver.tls13.base.base.pending_client_hello != NULL)) {
            (void)noxtls_free(conn->ver.tls13.base.base.pending_client_hello);
            conn->ver.tls13.base.base.pending_client_hello = NULL;
            conn->ver.tls13.base.base.pending_client_hello_len = 0U;
        }

        if(rc == NOXTLS_RETURN_SUCCESS) {
            conn->handshake_complete = 1U;
        } else if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
            unified_abort_active_handshake(conn);
        } else {
            /* Non-blocking handshake in progress. */
        }
        return unified_poll_result(conn, rc);
#else
        if(conn->base.send_callback != NULL) {
            (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
        }
        if(client_hello_data != NULL) {
            (void)noxtls_free(client_hello_data);
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }

    /* TLS 1.2 (or TLS 1.0/1.1 via shared tls12 stack when detect_version requests it) */
#if NOXTLS_FEATURE_TLS12
    {
        uint16_t tls12_wire_version = (uint16_t)(((detected_version == TLS_VERSION_1_0) ||
                                       (detected_version == TLS_VERSION_1_1))
                                          ? detected_version
                                          : TLS_VERSION_1_2);
        conn->negotiated_version = tls12_wire_version;
        conn->is_tls13 = 0U;

        rc = noxtls_tls12_context_init_with_version(&conn->ver.tls12, TLS_ROLE_SERVER, tls12_wire_version);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        if(client_hello_data != NULL) { (void)noxtls_free(client_hello_data); }
        return rc;
    }

    conn->ver.tls12.base.base.pending_client_hello = client_hello_data;
    conn->ver.tls12.base.base.pending_client_hello_len = client_hello_len;
    unified_copy_io_to_version_context(conn, &conn->ver.tls12.base.base);
    conn->handshake_started = 1U;

    if(conn->server_cert != NULL) {
        conn->ver.tls12.server_cert = conn->server_cert;
        conn->ver.tls12.server_cert_len = conn->server_cert_len;
    }
    if((conn->server_cert_chain != NULL) && (conn->server_cert_chain_len != NULL) && (conn->server_cert_chain_count > 0U)) {
        noxtls_tls12_set_server_certificate_chain(&conn->ver.tls12,
                                                  conn->server_cert_chain,
                                                  conn->server_cert_chain_len,
                                                  conn->server_cert_chain_count);
    }
    if((conn->server_private_ecdsa != NULL) && (conn->server_cert != NULL)) {
        noxtls_tls12_set_server_private_ecdsa(&conn->ver.tls12, conn->server_private_ecdsa);
        noxtls_tls12_set_server_ecdsa_leaf_certificate(&conn->ver.tls12, conn->server_cert, conn->server_cert_len);
    }
    if(conn->server_private_rsa != NULL) {
        noxtls_tls12_set_server_private_rsa(&conn->ver.tls12, conn->server_private_rsa);
    }
    if((conn->server_cipher_suites != NULL) && (conn->server_cipher_suites_count > 0U)) {
        noxtls_tls12_set_server_cipher_suites(&conn->ver.tls12, conn->server_cipher_suites,
                                              conn->server_cipher_suites_count);
    }
    if((conn->server_alpn_protocols != NULL) && (conn->server_alpn_count > 0U)) {
        noxtls_tls12_set_server_alpn_protocols(&conn->ver.tls12, conn->server_alpn_protocols,
                                               conn->server_alpn_count);
    }
    if(conn->require_client_auth != 0U) {
        noxtls_tls12_require_client_auth(&conn->ver.tls12, 1);
    } else if(conn->request_client_auth != 0U) {
        noxtls_tls12_request_client_auth(&conn->ver.tls12, 1);
    }
     else {
         /* MISRA 15.7: no remaining alternative */
     }

#if NOXTLS_FEATURE_TLS13
        conn->ver.tls12.rfc8446_tls13_downgrade_sh_random =
            ((conn->config_offers_tls13 != 0U) &&
             ((tls12_wire_version == TLS_VERSION_1_0) ||
              (tls12_wire_version == TLS_VERSION_1_1) ||
              (tls12_wire_version == TLS_VERSION_1_2))) ? 1U : 0U;
#endif

        rc = (conn->base.io_mode == TLS_IO_MODE_NON_BLOCKING) ?
            noxtls_tls12_accept_poll(&conn->ver.tls12) :
            noxtls_tls12_accept(&conn->ver.tls12);

        if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
           (conn->ver.tls12.base.base.pending_client_hello != NULL)) {
            (void)noxtls_free(conn->ver.tls12.base.base.pending_client_hello);
            conn->ver.tls12.base.base.pending_client_hello = NULL;
            conn->ver.tls12.base.base.pending_client_hello_len = 0U;
        }

        if(rc == NOXTLS_RETURN_SUCCESS) {
            conn->handshake_complete = 1U;
        } else if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
            unified_abort_active_handshake(conn);
        } else {
            /* Non-blocking handshake in progress. */
        }
        return unified_poll_result(conn, rc);
    }
#else
    if(conn->base.send_callback != NULL) {
        (void)noxtls_tls_send_alert(&conn->base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
    }
    if(client_hello_data != NULL) {
        (void)noxtls_free(client_hello_data);
    }
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

#if NOXTLS_FEATURE_TLS13 && NOXTLS_FEATURE_TLS12
/**
 * @brief Automatic client: continue as TLS 1.2 after the server answered the TLS 1.3
 *        ClientHello with a TLS 1.2 ServerHello (noxtls_tls13_connect returned
 *        NOXTLS_RETURN_NEGOTIATED_TLS12).
 *
 * Moves the ClientHello transcript and the stashed ServerHello from the TLS 1.3 context into
 * a fresh TLS 1.2 context and resumes the TLS 1.2 handshake there. Used both by the first
 * connect call and by caller-polled re-entry, so blocking and non-blocking clients downgrade
 * identically. On a non-blocking transport the TLS 1.2 continuation may return WANT_READ /
 * WANT_WRITE; the connection is then left on the TLS 1.2 context (is_tls13 == 0) so the next
 * connect call resumes it with noxtls_tls12_connect_poll().
 *
 * @param[in,out] conn The connection.
 * @return NOXTLS_RETURN_SUCCESS, WANT_READ / WANT_WRITE, or an error (state fully released).
 */
static noxtls_return_t unified_client_downgrade_to_tls12(noxtls_tls_connection_t *conn)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t *stash_sh = conn->ver.tls13.hs->client_tls12_downgrade_server_hello;
    uint32_t stash_sh_len = (uint32_t)(conn->ver.tls13.hs->client_tls12_downgrade_server_hello_len);
    uint32_t ch_len = (uint32_t)(conn->ver.tls13.handshake_messages_len);
    uint8_t *ch_copy = NULL;

    conn->ver.tls13.hs->client_tls12_downgrade_server_hello = NULL;
    conn->ver.tls13.hs->client_tls12_downgrade_server_hello_len = 0U;

    /* SECURITY (NX-B16): fail closed if configured peer verification policy or force_cert_verify_fail
     * cannot be enforced on the downgraded TLS 1.2 client context. */
    if(unified_tls12_client_policy_unsupported(conn) != 0) {
        if(conn->ver.tls13.base.base.send_callback != NULL) {
            uint8_t alert_desc = (conn->force_cert_verify_fail != 0U) ?
                (uint8_t)TLS_ALERT_BAD_CERTIFICATE : (uint8_t)TLS_ALERT_PROTOCOL_VERSION;
            (void)noxtls_tls_send_alert(&conn->ver.tls13.base.base, TLS_ALERT_LEVEL_FATAL, alert_desc);
        }
        (void)noxtls_tls13_context_free(&conn->ver.tls13);
        conn->handshake_started = 0U;
        conn->handshake_complete = 0U;
        conn->is_tls13 = 0U;
        if(stash_sh != NULL) {
            (void)noxtls_free(stash_sh);
        }
        return (conn->force_cert_verify_fail != 0U) ? NOXTLS_RETURN_FAILED : NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if((stash_sh == NULL) || (stash_sh_len < 4U) || (ch_len < 4U) || (conn->ver.tls13.hs->handshake_messages == NULL)) {
        rc = NOXTLS_RETURN_FAILED;
    } else {
        ch_copy = (uint8_t *)NOXTLS_MALLOC(ch_len);
        if(ch_copy == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        } else {
            noxtls_copy_u8(ch_copy, (size_t)ch_len, conn->ver.tls13.hs->handshake_messages, (size_t)ch_len);
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }

    /* The TLS 1.3 attempt is over in every case. */
    (void)noxtls_tls13_context_free(&conn->ver.tls13);
    conn->handshake_started = 0U;
    conn->is_tls13 = 0U;
    if(rc != NOXTLS_RETURN_SUCCESS) {
        if(stash_sh != NULL) {
            (void)noxtls_free(stash_sh);
        }
        return rc;
    }

    rc = noxtls_tls12_context_init(&conn->ver.tls12, TLS_ROLE_CLIENT);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(ch_copy);
        (void)noxtls_free(stash_sh);
        return rc;
    }
    unified_copy_io_to_version_context(conn, &conn->ver.tls12.base.base);
    conn->handshake_started = 1U;
    if(conn->server_name != NULL) {
        conn->ver.tls12.server_name = conn->server_name;
        conn->ver.tls12.server_name_len = conn->server_name_len;
    }
    conn->ver.tls12.rfc8446_tls13_downgrade_sh_random = (conn->config_offers_tls13 != 0U) ? 1U : 0U;
    unified_apply_client_auth_tls12(conn);
    unified_apply_client_lists_tls12(conn);

    /* Takes ownership of ch_copy and stash_sh. */
    rc = noxtls_tls12_client_resume_from_tls13_downgrade(&conn->ver.tls12, ch_copy, ch_len, stash_sh, stash_sh_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        conn->negotiated_version = TLS_VERSION_1_2;
        conn->handshake_complete = 1U;
        return NOXTLS_RETURN_SUCCESS;
    }
    if((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
        return rc;
    }
    (void)noxtls_tls12_context_free(&conn->ver.tls12);
    conn->handshake_started = 0U;
    conn->handshake_complete = 0U;
    return rc;
}
#endif

/**
 * @brief Connect a TLS connection
 *
 * @param[in] conn The connection to connect
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_connect(noxtls_tls_connection_t *conn)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if(conn->base.role != TLS_ROLE_CLIENT) { return NOXTLS_RETURN_FAILED; }
    if((conn->base.recv_callback == NULL) || (conn->base.send_callback == NULL)) { return NOXTLS_RETURN_FAILED; }

    if(unified_handshake_complete(conn) != 0) {
        return unified_poll_result(conn, NOXTLS_RETURN_SUCCESS);
    }
    if(conn->handshake_started != 0U) {
        if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
            rc = noxtls_tls13_connect(&conn->ver.tls13);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                conn->negotiated_version = TLS_VERSION_1_3;
                conn->handshake_complete = 1U;
            } else if(rc == NOXTLS_RETURN_NEGOTIATED_TLS12) {
                /*
                 * Caller-polled client: the TLS 1.2 ServerHello arrived on a later connect call.
                 * Handle it exactly like the first-call path instead of leaking the internal
                 * NEGOTIATED_TLS12 code to the caller.
                 */
                if((conn->fixed_version != 0U) || (unified_requires_tls13(conn) != 0) ||
                   (conn->min_version > TLS_VERSION_1_2)) {
                    /* Fixed TLS 1.3-only: peer selected TLS 1.2 -> protocol_version. */
                    if(conn->ver.tls13.base.base.send_callback != NULL) {
                        (void)noxtls_tls_send_alert(&conn->ver.tls13.base.base, TLS_ALERT_LEVEL_FATAL,
                                                     TLS_ALERT_PROTOCOL_VERSION);
                    }
                    (void)noxtls_tls13_context_free(&conn->ver.tls13);
                    conn->handshake_started = 0U;
                    conn->handshake_complete = 0U;
                    rc = NOXTLS_RETURN_NOT_SUPPORTED;
                } else {
#if NOXTLS_FEATURE_TLS12
                    rc = unified_client_downgrade_to_tls12(conn);
#else
                    (void)noxtls_tls13_context_free(&conn->ver.tls13);
                    conn->handshake_started = 0U;
                    conn->handshake_complete = 0U;
                    rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
                }
            } else {
                /* MISRA 15.7: WANT_READ / WANT_WRITE / errors are returned below. */
            }
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else {
#if NOXTLS_FEATURE_TLS12
            rc = (conn->base.io_mode == TLS_IO_MODE_NON_BLOCKING) ?
                noxtls_tls12_connect_poll(&conn->ver.tls12) :
                noxtls_tls12_connect(&conn->ver.tls12);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                conn->negotiated_version = TLS_VERSION_1_2;
                conn->handshake_complete = 1U;
            }
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        }
        if((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_WANT_READ) ||
           (rc == NOXTLS_RETURN_WANT_WRITE)) {
            return unified_poll_result(conn, rc);
        }
        /* SECURITY (NX-B46): clean up version context on terminal non-blocking error. */
        unified_abort_active_handshake(conn);
        return rc;
    }

    if(conn->fixed_version != 0U) {
        if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
            rc = unified_tls13_client_context_init(conn);
            if(rc != NOXTLS_RETURN_SUCCESS) { return rc; }
            unified_copy_io_to_version_context(conn, &conn->ver.tls13.base.base);
            conn->handshake_started = 1U;
            if(conn->server_name != NULL) {
                conn->ver.tls13.server_name = conn->server_name;
                conn->ver.tls13.server_name_len = conn->server_name_len;
            }
            noxtls_tls13_set_client_fallback_scsv(&conn->ver.tls13, (int)conn->client_send_fallback_scsv);
            /* Already applied and checked by unified_tls13_client_context_init(); re-apply is idempotent. */
            (void)unified_apply_client_auth_tls13(conn);
            unified_apply_client_lists_tls13(conn);
            rc = noxtls_tls13_connect(&conn->ver.tls13);
            if(rc == NOXTLS_RETURN_NEGOTIATED_TLS12) {
                /* Fixed TLS 1.3-only: peer selected TLS 1.2 → protocol_version. */
                if(conn->ver.tls13.base.base.send_callback != NULL) {
                    (void)noxtls_tls_send_alert(&conn->ver.tls13.base.base, TLS_ALERT_LEVEL_FATAL,
                                                 TLS_ALERT_PROTOCOL_VERSION);
                }
                (void)noxtls_tls13_context_free(&conn->ver.tls13);
                conn->handshake_started = 0U;
                conn->handshake_complete = 0U;
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            if(rc == NOXTLS_RETURN_SUCCESS) {
                conn->negotiated_version = TLS_VERSION_1_3;
                conn->is_tls13 = 1U;
                conn->handshake_complete = 1U;
            } else if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
                unified_abort_active_handshake(conn);
            }
             else {
                 /* MISRA 15.7: no remaining alternative */
             }
            return unified_poll_result(conn, rc);
#endif
        } else {
/* MISRA 15.7: final else path */
#if NOXTLS_FEATURE_TLS12
            /* SECURITY (NX-B22): enforce TLS 1.3 requirement even on fixed-version TLS 1.2 client. */
            if(unified_requires_tls13(conn) != 0) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            /* SECURITY (NX-B16): fail closed if peer verify policy or force_cert_verify_fail cannot be enforced. */
            if(unified_tls12_client_policy_unsupported(conn) != 0) {
                return (conn->force_cert_verify_fail != 0U) ? NOXTLS_RETURN_FAILED : NOXTLS_RETURN_NOT_SUPPORTED;
            }
            rc = noxtls_tls12_context_init(&conn->ver.tls12, TLS_ROLE_CLIENT);
            if(rc != NOXTLS_RETURN_SUCCESS) { return rc; }
            unified_copy_io_to_version_context(conn, &conn->ver.tls12.base.base);
            if(conn->server_name != NULL) {
                conn->ver.tls12.server_name = conn->server_name;
                conn->ver.tls12.server_name_len = conn->server_name_len;
            }
            noxtls_tls12_set_client_fallback_scsv(&conn->ver.tls12, (int)conn->client_send_fallback_scsv);
            unified_apply_client_auth_tls12(conn);
            unified_apply_client_lists_tls12(conn);
            conn->handshake_started = 1U;
            rc = (conn->base.io_mode == TLS_IO_MODE_NON_BLOCKING) ?
                noxtls_tls12_connect_poll(&conn->ver.tls12) :
                noxtls_tls12_connect(&conn->ver.tls12);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                conn->negotiated_version = TLS_VERSION_1_2;
                conn->is_tls13 = 0U;
                conn->handshake_complete = 1U;
            } else if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
                unified_abort_active_handshake(conn);
            }
             else {
                 /* MISRA 15.7: no remaining alternative */
             }
            return unified_poll_result(conn, rc);
#endif
        }
    }

    /* Auto: try TLS 1.3 first (when allowed by max_version), never silently downgrade on init error. */
#if NOXTLS_FEATURE_TLS13
    if(conn->max_version >= TLS_VERSION_1_3) {
        rc = unified_tls13_client_context_init(conn);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            /* SECURITY (NX-B16): return TLS 1.3 init errors immediately instead of silently downgrading to TLS 1.2. */
            return rc;
        }
        conn->is_tls13 = 1U;
        unified_copy_io_to_version_context(conn, &conn->ver.tls13.base.base);
        conn->handshake_started = 1U;
        if(conn->server_name != NULL) {
            conn->ver.tls13.server_name = conn->server_name;
            conn->ver.tls13.server_name_len = conn->server_name_len;
        }
        noxtls_tls13_set_client_fallback_scsv(&conn->ver.tls13, (int)conn->client_send_fallback_scsv);
        /* Already applied and checked by unified_tls13_client_context_init(); re-apply is idempotent. */
        (void)unified_apply_client_auth_tls13(conn);
        unified_apply_client_lists_tls13(conn);
        rc = noxtls_tls13_connect(&conn->ver.tls13);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            conn->negotiated_version = TLS_VERSION_1_3;
            conn->is_tls13 = 1U;
            conn->handshake_complete = 1U;
            return unified_poll_result(conn, NOXTLS_RETURN_SUCCESS);
        }
        if((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
            return unified_poll_result(conn, rc);
        }
#if NOXTLS_FEATURE_TLS12
        if((rc == NOXTLS_RETURN_NEGOTIATED_TLS12) && (unified_requires_tls13(conn) == 0) &&
           (conn->min_version <= TLS_VERSION_1_2)) {
            rc = unified_client_downgrade_to_tls12(conn);
            return unified_poll_result(conn, rc);
        }
#endif
        if((rc == NOXTLS_RETURN_NEGOTIATED_TLS12) && (conn->ver.tls13.base.base.send_callback != NULL)) {
            (void)noxtls_tls_send_alert(&conn->ver.tls13.base.base, TLS_ALERT_LEVEL_FATAL,
                                         TLS_ALERT_PROTOCOL_VERSION);
        }
        /*
         * The TLS 1.3 ClientHello was sent and the handshake failed. TLS 1.2 is used only when
         * the server selects it in reply (NEGOTIATED_TLS12 above, which keeps the RFC 8446
         * 4.1.3 downgrade check). Retrying as TLS 1.2 here would let an on-path attacker force
         * TLS 1.2 with one forged alert, so the TLS 1.3 error is returned.
         */
        unified_abort_active_handshake(conn);
        return (rc == NOXTLS_RETURN_NEGOTIATED_TLS12) ? NOXTLS_RETURN_NOT_SUPPORTED : rc;
    }
#endif

#if NOXTLS_FEATURE_TLS12
    if(unified_requires_tls13(conn) != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(unified_tls12_client_policy_unsupported(conn) != 0) {
        return (conn->force_cert_verify_fail != 0U) ? NOXTLS_RETURN_FAILED : NOXTLS_RETURN_NOT_SUPPORTED;
    }
    rc = noxtls_tls12_context_init(&conn->ver.tls12, TLS_ROLE_CLIENT);
    if(rc != NOXTLS_RETURN_SUCCESS) { return rc; }
    unified_copy_io_to_version_context(conn, &conn->ver.tls12.base.base);
    if(conn->server_name != NULL) {
        conn->ver.tls12.server_name = conn->server_name;
        conn->ver.tls12.server_name_len = conn->server_name_len;
    }
    noxtls_tls12_set_client_fallback_scsv(&conn->ver.tls12, (int)conn->client_send_fallback_scsv);
    unified_apply_client_auth_tls12(conn);
    unified_apply_client_lists_tls12(conn);
    conn->handshake_started = 1U;
    rc = (conn->base.io_mode == TLS_IO_MODE_NON_BLOCKING) ?
        noxtls_tls12_connect_poll(&conn->ver.tls12) :
        noxtls_tls12_connect(&conn->ver.tls12);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        conn->negotiated_version = TLS_VERSION_1_2;
        conn->is_tls13 = 0U;
        conn->handshake_complete = 1U;
        return unified_poll_result(conn, NOXTLS_RETURN_SUCCESS);
    }
    if((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
        return unified_poll_result(conn, rc);
    }
    unified_abort_active_handshake(conn);
    return rc;
#else
    return NOXTLS_RETURN_FAILED;
#endif
}

noxtls_return_t noxtls_tls_connection_handshake(noxtls_tls_connection_t *conn)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(conn->base.role == TLS_ROLE_CLIENT) {
        return noxtls_tls_connection_connect(conn);
    }
    if(conn->base.role == TLS_ROLE_SERVER) {
        return noxtls_tls_connection_accept(conn);
    }
    return NOXTLS_RETURN_INVALID_PARAM;
}

/**
 * @brief Send data on a TLS connection
 *
 * @param[in] conn The connection to send data on
 * @param[in] data The data to send
 * @param[in] len The length of the data to send
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_send(noxtls_tls_connection_t *conn, const uint8_t *data, uint32_t len)
{
    if((conn == NULL) || (data == NULL)) { return NOXTLS_RETURN_NULL; }
    if((conn->handshake_complete == 0U) || (conn->negotiated_version == 0U) || (conn->handshake_started == 0U)) { return NOXTLS_RETURN_FAILED; }

    if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        return noxtls_tls13_send(&conn->ver.tls13, data, len);
#else
        return NOXTLS_RETURN_FAILED;
#endif
    } else {
/* MISRA 15.7: final else path */
#if NOXTLS_FEATURE_TLS12
        return noxtls_tls12_send(&conn->ver.tls12, data, len);
#else
        return NOXTLS_RETURN_FAILED;
#endif
    }
}

/**
 * @brief Receive data on a TLS connection
 *
 * @param[in] conn The connection to receive data on
 * @param[out] buf The buffer to receive the data into
 * @param[out] len The length of the data received
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_recv(noxtls_tls_connection_t *conn, uint8_t *buf, uint32_t *len)
{
    if((conn == NULL) || (buf == NULL) || (len == NULL)) { return NOXTLS_RETURN_NULL; }
    if((conn->handshake_complete == 0U) || (conn->negotiated_version == 0U) || (conn->handshake_started == 0U)) { return NOXTLS_RETURN_FAILED; }

    if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        return noxtls_tls13_recv(&conn->ver.tls13, buf, len);
#else
        return NOXTLS_RETURN_FAILED;
#endif
    } else {
/* MISRA 15.7: final else path */
#if NOXTLS_FEATURE_TLS12
        return noxtls_tls12_recv(&conn->ver.tls12, buf, len);
#else
        return NOXTLS_RETURN_FAILED;
#endif
    }
}

/**
 * @brief Close a TLS connection
 *
 * @param[in] conn The connection to close
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls_connection_close(noxtls_tls_connection_t *conn)
{
    if(conn == NULL) { return NOXTLS_RETURN_NULL; }
    if((conn->negotiated_version == 0U) || (conn->handshake_started == 0U)) { return NOXTLS_RETURN_FAILED; }

    if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        return noxtls_tls13_close(&conn->ver.tls13);
#else
        return NOXTLS_RETURN_FAILED;
#endif
    } else {
/* MISRA 15.7: final else path */
#if NOXTLS_FEATURE_TLS12
        return noxtls_tls12_close(&conn->ver.tls12);
#else
        return NOXTLS_RETURN_FAILED;
#endif
    }
}

/**
 * @brief Get the version of a TLS connection
 *
 * @param[in] conn The connection to get the version of
 * @return The version of the connection
 */
uint16_t noxtls_tls_connection_get_version(const noxtls_tls_connection_t *conn)
{
    if((conn == NULL) || (conn->handshake_complete == 0U)) { return 0U; }
    return conn->negotiated_version;
}

noxtls_return_t noxtls_tls_connection_get_peer_certificate(
    const noxtls_tls_connection_t *conn, const uint8_t **certificate_der,
    uint32_t *certificate_length)
{
    if((conn == NULL) || (certificate_der == NULL) || (certificate_length == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *certificate_der = NULL;
    *certificate_length = 0U;
    /* SECURITY (NX-B46): require completed handshake before exposing authenticated peer certificate. */
    if((conn->handshake_complete == 0U) || (conn->negotiated_version == 0U) || (conn->handshake_started == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_TLS13
    if(conn->is_tls13 != 0U) {
        if(conn->base.role == TLS_ROLE_SERVER) {
            *certificate_der = conn->ver.tls13.client_cert;
            *certificate_length = conn->ver.tls13.client_cert_len;
        } else {
            *certificate_der = conn->ver.tls13.server_cert;
            *certificate_length = conn->ver.tls13.server_cert_len;
        }
    }
#endif
#if NOXTLS_FEATURE_TLS12
    if(conn->is_tls13 == 0U) {
        if(conn->base.role == TLS_ROLE_SERVER) {
            *certificate_der = conn->ver.tls12.client_cert;
            *certificate_length = conn->ver.tls12.client_cert_len;
        } else {
            *certificate_der = conn->ver.tls12.server_cert;
            *certificate_length = conn->ver.tls12.server_cert_len;
        }
    }
#endif
    return ((*certificate_der != NULL) && (*certificate_length != 0U)) ?
           NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

uint16_t noxtls_tls_connection_get_cipher_suite(const noxtls_tls_connection_t *conn)
{
    if((conn == NULL) || (conn->handshake_complete == 0U) || (conn->negotiated_version == 0U) || (conn->handshake_started == 0U)) {
        return 0U;
    }
#if NOXTLS_FEATURE_TLS13
    if(conn->is_tls13 != 0U) {
        return conn->ver.tls13.cipher_suite;
    }
#endif
#if NOXTLS_FEATURE_TLS12
    return conn->ver.tls12.cipher_suite;
#else
    return 0U;
#endif
}

noxtls_return_t noxtls_tls_connection_export_keying_material(const noxtls_tls_connection_t *conn,
                                                             const uint8_t *label, uint32_t label_len,
                                                             const uint8_t *context, uint32_t context_len,
                                                             int use_context,
                                                             uint8_t *output, uint32_t output_len)
{
    if(conn == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((conn->handshake_complete == 0U) || (conn->negotiated_version == 0U) || (conn->handshake_started == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_TLS13
    if(conn->is_tls13 != 0U) {
        /* The TLS 1.3 exporter keeps no mutable state but takes a non-const context. */
        return noxtls_tls13_export_keying_material((tls13_context_t *)(uintptr_t)&conn->ver.tls13, label,
                                                   label_len, (use_context != 0) ? context : NULL,
                                                   (use_context != 0) ? context_len : 0U, output, output_len);
    }
#endif
#if NOXTLS_FEATURE_TLS12
    return noxtls_tls12_export_keying_material(&conn->ver.tls12, label, label_len, context, context_len,
                                               use_context, output, output_len);
#else
    return NOXTLS_RETURN_FAILED;
#endif
}

int noxtls_tls_connection_is_resumed(const noxtls_tls_connection_t *conn)
{
    if((conn == NULL) || (conn->handshake_complete == 0U) || (conn->handshake_started == 0U)) {
        return 0;
    }
    if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        return (conn->ver.tls13.psk_in_use != 0U) ? 1 : 0;
#else
        return 0;
#endif
    }
#if NOXTLS_FEATURE_TLS12
    return (conn->ver.tls12.session_resume != 0U) ? 1 : 0;
#else
    return 0;
#endif
}

noxtls_return_t noxtls_tls_connection_get_session_identity(
    const noxtls_tls_connection_t *conn, const uint8_t **identity,
    uint16_t *identity_length)
{
    if((conn == NULL) || (identity == NULL) || (identity_length == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *identity = NULL;
    *identity_length = 0U;
    if((conn->handshake_complete == 0U) || (conn->handshake_started == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        if(conn->ver.tls13.ticket_identity_len == 0U) {
            return NOXTLS_RETURN_FAILED;
        }
        *identity = conn->ver.tls13.ticket_identity;
        *identity_length = conn->ver.tls13.ticket_identity_len;
        return NOXTLS_RETURN_SUCCESS;
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }
#if NOXTLS_FEATURE_TLS12
    if(conn->ver.tls12.next_session_identity_len != 0U) {
        *identity = conn->ver.tls12.next_session_identity;
        *identity_length = conn->ver.tls12.next_session_identity_len;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(conn->ver.tls12.server_session_id_len == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *identity = conn->ver.tls12.server_session_id;
    *identity_length = conn->ver.tls12.server_session_id_len;
    return NOXTLS_RETURN_SUCCESS;
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

noxtls_return_t noxtls_tls_connection_get_resumption_identity(
    const noxtls_tls_connection_t *conn, const uint8_t **identity,
    uint16_t *identity_length)
{
    if((conn == NULL) || (identity == NULL) || (identity_length == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *identity = NULL;
    *identity_length = 0U;
    if((noxtls_tls_connection_is_resumed(conn) == 0)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(conn->is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        if(conn->ver.tls13.offered_ticket_identity_len == 0U) {
            return NOXTLS_RETURN_FAILED;
        }
        *identity = conn->ver.tls13.offered_ticket_identity;
        *identity_length = conn->ver.tls13.offered_ticket_identity_len;
        return NOXTLS_RETURN_SUCCESS;
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }
#if NOXTLS_FEATURE_TLS12
    if(conn->ver.tls12.resumption_identity_len != 0U) {
        *identity = conn->ver.tls12.resumption_identity;
        *identity_length = conn->ver.tls12.resumption_identity_len;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(conn->ver.tls12.server_session_id_len != 0U) {
        *identity = conn->ver.tls12.server_session_id;
        *identity_length = conn->ver.tls12.server_session_id_len;
        return NOXTLS_RETURN_SUCCESS;
    }
    return NOXTLS_RETURN_FAILED;
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

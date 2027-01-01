/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_port_tls.c
* Summary: TLS session layer shared by the platform ports.
*
*****************************************************************************/

#include <stddef.h>
#include <string.h>

#include "noxtls_port_tls.h"

#if NOXTLS_FEATURE_TLS12 || NOXTLS_FEATURE_TLS13

#include "noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_memory_compat.h"

#define PORT_KEY_NONE 0U
#define PORT_KEY_RSA  1U
#define PORT_KEY_ECC  2U

static const char port_pem_begin[] = "-----BEGIN CERTIFICATE-----";
static const char port_pem_end[] = "-----END CERTIFICATE-----";

static void (*port_lock_fn)(void *user_ctx);
static void (*port_unlock_fn)(void *user_ctx);
static void *port_lock_ctx;

void noxtls_port_tls_set_lock(void (*lock)(void *lock_ctx), void (*unlock)(void *lock_ctx), void *user_ctx)
{
    port_lock_fn = lock;
    port_unlock_fn = unlock;
    port_lock_ctx = user_ctx;
}

/** Return the offset of @p marker in @p buf at or after @p from, or @p len when absent. */
static uint32_t port_find(const uint8_t *buf, uint32_t len, uint32_t from, const char *marker)
{
    uint32_t marker_len = (uint32_t)strlen(marker);
    uint32_t i;

    for(i = from; (i < len) && ((len - i) >= marker_len); i++) {
        if(memcmp(&buf[i], (const uint8_t *)(const void *)marker, marker_len) == 0) {
            return i;
        }
    }
    return len;
}

/**
 * @brief Port is pem.
 * @internal
 * @param buf Parameter buf.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int port_is_pem(const uint8_t *buf, uint32_t len)
{
    return (port_find(buf, len, 0U, "-----BEGIN") < len) ? 1 : 0;
}

/** Parse the first certificate of @p buf (PEM or DER) into @p cert, which the caller frees. */
static noxtls_return_t port_parse_cert(x509_certificate_t *cert, const uint8_t *buf, uint32_t len)
{
    if(port_is_pem(buf, len) != 0) {
        uint32_t begin = port_find(buf, len, 0U, port_pem_begin);
        uint32_t end = port_find(buf, len, begin, port_pem_end);

        if(end >= len) {
            return NOXTLS_RETURN_CERT_PARSE_FAILED;
        }
        end += (uint32_t)(sizeof(port_pem_end) - 1U);
        return noxtls_x509_certificate_parse_pem(cert, &buf[begin], end - begin);
    }
    return noxtls_x509_certificate_parse_der(cert, buf, len);
}

/** Parse @p buf and return an allocated copy of the certificate DER. */
static noxtls_return_t port_cert_to_der(const uint8_t *buf, uint32_t len, uint8_t **der_out,
                                        uint32_t *der_len_out, x509_certificate_chain_t *chain)
{
    x509_certificate_t *cert;
    const uint8_t *der = NULL;
    uint32_t der_len = 0U;
    noxtls_return_t rc;

    cert = (x509_certificate_t *)NOXTLS_MALLOC(sizeof(x509_certificate_t));
    if(cert == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_x509_certificate_init(cert);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = port_parse_cert(cert, buf, len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_x509_certificate_get_der(cert, &der, &der_len);
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (chain != NULL)) {
            rc = noxtls_x509_certificate_chain_add_der(chain, der, der_len);
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (der_out != NULL)) {
            uint8_t *copy = (uint8_t *)NOXTLS_MALLOC(der_len);
            if(copy == NULL) {
                rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            } else {
                (void)memcpy(copy, der, der_len);
                *der_out = copy;
                *der_len_out = der_len;
            }
        }
        (void)noxtls_x509_certificate_free(cert);
    }
    noxtls_free(cert);
    return rc;
}

/**
 * @brief Port tls config init.
 * @param config Parameter config.
 * @param role Parameter role.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_config_init(noxtls_port_tls_config_t *config, tls_role_t role)
{
    if(config == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((role != TLS_ROLE_CLIENT) && (role != TLS_ROLE_SERVER)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    (void)memset(config, 0, sizeof(*config));
    config->role = role;
    return noxtls_x509_certificate_chain_init(&config->ca);
}

/**
 * @brief Port config drop identity.
 * @internal
 * @param config Parameter config.
 */
static void port_config_drop_identity(noxtls_port_tls_config_t *config)
{
    if(config->own_cert != NULL) {
        noxtls_free(config->own_cert);
        config->own_cert = NULL;
        config->own_cert_len = 0U;
    }
#if NOXTLS_FEATURE_RSA
    if(config->key_type == PORT_KEY_RSA) {
        (void)noxtls_rsa_key_free(&config->rsa_key);
    }
#endif
#if NOXTLS_FEATURE_ECC
    if(config->key_type == PORT_KEY_ECC) {
        (void)noxtls_ecc_key_free(&config->ecc_key);
    }
#endif
    config->key_type = PORT_KEY_NONE;
    while(config->chain_count > 0U) {
        config->chain_count--;
        noxtls_free(config->chain[config->chain_count]);
        config->chain[config->chain_count] = NULL;
    }
}

/** Server: keep the PEM certificates that follow the leaf. */
static noxtls_return_t port_load_chain(noxtls_port_tls_config_t *config, const uint8_t *buf, uint32_t len)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    uint32_t pos = port_find(buf, len, 0U, port_pem_begin);

    /* Skip the leaf. */
    pos = port_find(buf, len, (pos < len) ? (pos + 1U) : len, port_pem_begin);
    while((rc == NOXTLS_RETURN_SUCCESS) && (pos < len)) {
        uint32_t end = port_find(buf, len, pos, port_pem_end);

        if((end >= len) || (config->chain_count >= NOXTLS_PORT_TLS_CHAIN_MAX)) {
            rc = NOXTLS_RETURN_CERT_PARSE_FAILED;
        } else {
            end += (uint32_t)(sizeof(port_pem_end) - 1U);
            rc = port_cert_to_der(&buf[pos], end - pos, &config->chain[config->chain_count],
                                  &config->chain_len[config->chain_count], NULL);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                config->chain_count++;
            }
            pos = port_find(buf, len, end, port_pem_begin);
        }
    }
    return rc;
}

/**
 * @brief Port tls config free.
 * @param config Parameter config.
 */
void noxtls_port_tls_config_free(noxtls_port_tls_config_t *config)
{
    if(config == NULL) {
        return;
    }
    port_config_drop_identity(config);
    (void)noxtls_x509_certificate_chain_free(&config->ca);
    noxtls_secure_zero(config, sizeof(*config));
}

/**
 * @brief Port tls config add ca.
 * @param config Parameter config.
 * @param buf Parameter buf.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_config_add_ca(noxtls_port_tls_config_t *config,
                                              const uint8_t *buf, uint32_t len)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    uint32_t added = 0U;

    if((config == NULL) || (buf == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(port_is_pem(buf, len) == 0) {
        rc = port_cert_to_der(buf, len, NULL, NULL, &config->ca);
        added = 1U;
    } else {
        uint32_t pos = 0U;

        while((rc == NOXTLS_RETURN_SUCCESS) && (added < NOXTLS_PORT_TLS_CA_MAX)) {
            uint32_t begin = port_find(buf, len, pos, port_pem_begin);
            uint32_t end;

            if(begin >= len) {
                break;
            }
            end = port_find(buf, len, begin, port_pem_end);
            if(end >= len) {
                rc = NOXTLS_RETURN_CERT_PARSE_FAILED;
                break;
            }
            end += (uint32_t)(sizeof(port_pem_end) - 1U);
            rc = port_cert_to_der(&buf[begin], end - begin, NULL, NULL, &config->ca);
            added++;
            pos = end;
        }
        /* An anchor list that does not fit is an error, not a silent truncation. */
        if((rc == NOXTLS_RETURN_SUCCESS) && (added == NOXTLS_PORT_TLS_CA_MAX) &&
           (port_find(buf, len, pos, port_pem_begin) < len)) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if((rc == NOXTLS_RETURN_SUCCESS) && (added == 0U)) {
        rc = NOXTLS_RETURN_CERT_PARSE_FAILED;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        config->has_ca = 1U;
        if(config->role == TLS_ROLE_SERVER) {
            config->require_client_auth = 1U;
        }
    }
    return rc;
}

/**
 * @brief Port load key.
 * @internal
 * @param config Parameter config.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param password Parameter password.
 * @param password_len Parameter password_len.
 * @return Operation result or status value.
 */
static noxtls_return_t port_load_key(noxtls_port_tls_config_t *config, const uint8_t *key, uint32_t key_len,
                                     const uint8_t *password, uint32_t password_len)
{
    x509_private_key_t *pk;
    noxtls_return_t rc;

    pk = (x509_private_key_t *)NOXTLS_MALLOC(sizeof(x509_private_key_t));
    if(pk == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_x509_private_key_init(pk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_free(pk);
        return rc;
    }

    if(port_is_pem(key, key_len) != 0) {
        rc = ((password != NULL) && (password_len > 0U)) ?
             noxtls_x509_private_key_parse_pem_with_password(pk, key, key_len, password, password_len) :
             noxtls_x509_private_key_parse_pem(pk, key, key_len);
    } else {
        rc = ((password != NULL) && (password_len > 0U)) ?
             noxtls_x509_private_key_parse_der_with_password(pk, key, key_len, password, password_len) :
             noxtls_x509_private_key_parse_der(pk, key, key_len);
    }

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#if NOXTLS_FEATURE_RSA
        if(pk->key_type == X509_PRIVATE_KEY_RSA) {
            rc = noxtls_x509_private_key_to_rsa_key(pk, &config->rsa_key);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                config->key_type = PORT_KEY_RSA;
            }
        }
#endif
#if NOXTLS_FEATURE_ECC
        if(pk->key_type == X509_PRIVATE_KEY_ECC) {
            rc = noxtls_x509_private_key_to_ecc_key(pk, &config->ecc_key);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                config->key_type = PORT_KEY_ECC;
            }
        }
#endif
    }

    (void)noxtls_x509_private_key_free(pk);
    noxtls_secure_zero(pk, sizeof(*pk));
    noxtls_free(pk);
    return rc;
}

/**
 * @brief Port tls config set own cert.
 * @param config Parameter config.
 * @param cert Parameter cert.
 * @param cert_len Parameter cert_len.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param password Parameter password.
 * @param password_len Parameter password_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_config_set_own_cert(noxtls_port_tls_config_t *config,
                                                    const uint8_t *cert, uint32_t cert_len,
                                                    const uint8_t *key, uint32_t key_len,
                                                    const uint8_t *password, uint32_t password_len)
{
    noxtls_return_t rc;

    if((config == NULL) || (cert == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((cert_len == 0U) || (key_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    port_config_drop_identity(config);
    rc = port_cert_to_der(cert, cert_len, &config->own_cert, &config->own_cert_len, NULL);
    if((rc == NOXTLS_RETURN_SUCCESS) && (config->role == TLS_ROLE_SERVER)) {
        rc = port_load_chain(config, cert, cert_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = port_load_key(config, key, key_len, password, password_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        port_config_drop_identity(config);
    }
    return rc;
}

/**
 * @brief Port tls config set alpn.
 * @param config Parameter config.
 * @param protocols Parameter protocols.
 * @param count Parameter count.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_config_set_alpn(noxtls_port_tls_config_t *config,
                                                const uint8_t **protocols, uint32_t count)
{
    if((config == NULL) || (protocols == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    config->alpn = protocols;
    config->alpn_count = count;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Port tls config set psk.
 * @param config Parameter config.
 * @param identity Parameter identity.
 * @param identity_len Parameter identity_len.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_config_set_psk(noxtls_port_tls_config_t *config,
                                               const uint8_t *identity, uint32_t identity_len,
                                               const uint8_t *key, uint32_t key_len)
{
    if((config == NULL) || (identity == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_TLS_UNIFIED_PSK
    if((identity_len == 0U) || (identity_len > (uint32_t)sizeof(config->psk_identity)) ||
       (key_len == 0U) || (key_len > (uint32_t)sizeof(config->psk))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero(config->psk_identity, sizeof(config->psk_identity));
    noxtls_secure_zero(config->psk, sizeof(config->psk));
    (void)memcpy(config->psk_identity, identity, identity_len);
    (void)memcpy(config->psk, key, key_len);
    config->psk_identity_len = (uint16_t)identity_len;
    config->psk_len = (uint16_t)key_len;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)identity_len;
    (void)key_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Port tls config set verify mode.
 * @param config Parameter config.
 * @param mode Parameter mode.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_config_set_verify_mode(noxtls_port_tls_config_t *config, uint8_t mode)
{
    if(config == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(mode > NOXTLS_PORT_TLS_VERIFY_NONE) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#if !NOXTLS_FEATURE_TLS_APP_CALLBACKS
    if(mode != NOXTLS_PORT_TLS_VERIFY_REQUIRED) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    config->verify_mode = mode;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Port psk len.
 * @internal
 * @param config Parameter config.
 * @return Operation result or status value.
 */
static uint16_t port_psk_len(const noxtls_port_tls_config_t *config)
{
#if NOXTLS_TLS_UNIFIED_PSK
    return config->psk_len;
#else
    (void)config;
    return 0U;
#endif
}

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
/* Registered only for the OPTIONAL and NONE modes. */
/**
 * @brief Port verify callback.
 * @internal
 * @param user_data Parameter user_data.
 * @param info Parameter info.
 * @return Operation result or status value.
 */
static noxtls_tls_verify_action_t port_verify_callback(void *user_data, const noxtls_tls_verify_info_t *info)
{
    noxtls_port_tls_t *session = (noxtls_port_tls_t *)user_data;
    noxtls_tls_verify_action_t action = NOXTLS_TLS_VERIFY_CONTINUE;
    const noxtls_port_tls_config_t *config = session->config;
    noxtls_return_t result = info->result;

    /* An OPTIONAL client without a server name has no name check: do not report success. */
    if((result == NOXTLS_RETURN_SUCCESS) && (info->depth == 0U) && (config->role == TLS_ROLE_CLIENT) &&
       (session->hostname_len == 0U) && (config->allow_no_hostname == 0U)) {
        result = NOXTLS_RETURN_SERVER_NAME_REQUIRED;
    }
    if(result != NOXTLS_RETURN_SUCCESS) {
        if(session->verify_result == NOXTLS_RETURN_SUCCESS) {
            session->verify_result = result;
        }
        if(info->result != NOXTLS_RETURN_SUCCESS) {
            if(info->depth == 0U) {
                action = NOXTLS_TLS_VERIFY_ACCEPT_FAILURE;
            }
        }
    }
    return action;
}
#endif

/**
 * @brief Port apply config.
 * @internal
 * @param session Parameter session.
 * @return Operation result or status value.
 */
static noxtls_return_t port_apply_config(noxtls_port_tls_t *session)
{
    const noxtls_port_tls_config_t *config = session->config;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

#if NOXTLS_TLS_UNIFIED_PSK
    if(config->psk_len != 0U) {
        rc = noxtls_tls_connection_set_psk(&session->conn, config->psk_identity, config->psk_identity_len,
                                           config->psk, config->psk_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
#endif
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    if(config->verify_mode != NOXTLS_PORT_TLS_VERIFY_REQUIRED) {
        session->hooks.verify_callback = port_verify_callback;
        session->hooks.verify_user_data = session;
        rc = noxtls_tls_connection_set_app_hooks(&session->conn, &session->hooks);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
#endif

    if(config->role == TLS_ROLE_SERVER) {
        if((config->own_cert == NULL) || (config->key_type == PORT_KEY_NONE)) {
            /* A server without a certificate authenticates with its PSK only. */
            if((port_psk_len(config) == 0U) || (config->own_cert != NULL)) {
                return NOXTLS_RETURN_NOT_INITIALIZED;
            }
        } else {
            rc = noxtls_tls_connection_set_server_cert(&session->conn, config->own_cert, config->own_cert_len);
        }
        /* The unified API takes non-const pointers but does not modify these objects. */
#if NOXTLS_FEATURE_RSA
        if((rc == NOXTLS_RETURN_SUCCESS) && (config->key_type == PORT_KEY_RSA)) {
            rc = noxtls_tls_connection_set_server_private_key(&session->conn,
                                                              (void *)(uintptr_t)&config->rsa_key);
        }
#endif
#if NOXTLS_FEATURE_ECC
        if((rc == NOXTLS_RETURN_SUCCESS) && (config->key_type == PORT_KEY_ECC)) {
            rc = noxtls_tls_connection_set_server_private_key_ecdsa(&session->conn,
                                                                    (void *)(uintptr_t)&config->ecc_key);
        }
#endif
        if((rc == NOXTLS_RETURN_SUCCESS) && (config->chain_count > 0U)) {
            rc = noxtls_tls_connection_set_server_cert_chain(
                &session->conn, (const uint8_t **)(uintptr_t)config->chain, config->chain_len,
                config->chain_count);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            if(config->verify_mode == NOXTLS_PORT_TLS_VERIFY_OPTIONAL) {
                rc = noxtls_tls_connection_set_request_client_auth(&session->conn, 1);
            } else if((config->verify_mode == NOXTLS_PORT_TLS_VERIFY_REQUIRED) &&
                      (config->require_client_auth != 0U)) {
                rc = noxtls_tls_connection_set_require_client_auth(&session->conn, 1);
            } else {
                /* No client certificate is requested. */
            }
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (config->alpn_count > 0U)) {
            rc = noxtls_tls_connection_set_server_alpn_protocols(&session->conn, config->alpn,
                                                                 config->alpn_count);
        }
    } else {
#if NOXTLS_FEATURE_RSA
        if(config->key_type == PORT_KEY_RSA) {
            rc = noxtls_tls_connection_set_client_cert_rsa(&session->conn, config->own_cert,
                                                           config->own_cert_len,
                                                           (void *)(uintptr_t)&config->rsa_key);
        }
#endif
#if NOXTLS_FEATURE_ECC
        if(config->key_type == PORT_KEY_ECC) {
            rc = noxtls_tls_connection_set_client_cert_ecdsa(&session->conn, config->own_cert,
                                                             config->own_cert_len,
                                                             (void *)(uintptr_t)&config->ecc_key);
        }
#endif
        if((rc == NOXTLS_RETURN_SUCCESS) && (config->alpn_count > 0U)) {
            rc = noxtls_tls_connection_set_client_alpn_protocols(&session->conn, config->alpn,
                                                                 config->alpn_count);
        }
    }
    return rc;
}

/**
 * @brief Port tls init.
 * @param session Parameter session.
 * @param config Parameter config.
 * @param send_cb Parameter send_cb.
 * @param recv_cb Parameter recv_cb.
 * @param io_ctx Parameter io_ctx.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_init(noxtls_port_tls_t *session,
                                     const noxtls_port_tls_config_t *config,
                                     tls_send_callback_t send_cb,
                                     tls_recv_callback_t recv_cb,
                                     void *io_ctx)
{
    noxtls_return_t rc;

    if((session == NULL) || (config == NULL) || (send_cb == NULL) || (recv_cb == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)memset(session, 0, sizeof(*session));
    session->config = config;
    session->verify_result = NOXTLS_RETURN_SUCCESS;

    rc = (config->version == 0U) ?
         noxtls_tls_connection_init(&session->conn, config->role) :
         noxtls_tls_connection_init_version(&session->conn, config->role, config->version);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    session->initialized = 1U;

    rc = noxtls_tls_connection_set_io_callbacks(&session->conn, send_cb, recv_cb, io_ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_set_io_mode(&session->conn, TLS_IO_MODE_NON_BLOCKING);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = port_apply_config(session);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_port_tls_free(session);
    }
    return rc;
}

/**
 * @brief Port tls set hostname.
 * @param session Parameter session.
 * @param name Parameter name.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_set_hostname(noxtls_port_tls_t *session, const char *name, uint32_t len)
{
    if((session == NULL) || (name == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((len == 0U) || (len > NOXTLS_PORT_TLS_HOSTNAME_MAX) || (memchr(name, 0, len) != NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((session->initialized == 0U) || (session->started != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    (void)memcpy(session->hostname, name, len);
    session->hostname[len] = '\0';
    session->hostname_len = (uint16_t)len;
    return noxtls_tls_connection_set_sni(&session->conn, (const uint8_t *)session->hostname, session->hostname_len);
}

/**
 * @brief Port would block.
 * @internal
 * @param rc Parameter rc.
 * @return Operation result or status value.
 */
static int port_would_block(noxtls_return_t rc)
{
    return ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) ? 1 : 0;
}

#if NOXTLS_FEATURE_TLS13
/**
 * @brief Port tls set session.
 * @param session Parameter session.
 * @param saved Parameter saved.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_set_session(noxtls_port_tls_t *session, const noxtls_port_tls_session_t *saved)
{
    if((session == NULL) || (saved == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((session->initialized == 0U) || (session->started != 0U) ||
       (session->config->role != TLS_ROLE_CLIENT)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((saved->tls13.ticket_identity_len == 0U) || (saved->hostname_len > NOXTLS_PORT_TLS_HOSTNAME_MAX)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    session->resume = *saved;
    session->has_resume = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Port tls get session.
 * @param session Parameter session.
 * @param saved Parameter saved.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_get_session(const noxtls_port_tls_t *session, noxtls_port_tls_session_t *saved)
{
    noxtls_return_t rc;

    if((session == NULL) || (saved == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    /* A resumed handshake shows no certificate: keep only fully verified sessions. */
    if((session->connected == 0U) || (session->conn.is_tls13 == 0U) ||
       (session->config->role != TLS_ROLE_CLIENT) ||
       (session->config->verify_mode != NOXTLS_PORT_TLS_VERIFY_REQUIRED)) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero(saved, sizeof(*saved));
    rc = noxtls_tls13_session_export(&session->conn.ver.tls13, &saved->tls13);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)memcpy(saved->hostname, session->hostname, sizeof(saved->hostname));
        saved->hostname_len = session->hostname_len;
    }
    return rc;
}

/** Hand a saved session to the connection when it belongs to the server name in use. */
static noxtls_return_t port_apply_session(noxtls_port_tls_t *session)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(session->has_resume != 0U) {
        if((session->resume.hostname_len == session->hostname_len) &&
           (memcmp(session->resume.hostname, session->hostname, session->hostname_len) == 0)) {
            rc = noxtls_tls_connection_set_tls13_session(&session->conn, &session->resume.tls13);
        }
        noxtls_secure_zero(&session->resume, sizeof(session->resume));
        session->has_resume = 0U;
    }
    return rc;
}
#endif

/**
 * @brief Port tls handshake.
 * @param session Parameter session.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_handshake(noxtls_port_tls_t *session)
{
    const noxtls_port_tls_config_t *config;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(session == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(session->initialized == 0U) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if(session->error != NOXTLS_RETURN_SUCCESS) {
        return session->error;
    }
    if(session->connected != 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    config = session->config;
    if((config->role == TLS_ROLE_CLIENT) && (session->hostname_len == 0U) &&
       (config->allow_no_hostname == 0U) && (config->verify_mode == NOXTLS_PORT_TLS_VERIFY_REQUIRED) &&
       ((port_psk_len(config) == 0U) || (config->has_ca != 0U))) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }

    /* The library refuses a certificate handshake without a server name unless told
     * otherwise. OPTIONAL and NONE continue without one; OPTIONAL records it. */
    if((config->role == TLS_ROLE_CLIENT) &&
       ((config->allow_no_hostname != 0U) ||
        ((config->verify_mode != NOXTLS_PORT_TLS_VERIFY_REQUIRED) && (session->hostname_len == 0U)))) {
        (void)noxtls_tls_connection_set_no_hostname_check(&session->conn, 1);
    }

    if(port_lock_fn != NULL) {
        port_lock_fn(port_lock_ctx);
    }
    if(config->has_ca != 0U) {
        rc = noxtls_x509_trust_store_set_borrowed(&config->ca);
    }
    /*
     * A PSK client may connect without a server name only while there is no trust
     * anchor, so that a server which ignores the PSK cannot be accepted instead.
     */
    if((rc == NOXTLS_RETURN_SUCCESS) && (config->role == TLS_ROLE_CLIENT) && (session->hostname_len == 0U) &&
       (config->allow_no_hostname == 0U) && (config->verify_mode == NOXTLS_PORT_TLS_VERIFY_REQUIRED) &&
       (noxtls_x509_trust_store_has_anchors() != 0)) {
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
    }
#if NOXTLS_FEATURE_TLS13
    if((rc == NOXTLS_RETURN_SUCCESS) && (session->started == 0U)) {
        rc = port_apply_session(session);
    }
#endif
    if(rc == NOXTLS_RETURN_SUCCESS) {
        session->started = 1U;
        rc = noxtls_tls_connection_handshake(&session->conn);
    }
    if(config->has_ca != 0U) {
        noxtls_x509_trust_store_clear();
    }
    if(port_unlock_fn != NULL) {
        port_unlock_fn(port_lock_ctx);
    }

    if(rc == NOXTLS_RETURN_SUCCESS) {
        session->connected = 1U;
    } else if(port_would_block(rc) == 0) {
        session->error = rc;
    } else {
        /* Caller retries when the transport is ready. */
    }
    return rc;
}

/**
 * @brief Port active base.
 * @internal
 * @param session Parameter session.
 * @return Operation result or status value.
 */
static const tls_context_t *port_active_base(const noxtls_port_tls_t *session)
{
    const tls_context_t *base = NULL;

    if(session->conn.is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        base = &session->conn.ver.tls13.base.base;
#endif
    } else {
#if NOXTLS_FEATURE_TLS12
        base = &session->conn.ver.tls12.base.base;
#endif
    }
    return base;
}

/**
 * @brief Port tls pending.
 * @param session Parameter session.
 * @return Operation result or status value.
 */
uint32_t noxtls_port_tls_pending(const noxtls_port_tls_t *session)
{
    uint32_t pending = 0U;

    if((session == NULL) || (session->connected == 0U)) {
        return 0U;
    }
    if(session->conn.is_tls13 != 0U) {
#if NOXTLS_FEATURE_TLS13
        pending = session->conn.ver.tls13.pending_app_data_len;
#endif
    } else {
#if NOXTLS_FEATURE_TLS12
        pending = session->conn.ver.tls12.pending_app_data_len;
#endif
    }
    return pending;
}

/**
 * @brief Port tls flush.
 * @param session Parameter session.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_flush(noxtls_port_tls_t *session)
{
    noxtls_return_t rc;

    if(session == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(session->initialized == 0U) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    rc = noxtls_tls_connection_flush(&session->conn);
    if((rc != NOXTLS_RETURN_SUCCESS) && (port_would_block(rc) == 0)) {
        session->error = rc;
    }
    return rc;
}

/**
 * @brief Port tls read.
 * @param session Parameter session.
 * @param buf Parameter buf.
 * @param cap Parameter cap.
 * @param out_len Parameter out_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_read(noxtls_port_tls_t *session, uint8_t *buf, uint32_t cap, uint32_t *out_len)
{
    noxtls_return_t rc;
    uint32_t len = cap;
    const tls_context_t *base;

    if((session == NULL) || (buf == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if(cap == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(session->connected == 0U) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if(session->eof != 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(session->error != NOXTLS_RETURN_SUCCESS) {
        return session->error;
    }

    rc = noxtls_tls_connection_recv(&session->conn, buf, &len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        base = port_active_base(session);
        if(len > 0U) {
            *out_len = len;
        } else if((base != NULL) && (base->state == TLS_STATE_CLOSING)) {
            session->eof = 1U;
        } else {
            /* A post-handshake message was consumed without application data. */
            rc = NOXTLS_RETURN_WANT_READ;
        }
    } else if(port_would_block(rc) == 0) {
        session->error = rc;
    } else {
        /* Nothing to read yet. */
    }
    return rc;
}

/**
 * @brief Port tls write.
 * @param session Parameter session.
 * @param data Parameter data.
 * @param len Parameter len.
 * @param out_len Parameter out_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_write(noxtls_port_tls_t *session, const uint8_t *data, uint32_t len,
                                      uint32_t *out_len)
{
    noxtls_return_t rc;
    uint32_t chunk;

    if((session == NULL) || (data == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if(session->connected == 0U) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if(session->error != NOXTLS_RETURN_SUCCESS) {
        return session->error;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

    /* One record may be queued at a time, which bounds the memory held for a slow peer. */
    rc = noxtls_port_tls_flush(session);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    chunk = (len > (uint32_t)TLS_MAX_RECORD_SIZE) ? (uint32_t)TLS_MAX_RECORD_SIZE : len;
    rc = noxtls_tls_connection_send(&session->conn, data, chunk);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = chunk;
    } else if(port_would_block(rc) == 0) {
        session->error = rc;
    } else {
        /* Nothing accepted. */
    }
    return rc;
}

/**
 * @brief Port tls close.
 * @param session Parameter session.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_port_tls_close(noxtls_port_tls_t *session)
{
    noxtls_return_t rc;

    if(session == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((session->connected == 0U) || (session->error != NOXTLS_RETURN_SUCCESS)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    rc = noxtls_tls_connection_close(&session->conn);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_port_tls_flush(session);
    }
    session->connected = 0U;
    session->eof = 1U;
    return rc;
}

/**
 * @brief Port tls free.
 * @param session Parameter session.
 */
void noxtls_port_tls_free(noxtls_port_tls_t *session)
{
    if(session == NULL) {
        return;
    }
    if(session->initialized != 0U) {
        (void)noxtls_tls_connection_free(&session->conn);
    }
    noxtls_secure_zero(session, sizeof(*session));
}

#else

/* MISRA C:2025 / ISO C: a translation unit shall not be empty. */
typedef int noxtls_port_tls_disabled_t;

#endif /* NOXTLS_FEATURE_TLS12 || NOXTLS_FEATURE_TLS13 */

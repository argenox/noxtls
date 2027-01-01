/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_esp_tls_stack.c
* Summary: esp-tls custom stack operations implemented with NoxTLS.
*
*****************************************************************************/

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "noxtls_esp_tls.h"

#if CONFIG_ESP_TLS_CUSTOM_STACK

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "esp_tls_custom_stack.h"
#include "esp_tls_error_capture_internal.h"
#include "esp_tls_private.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"

#include "noxtls_port_tls.h"
#include "noxtls_ct.h"

static const char *TAG = "noxtls_esp_tls";

/** Server handshake bound when the configuration does not set one. */
#define NOX_ESP_DEFAULT_TIMEOUT_MS 10000U

typedef struct {
    noxtls_port_tls_config_t config;
    noxtls_port_tls_t tls;
    int sockfd;
    uint32_t server_timeout_ms;
} nox_esp_ctx_t;

static const unsigned char *s_global_ca;
static unsigned char *s_global_ca_owned;
static unsigned int s_global_ca_len;
static SemaphoreHandle_t s_lock;

/**
 * @brief Nox esp lock.
 * @internal
 * @param arg Parameter arg.
 */
static void nox_esp_lock(void *arg)
{
    (void)arg;
    (void)xSemaphoreTake(s_lock, portMAX_DELAY);
}

/**
 * @brief Nox esp unlock.
 * @internal
 * @param arg Parameter arg.
 */
static void nox_esp_unlock(void *arg)
{
    (void)arg;
    (void)xSemaphoreGive(s_lock);
}

/**
 * @brief Nox esp io result.
 * @internal
 * @param ret Parameter ret.
 * @return Operation result or status value.
 */
static int32_t nox_esp_io_result(ssize_t ret)
{
    if (ret > 0) {
        return (int32_t)ret;
    }
    if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == EINPROGRESS)) {
        return TLS_IO_WOULD_BLOCK;
    }
    return -1;
}

/**
 * @brief Nox esp send.
 * @internal
 * @param arg Parameter arg.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t nox_esp_send(void *arg, const uint8_t *data, uint32_t len)
{
    return nox_esp_io_result(send(((nox_esp_ctx_t *)arg)->sockfd, data, len, 0));
}

/**
 * @brief Nox esp recv.
 * @internal
 * @param arg Parameter arg.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t nox_esp_recv(void *arg, uint8_t *data, uint32_t len)
{
    return nox_esp_io_result(recv(((nox_esp_ctx_t *)arg)->sockfd, data, len, 0));
}

/**
 * @brief Nox esp error.
 * @internal
 * @param rc Parameter rc.
 * @return Operation result or status value.
 */
static esp_err_t nox_esp_error(noxtls_return_t rc)
{
    switch (rc) {
    case NOXTLS_RETURN_SUCCESS:
        return ESP_OK;
    case NOXTLS_RETURN_NOT_ENOUGH_MEMORY:
        return ESP_ERR_NO_MEM;
    case NOXTLS_RETURN_NOT_SUPPORTED:
        return ESP_ERR_NOT_SUPPORTED;
    default:
        return ESP_ERR_INVALID_ARG;
    }
}

/**
 * @brief Nox esp version.
 * @internal
 * @param config Parameter config.
 * @param version Parameter version.
 * @return Operation result or status value.
 */
static noxtls_return_t nox_esp_version(noxtls_port_tls_config_t *config, esp_tls_proto_ver_t version)
{
    if (version == ESP_TLS_VER_TLS_1_2) {
        config->version = TLS_VERSION_1_2;
    } else if (version == ESP_TLS_VER_TLS_1_3) {
        config->version = TLS_VERSION_1_3;
    } else if (version != ESP_TLS_VER_ANY) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* NULL terminated list, borrowed from the caller's configuration. */
/**
 * @brief Nox esp alpn.
 * @internal
 * @param config Parameter config.
 * @param protos Parameter protos.
 * @return Operation result or status value.
 */
static noxtls_return_t nox_esp_alpn(noxtls_port_tls_config_t *config, const char **protos)
{
    uint32_t count = 0;

    while (protos[count] != NULL) {
        count++;
    }
    return noxtls_port_tls_config_set_alpn(config, (const uint8_t **)protos, count);
}

#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION)
/* As with the built in stack, the hint string is the PSK identity. */
/**
 * @brief Nox esp psk.
 * @internal
 * @param config Parameter config.
 * @param psk Parameter psk.
 * @return Operation result or status value.
 */
static noxtls_return_t nox_esp_psk(noxtls_port_tls_config_t *config, const psk_hint_key_t *psk)
{
    if (psk->hint == NULL || psk->key == NULL || psk->key_size > UINT32_MAX) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return noxtls_port_tls_config_set_psk(config, (const uint8_t *)psk->hint, (uint32_t)strlen(psk->hint),
                                          psk->key, (uint32_t)psk->key_size);
}
#endif

/**
 * @brief Nox esp client config.
 * @internal
 * @param ctx Parameter ctx.
 * @param cfg Parameter cfg.
 * @return Operation result or status value.
 */
static noxtls_return_t nox_esp_client_config(nox_esp_ctx_t *ctx, const esp_tls_cfg_t *cfg)
{
    noxtls_return_t rc;

    /* Refuse anything that would change how the peer or the client is authenticated. */
    if (cfg->crt_bundle_attach != NULL || cfg->ds_data != NULL || cfg->use_secure_element ||
        cfg->use_ecdsa_peripheral || cfg->ciphersuites_list != NULL) {
        ESP_LOGE(TAG, "certificate bundle, hardware key and cipher list options are not supported");
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    rc = nox_esp_version(&ctx->config, cfg->tls_version);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if (cfg->use_global_ca_store) {
        if (s_global_ca == NULL) {
            ESP_LOGE(TAG, "global CA store is empty");
            return NOXTLS_RETURN_NOT_INITIALIZED;
        }
        rc = noxtls_port_tls_config_add_ca(&ctx->config, s_global_ca, s_global_ca_len);
    } else if (cfg->cacert_buf != NULL) {
        rc = noxtls_port_tls_config_add_ca(&ctx->config, cfg->cacert_buf, cfg->cacert_bytes);
#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION)
    } else if (cfg->psk_hint_key != NULL) {
        /* Certificates take precedence over the PSK, as with the built in stack. */
        rc = nox_esp_psk(&ctx->config, cfg->psk_hint_key);
#endif
    } else if (noxtls_x509_trust_store_has_anchors() == 0) {
        ESP_LOGE(TAG, "no server CA: verification cannot be turned off");
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        ESP_LOGE(TAG, "could not load the server CA (%u)", (unsigned)rc);
        return rc;
    }

    if (cfg->clientcert_buf != NULL || cfg->clientkey_buf != NULL) {
        rc = noxtls_port_tls_config_set_own_cert(&ctx->config, cfg->clientcert_buf, cfg->clientcert_bytes,
                                                 cfg->clientkey_buf, cfg->clientkey_bytes,
                                                 cfg->clientkey_password, cfg->clientkey_password_len);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            ESP_LOGE(TAG, "could not load the client certificate or key (%u)", (unsigned)rc);
        }
    }
    if (rc == NOXTLS_RETURN_SUCCESS && cfg->alpn_protos != NULL) {
        rc = nox_esp_alpn(&ctx->config, cfg->alpn_protos);
    }
    return rc;
}

/**
 * @brief Nox esp server config.
 * @internal
 * @param ctx Parameter ctx.
 * @param cfg Parameter cfg.
 * @return Operation result or status value.
 */
static noxtls_return_t nox_esp_server_config(nox_esp_ctx_t *ctx, const esp_tls_cfg_server_t *cfg)
{
    noxtls_return_t rc;

    if (cfg->use_secure_element || cfg->use_ecdsa_peripheral || cfg->ciphersuites_list != NULL) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#if defined(CONFIG_ESP_TLS_SERVER_CERT_SELECT_HOOK)
    if (cfg->cert_select_cb != NULL) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    rc = nox_esp_version(&ctx->config, cfg->tls_version);
#if defined(CONFIG_ESP_TLS_PSK_VERIFICATION)
    if (rc == NOXTLS_RETURN_SUCCESS && cfg->psk_hint_key != NULL && cfg->servercert_buf == NULL &&
        cfg->serverkey_buf == NULL) {
        rc = nox_esp_psk(&ctx->config, cfg->psk_hint_key);
    } else
#endif
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_port_tls_config_set_own_cert(&ctx->config, cfg->servercert_buf, cfg->servercert_bytes,
                                                 cfg->serverkey_buf, cfg->serverkey_bytes,
                                                 cfg->serverkey_password, cfg->serverkey_password_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS && cfg->cacert_buf != NULL) {
        /* A client CA turns on required client authentication. */
        rc = noxtls_port_tls_config_add_ca(&ctx->config, cfg->cacert_buf, cfg->cacert_bytes);
    }
    if (rc == NOXTLS_RETURN_SUCCESS && cfg->alpn_protos != NULL) {
        rc = nox_esp_alpn(&ctx->config, cfg->alpn_protos);
    }
    ctx->server_timeout_ms = (cfg->tls_handshake_timeout_ms != 0U) ? cfg->tls_handshake_timeout_ms
                             : NOX_ESP_DEFAULT_TIMEOUT_MS;
    return rc;
}

/**
 * @brief Nox esp conn delete.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 */
static void nox_esp_conn_delete(void *user_ctx, esp_tls_t *tls)
{
    nox_esp_ctx_t *ctx;

    (void)user_ctx;
    if (tls == NULL || tls->priv_ctx == NULL) {
        return;
    }
    ctx = tls->priv_ctx;
    (void)noxtls_port_tls_close(&ctx->tls);
    noxtls_port_tls_free(&ctx->tls);
    noxtls_port_tls_config_free(&ctx->config);
    free(ctx);
    tls->priv_ctx = NULL;
    tls->priv_ssl = NULL;
}

/**
 * @brief Nox esp create.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param hostname Parameter hostname.
 * @param hostlen Parameter hostlen.
 * @param cfg Parameter cfg.
 * @param tls Parameter tls.
 * @param server_params Parameter server_params.
 * @return Operation result or status value.
 */
static esp_err_t nox_esp_create(void *user_ctx, const char *hostname, size_t hostlen, const void *cfg,
                                esp_tls_t *tls, void *server_params)
{
    nox_esp_ctx_t *ctx;
    noxtls_return_t rc;
    const tls_role_t role = (server_params != NULL) ? TLS_ROLE_SERVER : TLS_ROLE_CLIENT;

    (void)user_ctx;
    if (tls == NULL || cfg == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        return ESP_ERR_NO_MEM;
    }
    ctx->sockfd = tls->sockfd;
    tls->priv_ctx = ctx;

    rc = noxtls_port_tls_config_init(&ctx->config, role);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = (role == TLS_ROLE_CLIENT) ? nox_esp_client_config(ctx, cfg) : nox_esp_server_config(ctx, cfg);
    }
    if (rc == NOXTLS_RETURN_SUCCESS && role == TLS_ROLE_CLIENT) {
        /* skip_common_name turns the name check off, and with it SNI. */
        ctx->config.allow_no_hostname = ((const esp_tls_cfg_t *)cfg)->skip_common_name ? 1U : 0U;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_port_tls_init(&ctx->tls, &ctx->config, nox_esp_send, nox_esp_recv, ctx);
    }
    if (rc == NOXTLS_RETURN_SUCCESS && role == TLS_ROLE_CLIENT) {
        const esp_tls_cfg_t *client = cfg;

        if (!client->skip_common_name) {
            const char *name = (client->common_name != NULL) ? client->common_name : hostname;
            size_t len = (client->common_name != NULL) ? strlen(client->common_name) : hostlen;

            if (name != NULL) {
                rc = noxtls_port_tls_set_hostname(&ctx->tls, name, (uint32_t)len);
            } else if (ctx->config.has_ca != 0U || noxtls_x509_trust_store_has_anchors() != 0) {
                rc = NOXTLS_RETURN_NULL;
            } else {
                /* PSK connection without a name. */
            }
        }
    }
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && NOXTLS_FEATURE_TLS13
    if (rc == NOXTLS_RETURN_SUCCESS && role == TLS_ROLE_CLIENT &&
        ((const esp_tls_cfg_t *)cfg)->client_session != NULL) {
        /* The pointer is what nox_esp_get_client_session() returned. */
        rc = noxtls_port_tls_set_session(
                 &ctx->tls,
                 (const noxtls_port_tls_session_t *)(const void *)((const esp_tls_cfg_t *)cfg)->client_session);
    }
#endif
    if (rc != NOXTLS_RETURN_SUCCESS) {
        nox_esp_conn_delete(user_ctx, tls);
    }
    return nox_esp_error(rc);
}

/**
 * @brief Nox esp handshake.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 * @param cfg Parameter cfg.
 * @return Operation result or status value.
 */
static int nox_esp_handshake(void *user_ctx, esp_tls_t *tls, const esp_tls_cfg_t *cfg)
{
    nox_esp_ctx_t *ctx;
    noxtls_return_t rc;

    (void)user_ctx;
    (void)cfg;
    if (tls == NULL || tls->priv_ctx == NULL) {
        return -1;
    }
    ctx = tls->priv_ctx;
    rc = noxtls_port_tls_handshake(&ctx->tls);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        tls->conn_state = ESP_TLS_DONE;
        return 1;
    }
    if (rc == NOXTLS_RETURN_WANT_READ || rc == NOXTLS_RETURN_WANT_WRITE) {
        return 0;
    }
    ESP_LOGE(TAG, "TLS handshake failed (%u)", (unsigned)rc);
    tls->conn_state = ESP_TLS_FAIL;
    return -1;
}

/**
 * @brief Nox esp read.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 * @param data Parameter data.
 * @param datalen Parameter datalen.
 * @return Operation result or status value.
 */
static ssize_t nox_esp_read(void *user_ctx, esp_tls_t *tls, char *data, size_t datalen)
{
    nox_esp_ctx_t *ctx;
    uint32_t got = 0U;
    noxtls_return_t rc;

    (void)user_ctx;
    if (tls == NULL || tls->priv_ctx == NULL || data == NULL) {
        return -1;
    }
    ctx = tls->priv_ctx;
    if (datalen == 0U) {
        return 0;
    }
    rc = noxtls_port_tls_flush(&ctx->tls);
    if (rc != NOXTLS_RETURN_SUCCESS && rc != NOXTLS_RETURN_WANT_WRITE) {
        return -1;
    }
    rc = noxtls_port_tls_read(&ctx->tls, (uint8_t *)data,
                              (datalen > INT32_MAX) ? INT32_MAX : (uint32_t)datalen, &got);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        return (ssize_t)got; /* 0 after close_notify */
    }
    if (rc == NOXTLS_RETURN_WANT_READ) {
        return ESP_TLS_ERR_SSL_WANT_READ;
    }
    if (rc == NOXTLS_RETURN_WANT_WRITE) {
        return ESP_TLS_ERR_SSL_WANT_WRITE;
    }
    return -1;
}

/**
 * @brief Nox esp write.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 * @param data Parameter data.
 * @param datalen Parameter datalen.
 * @return Operation result or status value.
 */
static ssize_t nox_esp_write(void *user_ctx, esp_tls_t *tls, const char *data, size_t datalen)
{
    nox_esp_ctx_t *ctx;
    size_t done = 0;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    (void)user_ctx;
    if (tls == NULL || tls->priv_ctx == NULL || data == NULL) {
        return -1;
    }
    ctx = tls->priv_ctx;
    while (done < datalen && rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t written = 0U;
        size_t left = datalen - done;

        rc = noxtls_port_tls_write(&ctx->tls, (const uint8_t *)&data[done],
                                   (left > INT32_MAX) ? INT32_MAX : (uint32_t)left, &written);
        done += written;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* The last record may still be queued; a blocked socket is retried on the next call. */
        rc = noxtls_port_tls_flush(&ctx->tls);
        if (rc == NOXTLS_RETURN_WANT_WRITE) {
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }
    if (done > 0) {
        return (ssize_t)done;
    }
    if (rc == NOXTLS_RETURN_WANT_WRITE) {
        return ESP_TLS_ERR_SSL_WANT_WRITE;
    }
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
}

/**
 * @brief Nox esp net init.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 */
static void nox_esp_net_init(void *user_ctx, esp_tls_t *tls)
{
    (void)user_ctx;
    (void)tls;
}

/**
 * @brief Nox esp get ssl context.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 * @return Operation result or status value.
 */
static void *nox_esp_get_ssl_context(void *user_ctx, esp_tls_t *tls)
{
    (void)user_ctx;
    if (tls == NULL || tls->priv_ctx == NULL) {
        return NULL;
    }
    return &((nox_esp_ctx_t *)tls->priv_ctx)->tls.conn;
}

/**
 * @brief Nox esp bytes avail.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 * @return Operation result or status value.
 */
static ssize_t nox_esp_bytes_avail(void *user_ctx, esp_tls_t *tls)
{
    (void)user_ctx;
    if (tls == NULL || tls->priv_ctx == NULL) {
        return -1;
    }
    return (ssize_t)noxtls_port_tls_pending(&((nox_esp_ctx_t *)tls->priv_ctx)->tls);
}

#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && NOXTLS_FEATURE_TLS13
/* Opaque to esp-tls: the application passes it back in esp_tls_cfg_t::client_session. */
/**
 * @brief Nox esp get client session.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 * @return Operation result or status value.
 */
static void *nox_esp_get_client_session(void *user_ctx, esp_tls_t *tls)
{
    noxtls_port_tls_session_t *saved;

    (void)user_ctx;
    if (tls == NULL || tls->priv_ctx == NULL) {
        return NULL;
    }
    saved = calloc(1, sizeof(*saved));
    if (saved != NULL &&
        noxtls_port_tls_get_session(&((nox_esp_ctx_t *)tls->priv_ctx)->tls, saved) != NOXTLS_RETURN_SUCCESS) {
        free(saved);
        saved = NULL;
    }
    return saved;
}

/**
 * @brief Nox esp free client session.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param client_session Parameter client_session.
 */
static void nox_esp_free_client_session(void *user_ctx, void *client_session)
{
    (void)user_ctx;
    if (client_session != NULL) {
        noxtls_secure_zero(client_session, sizeof(noxtls_port_tls_session_t));
        free(client_session);
    }
}
#endif

/**
 * @brief Nox esp free global ca.
 * @internal
 * @param user_ctx Parameter user_ctx.
 */
static void nox_esp_free_global_ca(void *user_ctx)
{
    (void)user_ctx;
    free(s_global_ca_owned);
    s_global_ca_owned = NULL;
    s_global_ca = NULL;
    s_global_ca_len = 0;
}

/**
 * @brief Nox esp init global ca.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @return Operation result or status value.
 */
static esp_err_t nox_esp_init_global_ca(void *user_ctx)
{
    (void)user_ctx;
    return ESP_OK;
}

/**
 * @brief Nox esp set global ca.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param buf Parameter buf.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static esp_err_t nox_esp_set_global_ca(void *user_ctx, const unsigned char *buf, const unsigned int len)
{
    noxtls_port_tls_config_t *check;
    unsigned char *copy;
    noxtls_return_t rc;

    if (buf == NULL || len == 0U) {
        return ESP_ERR_INVALID_ARG;
    }
    /* Reject a bad store now rather than at the first connection. */
    check = calloc(1, sizeof(*check));
    if (check == NULL) {
        return ESP_ERR_NO_MEM;
    }
    rc = noxtls_port_tls_config_init(check, TLS_ROLE_CLIENT);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_port_tls_config_add_ca(check, buf, len);
    }
    noxtls_port_tls_config_free(check);
    free(check);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return nox_esp_error(rc);
    }
    copy = malloc(len);
    if (copy == NULL) {
        return ESP_ERR_NO_MEM;
    }
    memcpy(copy, buf, len);
    nox_esp_free_global_ca(user_ctx);
    s_global_ca_owned = copy;
    s_global_ca = copy;
    s_global_ca_len = len;
    return ESP_OK;
}

/**
 * @brief Nox esp get global ca.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @return Operation result or status value.
 */
static void *nox_esp_get_global_ca(void *user_ctx)
{
    (void)user_ctx;
    return s_global_ca_owned;
}

/**
 * @brief Nox esp ciphersuites.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @return Operation result or status value.
 */
static const int *nox_esp_ciphersuites(void *user_ctx)
{
    static const int suites[] = { 0 }; /* per connection lists are not supported */

    (void)user_ctx;
    return suites;
}

/**
 * @brief Nox esp tls read cb.
 * @internal
 * @param tls Parameter tls.
 * @param data Parameter data.
 * @param datalen Parameter datalen.
 * @return Operation result or status value.
 */
static ssize_t nox_esp_tls_read_cb(esp_tls_t *tls, char *data, size_t datalen)
{
    return nox_esp_read(NULL, tls, data, datalen);
}

/**
 * @brief Nox esp tls write cb.
 * @internal
 * @param tls Parameter tls.
 * @param data Parameter data.
 * @param datalen Parameter datalen.
 * @return Operation result or status value.
 */
static ssize_t nox_esp_tls_write_cb(esp_tls_t *tls, const char *data, size_t datalen)
{
    return nox_esp_write(NULL, tls, data, datalen);
}

/**
 * @brief Nox esp server init.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param cfg Parameter cfg.
 * @param sockfd Parameter sockfd.
 * @param tls Parameter tls.
 * @return Operation result or status value.
 */
static esp_err_t nox_esp_server_init(void *user_ctx, esp_tls_cfg_server_t *cfg, int sockfd, esp_tls_t *tls)
{
    esp_err_t err;

    if (cfg == NULL || tls == NULL || sockfd < 0) {
        return ESP_ERR_INVALID_ARG;
    }
    tls->role = ESP_TLS_SERVER;
    tls->sockfd = sockfd;
    tls->is_tls = true;
    err = nox_esp_create(user_ctx, NULL, 0, cfg, tls, cfg);
    if (err == ESP_OK) {
        tls->read = nox_esp_tls_read_cb;
        tls->write = nox_esp_tls_write_cb;
        tls->conn_state = ESP_TLS_HANDSHAKE;
    } else {
        tls->conn_state = ESP_TLS_FAIL;
    }
    return err;
}

/**
 * @brief Nox esp server continue.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 * @return Operation result or status value.
 */
static int nox_esp_server_continue(void *user_ctx, esp_tls_t *tls)
{
    nox_esp_ctx_t *ctx;
    noxtls_return_t rc;

    (void)user_ctx;
    if (tls == NULL || tls->priv_ctx == NULL) {
        return -1;
    }
    ctx = tls->priv_ctx;
    rc = noxtls_port_tls_handshake(&ctx->tls);
    if (rc == NOXTLS_RETURN_WANT_READ) {
        return ESP_TLS_ERR_SSL_WANT_READ;
    }
    if (rc == NOXTLS_RETURN_WANT_WRITE) {
        return ESP_TLS_ERR_SSL_WANT_WRITE;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        ESP_LOGE(TAG, "server handshake failed (%u)", (unsigned)rc);
        tls->conn_state = ESP_TLS_FAIL;
        return -1;
    }
    tls->conn_state = ESP_TLS_DONE;
    return 0;
}

/**
 * @brief Nox esp server create.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param cfg Parameter cfg.
 * @param sockfd Parameter sockfd.
 * @param tls Parameter tls.
 * @return Operation result or status value.
 */
static int nox_esp_server_create(void *user_ctx, esp_tls_cfg_server_t *cfg, int sockfd, esp_tls_t *tls)
{
    nox_esp_ctx_t *ctx;
    int64_t deadline;
    int ret;

    if (nox_esp_server_init(user_ctx, cfg, sockfd, tls) != ESP_OK) {
        return -1;
    }
    ctx = tls->priv_ctx;
    deadline = esp_timer_get_time() + (int64_t)ctx->server_timeout_ms * 1000;
    ret = nox_esp_server_continue(user_ctx, tls);
    while (ret == ESP_TLS_ERR_SSL_WANT_READ || ret == ESP_TLS_ERR_SSL_WANT_WRITE) {
        fd_set set;
        struct timeval tv;
        int64_t left = deadline - esp_timer_get_time();

        if (left <= 0) {
            ESP_LOGE(TAG, "server handshake timed out");
            ret = -1;
            break;
        }
        FD_ZERO(&set);
        FD_SET(sockfd, &set);
        tv.tv_sec = left / 1000000;
        tv.tv_usec = left % 1000000;
        (void)select(sockfd + 1, (ret == ESP_TLS_ERR_SSL_WANT_READ) ? &set : NULL,
                     (ret == ESP_TLS_ERR_SSL_WANT_WRITE) ? &set : NULL, NULL, &tv);
        ret = nox_esp_server_continue(user_ctx, tls);
    }
    if (ret != 0) {
        nox_esp_conn_delete(user_ctx, tls);
    }
    return ret;
}

/*
 * esp_tls_server_session_delete() leaves all cleanup to the stack, including the
 * esp_tls_t itself (as the built in Mbed TLS stack does).
 */
/**
 * @brief Nox esp server delete.
 * @internal
 * @param user_ctx Parameter user_ctx.
 * @param tls Parameter tls.
 */
static void nox_esp_server_delete(void *user_ctx, esp_tls_t *tls)
{
    if (tls != NULL) {
        nox_esp_conn_delete(user_ctx, tls);
        esp_tls_internal_event_tracker_destroy(tls->error_handle);
        free(tls);
    }
}

static const esp_tls_stack_ops_t s_ops = {
    .version = ESP_TLS_STACK_OPS_VERSION,
    .create_ssl_handle = nox_esp_create,
    .handshake = nox_esp_handshake,
    .read = nox_esp_read,
    .write = nox_esp_write,
    .conn_delete = nox_esp_conn_delete,
    .net_init = nox_esp_net_init,
    .get_ssl_context = nox_esp_get_ssl_context,
    .get_bytes_avail = nox_esp_bytes_avail,
    .init_global_ca_store = nox_esp_init_global_ca,
    .set_global_ca_store = nox_esp_set_global_ca,
    .get_global_ca_store = nox_esp_get_global_ca,
    .free_global_ca_store = nox_esp_free_global_ca,
    .get_ciphersuites_list = nox_esp_ciphersuites,
#if defined(CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS) && NOXTLS_FEATURE_TLS13
    .get_client_session = nox_esp_get_client_session,
    .free_client_session = nox_esp_free_client_session,
#endif
    .server_session_create = nox_esp_server_create,
    .server_session_init = nox_esp_server_init,
    .server_session_continue_async = nox_esp_server_continue,
    .server_session_delete = nox_esp_server_delete,
};

/**
 * @brief Esp tls register.
 * @return Operation result or status value.
 */
esp_err_t noxtls_esp_tls_register(void)
{
    if (s_lock == NULL) {
        s_lock = xSemaphoreCreateMutex();
        if (s_lock == NULL) {
            return ESP_ERR_NO_MEM;
        }
    }
    noxtls_port_tls_set_lock(nox_esp_lock, nox_esp_unlock, NULL);
    return esp_tls_register_stack(&s_ops, NULL);
}

#else /* CONFIG_ESP_TLS_CUSTOM_STACK */

/**
 * @brief Esp tls register.
 * @return Operation result or status value.
 */
esp_err_t noxtls_esp_tls_register(void)
{
    return ESP_ERR_NOT_SUPPORTED;
}

#endif /* CONFIG_ESP_TLS_CUSTOM_STACK */

/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_transport.c
* Summary: coreMQTT / coreHTTP transport interface on NoxTLS.
*
*****************************************************************************/

#include <string.h>

#include "noxtls_transport.h"

/** Largest count returned by the transport functions. */
#define TRANSPORT_MAX_IO 0x7FFFFFFFU

/**
 * @brief Transport expired.
 * @internal
 * @param params Parameter params.
 * @param start_ms Parameter start_ms.
 * @param timeout_ms Parameter timeout_ms.
 * @return Operation result or status value.
 */
static int transport_expired(const NoxtlsTransportParams_t *params, uint32_t start_ms, uint32_t timeout_ms)
{
    /* Unsigned subtraction handles a wrapping tick. */
    return ((params->ops->now_ms() - start_ms) >= timeout_ms) ? 1 : 0;
}

/**
 * @brief Transport wait.
 * @internal
 * @param params Parameter params.
 */
static void transport_wait(const NoxtlsTransportParams_t *params)
{
    if(params->ops->wait != NULL) {
        params->ops->wait();
    }
}

/**
 * @brief Transport start.
 * @param context Parameter context.
 * @param config Parameter config.
 * @param hostname Parameter hostname.
 * @param ops Parameter ops.
 * @param sock Parameter sock.
 * @param timeout_ms Parameter timeout_ms.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_transport_start(NetworkContext_t *context,
                                       const noxtls_port_tls_config_t *config,
                                       const char *hostname,
                                       const noxtls_transport_ops_t *ops,
                                       void *sock,
                                       uint32_t timeout_ms)
{
    NoxtlsTransportParams_t *params;
    noxtls_return_t rc;
    uint32_t start_ms;

    if((context == NULL) || (context->pParams == NULL) || (config == NULL) || (ops == NULL) ||
       (ops->send == NULL) || (ops->recv == NULL) || (ops->now_ms == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    params = context->pParams;
    (void)memset(params, 0, sizeof(*params));
    params->ops = ops;
    params->sock = sock;
    params->send_timeout_ms = timeout_ms;

    rc = noxtls_port_tls_init(&params->tls, config, ops->send, ops->recv, sock);
    if((rc == NOXTLS_RETURN_SUCCESS) && (hostname != NULL)) {
        rc = noxtls_port_tls_set_hostname(&params->tls, hostname, (uint32_t)strlen(hostname));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        start_ms = ops->now_ms();
        rc = noxtls_port_tls_handshake(&params->tls);
        while((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
            if(transport_expired(params, start_ms, timeout_ms) != 0) {
                rc = NOXTLS_RETURN_TIMEOUT;
                break;
            }
            transport_wait(params);
            rc = noxtls_port_tls_handshake(&params->tls);
        }
    }

    if(rc == NOXTLS_RETURN_SUCCESS) {
        params->open = 1U;
    } else {
        noxtls_port_tls_free(&params->tls);
        if(ops->close != NULL) {
            ops->close(sock);
        }
    }
    return rc;
}

/**
 * @brief Transport disconnect.
 * @param context Parameter context.
 */
void noxtls_transport_disconnect(NetworkContext_t *context)
{
    NoxtlsTransportParams_t *params;

    if((context == NULL) || (context->pParams == NULL) || (context->pParams->open == 0U)) {
        return;
    }
    params = context->pParams;
    (void)noxtls_port_tls_close(&params->tls);
    noxtls_port_tls_free(&params->tls);
    if(params->ops->close != NULL) {
        params->ops->close(params->sock);
    }
    params->open = 0U;
}

/**
 * @brief Transport send.
 * @param context Parameter context.
 * @param buffer Parameter buffer.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
int32_t noxtls_transport_send(NetworkContext_t *context, const void *buffer, size_t len)
{
    NoxtlsTransportParams_t *params;
    uint32_t written = 0U;
    uint32_t offered;
    uint32_t start_ms;
    noxtls_return_t rc;

    if((context == NULL) || (context->pParams == NULL) || (context->pParams->open == 0U) ||
       (buffer == NULL)) {
        return -1;
    }
    params = context->pParams;
    offered = (len > TRANSPORT_MAX_IO) ? TRANSPORT_MAX_IO : (uint32_t)len;

    rc = noxtls_port_tls_write(&params->tls, (const uint8_t *)buffer, offered, &written);
    if(rc == NOXTLS_RETURN_WANT_WRITE) {
        return 0;
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }

    /* Do not leave the record queued: the caller may only wait for the reply next. */
    start_ms = params->ops->now_ms();
    rc = noxtls_port_tls_flush(&params->tls);
    while((rc == NOXTLS_RETURN_WANT_WRITE) &&
          (transport_expired(params, start_ms, params->send_timeout_ms) == 0)) {
        transport_wait(params);
        rc = noxtls_port_tls_flush(&params->tls);
    }
    if((rc != NOXTLS_RETURN_SUCCESS) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
        return -1;
    }
    return (int32_t)written;
}

/**
 * @brief Transport recv.
 * @param context Parameter context.
 * @param buffer Parameter buffer.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
int32_t noxtls_transport_recv(NetworkContext_t *context, void *buffer, size_t len)
{
    NoxtlsTransportParams_t *params;
    uint32_t got = 0U;
    uint32_t cap;
    noxtls_return_t rc;

    if((context == NULL) || (context->pParams == NULL) || (context->pParams->open == 0U) ||
       (buffer == NULL)) {
        return -1;
    }
    if(len == 0U) {
        return 0;
    }
    params = context->pParams;
    cap = (len > TRANSPORT_MAX_IO) ? TRANSPORT_MAX_IO : (uint32_t)len;

    rc = noxtls_port_tls_flush(&params->tls);
    if((rc != NOXTLS_RETURN_SUCCESS) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
        return -1;
    }
    rc = noxtls_port_tls_read(&params->tls, (uint8_t *)buffer, cap, &got);
    if((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
        return 0;
    }
    /* A closed session (SUCCESS with no data) is terminal for the transport. */
    if((rc != NOXTLS_RETURN_SUCCESS) || (got == 0U)) {
        return -1;
    }
    return (int32_t)got;
}

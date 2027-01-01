/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_transport_plus_tcp.c
* Summary: FreeRTOS+TCP backend of the NoxTLS transport interface.
*
*****************************************************************************/

#include "noxtls_transport.h"

#include "FreeRTOS.h"
#include "task.h"
#include "FreeRTOS_IP.h"
#include "FreeRTOS_Sockets.h"

/**
 * @brief Plus tcp send.
 * @internal
 * @param sock Parameter sock.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t plus_tcp_send(void *sock, const uint8_t *data, uint32_t len)
{
    BaseType_t ret = FreeRTOS_send((Socket_t)sock, data, (size_t)len, 0);

    if(ret > 0) {
        return (int32_t)ret;
    }
    if((ret == 0) || (ret == -pdFREERTOS_ERRNO_ENOSPC) || (ret == -pdFREERTOS_ERRNO_EWOULDBLOCK)) {
        return TLS_IO_WOULD_BLOCK;
    }
    return -1;
}

/**
 * @brief Plus tcp recv.
 * @internal
 * @param sock Parameter sock.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t plus_tcp_recv(void *sock, uint8_t *data, uint32_t len)
{
    BaseType_t ret = FreeRTOS_recv((Socket_t)sock, data, (size_t)len, 0);

    if(ret > 0) {
        return (int32_t)ret;
    }
    /* FreeRTOS+TCP returns 0 when the receive timeout expires. */
    if((ret == 0) || (ret == -pdFREERTOS_ERRNO_EWOULDBLOCK)) {
        return TLS_IO_WOULD_BLOCK;
    }
    return -1;
}

/**
 * @brief Plus tcp now ms.
 * @internal
 * @return Operation result or status value.
 */
static uint32_t plus_tcp_now_ms(void)
{
    return (uint32_t)(((uint64_t)xTaskGetTickCount() * 1000U) / (uint64_t)configTICK_RATE_HZ);
}

/**
 * @brief Plus tcp close.
 * @internal
 * @param sock Parameter sock.
 */
static void plus_tcp_close(void *sock)
{
    (void)FreeRTOS_shutdown((Socket_t)sock, FREERTOS_SHUT_RDWR);
    (void)FreeRTOS_closesocket((Socket_t)sock);
}

static const noxtls_transport_ops_t plus_tcp_ops = {
    plus_tcp_send,
    plus_tcp_recv,
    plus_tcp_now_ms,
    NULL, /* sockets block for FREERTOS_SO_RCVTIMEO / SNDTIMEO */
    plus_tcp_close
};

/**
 * @brief Transport plus tcp start.
 * @param context Parameter context.
 * @param config Parameter config.
 * @param hostname Parameter hostname.
 * @param socket Parameter socket.
 * @param timeout_ms Parameter timeout_ms.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_transport_plus_tcp_start(NetworkContext_t *context,
                                                const noxtls_port_tls_config_t *config,
                                                const char *hostname,
                                                void *socket,
                                                uint32_t timeout_ms)
{
    if((hostname == NULL) || (socket == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    return noxtls_transport_start(context, config, hostname, &plus_tcp_ops, socket, timeout_ms);
}

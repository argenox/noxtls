/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_transport_lwip.c
* Summary: lwIP sockets backend of the NoxTLS transport interface.
*
*****************************************************************************/

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_transport.h"

#if defined(ESP_PLATFORM)
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#else
#include "FreeRTOS.h"
#include "task.h"
#endif
#include "lwip/netdb.h"
#include "lwip/sockets.h"

/* The socket descriptor travels through the void pointer handle. */
/**
 * @brief Lwip transport fd.
 * @internal
 * @param sock Parameter sock.
 * @return Operation result or status value.
 */
static int lwip_transport_fd(void *sock)
{
    return (int)(intptr_t)sock;
}

/**
 * @brief Lwip transport result.
 * @internal
 * @param ret Parameter ret.
 * @return Operation result or status value.
 */
static int32_t lwip_transport_result(int ret)
{
    if(ret > 0) {
        return (int32_t)ret;
    }
    if((ret < 0) && ((errno == EWOULDBLOCK) || (errno == EAGAIN) || (errno == EINTR))) {
        return TLS_IO_WOULD_BLOCK;
    }
    return -1;
}

/**
 * @brief Lwip transport send.
 * @internal
 * @param sock Parameter sock.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t lwip_transport_send(void *sock, const uint8_t *data, uint32_t len)
{
    return lwip_transport_result((int)lwip_send(lwip_transport_fd(sock), data, len, 0));
}

/**
 * @brief Lwip transport recv.
 * @internal
 * @param sock Parameter sock.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t lwip_transport_recv(void *sock, uint8_t *data, uint32_t len)
{
    return lwip_transport_result((int)lwip_recv(lwip_transport_fd(sock), data, len, 0));
}

/**
 * @brief Lwip transport now ms.
 * @internal
 * @return Operation result or status value.
 */
static uint32_t lwip_transport_now_ms(void)
{
    return (uint32_t)(((uint64_t)xTaskGetTickCount() * 1000U) / (uint64_t)configTICK_RATE_HZ);
}

/**
 * @brief Lwip transport close.
 * @internal
 * @param sock Parameter sock.
 */
static void lwip_transport_close(void *sock)
{
    (void)lwip_close(lwip_transport_fd(sock));
}

static const noxtls_transport_ops_t lwip_transport_ops = {
    lwip_transport_send,
    lwip_transport_recv,
    lwip_transport_now_ms,
    NULL, /* sockets block for SO_RCVTIMEO / SO_SNDTIMEO */
    lwip_transport_close
};

/**
 * @brief Transport lwip connect.
 * @param context Parameter context.
 * @param config Parameter config.
 * @param hostname Parameter hostname.
 * @param port Parameter port.
 * @param timeout_ms Parameter timeout_ms.
 * @param io_timeout_ms Parameter io_timeout_ms.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_transport_lwip_connect(NetworkContext_t *context,
                                              const noxtls_port_tls_config_t *config,
                                              const char *hostname,
                                              uint16_t port,
                                              uint32_t timeout_ms,
                                              uint32_t io_timeout_ms)
{
    struct addrinfo hints;
    struct addrinfo *list = NULL;
    const struct addrinfo *entry;
    struct timeval tv;
    char service[6];
    int fd = -1;

    if((context == NULL) || (config == NULL) || (hostname == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(io_timeout_ms == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM; /* 0 would block forever */
    }
    (void)memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    (void)snprintf(service, sizeof(service), "%u", (unsigned int)port);
    if((lwip_getaddrinfo(hostname, service, &hints, &list) != 0) || (list == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    for(entry = list; (entry != NULL) && (fd < 0); entry = entry->ai_next) {
        fd = lwip_socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
        if((fd >= 0) && (lwip_connect(fd, entry->ai_addr, entry->ai_addrlen) != 0)) {
            (void)lwip_close(fd);
            fd = -1;
        }
    }
    lwip_freeaddrinfo(list);
    if(fd < 0) {
        return NOXTLS_RETURN_FAILED;
    }

    tv.tv_sec = (long)(io_timeout_ms / 1000U);
    tv.tv_usec = (long)((io_timeout_ms % 1000U) * 1000U);
    if((lwip_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) ||
       (lwip_setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0)) {
        (void)lwip_close(fd);
        return NOXTLS_RETURN_FAILED;
    }

    return noxtls_transport_start(context, config, hostname, &lwip_transport_ops,
                                  (void *)(intptr_t)fd, timeout_ms);
}

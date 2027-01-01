/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_transport.h
* Summary: coreMQTT / coreHTTP transport interface on NoxTLS.
*
*****************************************************************************/

/**
 * @file noxtls_transport.h
 * @brief FreeRTOS @c transport_interface.h implementation on NoxTLS.
 *
 * Typical use:
 * @code
 * static NoxtlsTransportParams_t params;
 * NetworkContext_t context = { &params };
 * TransportInterface_t transport = { 0 };
 *
 * noxtls_transport_lwip_connect(&context, &config, "broker.example", 8883U, 10000U, 500U);
 * transport.send = noxtls_transport_send;
 * transport.recv = noxtls_transport_recv;
 * transport.pNetworkContext = &context;
 * @endcode
 *
 * One context must be used by one task at a time.
 */

#ifndef NOXTLS_TRANSPORT_H_
#define NOXTLS_TRANSPORT_H_

#include <stddef.h>
#include <stdint.h>

#include "transport_interface.h"
#include "noxtls_port_tls.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Socket operations used by the transport. */
typedef struct
{
    /** Bytes sent, TLS_IO_WOULD_BLOCK, or another negative value on failure. */
    int32_t (*send)(void *sock, const uint8_t *data, uint32_t len);
    /** Bytes received, TLS_IO_WOULD_BLOCK, or another negative value on failure or end of stream. */
    int32_t (*recv)(void *sock, uint8_t *data, uint32_t len);
    /** Millisecond tick; may wrap. */
    uint32_t (*now_ms)(void);
    /** Sleep briefly while waiting, or NULL when send and recv block with a timeout. */
    void (*wait)(void);
    /** Close the socket, or NULL to leave it open. */
    void (*close)(void *sock);
} noxtls_transport_ops_t;

/** Per connection state. Large; do not place on a task stack. */
typedef struct NoxtlsTransportParams
{
    noxtls_port_tls_t tls;             /**< TLS session. */
    const noxtls_transport_ops_t *ops; /**< Socket backend. */
    void *sock;                        /**< Socket handle passed to @c ops. */
    uint32_t send_timeout_ms;          /**< Bound on flushing one record. */
    uint8_t open;                      /**< 1 while connected. */
} NoxtlsTransportParams_t;

#ifndef NOXTLS_TRANSPORT_NO_NETWORK_CONTEXT
/** Define NOXTLS_TRANSPORT_NO_NETWORK_CONTEXT when the application already defines it this way. */
struct NetworkContext
{
    NoxtlsTransportParams_t *pParams; /**< Transport state. */
};
#endif

/**
 * @brief Run the TLS handshake over a connected socket.
 *
 * The socket is closed with @c ops->close when this function fails.
 *
 * @param[in,out] context Context with @c pParams set.
 * @param[in] config Client configuration, borrowed until disconnect.
 * @param[in] hostname Server name, or NULL when the configuration permits it.
 * @param[in] ops Socket backend.
 * @param[in] sock Connected socket.
 * @param[in] timeout_ms Bound on the handshake and on each send.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_TIMEOUT, or a TLS error.
 */
noxtls_return_t noxtls_transport_start(NetworkContext_t *context,
                                       const noxtls_port_tls_config_t *config,
                                       const char *hostname,
                                       const noxtls_transport_ops_t *ops,
                                       void *sock,
                                       uint32_t timeout_ms);

/**
 * @brief Send close_notify, free the session and close the socket.
 * @param[in,out] context Context, or NULL.
 * @return None.
 */
void noxtls_transport_disconnect(NetworkContext_t *context);

/**
 * @brief TransportSend_t implementation.
 * @return Bytes accepted, 0 to retry, or -1 on a terminal error.
 */
int32_t noxtls_transport_send(NetworkContext_t *context, const void *buffer, size_t len);

/**
 * @brief TransportRecv_t implementation.
 * @return Bytes read, 0 when no data is available, or -1 on a terminal error or close.
 */
int32_t noxtls_transport_recv(NetworkContext_t *context, void *buffer, size_t len);

/**
 * @brief Resolve, connect with lwIP sockets and handshake (noxtls_transport_lwip.c).
 * @param[in,out] context Context with @c pParams set.
 * @param[in] config Client configuration.
 * @param[in] hostname Host to resolve; also the server name.
 * @param[in] port TCP port.
 * @param[in] timeout_ms Handshake and send bound.
 * @param[in] io_timeout_ms Socket receive and send timeout.
 * @return NOXTLS_RETURN_SUCCESS or an error.
 */
noxtls_return_t noxtls_transport_lwip_connect(NetworkContext_t *context,
                                              const noxtls_port_tls_config_t *config,
                                              const char *hostname,
                                              uint16_t port,
                                              uint32_t timeout_ms,
                                              uint32_t io_timeout_ms);

/**
 * @brief Handshake over a connected FreeRTOS+TCP socket (noxtls_transport_plus_tcp.c).
 *
 * Create and connect the socket with the FreeRTOS+TCP API of your version and set
 * FREERTOS_SO_RCVTIMEO and FREERTOS_SO_SNDTIMEO first. The socket is closed on failure
 * and by noxtls_transport_disconnect().
 *
 * @param[in,out] context Context with @c pParams set.
 * @param[in] config Client configuration.
 * @param[in] hostname Server name.
 * @param[in] socket Connected Socket_t.
 * @param[in] timeout_ms Handshake and send bound.
 * @return NOXTLS_RETURN_SUCCESS or an error.
 */
noxtls_return_t noxtls_transport_plus_tcp_start(NetworkContext_t *context,
                                                const noxtls_port_tls_config_t *config,
                                                const char *hostname,
                                                void *socket,
                                                uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TRANSPORT_H_ */

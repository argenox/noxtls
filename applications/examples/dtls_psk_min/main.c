/*
 * This file is part of the NoxTLS Library.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Minimal DTLS 1.3 endpoint with a pre-shared key over UDP.
 *
 * Usage: dtls_psk_min server <port>
 *        dtls_psk_min client <host> <port>
 *
 * The server waits for one client, completes a DTLS 1.3 PSK handshake, echoes
 * one message and exits. The client sends "ping" and prints the reply.
 * This source is the code shown in docs/docs/start-here/dtls-embedded.md.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET socket_t;
typedef int socklen_param_t;
#define CLOSESOCK closesocket
#else
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
typedef int socket_t;
typedef socklen_t socklen_param_t;
#define INVALID_SOCKET (-1)
#define CLOSESOCK close
#endif

#include "noxtls_common.h"
#include "noxtls_dtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"

/* Demo credentials. Provision a random key of at least 16 bytes per device in
 * a real product and never compile it into shared firmware images. */
static const uint8_t psk_identity[] = "sensor-01";
static const uint8_t psk_key[16] = {
    0x4eU, 0x6fU, 0x78U, 0x54U, 0x4cU, 0x53U, 0x2dU, 0x64U,
    0x65U, 0x6dU, 0x6fU, 0x2dU, 0x6bU, 0x65U, 0x79U, 0x21U
};

#define RECV_POLL_MS         100   /* how long recv_cb waits for a datagram */
#define HANDSHAKE_BUDGET_MS  15000U
#define PATH_MTU             1200U /* largest datagram the stack may send */

/* [io-callbacks] */
/* One call moves one whole datagram. The socket is connected to the peer, so
 * plain send() and recv() are enough. */
/* cppcheck-suppress constParameterCallback ; the signature is tls_send_callback_t */
static int32_t send_cb(void *user_data, const uint8_t *data, uint32_t len)
{
    socket_t sock = *(const socket_t *)user_data;
    int n = (int)send(sock, (const char *)data, (int)len, 0);

    return (n == (int)len) ? (int32_t)len : -1;
}

/* Return the datagram length, 0 when nothing arrived within RECV_POLL_MS, or
 * a negative value on a socket error. The 0 return is what lets the stack run
 * its retransmission timer. */
/* cppcheck-suppress constParameterCallback ; the signature is tls_recv_callback_t */
static int32_t recv_cb(void *user_data, uint8_t *data, uint32_t len)
{
    socket_t sock = *(const socket_t *)user_data;
    int n = (int)recv(sock, (char *)data, (int)len, 0);

    if(n >= 0) {
        return (int32_t)n;
    }
    /* A connected UDP socket also reports "port unreachable" when the peer is
     * not listening yet. Treat that like a lost datagram and keep waiting. */
#ifdef _WIN32
    {
        int err = WSAGetLastError();

        return ((err == WSAETIMEDOUT) || (err == WSAECONNRESET)) ? 0 : -1;
    }
#else
    return ((errno == EAGAIN) || (errno == EWOULDBLOCK) || (errno == EINTR) ||
            (errno == ECONNREFUSED)) ? 0 : -1;
#endif
}

/* Monotonic milliseconds. The stack uses it to decide when a flight is due
 * for retransmission. */
static uint64_t time_cb(void *user_data)
{
    (void)user_data;
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
#endif
}
/* [io-callbacks] */

static void set_recv_timeout(socket_t sock, int ms)
{
#ifdef _WIN32
    DWORD tv = (DWORD)ms;
#else
    struct timeval tv;

    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
#endif
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, (int)sizeof(tv));
}

/* Client: UDP socket connected to host:port. */
static socket_t udp_client(const char *host, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    socket_t sock = INVALID_SOCKET;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if(getaddrinfo(host, port, &hints, &res) != 0) {
        return INVALID_SOCKET;
    }
    sock = (socket_t)socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if((sock != INVALID_SOCKET) && (connect(sock, res->ai_addr, (int)res->ai_addrlen) != 0)) {
        CLOSESOCK(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return sock;
}

/* Server: bind, wait for the first datagram without consuming it, then
 * connect the socket to that peer so one socket serves one association.
 * The peer address is returned for the cookie binding. */
static socket_t udp_server(uint16_t port, struct sockaddr_in *peer)
{
    struct sockaddr_in addr;
    socklen_param_t peer_len = (socklen_param_t)sizeof(*peer);
    socket_t sock = (socket_t)socket(AF_INET, SOCK_DGRAM, 0);
    static char probe[2048];
    int n;

    if(sock == INVALID_SOCKET) {
        return INVALID_SOCKET;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if(bind(sock, (const struct sockaddr *)&addr, (int)sizeof(addr)) != 0) {
        CLOSESOCK(sock);
        return INVALID_SOCKET;
    }
    printf("Waiting for a DTLS client on UDP port %u\n", (unsigned)port);
    (void)fflush(stdout);
    n = (int)recvfrom(sock, probe, (int)sizeof(probe), MSG_PEEK, (struct sockaddr *)peer, &peer_len);
    if((n < 0) || (connect(sock, (const struct sockaddr *)peer, (int)sizeof(*peer)) != 0)) {
        CLOSESOCK(sock);
        return INVALID_SOCKET;
    }
    return sock;
}

/* [dtls-setup] */
/* Settings shared by client and server. */
static noxtls_return_t dtls_setup(tls13_context_t *ctx, tls_role_t role, socket_t *sock)
{
    noxtls_return_t rc = noxtls_dtls13_context_init(ctx, role);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_tls_set_io_callbacks(&ctx->base.base, send_cb, recv_cb, sock);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_set_time_callback(&ctx->base.base, time_cb);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_dtls_set_mtu(&ctx->base, (uint16_t)PATH_MTU);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* First retransmission after 1000 ms, timeout multiplied by 2000/1000
         * after each one, give up after 5 retransmissions of a flight. */
        rc = dtls_set_retransmit(&ctx->base, 1000U, 2000U, 5U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* PSK with an ephemeral key exchange gives forward secrecy. */
        rc = tls13_set_external_psk(ctx, psk_identity, (uint16_t)(sizeof(psk_identity) - 1U),
                                    psk_key, (uint16_t)sizeof(psk_key),
                                    TLS13_PSK_KE_MODE_PSK_DHE_KE);
    }
    return rc;
}
/* [dtls-setup] */

/* [dtls-handshake] */
/* connect and accept return NOXTLS_RETURN_TIMEOUT when recv_cb reported no
 * datagram and nothing was due. Call again until the handshake completes, a
 * fatal code is returned, or the application's own deadline passes. */
static noxtls_return_t dtls_handshake(tls13_context_t *ctx, tls_role_t role)
{
    uint64_t deadline = time_cb(NULL) + HANDSHAKE_BUDGET_MS;
    noxtls_return_t rc;

    do {
        rc = (role == TLS_ROLE_CLIENT) ? noxtls_tls13_connect(ctx) : noxtls_tls13_accept(ctx);
    } while((rc == NOXTLS_RETURN_TIMEOUT) && (time_cb(NULL) < deadline));
    return rc;
}

/* Wait for one application datagram. NOXTLS_RETURN_TIMEOUT means "nothing
 * yet"; NOXTLS_RETURN_DTLS_RECORD_REPLAYED means a duplicate was dropped. */
static noxtls_return_t dtls_recv_message(tls13_context_t *ctx, uint8_t *buf, uint32_t *len,
                                         uint32_t budget_ms)
{
    uint64_t deadline = time_cb(NULL) + budget_ms;
    uint32_t capacity = *len;
    noxtls_return_t rc;

    do {
        *len = capacity;
        rc = noxtls_tls13_recv(ctx, buf, len);
        if((rc == NOXTLS_RETURN_SUCCESS) && (*len > 0U)) {
            return rc;
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (ctx->base.base.state != TLS_STATE_CONNECTED)) {
            return NOXTLS_RETURN_FAILED; /* peer closed the association */
        }
    } while(((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_TIMEOUT) ||
             (rc == NOXTLS_RETURN_DTLS_RECORD_REPLAYED)) &&
            (time_cb(NULL) < deadline));
    return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_TIMEOUT : rc;
}
/* [dtls-handshake] */

/* [dtls-client] */
static int run_client(const char *host, const char *port)
{
    static const uint8_t ping[] = "ping";
    tls13_context_t ctx;
    uint8_t reply[64];
    uint32_t reply_len = (uint32_t)sizeof(reply);
    noxtls_return_t rc;
    socket_t sock = udp_client(host, port);

    if(sock == INVALID_SOCKET) {
        printf("Cannot open UDP socket to %s:%s\n", host, port);
        return 1;
    }
    set_recv_timeout(sock, RECV_POLL_MS);

    rc = dtls_setup(&ctx, TLS_ROLE_CLIENT, &sock);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls_handshake(&ctx, TLS_ROLE_CLIENT);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("DTLS 1.3 handshake complete, cipher suite 0x%04X\n", (unsigned)ctx.cipher_suite);
        rc = noxtls_tls13_send(&ctx, ping, (uint32_t)(sizeof(ping) - 1U));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls_recv_message(&ctx, reply, &reply_len, 5000U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("Server replied: %.*s\n", (int)reply_len, (const char *)reply);
        (void)noxtls_tls13_close(&ctx);
    } else {
        printf("DTLS client failed: %d\n", (int)rc);
    }
    (void)noxtls_tls13_context_free(&ctx);
    CLOSESOCK(sock);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}
/* [dtls-client] */

/* [dtls-server] */
static int run_server(uint16_t port)
{
    tls13_context_t ctx;
    struct sockaddr_in peer;
    uint8_t peer_id[6];
    uint8_t msg[64];
    uint32_t msg_len = (uint32_t)sizeof(msg);
    noxtls_return_t rc;
    socket_t sock;

    memset(&peer, 0, sizeof(peer));
    sock = udp_server(port, &peer);
    if(sock == INVALID_SOCKET) {
        printf("Cannot open UDP port %u\n", (unsigned)port);
        return 1;
    }
    set_recv_timeout(sock, RECV_POLL_MS);

    rc = dtls_setup(&ctx, TLS_ROLE_SERVER, &sock);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* Bind the HelloRetryRequest cookie to the client's address and port,
         * so a cookie issued to one address is not accepted from another. */
        memcpy(&peer_id[0], &peer.sin_addr, 4U);
        memcpy(&peer_id[4], &peer.sin_port, 2U);
        rc = noxtls_dtls_set_peer_identity(&ctx.base, peer_id, (uint32_t)sizeof(peer_id));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* Until the cookie comes back, send at most 3 bytes per byte received. */
        rc = noxtls_dtls_set_anti_amplification_limit(&ctx.base, 3U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls_handshake(&ctx, TLS_ROLE_SERVER);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("DTLS 1.3 handshake complete, cipher suite 0x%04X\n", (unsigned)ctx.cipher_suite);
        rc = dtls_recv_message(&ctx, msg, &msg_len, 5000U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("Client sent: %.*s\n", (int)msg_len, (const char *)msg);
        rc = noxtls_tls13_send(&ctx, msg, msg_len); /* echo */
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls13_close(&ctx);
    } else {
        printf("DTLS server failed: %d\n", (int)rc);
    }
    (void)noxtls_tls13_context_free(&ctx);
    CLOSESOCK(sock);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}
/* [dtls-server] */

int main(int argc, char **argv)
{
    int result = 1;

#ifdef _WIN32
    WSADATA wsa;

    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return 1;
    }
#endif
    if((argc == 3) && (strcmp(argv[1], "server") == 0)) {
        result = run_server((uint16_t)strtoul(argv[2], NULL, 10));
    } else if((argc == 4) && (strcmp(argv[1], "client") == 0)) {
        result = run_client(argv[2], argv[3]);
    } else {
        printf("Usage: %s server <port>\n       %s client <host> <port>\n", argv[0], argv[0]);
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return result;
}

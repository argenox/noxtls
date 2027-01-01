/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* This file is part of the NoxTLS Library.
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from Argenox Technologies LLC.
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
* File:    psk_interop_peer.c
* Summary: TLS 1.2 / DTLS 1.2 PSK peer over localhost sockets for interoperability tests
*
*****************************************************************************/
/** @file psk_interop_peer.c
 * @brief One PSK connection over 127.0.0.1, used by psk_openssl_interop.py.
 *
 * Usage: psk_interop_peer client|server tls|dtls PORT SUITE_HEX IDENTITY KEY_HEX [HINT]
 * The client sends "ping\n" and prints the reply. The server answers "pong:<request>" and
 * prints the request. The server prints "listening" once its socket is bound.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock_t;
#define SOCK_BAD INVALID_SOCKET
#define sock_close closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
typedef int sock_t;
#define SOCK_BAD (-1)
#define sock_close close
#endif

#include "noxtls_common.h"
#include "noxtls_tls12.h"

/* Receive poll period of the datagram socket: the DTLS retransmission timer runs between polls. */
#define PEER_POLL_MS     100
/* Give up after this long without a result. */
#define PEER_TIMEOUT_MS  15000U

typedef struct
{
    sock_t fd;
    int datagram;
} peer_io_t;

static uint64_t now_ms(void *user)
{
    (void)user;
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
#endif
}

static int wait_readable(sock_t fd, int ms)
{
    fd_set set;
    struct timeval tv;

    FD_ZERO(&set);
    FD_SET(fd, &set);
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return select((int)fd + 1, &set, NULL, NULL, &tv);
}

static int32_t peer_send(void *user, const uint8_t *data, uint32_t len)
{
    const peer_io_t *io = (const peer_io_t *)user;
    int n = (int)send(io->fd, (const char *)data, (int)len, 0);
    return (n < 0) ? -1 : (int32_t)n;
}

static int32_t peer_recv(void *user, uint8_t *data, uint32_t len)
{
    const peer_io_t *io = (const peer_io_t *)user;
    int ready = wait_readable(io->fd, (io->datagram != 0) ? PEER_POLL_MS : (int)PEER_TIMEOUT_MS);
    int n = 0;

    if(ready == 0) {
        return (io->datagram != 0) ? 0 : -1;
    }
    n = (ready > 0) ? (int)recv(io->fd, (char *)data, (int)len, 0) : -1;
    return (n <= 0) ? -1 : (int32_t)n;
}

static int parse_hex(const char *hex, uint8_t *out, size_t cap, uint16_t *len)
{
    size_t n = strlen(hex);
    size_t i;

    if(((n % 2U) != 0U) || (n == 0U) || ((n / 2U) > cap)) {
        return 1;
    }
    for(i = 0U; i < (n / 2U); i++) {
        char pair[3] = { hex[2U * i], hex[(2U * i) + 1U], '\0' };
        out[i] = (uint8_t)strtoul(pair, NULL, 16);
    }
    *len = (uint16_t)(n / 2U);
    return 0;
}

/* Open the socket and connect it to the peer; a server accepts (TCP) or learns the address (UDP). */
static sock_t open_socket(int server, int datagram, uint16_t port)
{
    struct sockaddr_in addr;
    sock_t fd = socket(AF_INET, (datagram != 0) ? SOCK_DGRAM : SOCK_STREAM, 0);

    if(fd == SOCK_BAD) {
        return SOCK_BAD;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if(server == 0) {
        if(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            sock_close(fd);
            return SOCK_BAD;
        }
        return fd;
    }
    if((bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) ||
       ((datagram == 0) && (listen(fd, 1) != 0))) {
        sock_close(fd);
        return SOCK_BAD;
    }
    /* PORT 0 takes any free port: report the one in use. */
    {
#ifdef _WIN32
        int addr_len = (int)sizeof(addr);
#else
        socklen_t addr_len = (socklen_t)sizeof(addr);
#endif
        if(getsockname(fd, (struct sockaddr *)&addr, &addr_len) != 0) {
            sock_close(fd);
            return SOCK_BAD;
        }
    }
    printf("listening %u\n", (unsigned)ntohs(addr.sin_port));
    if(wait_readable(fd, (int)PEER_TIMEOUT_MS) <= 0) {
        sock_close(fd);
        return SOCK_BAD;
    }
    if(datagram == 0) {
        sock_t conn = accept(fd, NULL, NULL);
        sock_close(fd);
        return conn;
    }
    {
        struct sockaddr_in from;
        char byte[1];
#ifdef _WIN32
        int from_len = (int)sizeof(from);
#else
        socklen_t from_len = (socklen_t)sizeof(from);
#endif
        memset(&from, 0, sizeof(from));
        /* Peek at the ClientHello for the sender address, then accept only that peer. */
        (void)recvfrom(fd, byte, 1, MSG_PEEK, (struct sockaddr *)&from, &from_len);
        if(connect(fd, (struct sockaddr *)&from, sizeof(from)) != 0) {
            sock_close(fd);
            return SOCK_BAD;
        }
    }
    return fd;
}

int main(int argc, char **argv)
{
    static tls12_context_t ctx;
    peer_io_t io;
    uint8_t key[NOXTLS_TLS_PSK_MAX_KEY_LEN];
    uint16_t key_len = 0U;
    uint16_t suite = 0U;
    uint8_t buf[2048];
    uint32_t len = 0U;
    uint64_t start = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    int server = 0;
    int dtls = 0;
    int result = 1;

    if((argc < 7) || (parse_hex(argv[6], key, sizeof(key), &key_len) != 0)) {
        fprintf(stderr, "usage: %s client|server tls|dtls PORT SUITE_HEX IDENTITY KEY_HEX [HINT]\n", argv[0]);
        return 2;
    }
    (void)setvbuf(stdout, NULL, _IONBF, 0U);
    server = (strcmp(argv[1], "server") == 0) ? 1 : 0;
    dtls = (strcmp(argv[2], "dtls") == 0) ? 1 : 0;
    suite = (uint16_t)strtoul(argv[4], NULL, 16);
#ifdef _WIN32
    {
        WSADATA wsa;
        if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            return 2;
        }
    }
#endif
    io.datagram = dtls;
    io.fd = open_socket(server, dtls, (uint16_t)strtoul(argv[3], NULL, 10));
    if(io.fd == SOCK_BAD) {
        fprintf(stderr, "socket setup failed\n");
        return 1;
    }
    rc = (dtls != 0) ?
        noxtls_dtls12_context_init(&ctx, (server != 0) ? TLS_ROLE_SERVER : TLS_ROLE_CLIENT) :
        noxtls_tls12_context_init(&ctx, (server != 0) ? TLS_ROLE_SERVER : TLS_ROLE_CLIENT);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "context init failed: %d\n", (int)rc);
        sock_close(io.fd);
        return 1;
    }
    rc = noxtls_tls_set_io_callbacks(&ctx.base.base, peer_send, peer_recv, &io);
    if((rc == NOXTLS_RETURN_SUCCESS) && (dtls != 0)) {
        rc = noxtls_tls_set_time_callback(&ctx.base.base, now_ms);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls12_set_psk(&ctx, (const uint8_t *)argv[5], (uint16_t)strlen(argv[5]), key, key_len);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (server != 0) && (argc > 7)) {
        rc = noxtls_tls12_set_psk_identity_hint(&ctx, (const uint8_t *)argv[7], (uint16_t)strlen(argv[7]));
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (suite != 0U)) {
        if(server != 0) {
            noxtls_tls12_set_server_cipher_suites(&ctx, &suite, 1U);
        } else {
            noxtls_tls12_set_client_cipher_suites(&ctx, &suite, 1U);
        }
    }
    start = now_ms(NULL);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* A DTLS server returns TIMEOUT while it waits for the cookie-bearing ClientHello. */
        do {
            rc = (server != 0) ? noxtls_tls12_accept(&ctx) : noxtls_tls12_connect(&ctx);
        } while((rc == NOXTLS_RETURN_TIMEOUT) && ((now_ms(NULL) - start) < PEER_TIMEOUT_MS));
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "handshake failed: %d\n", (int)rc);
    } else {
        printf("suite=0x%04X\n", (unsigned)ctx.cipher_suite);
        if(server == 0) {
            rc = noxtls_tls12_send(&ctx, (const uint8_t *)"ping\n", 5U);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            do {
                len = (uint32_t)sizeof(buf) - 6U;
                rc = noxtls_tls12_recv(&ctx, &buf[5], &len);
            } while((rc == NOXTLS_RETURN_TIMEOUT) && ((now_ms(NULL) - start) < PEER_TIMEOUT_MS));
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (len > 0U)) {
            printf("received=%.*s\n", (int)len, (const char *)&buf[5]);
            if(server != 0) {
                memcpy(buf, "pong:", 5U);
                rc = noxtls_tls12_send(&ctx, buf, len + 5U);
            }
            result = (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
        } else {
            fprintf(stderr, "application data failed: %d\n", (int)rc);
        }
        (void)noxtls_tls12_close(&ctx);
    }
    (void)noxtls_tls12_context_free(&ctx);
    sock_close(io.fd);
#ifdef _WIN32
    (void)WSACleanup();
#endif
    return result;
}

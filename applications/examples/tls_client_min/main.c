/*
 * This file is part of the NoxTLS Library.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Minimal TLS client: load one trust anchor, connect over TCP, complete a
 * TLS handshake, send an HTTP GET and print the response.
 *
 * Usage: tls_client_min <host> <port> <ca.pem|ca.der> [unified]
 *
 * Without the last argument the program uses the TLS 1.3 API directly.
 * With "unified" it uses the unified API, which negotiates TLS 1.3 or 1.2.
 * This source is the code shown in docs/docs/start-here/tls-client.md.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET socket_t;
#define CLOSESOCK closesocket
#else
#include <netdb.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int socket_t;
#define INVALID_SOCKET (-1)
#define CLOSESOCK close
#endif

#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"
#include "noxtls_tls_unified.h"
#include "noxtls_x509.h"

/* [io-callbacks] */
/* The library calls these to move TLS records. In blocking mode (the default)
 * each call must transfer exactly len bytes: return len on success and a
 * negative value on error or end of stream. */
/* cppcheck-suppress constParameterCallback ; the signature is tls_send_callback_t */
static int32_t send_cb(void *user_data, const uint8_t *data, uint32_t len)
{
    socket_t sock = *(const socket_t *)user_data;
    uint32_t done = 0U;

    while(done < len) {
        int n = (int)send(sock, (const char *)&data[done], (int)(len - done), 0);
        if(n <= 0) {
            return -1;
        }
        done += (uint32_t)n;
    }
    return (int32_t)done;
}

/* cppcheck-suppress constParameterCallback ; the signature is tls_recv_callback_t */
static int32_t recv_cb(void *user_data, uint8_t *data, uint32_t len)
{
    socket_t sock = *(const socket_t *)user_data;
    uint32_t done = 0U;

    while(done < len) {
        int n = (int)recv(sock, (char *)&data[done], (int)(len - done), 0);
        if(n <= 0) {
            return -1;
        }
        done += (uint32_t)n;
    }
    return (int32_t)done;
}
/* [io-callbacks] */

static socket_t tcp_connect(const char *host, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *it;
    socket_t sock = INVALID_SOCKET;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if(getaddrinfo(host, port, &hints, &res) != 0) {
        return INVALID_SOCKET;
    }
    for(it = res; it != NULL; it = it->ai_next) {
        sock = (socket_t)socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if(sock == INVALID_SOCKET) {
            continue;
        }
        if(connect(sock, it->ai_addr, (int)it->ai_addrlen) == 0) {
            break;
        }
        CLOSESOCK(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return sock;
}

/* [trust-store] */
/* Install one CA certificate (PEM or DER file) as the global trust store.
 * The store keeps its own copy, so the local objects are freed here. */
static noxtls_return_t load_trust_anchor(const char *ca_file)
{
    x509_certificate_t ca;
    x509_certificate_chain_t anchors;
    noxtls_return_t rc;

    noxtls_x509_certificate_init(&ca);
    rc = noxtls_x509_certificate_load_file(&ca, (const uint8_t *)ca_file);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_x509_certificate_chain_init(&anchors);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_certificate_chain_add(&anchors, &ca);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_x509_trust_store_set(&anchors);
        }
        noxtls_x509_certificate_chain_free(&anchors);
    }
    noxtls_x509_certificate_free(&ca);
    return rc;
}
/* [trust-store] */

static uint32_t build_request(char *out, size_t out_size, const char *host)
{
    int n = snprintf(out, out_size,
                     "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host);

    return ((n > 0) && ((size_t)n < out_size)) ? (uint32_t)n : 0U;
}

/* [tls13-client] */
/* TLS 1.3 API: one tls13_context_t per connection. */
static int fetch_tls13(socket_t *sock, const char *host)
{
    tls13_context_t ctx;
    noxtls_return_t rc;
    char request[512];
    uint8_t buf[2048];
    uint32_t request_len;
    int result = 1;

    rc = noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("noxtls_tls13_context_init failed: %d\n", (int)rc);
        return 1;
    }

    /* SNI and the name checked against the certificate. The context keeps the
     * pointer, not a copy: host must stay valid until the context is freed. */
    ctx.server_name = (const uint8_t *)host;
    ctx.server_name_len = (uint16_t)strlen(host);

    rc = noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, sock);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_connect(&ctx);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        /* The step name tells you which handshake message failed. */
        printf("TLS 1.3 handshake failed: %d (%s)\n", (int)rc,
               (const char *)noxtls_tls13_last_connect_fail_step());
        (void)noxtls_tls13_context_free(&ctx);
        return 1;
    }
    printf("TLS 1.3 handshake complete, cipher suite 0x%04X\n", (unsigned)ctx.cipher_suite);

    request_len = build_request(request, sizeof(request), host);
    rc = noxtls_tls13_send(&ctx, (const uint8_t *)request, request_len);
    while(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t len = (uint32_t)sizeof(buf); /* in: capacity, out: bytes read */

        rc = noxtls_tls13_recv(&ctx, buf, &len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break; /* transport error or fatal alert: the response is incomplete */
        }
        if(len > 0U) {
            (void)fwrite(buf, 1U, (size_t)len, stdout);
        } else if(ctx.base.base.state == TLS_STATE_CLOSING) {
            result = 0; /* peer sent close_notify: the response is complete */
            break;
        } else {
            /* empty record, keep reading */
        }
    }
    if(result != 0) {
        printf("\nTLS transfer failed: %d\n", (int)rc);
    }

    (void)noxtls_tls13_close(&ctx);
    (void)noxtls_tls13_context_free(&ctx);
    return result;
}
/* [tls13-client] */

/* [unified-client] */
/* Unified API: one noxtls_tls_connection_t that offers TLS 1.3 and falls back
 * to TLS 1.2 when the server does not support it. */
static int fetch_unified(socket_t *sock, const char *host)
{
    noxtls_tls_connection_t conn;
    noxtls_return_t rc;
    char request[512];
    uint8_t buf[2048];
    uint32_t request_len;
    int result = 1;

    rc = noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("noxtls_tls_connection_init failed: %d\n", (int)rc);
        return 1;
    }
    rc = noxtls_tls_connection_set_sni(&conn, (const uint8_t *)host, (uint16_t)strlen(host));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_set_io_callbacks(&conn, send_cb, recv_cb, sock);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_connect(&conn);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("TLS handshake failed: %d\n", (int)rc);
        (void)noxtls_tls_connection_free(&conn);
        return 1;
    }
    printf("Handshake complete, version 0x%04X, cipher suite 0x%04X\n",
           (unsigned)noxtls_tls_connection_get_version(&conn),
           (unsigned)noxtls_tls_connection_get_cipher_suite(&conn));

    request_len = build_request(request, sizeof(request), host);
    rc = noxtls_tls_connection_send(&conn, (const uint8_t *)request, request_len);
    while(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t len = (uint32_t)sizeof(buf);
        tls_state_t state;

        rc = noxtls_tls_connection_recv(&conn, buf, &len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        state = (conn.is_tls13 != 0U) ? conn.ver.tls13.base.base.state
                                      : conn.ver.tls12.base.base.state;
        if(len > 0U) {
            (void)fwrite(buf, 1U, (size_t)len, stdout);
        } else if(state == TLS_STATE_CLOSING) {
            result = 0;
            break;
        } else {
            /* empty record, keep reading */
        }
    }
    if(result != 0) {
        printf("\nTLS transfer failed: %d\n", (int)rc);
    }

    (void)noxtls_tls_connection_close(&conn);
    (void)noxtls_tls_connection_free(&conn);
    return result;
}
/* [unified-client] */

int main(int argc, char **argv)
{
    socket_t sock;
    noxtls_return_t rc;
    int result;

    if(argc < 4) {
        printf("Usage: %s <host> <port> <ca.pem|ca.der> [unified]\n", argv[0]);
        return 1;
    }
#ifdef _WIN32
    {
        WSADATA wsa;
        if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            return 1;
        }
    }
#else
    (void)signal(SIGPIPE, SIG_IGN); /* a closed peer makes send() fail instead of ending the process */
#endif

    rc = load_trust_anchor(argv[3]);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Cannot load trust anchor %s: %d\n", argv[3], (int)rc);
        return 1;
    }

    sock = tcp_connect(argv[1], argv[2]);
    if(sock == INVALID_SOCKET) {
        printf("TCP connect to %s:%s failed\n", argv[1], argv[2]);
        noxtls_x509_trust_store_clear();
        return 1;
    }

    if((argc > 4) && (strcmp(argv[4], "unified") == 0)) {
        result = fetch_unified(&sock, argv[1]);
    } else {
        result = fetch_tls13(&sock, argv[1]);
    }

    CLOSESOCK(sock);
    noxtls_x509_trust_store_clear();
#ifdef _WIN32
    WSACleanup();
#endif
    return result;
}

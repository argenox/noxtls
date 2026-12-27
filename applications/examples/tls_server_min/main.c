/*
 * This file is part of the NoxTLS Library.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Minimal TLS 1.3 server: load an ECDSA certificate and private key, accept
 * TCP connections on 127.0.0.1, complete a TLS 1.3 handshake on each one and
 * answer a single HTTP request.
 *
 * Usage: tls_server_min <port> <cert.pem|cert.der> <ec-key.pem|ec-key.der> [max_connections]
 *
 * max_connections defaults to 0, which means serve until the process is stopped.
 * This source is the code shown in docs/docs/start-here/https-server.md.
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
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int socket_t;
#define INVALID_SOCKET (-1)
#define CLOSESOCK close
#endif

#include "noxtls_common.h"
#include "noxtls_ecc.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"
#include "noxtls_x509.h"

/* Blocking mode: each call must transfer exactly len bytes. Return len on
 * success and a negative value on error or end of stream. */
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

static socket_t tcp_listen(uint16_t port)
{
    struct sockaddr_in addr;
    socket_t sock = (socket_t)socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;

    if(sock == INVALID_SOCKET) {
        return INVALID_SOCKET;
    }
    (void)setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, (int)sizeof(yes));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if((bind(sock, (const struct sockaddr *)&addr, (int)sizeof(addr)) != 0) || (listen(sock, 4) != 0)) {
        CLOSESOCK(sock);
        return INVALID_SOCKET;
    }
    return sock;
}

/* [serve-one] */
/* Handle one accepted TCP connection. cert_der and key are shared by every
 * connection and are only borrowed by the context: they must outlive it. */
static int serve_one(socket_t *client, uint8_t *cert_der, uint32_t cert_len, ecc_key_t *key)
{
    static const char response[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 19\r\n"
        "Connection: close\r\n"
        "\r\n"
        "Hello from NoxTLS.\n";
    tls13_context_t ctx;
    noxtls_return_t rc;
    uint8_t request[2048];
    uint32_t used = 0U;

    rc = noxtls_tls13_context_init(&ctx, TLS_ROLE_SERVER);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("noxtls_tls13_context_init failed: %d\n", (int)rc);
        return 1;
    }

    /* Leaf certificate (DER) and its private key. Intermediate certificates,
     * if any, go in noxtls_tls13_set_server_certificate_chain(). */
    ctx.server_cert = cert_der;
    ctx.server_cert_len = cert_len;
    noxtls_tls13_set_server_private_ecdsa(&ctx, key);

    rc = noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, client);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_accept(&ctx);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("TLS 1.3 handshake failed: %d (%s)\n", (int)rc,
               (const char *)noxtls_tls13_last_accept_fail_step());
        (void)noxtls_tls13_context_free(&ctx);
        return 1;
    }
    printf("TLS 1.3 handshake complete, cipher suite 0x%04X\n", (unsigned)ctx.cipher_suite);

    /* Read until the blank line that ends the HTTP request headers. */
    while(used < (uint32_t)(sizeof(request) - 1U)) {
        uint32_t len = (uint32_t)(sizeof(request) - 1U) - used;

        rc = noxtls_tls13_recv(&ctx, &request[used], &len);
        if((rc != NOXTLS_RETURN_SUCCESS) || (ctx.base.base.state != TLS_STATE_CONNECTED)) {
            break;
        }
        used += len;
        request[used] = 0U;
        if(strstr((const char *)request, "\r\n\r\n") != NULL) {
            break;
        }
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (ctx.base.base.state == TLS_STATE_CONNECTED)) {
        rc = noxtls_tls13_send(&ctx, (const uint8_t *)response, (uint32_t)(sizeof(response) - 1U));
    }

    (void)noxtls_tls13_close(&ctx); /* sends close_notify */
    (void)noxtls_tls13_context_free(&ctx);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}
/* [serve-one] */

int main(int argc, char **argv)
{
    x509_certificate_t cert;
    x509_private_key_t key_file;
    ecc_key_t key;
    socket_t listener;
    noxtls_return_t rc;
    long max_connections = 0;
    long served = 0;
    int result = 1;

    if(argc < 4) {
        printf("Usage: %s <port> <cert.pem|cert.der> <ec-key.pem|ec-key.der> [max_connections]\n", argv[0]);
        return 1;
    }
    if(argc > 4) {
        max_connections = strtol(argv[4], NULL, 10);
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

    /* [load-credentials] */
    /* Parse the certificate once. cert.raw_data_owned is the DER encoding the
     * server sends; it stays valid until noxtls_x509_certificate_free(). */
    noxtls_x509_certificate_init(&cert);
    (void)noxtls_x509_private_key_init(&key_file);
    memset(&key, 0, sizeof(key));

    rc = noxtls_x509_certificate_load_file(&cert, (const uint8_t *)argv[2]);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Cannot load certificate %s: %d\n", argv[2], (int)rc);
        return 1;
    }
    rc = noxtls_x509_private_key_load_file(&key_file, (const uint8_t *)argv[3]);
    if((rc == NOXTLS_RETURN_SUCCESS) && (key_file.key_type != X509_PRIVATE_KEY_ECC)) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED; /* this example signs with ECDSA only */
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_private_key_to_ecc_key(&key_file, &key);
    }
    (void)noxtls_x509_private_key_free(&key_file); /* key now holds the scalar */
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Cannot load EC private key %s: %d\n", argv[3], (int)rc);
        noxtls_x509_certificate_free(&cert);
        return 1;
    }
    /* [load-credentials] */

    listener = tcp_listen((uint16_t)strtoul(argv[1], NULL, 10));
    if(listener == INVALID_SOCKET) {
        printf("Cannot listen on 127.0.0.1:%s\n", argv[1]);
    } else {
        printf("Listening on https://127.0.0.1:%s/\n", argv[1]);
        (void)fflush(stdout);
        result = 0;
        while((max_connections == 0) || (served < max_connections)) {
            socket_t client = (socket_t)accept(listener, NULL, NULL);

            if(client == INVALID_SOCKET) {
                result = 1;
                break;
            }
            (void)serve_one(&client, cert.raw_data_owned, cert.raw_data_len, &key);
            CLOSESOCK(client);
            served++;
        }
        CLOSESOCK(listener);
    }

    (void)noxtls_ecc_key_free(&key);
    noxtls_x509_certificate_free(&cert);
#ifdef _WIN32
    WSACleanup();
#endif
    return result;
}

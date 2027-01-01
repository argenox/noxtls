/*****************************************************************************
 * Copyright (c) [2019] - [2026], Argenox Technologies LLC
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Small blocking TCP endpoint used only by the CNSA 2.0 independent-peer
 * regression. Python drives a separately installed OpenSSL process and a TCP
 * capture proxy around this endpoint.
 *****************************************************************************/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET cnsa_socket_t;
#define CNSA_INVALID_SOCKET INVALID_SOCKET
#define cnsa_close closesocket
#else
#include <errno.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
typedef int cnsa_socket_t;
#define CNSA_INVALID_SOCKET (-1)
#define cnsa_close close
#endif

#include "noxtls_tls13.h"
#include "noxtls_x509.h"
#include "noxtls_drbg.h"

#define CNSA2_SUITE ((uint16_t)0x1302U)
#define CNSA2_GROUP ((uint16_t)0x0202U)

typedef struct { cnsa_socket_t socket; } socket_io_t;

static int32_t socket_send_cb(void *user, const uint8_t *data, uint32_t len)
{
    socket_io_t *io = (socket_io_t *)user;
    uint32_t done = 0U;
    if((io == NULL) || (data == NULL)) return -1;
    while(done < len) {
        int n = send(io->socket, (const char *)data + done, (int)(len - done), 0);
        if(n <= 0) return -1;
        done += (uint32_t)n;
    }
    return (int32_t)done;
}

static int32_t socket_recv_cb(void *user, uint8_t *data, uint32_t len)
{
    socket_io_t *io = (socket_io_t *)user;
    uint32_t done = 0U;
    if((io == NULL) || (data == NULL)) return -1;
    while(done < len) {
        int n = recv(io->socket, (char *)data + done, (int)(len - done), 0);
        if(n <= 0) return -1;
        done += (uint32_t)n;
    }
    return (int32_t)done;
}

static int read_file(const char *path, uint8_t **out, uint32_t *out_len)
{
    FILE *f = NULL;
    long size;
    uint8_t *data = NULL;
    int ok = 0;
    if((path == NULL) || (out == NULL) || (out_len == NULL)) return 0;
    *out = NULL;
    *out_len = 0U;
    f = fopen(path, "rb");
    if(f == NULL) return 0;
    if((fseek(f, 0, SEEK_END) != 0) || ((size = ftell(f)) <= 0L) || (fseek(f, 0, SEEK_SET) != 0)) goto done;
    if((unsigned long)size > 16UL * 1024UL * 1024UL) goto done;
    data = (uint8_t *)malloc((size_t)size);
    if(data == NULL) goto done;
    if(fread(data, 1U, (size_t)size, f) != (size_t)size) goto done;
    *out = data;
    *out_len = (uint32_t)size;
    data = NULL;
    ok = 1;
done:
    free(data);
    fclose(f);
    return ok;
}

static int make_client_socket(const char *host, const char *port, cnsa_socket_t *out)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *cur;
    int rc;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(host, port, &hints, &res);
    if(rc != 0) return 0;
    *out = CNSA_INVALID_SOCKET;
    for(cur = res; cur != NULL; cur = cur->ai_next) {
        cnsa_socket_t s = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if(s == CNSA_INVALID_SOCKET) continue;
        if(connect(s, cur->ai_addr, (int)cur->ai_addrlen) == 0) {
            *out = s;
            break;
        }
        cnsa_close(s);
    }
    freeaddrinfo(res);
    return (*out != CNSA_INVALID_SOCKET) ? 1 : 0;
}

static int accept_one(const char *port, cnsa_socket_t *out)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *cur;
    cnsa_socket_t listener = CNSA_INVALID_SOCKET;
    int ok = 0;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if(getaddrinfo("127.0.0.1", port, &hints, &res) != 0) return 0;
    for(cur = res; cur != NULL; cur = cur->ai_next) {
        int one = 1;
        listener = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if(listener == CNSA_INVALID_SOCKET) continue;
        (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        if((bind(listener, cur->ai_addr, (int)cur->ai_addrlen) == 0) && (listen(listener, 1) == 0)) break;
        cnsa_close(listener);
        listener = CNSA_INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if(listener == CNSA_INVALID_SOCKET) return 0;
    /* Port "0" takes any free port: report the one in use. */
    {
        struct sockaddr_in bound;
#ifdef _WIN32
        int bound_len = (int)sizeof(bound);
#else
        socklen_t bound_len = (socklen_t)sizeof(bound);
#endif
        memset(&bound, 0, sizeof(bound));
        if(getsockname(listener, (struct sockaddr *)&bound, &bound_len) != 0) {
            cnsa_close(listener);
            return 0;
        }
        (void)printf("LISTENING %u\n", (unsigned)ntohs(bound.sin_port));
    }
    (void)fflush(stdout);
    *out = accept(listener, NULL, NULL);
    if(*out != CNSA_INVALID_SOCKET) ok = 1;
    cnsa_close(listener);
    return ok;
}

static noxtls_return_t install_policy(x509_certificate_chain_t *anchors,
                                      noxtls_x509_crl_t *leaf_crl,
                                      noxtls_x509_crl_t *issuer_crl,
                                      noxtls_x509_verify_policy_t *policy,
                                      uint8_t *anchor_der, uint32_t anchor_len,
                                      uint8_t *leaf_crl_der, uint32_t leaf_crl_len,
                                      uint8_t *issuer_crl_der, uint32_t issuer_crl_len,
                                      uint32_t eku,
                                      int *anchors_initialized,
                                      int *leaf_crl_initialized,
                                      int *issuer_crl_initialized)
{
    noxtls_return_t rc;
    rc = noxtls_x509_certificate_chain_init(anchors);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    *anchors_initialized = 1;
    rc = noxtls_x509_certificate_chain_add_der_nocopy(anchors, anchor_der, anchor_len);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    rc = noxtls_x509_crl_init(leaf_crl);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    *leaf_crl_initialized = 1;
    rc = noxtls_x509_crl_parse_der_nocopy(leaf_crl, leaf_crl_der, leaf_crl_len);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    rc = noxtls_x509_crl_init(issuer_crl);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    *issuer_crl_initialized = 1;
    rc = noxtls_x509_crl_parse_der_nocopy(issuer_crl, issuer_crl_der, issuer_crl_len);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    leaf_crl->next = issuer_crl;
    memset(policy, 0, sizeof(*policy));
    policy->trust_anchors = anchors;
    policy->crl = leaf_crl;
    policy->required_eku = eku;
    policy->time_mode = NOXTLS_X509_TIME_EXPLICIT;
    policy->verify_time = (int64_t)time(NULL);
    policy->require_crl_coverage = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

static int run_client(int argc, char **argv)
{
    /* client host port root.der leaf-issuer.crl.der root.crl.der [client.der client-key.der client-intermediate.der] */
    cnsa_socket_t sock = CNSA_INVALID_SOCKET;
    socket_io_t io;
    tls13_context_t ctx;
    x509_certificate_chain_t anchors;
    noxtls_x509_crl_t leaf_crl, issuer_crl;
    noxtls_x509_verify_policy_t policy;
    x509_private_key_t key;
    uint8_t *ca_der = NULL, *leaf_crl_der = NULL, *issuer_crl_der = NULL;
    uint8_t *client_der = NULL, *key_der = NULL, *client_intermediate_der = NULL;
    const uint8_t *client_chain[1];
    uint32_t client_chain_len[1];
    uint32_t ca_len = 0U, leaf_crl_len = 0U, issuer_crl_len = 0U;
    uint32_t client_len = 0U, key_len = 0U, client_intermediate_len = 0U;
    uint8_t response[4096];
    uint32_t response_len = sizeof(response);
    noxtls_return_t rc;
    int initialized = 0, chain_init = 0, leaf_crl_init = 0, issuer_crl_init = 0, key_init = 0;
    int crls_linked = 0;
    noxtls_tls13_cnsa2_mode_t mode = NOXTLS_TLS13_CNSA2_STRICT;
    int result = 1;
    if((argc != 7) && (argc != 8) && (argc != 10) && (argc != 11)) return 2;
    if(!read_file(argv[4], &ca_der, &ca_len) ||
       !read_file(argv[5], &leaf_crl_der, &leaf_crl_len) ||
       !read_file(argv[6], &issuer_crl_der, &issuer_crl_len)) goto done;
    if(install_policy(&anchors, &leaf_crl, &issuer_crl, &policy, ca_der, ca_len,
                      leaf_crl_der, leaf_crl_len, issuer_crl_der, issuer_crl_len,
                      X509_EKU_SERVER_AUTH, &chain_init, &leaf_crl_init,
                      &issuer_crl_init) != NOXTLS_RETURN_SUCCESS) goto done;
    crls_linked = 1;
    if(argc == 8) {
        if(strcmp(argv[7], "prefer") != 0) return 2;
        mode = NOXTLS_TLS13_CNSA2_PREFER;
    } else if(argc >= 10) {
        if(!read_file(argv[7], &client_der, &client_len) ||
           !read_file(argv[8], &key_der, &key_len) ||
           !read_file(argv[9], &client_intermediate_der, &client_intermediate_len)) goto done;
        if((argc == 11) && (strcmp(argv[10], "prefer") == 0)) {
            mode = NOXTLS_TLS13_CNSA2_PREFER;
        } else if((argc == 11) && (strcmp(argv[10], "strict") != 0)) {
            return 2;
        }
    }
    if((argc >= 10) && (noxtls_x509_private_key_init(&key) != NOXTLS_RETURN_SUCCESS)) goto done;
    if(argc >= 10) {
        key_init = 1;
        if((noxtls_x509_private_key_parse_der(&key, key_der, key_len) != NOXTLS_RETURN_SUCCESS) ||
           (key.key_type != X509_PRIVATE_KEY_ML_DSA) || (key.pqc_param != (uint32_t)NOXTLS_MLDSA_87)) goto done;
    }
    if(!make_client_socket(argv[2], argv[3], &sock)) goto done;
    io.socket = sock;
    if(noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT) != NOXTLS_RETURN_SUCCESS) goto done;
    initialized = 1;
    ctx.server_name = (const uint8_t *)"localhost";
    ctx.server_name_len = 9U;
    noxtls_tls13_set_server_verify_policy(&ctx, &policy);
    if(noxtls_tls_set_io_callbacks(&ctx.base.base, socket_send_cb, socket_recv_cb, &io) != NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_tls13_set_cnsa2_mode(&ctx, mode) != NOXTLS_RETURN_SUCCESS) goto done;
    if(argc >= 10) {
        if(tls13_set_client_cert_mldsa(&ctx, client_der, client_len, NOXTLS_MLDSA_87,
                                       key.pqc_secret_key) != NOXTLS_RETURN_SUCCESS) goto done;
        client_chain[0] = client_intermediate_der;
        client_chain_len[0] = client_intermediate_len;
        if(noxtls_tls13_set_client_certificate_chain(&ctx, client_chain, client_chain_len, 1U) !=
           NOXTLS_RETURN_SUCCESS) goto done;
    }
    rc = noxtls_tls13_connect(&ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        const uint8_t *step = noxtls_tls13_last_connect_fail_step();
        printf("HANDSHAKE_FAILED rc=%d cnsa2=%d fail_step=%s\n", (int)rc,
               noxtls_tls13_is_cnsa2(&ctx), (step != NULL) ? (const char *)step : "");
        goto done;
    }
    printf("HANDSHAKE_OK cnsa2=%d suite=0x%04X group=0x%04X\n",
           noxtls_tls13_is_cnsa2(&ctx), (unsigned)ctx.cipher_suite, (unsigned)ctx.selected_kex_group);
    {
        static const uint8_t request[] = "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
        (void)noxtls_tls13_send(&ctx, request, (uint32_t)(sizeof(request) - 1U));
    }
    rc = noxtls_tls13_recv(&ctx, response, &response_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)fwrite(response, 1U, response_len, stdout);
        result = ((mode == NOXTLS_TLS13_CNSA2_STRICT) &&
                  (noxtls_tls13_is_cnsa2(&ctx) == 0)) ? 1 : 0;
        (void)noxtls_tls13_close(&ctx);
    }
done:
    if(initialized) noxtls_tls13_context_free(&ctx);
    if(sock != CNSA_INVALID_SOCKET) cnsa_close(sock);
    if(key_init) noxtls_x509_private_key_free(&key);
    if(crls_linked) noxtls_x509_crl_free(&leaf_crl);
    else {
        if(leaf_crl_init) noxtls_x509_crl_free(&leaf_crl);
        if(issuer_crl_init) noxtls_x509_crl_free(&issuer_crl);
    }
    if(chain_init) noxtls_x509_certificate_chain_free(&anchors);
    free(ca_der); free(leaf_crl_der); free(issuer_crl_der);
    free(client_der); free(key_der); free(client_intermediate_der);
    return result;
}

static int run_server(int argc, char **argv)
{
    /* server port cert.der key.der intermediate.der root.der leaf-issuer.crl.der root.crl.der [require-client-cert] */
    cnsa_socket_t sock = CNSA_INVALID_SOCKET;
    socket_io_t io;
    tls13_context_t ctx;
    x509_certificate_chain_t anchors;
    noxtls_x509_crl_t leaf_crl, issuer_crl;
    noxtls_x509_verify_policy_t policy;
    x509_private_key_t key;
    x509_certificate_t cert;
    const uint8_t *server_chain[1];
    uint32_t server_chain_len[1];
    uint8_t *cert_der = NULL, *key_der = NULL, *intermediate_der = NULL, *ca_der = NULL;
    uint8_t *leaf_crl_der = NULL, *issuer_crl_der = NULL;
    uint32_t cert_len = 0U, key_len = 0U, intermediate_len = 0U, ca_len = 0U;
    uint32_t leaf_crl_len = 0U, issuer_crl_len = 0U;
    noxtls_return_t rc;
    int initialized = 0, chain_init = 0, leaf_crl_init = 0, issuer_crl_init = 0;
    int crls_linked = 0, key_init = 0, cert_init = 0;
    int require_client = (argc == 10) && (strcmp(argv[9], "require-client-cert") == 0);
    int result = 1;
    const char *stage = "read-files";
    if((argc != 9) && (argc != 10)) return 2;
    if(!read_file(argv[3], &cert_der, &cert_len) || !read_file(argv[4], &key_der, &key_len) ||
       !read_file(argv[5], &intermediate_der, &intermediate_len) ||
       !read_file(argv[6], &ca_der, &ca_len) ||
       !read_file(argv[7], &leaf_crl_der, &leaf_crl_len) ||
       !read_file(argv[8], &issuer_crl_der, &issuer_crl_len)) goto done;
    stage = "private-key-init";
    if(noxtls_x509_private_key_init(&key) != NOXTLS_RETURN_SUCCESS) goto done;
    key_init = 1;
    stage = "private-key-parse";
    if((noxtls_x509_private_key_parse_der(&key, key_der, key_len) != NOXTLS_RETURN_SUCCESS) ||
       (key.key_type != X509_PRIVATE_KEY_ML_DSA) || (key.pqc_param != (uint32_t)NOXTLS_MLDSA_87)) goto done;
    stage = "certificate-init";
    if(noxtls_x509_certificate_init(&cert) != NOXTLS_RETURN_SUCCESS) goto done;
    cert_init = 1;
    stage = "certificate-parse";
    if(noxtls_x509_certificate_parse_der(&cert, cert_der, cert_len) != NOXTLS_RETURN_SUCCESS) goto done;
    stage = "verify-policy";
    if(install_policy(&anchors, &leaf_crl, &issuer_crl, &policy, ca_der, ca_len,
                      leaf_crl_der, leaf_crl_len, issuer_crl_der, issuer_crl_len,
                      X509_EKU_CLIENT_AUTH, &chain_init, &leaf_crl_init,
                      &issuer_crl_init) != NOXTLS_RETURN_SUCCESS) goto done;
    crls_linked = 1;
    stage = "listen";
    if(!accept_one(argv[2], &sock)) goto done;
    io.socket = sock;
    stage = "context-init";
    if(noxtls_tls13_context_init(&ctx, TLS_ROLE_SERVER) != NOXTLS_RETURN_SUCCESS) goto done;
    initialized = 1;
    /* The server context borrows the DER while the client-side slot is mutable/owned. */
    ctx.server_cert = (uint8_t *)cert.raw_data;
    ctx.server_cert_len = cert.raw_data_len;
    server_chain[0] = intermediate_der;
    server_chain_len[0] = intermediate_len;
    noxtls_tls13_set_server_certificate_chain(&ctx, server_chain, server_chain_len, 1U);
    if(require_client) {
        noxtls_tls13_request_client_auth(&ctx, 1);
        noxtls_tls13_require_client_auth(&ctx, 1);
        noxtls_tls13_set_client_verify_policy(&ctx, &policy);
    }
    stage = "io-callbacks";
    if(noxtls_tls_set_io_callbacks(&ctx.base.base, socket_send_cb, socket_recv_cb, &io) != NOXTLS_RETURN_SUCCESS) goto done;
    stage = "strict-mode";
    if(noxtls_tls13_set_cnsa2_mode(&ctx, NOXTLS_TLS13_CNSA2_STRICT) != NOXTLS_RETURN_SUCCESS) goto done;
    stage = "server-private-key";
    rc = noxtls_tls13_set_server_private_mldsa(&ctx, NOXTLS_MLDSA_87, key.pqc_secret_key);
    if(rc != NOXTLS_RETURN_SUCCESS) goto done;
    stage = "handshake";
    rc = noxtls_tls13_accept(&ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        const uint8_t *step = noxtls_tls13_last_accept_fail_step();
        printf("HANDSHAKE_FAILED rc=%d cnsa2=%d fail_step=%s\n", (int)rc,
               noxtls_tls13_is_cnsa2(&ctx), (step != NULL) ? (const char *)step : "");
        goto done;
    }
    printf("HANDSHAKE_OK cnsa2=%d suite=0x%04X group=0x%04X\n",
           noxtls_tls13_is_cnsa2(&ctx), (unsigned)ctx.cipher_suite, (unsigned)ctx.selected_kex_group);
    stage = "application-write";
    if(noxtls_tls13_send(&ctx, (const uint8_t *)"CNSA2-OK\n", 9U) != NOXTLS_RETURN_SUCCESS) goto done;
    result = (noxtls_tls13_is_cnsa2(&ctx) != 0) ? 0 : 1;
    (void)noxtls_tls13_close(&ctx);
done:
    if((result != 0) && (strcmp(stage, "handshake") != 0)) {
        (void)printf("SERVER_SETUP_FAILED stage=%s\n", stage);
    }
    if(initialized) noxtls_tls13_context_free(&ctx);
    if(sock != CNSA_INVALID_SOCKET) cnsa_close(sock);
    if(cert_init) noxtls_x509_certificate_free(&cert);
    if(key_init) noxtls_x509_private_key_free(&key);
    if(crls_linked) noxtls_x509_crl_free(&leaf_crl);
    else {
        if(leaf_crl_init) noxtls_x509_crl_free(&leaf_crl);
        if(issuer_crl_init) noxtls_x509_crl_free(&issuer_crl);
    }
    if(chain_init) noxtls_x509_certificate_chain_free(&anchors);
    free(cert_der); free(key_der); free(intermediate_der); free(ca_der);
    free(leaf_crl_der); free(issuer_crl_der);
    return result;
}

int main(int argc, char **argv)
{
    int rc;
#ifdef _WIN32
    WSADATA data;
    if(WSAStartup(MAKEWORD(2, 2), &data) != 0) return 2;
#endif
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_AUTO);
    if((argc < 2) || (argv[1] == NULL)) rc = 2;
    else if(strcmp(argv[1], "client") == 0) rc = run_client(argc, argv);
    else if(strcmp(argv[1], "server") == 0) rc = run_server(argc, argv);
    else rc = 2;
#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
}

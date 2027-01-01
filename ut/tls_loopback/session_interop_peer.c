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
* File:    session_interop_peer.c
* Summary: NoxTLS client that resumes against openssl s_server (driven by session_openssl_interop.py)
*****************************************************************************/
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
#include <sys/socket.h>
#include <unistd.h>
typedef int sock_t;
#define SOCK_BAD (-1)
#define sock_close close
#endif

#include "lb_fixture.h"

static uint16_t s_port;
static noxtls_tls13_session_t s_session13;
static noxtls_tls12_session_t s_session12;

static int32_t peer_send(void *user, const uint8_t *data, uint32_t len)
{
    int n = (int)send(*(sock_t *)user, (const char *)data, (int)len, 0);
    return (n < 0) ? -1 : (int32_t)n;
}

static int32_t peer_recv(void *user, uint8_t *data, uint32_t len)
{
    int n = (int)recv(*(sock_t *)user, (char *)data, (int)len, 0);
    return (n <= 0) ? -1 : (int32_t)n;
}

static sock_t open_socket(void)
{
    struct sockaddr_in addr;
    sock_t fd = socket(AF_INET, SOCK_STREAM, 0);

    if(fd == SOCK_BAD) {
        return SOCK_BAD;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(s_port);
    if(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        sock_close(fd);
        return SOCK_BAD;
    }
    return fd;
}

static const char k_request[] = "GET / HTTP/1.0\r\n\r\n";

/** Read the whole s_server -www page; returns 1 when it reports @p want. */
static int page_says(char *page, const char *want)
{
    if(strstr(page, want) != NULL) {
        return 1;
    }
    lb_log("expected \"%s\" in:\n%s", want, page);
    return 0;
}

static ecc_key_t s_client_key;

static int load_client_key(void)
{
    x509_private_key_t pk;
    int rc = 1;

    (void)noxtls_x509_private_key_init(&pk);
    if((noxtls_x509_private_key_parse_der(&pk, lb_ec_client_key, lb_ec_client_key_len) == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_x509_private_key_to_ecc_key(&pk, &s_client_key) == NOXTLS_RETURN_SUCCESS)) {
        rc = 0;
    }
    (void)noxtls_x509_private_key_free(&pk);
    return rc;
}

static int connect13(int resume, int client_cert)
{
    static tls13_context_t ctx;
    static char page[16384];
    size_t used = 0U;
    sock_t fd = open_socket();

    LB_CHECK(fd != SOCK_BAD);
    LB_CHECK_OK(noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&ctx.base.base, peer_send, peer_recv, &fd));
    lb_field_tls13_set_sni(&ctx, "localhost");
    if(client_cert != 0) {
        LB_CHECK_OK(noxtls_tls13_set_client_cert_ecdsa(&ctx, lb_ec_client_cert, lb_ec_client_cert_len,
                                                       &s_client_key));
    }
    if(resume != 0) {
        LB_CHECK_OK(noxtls_tls13_session_import(&ctx, &s_session13));
    }
    LB_CHECK_OK(noxtls_tls13_connect(&ctx));
    LB_CHECK_EQ(lb_field_tls13_psk_in_use(&ctx), resume);
    LB_CHECK_OK(noxtls_tls13_send(&ctx, (const uint8_t *)k_request, (uint32_t)(sizeof(k_request) - 1U)));
    for(;;) {
        uint32_t len = (uint32_t)(sizeof(page) - 1U - used);
        if((len == 0U) || (noxtls_tls13_recv(&ctx, (uint8_t *)&page[used], &len) != NOXTLS_RETURN_SUCCESS) ||
           (len == 0U)) {
            break;
        }
        used += len;
    }
    page[used] = '\0';
    LB_CHECK(page_says(page, (resume != 0) ? "Reused, TLSv1.3" : "New, TLSv1.3"));
    if(resume == 0) {
        LB_CHECK_OK(noxtls_tls13_session_export(&ctx, &s_session13));
        lb_log("TLS 1.3 ticket: %u bytes", (unsigned)s_session13.ticket_identity_len);
        LB_CHECK(s_session13.ticket_identity_len > ((client_cert != 0) ? 512U : 32U));
    }
    (void)noxtls_tls13_context_free(&ctx);
    sock_close(fd);
    return 0;
}

static int connect12(int resume)
{
    static tls12_context_t ctx;
    static char page[16384];
    size_t used = 0U;
    sock_t fd = open_socket();

    LB_CHECK(fd != SOCK_BAD);
    LB_CHECK_OK(noxtls_tls12_context_init(&ctx, TLS_ROLE_CLIENT));
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&ctx.base.base, peer_send, peer_recv, &fd));
    lb_field_tls12_set_sni(&ctx, "localhost");
    LB_CHECK_OK(noxtls_tls12_set_global_session_cache(&ctx, 0));
    if(resume != 0) {
        LB_CHECK_OK(noxtls_tls12_session_import(&ctx, &s_session12));
    }
    LB_CHECK_OK(noxtls_tls12_connect(&ctx));
    LB_CHECK_EQ(lb_field_tls12_resumed(&ctx), resume);
    LB_CHECK_OK(noxtls_tls12_send(&ctx, (const uint8_t *)k_request, (uint32_t)(sizeof(k_request) - 1U)));
    for(;;) {
        uint32_t len = (uint32_t)(sizeof(page) - 1U - used);
        if((len == 0U) || (noxtls_tls12_recv(&ctx, (uint8_t *)&page[used], &len) != NOXTLS_RETURN_SUCCESS) ||
           (len == 0U)) {
            break;
        }
        used += len;
    }
    page[used] = '\0';
    LB_CHECK(page_says(page, (resume != 0) ? "Reused, TLSv1.2" : "New, TLSv1.2"));
    LB_CHECK_OK(noxtls_tls12_session_export(&ctx, &s_session12));
    lb_log("TLS 1.2 ticket: %u bytes", (unsigned)s_session12.ticket_len);
    (void)noxtls_tls12_context_free(&ctx);
    sock_close(fd);
    return 0;
}

static int t_tls13_resume(void)
{
    LB_RUN(lb_trust_ec_root());
    LB_RUN(connect13(0, 0));
    LB_RUN(connect13(1, 0));
    lb_trust_clear();
    return 0;
}

/* The server's ticket carries the client certificate: several hundred bytes. */
static int t_tls13_resume_client_cert(void)
{
    LB_RUN(lb_trust_ec_root());
    LB_RUN(load_client_key());
    LB_RUN(connect13(0, 1));
    LB_RUN(connect13(1, 1));
    (void)noxtls_ecc_key_free(&s_client_key);
    lb_trust_clear();
    return 0;
}

static int t_tls12_resume(void)
{
    LB_RUN(lb_trust_ec_root());
    LB_RUN(connect12(0));
    LB_RUN(connect12(1));
    lb_trust_clear();
    return 0;
}

static const lb_test_case_t k_cases[] = {
    { "tls13_resume", t_tls13_resume },
    { "tls13_resume_client_cert", t_tls13_resume_client_cert },
    { "tls12_resume", t_tls12_resume },
};

int main(int argc, char **argv)
{
#ifdef _WIN32
    WSADATA wsa;

    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return 1;
    }
#endif
    if(argc != 3) {
        fprintf(stderr, "usage: %s CASE PORT\n", argv[0]);
        return 2;
    }
    s_port = (uint16_t)strtoul(argv[2], NULL, 10);
    return lb_main(2, argv, "session_interop", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

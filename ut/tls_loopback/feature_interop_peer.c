/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/** @file feature_interop_peer.c
 * @brief One NoxTLS endpoint over 127.0.0.1 TCP, used by feature_openssl_interop.py.
 *
 * Usage: feature_interop_peer client|server PORT FEATURE
 * The endpoint is configured by the loopback fixture (loopback PKI, ECDSA server
 * certificate); only its transport is replaced by a socket. The client sends "ping" and
 * prints the reply; the server prints "listening", answers "pong:<request>" and prints
 * what it negotiated. "pki" as the role writes the server certificate chain, key and root
 * as DER files into the directory given as PORT.
 */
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
#include <unistd.h>
typedef int sock_t;
#define SOCK_BAD (-1)
#define sock_close close
#endif

#include "features_pki.h"
#include "lb_fixture.h"

#define PEER_TIMEOUT_MS 15000

static sock_t s_fd;

static int wait_readable(sock_t fd)
{
    fd_set set;
    struct timeval tv;

    FD_ZERO(&set);
    FD_SET(fd, &set);
    tv.tv_sec = PEER_TIMEOUT_MS / 1000;
    tv.tv_usec = 0;
    return select((int)fd + 1, &set, NULL, NULL, &tv);
}

/* Client, pha case: what is sent after "ping" answers the post-handshake request. */
static int s_report_answer = 0;

static int32_t peer_send(void *user, const uint8_t *data, uint32_t len)
{
    if(s_report_answer != 0) {
        s_report_answer = 0;
        printf("pha-answered\n");
    }
    int n = (int)send(s_fd, (const char *)data, (int)len, 0);
    (void)user;
    return (n < 0) ? -1 : (int32_t)n;
}

static int32_t peer_recv(void *user, uint8_t *data, uint32_t len)
{
    int n = -1;
    (void)user;
    if(wait_readable(s_fd) > 0) {
        n = (int)recv(s_fd, (char *)data, (int)len, 0);
    }
    return (n <= 0) ? -1 : (int32_t)n;
}

static sock_t open_socket(int server, uint16_t port)
{
    struct sockaddr_in addr;
    sock_t fd = socket(AF_INET, SOCK_STREAM, 0);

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
    if((bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) || (listen(fd, 1) != 0)) {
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
    if(wait_readable(fd) <= 0) {
        sock_close(fd);
        return SOCK_BAD;
    }
    {
        sock_t conn = accept(fd, NULL, NULL);
        sock_close(fd);
        return conn;
    }
}

static int write_file(const char *dir, const char *name, const uint8_t *data, uint32_t len)
{
    char path[1024];
    FILE *f;
    int ok;

    (void)snprintf(path, sizeof(path), "%s/%s", dir, name);
    f = fopen(path, "wb");
    if(f == NULL) {
        return 1;
    }
    ok = (fwrite(data, 1U, len, f) == len) ? 0 : 1;
    (void)fclose(f);
    return ok;
}

static int write_pki(const char *dir)
{
    return write_file(dir, "root.der", lb_ec_root_cert, lb_ec_root_cert_len) |
           write_file(dir, "int.der", lb_ec_int_cert, lb_ec_int_cert_len) |
           write_file(dir, "server.der", lb_ec_server_cert, lb_ec_server_cert_len) |
           write_file(dir, "server.key.der", lb_ec_server_key, lb_ec_server_key_len) |
           write_file(dir, "client.der", lb_ec_client_cert, lb_ec_client_cert_len) |
           write_file(dir, "client.key.der", lb_ec_client_key, lb_ec_client_key_len) |
           write_file(dir, "rsaroot.der", lb_rsa_root_cert, lb_rsa_root_cert_len) |
           write_file(dir, "froot.der", fp_root_cert, (uint32_t)sizeof(fp_root_cert)) |
           write_file(dir, "fint.der", fp_int_cert, (uint32_t)sizeof(fp_int_cert)) |
           write_file(dir, "fleaf.der", fp_leaf_cert, (uint32_t)sizeof(fp_leaf_cert)) |
           write_file(dir, "fleaf.key.der", fp_leaf_key, (uint32_t)sizeof(fp_leaf_key)) |
           write_file(dir, "ocsp.der", fp_ocsp_good, (uint32_t)sizeof(fp_ocsp_good));
}

/* Feature configuration applied before the handshake. Returns non-zero when unknown. */
static int configure(const char *feature, lb_cfg_t *cfg)
{
#if NOXTLS_FEATURE_TLS13_ECDHE_MLKEM
    static const uint16_t p256[] = {TLS_NAMED_GROUP_SECP256R1_MLKEM768};
    static const uint16_t p384[] = {TLS_NAMED_GROUP_SECP384R1_MLKEM1024};
    if(strcmp(feature, "secp256r1mlkem768") == 0) {
        cfg->client_groups = p256;
        cfg->client_group_count = 1U;
        return 0;
    }
    if(strcmp(feature, "secp384r1mlkem1024") == 0) {
        cfg->client_groups = p384;
        cfg->client_group_count = 1U;
        return 0;
    }
#endif
#if NOXTLS_FEATURE_TLS13_OCSP_STAPLING
    if(strcmp(feature, "ocsp") == 0) {
        return 0;
    }
#endif
#if NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH
    if(strcmp(feature, "mfl") == 0) {
        return 0;
    }
#endif
#if NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
    if(strcmp(feature, "bp13") == 0) {
        static const uint16_t bp13[] = {TLS_NAMED_GROUP_BRAINPOOLP256R1_TLS13};
        cfg->client_groups = bp13;
        cfg->client_group_count = 1U;
        return 0;
    }
    if(strcmp(feature, "bp12") == 0) {
        cfg->proto = LB_PROTO_TLS12;
        cfg->server_auth = LB_AUTH_RSA;
        return 0;
    }
#endif
#if NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
    if(strcmp(feature, "pha") == 0) {
        cfg->client_cert = LB_AUTH_ECDSA;
        return 0;
    }
#endif
    if((strcmp(feature, "cvsha384") == 0) || (strcmp(feature, "cvnomatch") == 0)) {
        cfg->client_cert = LB_AUTH_RSA;
        return 0;
    }
    return 1;
}

/* Feature configuration applied to the created endpoint. Returns non-zero on failure. */
static int configure_end(const char *feature, lb_pair_t *pair, int server)
{
#if NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
    if(strcmp(feature, "pha") == 0) {
        lb_end_t *end = (server != 0) ? &pair->server : &pair->client;
        return (noxtls_tls13_enable_post_handshake_auth(end->t13, 1) == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
    }
#endif
#if NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH
    if((strcmp(feature, "mfl") == 0) && (server == 0)) {
        return (noxtls_tls13_set_max_fragment_length(pair->client.t13, 1U) == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
    }
#endif
#if NOXTLS_FEATURE_TLS13_OCSP_STAPLING
    if(strcmp(feature, "ocsp") == 0) {
        static const uint8_t *chain[1];
        static uint32_t chain_len[1];
        static const uint8_t *roots[1];
        static uint32_t root_lens[1];
        static ecc_key_t key;
        x509_private_key_t pk;

        roots[0] = fp_root_cert;
        root_lens[0] = (uint32_t)sizeof(fp_root_cert);
        chain[0] = fp_int_cert;
        chain_len[0] = (uint32_t)sizeof(fp_int_cert);
        if(server == 0) {
            noxtls_tls13_set_client_request_ocsp_status(pair->client.t13, 1);
            return lb_trust_set(roots, root_lens, 1U);
        }
        (void)noxtls_x509_private_key_init(&pk);
        if((noxtls_x509_private_key_parse_der(&pk, fp_leaf_key, (uint32_t)sizeof(fp_leaf_key)) !=
            NOXTLS_RETURN_SUCCESS) ||
           (noxtls_x509_private_key_to_ecc_key(&pk, &key) != NOXTLS_RETURN_SUCCESS)) {
            return 1;
        }
        lb_field_tls13_set_server_cert(pair->server.t13, fp_leaf_cert, (uint32_t)sizeof(fp_leaf_cert));
        noxtls_tls13_set_server_certificate_chain(pair->server.t13, chain, chain_len, 1U);
        noxtls_tls13_set_server_private_ecdsa(pair->server.t13, &key);
        return (noxtls_tls13_set_server_ocsp_response(pair->server.t13, fp_ocsp_good,
                                                      (uint32_t)sizeof(fp_ocsp_good)) ==
                NOXTLS_RETURN_SUCCESS) ? 0 : 1;
    }
#endif
    (void)feature;
    (void)pair;
    (void)server;
    return 0;
}

/* Number of line ends @p data starts with; adds the newlines among them to @p lines. */
static uint32_t leading_line_ends(const uint8_t *data, uint32_t len, uint32_t *lines)
{
    uint32_t i;

    for(i = 0U; i < len; i++) {
        if((data[i] != (uint8_t)'\r') && (data[i] != (uint8_t)'\n')) {
            break;
        }
        if(data[i] == (uint8_t)'\n') {
            *lines += 1U;
        }
    }
    return i;
}

static void report(lb_end_t *end)
{
    if(end->proto == LB_PROTO_TLS12) {
        printf("tls12\n");
    }
#if NOXTLS_FEATURE_TLS13_MAX_FRAGMENT_LENGTH
    if(end->proto == LB_PROTO_TLS13) {
        printf("mfl=%u\n", (unsigned)noxtls_tls13_get_max_fragment_length(end->t13));
    }
#endif
#if NOXTLS_FEATURE_TLS13_OCSP_STAPLING
    if((end->proto == LB_PROTO_TLS13) && (end->role == TLS_ROLE_CLIENT)) {
        const uint8_t *der = NULL;
        uint32_t der_len = 0U;
        if(noxtls_tls13_get_peer_ocsp_response(end->t13, &der, &der_len) == NOXTLS_RETURN_SUCCESS) {
            printf("ocsp=good\n");
        }
    }
#endif
    if((end->proto == LB_PROTO_TLS13) || (end->proto == LB_PROTO_DTLS13)) {
        printf("group=0x%04X\n", (unsigned)lb_field_tls13_group(end->t13));
    }
}

int main(int argc, char **argv)
{
    static lb_pair_t pair;
    lb_cfg_t cfg;
    lb_end_t *end;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t buf[2048];
    uint32_t len = (uint32_t)sizeof(buf) - 6U;
    uint32_t lines = 0U;
    int server;

    (void)setvbuf(stdout, NULL, _IONBF, 0U);
    if((argc == 3) && (strcmp(argv[1], "pki") == 0)) {
        return write_pki(argv[2]);
    }
    if(argc < 4) {
        fprintf(stderr, "usage: %s client|server PORT FEATURE\n", argv[0]);
        return 2;
    }
    server = (strcmp(argv[1], "server") == 0) ? 1 : 0;
#ifdef _WIN32
    {
        WSADATA wsa;
        if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            return 2;
        }
    }
#endif
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    if((configure(argv[3], &cfg) != 0) || (lb_trust_ec_root() != 0) || (lb_pair_init(&pair, &cfg) != 0)) {
        fprintf(stderr, "setup failed\n");
        return 2;
    }
    end = (server != 0) ? &pair.server : &pair.client;
    if(configure_end(argv[3], &pair, server) != 0) {
        fprintf(stderr, "feature setup failed\n");
        return 2;
    }
    s_fd = open_socket(server, (uint16_t)strtoul(argv[2], NULL, 10));
    if((s_fd == SOCK_BAD) ||
       (noxtls_tls_set_io_callbacks(lb_end_base(end), peer_send, peer_recv, NULL) != NOXTLS_RETURN_SUCCESS)) {
        fprintf(stderr, "socket setup failed\n");
        return 1;
    }
    do {
        rc = lb_end_step(end);
    } while((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "handshake failed: %d\n", (int)rc);
        return 1;
    }
    report(end);
#if NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
    if((server != 0) && (strcmp(argv[3], "pha") == 0) &&
       (noxtls_tls13_request_post_handshake_auth(end->t13, 1) != NOXTLS_RETURN_SUCCESS)) {
        fprintf(stderr, "post-handshake request failed\n");
        return 1;
    }
#endif
    if(server == 0) {
        rc = lb_end_send(end, (const uint8_t *)"ping\n", 5U);
        s_report_answer = (strcmp(argv[3], "pha") == 0) ? 1 : 0;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        do {
            len = (uint32_t)sizeof(buf) - 6U;
            rc = lb_end_recv(end, &buf[5], &len);
            /* Empty lines only wake s_server up: they are not the reply. The script waits
             * for their count before it sends s_server a command. */
            if((rc == NOXTLS_RETURN_SUCCESS) && (len > 0U)) {
                uint32_t before = lines;
                uint32_t skip = leading_line_ends(&buf[5], len, &lines);

                if(lines != before) {
                    printf("lines=%u\n", (unsigned)lines);
                }
                len -= skip;
                if(len == 0U) {
                    rc = NOXTLS_RETURN_WANT_READ;
                } else {
                    memmove(&buf[5], &buf[5U + skip], len);
                }
            }
        } while((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));
    }
    s_report_answer = 0;
    if((rc != NOXTLS_RETURN_SUCCESS) || (len == 0U)) {
        fprintf(stderr, "receive failed: %d\n", (int)rc);
        return 1;
    }
    printf("received=%.*s\n", (int)len, (const char *)&buf[5]);
#if NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
    if((server != 0) && (strcmp(argv[3], "pha") == 0)) {
        printf("pha=%u\n", (unsigned)noxtls_tls13_post_handshake_auth_status(end->t13));
    }
#endif
    if(server != 0) {
        memcpy(buf, "pong:", 5U);
        rc = lb_end_send(end, buf, len + 5U);
    }
    (void)lb_end_close(end);
    sock_close(s_fd);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}

/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/* coreMQTT/coreHTTP transport interface over a mock socket with a NoxTLS peer. */

#include "noxtls_transport.h"
#include "port_test_util.h"

static pipe_t c2s;
static pipe_t s2c;
static end_t client_end = { &c2s, &s2c };
static end_t server_end = { &s2c, &c2s };
static noxtls_port_tls_t server;
static noxtls_port_tls_config_t server_cfg;
static noxtls_port_tls_config_t client_cfg;
static NoxtlsTransportParams_t params;
static uint32_t now_ms;
static int server_alive = 1;
static int closed_count;

/* The mock socket runs the server each time the client has nothing to do. */
static void server_step(void)
{
    static uint8_t buf[2048];
    uint32_t n = 0U;
    uint32_t written = 0U;

    now_ms += 1U;
    if(server_alive == 0) {
        return;
    }
    if(noxtls_port_tls_handshake(&server) != NOXTLS_RETURN_SUCCESS) {
        return;
    }
    (void)noxtls_port_tls_flush(&server);
    if(s2c.len == 0U) {
        if((noxtls_port_tls_read(&server, buf, sizeof(buf), &n) == NOXTLS_RETURN_SUCCESS) && (n > 0U)) {
            (void)noxtls_port_tls_write(&server, buf, n, &written);
        }
    }
}

static int32_t sock_send(void *sock, const uint8_t *data, uint32_t len)
{
    return pipe_send(sock, data, len);
}

static int32_t sock_recv(void *sock, uint8_t *data, uint32_t len)
{
    if(((end_t *)sock)->rx->len == 0U) {
        server_step();
    }
    return pipe_recv(sock, data, len);
}

static uint32_t sock_now(void)
{
    return now_ms;
}

static void sock_close(void *sock)
{
    (void)sock;
    closed_count++;
}

static const noxtls_transport_ops_t ops = { sock_send, sock_recv, sock_now, server_step, sock_close };

static int setup(const uint8_t *ca, uint32_t ca_len)
{
    c2s.capacity = sizeof(c2s.data);
    s2c.capacity = sizeof(s2c.data);
    now_ms = 0xFFFFFF00U; /* the tick wraps during the test */
    CHECK(noxtls_port_tls_config_init(&server_cfg, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_set_own_cert(&server_cfg, lb_rsa_server_cert, lb_rsa_server_cert_len,
                                              lb_rsa_server_key, lb_rsa_server_key_len,
                                              NULL, 0U) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_init(&server, &server_cfg, pipe_send, pipe_recv, &server_end) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_init(&client_cfg, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_add_ca(&client_cfg, ca, ca_len) == NOXTLS_RETURN_SUCCESS);
    return 0;
}

static int test_echo(void)
{
    NetworkContext_t context = { &params };
    TransportInterface_t transport;
    uint8_t reply[32];
    uint32_t got = 0U;
    int i;

    CHECK(setup(lb_rsa_root_cert, lb_rsa_root_cert_len) == 0);
    CHECK(noxtls_transport_start(&context, &client_cfg, "rsa.test", &ops, &client_end, 1000U) ==
          NOXTLS_RETURN_SUCCESS);
    transport.send = noxtls_transport_send;
    transport.recv = noxtls_transport_recv;
    transport.pNetworkContext = &context;

    CHECK(transport.send(&context, "PINGREQ", 7U) == 7);
    for(i = 0; (i < 1000) && (got < 7U); i++) {
        /* coreMQTT reads a byte at a time when it parses headers. */
        int32_t n = transport.recv(&context, &reply[got], 1U);
        CHECK(n >= 0);
        got += (uint32_t)n;
    }
    CHECK(got == 7U);
    CHECK(memcmp(reply, "PINGREQ", 7U) == 0);
    CHECK(transport.recv(&context, reply, sizeof(reply)) == 0);

    CHECK(noxtls_port_tls_close(&server) == NOXTLS_RETURN_SUCCESS);
    server_alive = 0;
    CHECK(transport.recv(&context, reply, sizeof(reply)) == -1);
    noxtls_transport_disconnect(&context);
    CHECK(closed_count == 1);
    CHECK(transport.send(&context, "x", 1U) == -1);
    CHECK(transport.recv(&context, reply, 1U) == -1);
    return 0;
}

static int test_failure(const uint8_t *ca, uint32_t ca_len, int alive, noxtls_return_t expected)
{
    NetworkContext_t context = { &params };
    noxtls_return_t rc;

    CHECK(setup(ca, ca_len) == 0);
    server_alive = alive;
    rc = noxtls_transport_start(&context, &client_cfg, "rsa.test", &ops, &client_end, 1000U);
    CHECK(rc != NOXTLS_RETURN_SUCCESS);
    if(expected != NOXTLS_RETURN_SUCCESS) {
        CHECK(rc == expected);
    }
    CHECK(closed_count == 1);
    CHECK(noxtls_transport_send(&context, "x", 1U) == -1);
    return 0;
}

int main(int argc, char **argv)
{
    const char *name = (argc > 1) ? argv[1] : "";

    if(strcmp(name, "echo") == 0) {
        CHECK(test_echo() == 0);
    } else if(strcmp(name, "handshake_timeout") == 0) {
        CHECK(test_failure(lb_rsa_root_cert, lb_rsa_root_cert_len, 0, NOXTLS_RETURN_TIMEOUT) == 0);
    } else if(strcmp(name, "bad_server") == 0) {
        CHECK(test_failure(lb_rogue_root_cert, lb_rogue_root_cert_len, 1, NOXTLS_RETURN_SUCCESS) == 0);
    } else {
        printf("unknown test\n");
        return 2;
    }
    printf("PASS %s\n", name);
    return 0;
}

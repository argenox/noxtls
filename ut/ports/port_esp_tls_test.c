/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/* The esp-tls custom stack operations against mock ESP-IDF declarations. */

#include <errno.h>
#include <stdlib.h>

#include "esp_tls_custom_stack.h"
#include "esp_tls_private.h"
#include "noxtls_esp_tls.h"
#include "port_test_util.h"

static pipe_t c2s;
static pipe_t s2c;
static const esp_tls_stack_ops_t *ops;
static int trackers_destroyed;
static int64_t now_us;

esp_err_t esp_tls_register_stack(const esp_tls_stack_ops_t *o, void *ctx)
{
    (void)ctx;
    ops = o;
    return ESP_OK;
}
void esp_tls_internal_event_tracker_destroy(void *h) { (void)h; trackers_destroyed++; }
int64_t esp_timer_get_time(void) { now_us += 1000000; return now_us; }
void *xSemaphoreCreateMutex(void) { static int m; return &m; }
int xSemaphoreTake(void *s, unsigned wait) { (void)s; (void)wait; return 1; }
int xSemaphoreGive(void *s) { (void)s; return 1; }

/* Socket 1 is the client end, socket 2 the server end. */
ssize_t mock_send(int fd, const void *data, size_t len, int flags)
{
    pipe_t *p = (fd == 1) ? &c2s : &s2c;
    (void)flags;
    if(len > (p->capacity - p->len)) {
        len = p->capacity - p->len;
    }
    if(len == 0U) {
        errno = EAGAIN;
        return -1;
    }
    memcpy(&p->data[p->len], data, len);
    p->len += (uint32_t)len;
    return (ssize_t)len;
}
ssize_t mock_recv(int fd, void *data, size_t len, int flags)
{
    pipe_t *p = (fd == 1) ? &s2c : &c2s;
    (void)flags;
    if(p->len == 0U) {
        errno = EAGAIN;
        return -1;
    }
    if(len > p->len) {
        len = p->len;
    }
    memcpy(data, p->data, len);
    memmove(p->data, &p->data[len], p->len - len);
    p->len -= (uint32_t)len;
    return (ssize_t)len;
}
int mock_select(int n, void *r, void *w, void *e, void *tv)
{
    (void)n; (void)r; (void)w; (void)e; (void)tv;
    return 0;
}

static esp_tls_cfg_t client_cfg;
static esp_tls_cfg_server_t server_cfg;

static void reset(void)
{
    memset(&c2s, 0, sizeof(c2s));
    memset(&s2c, 0, sizeof(s2c));
    c2s.capacity = sizeof(c2s.data);
    s2c.capacity = sizeof(s2c.data);
    memset(&client_cfg, 0, sizeof(client_cfg));
    memset(&server_cfg, 0, sizeof(server_cfg));
    client_cfg.cacert_buf = lb_rsa_root_cert;
    client_cfg.cacert_bytes = lb_rsa_root_cert_len;
    server_cfg.servercert_buf = lb_rsa_server_cert;
    server_cfg.servercert_bytes = lb_rsa_server_cert_len;
    server_cfg.serverkey_buf = lb_rsa_server_key;
    server_cfg.serverkey_bytes = lb_rsa_server_key_len;
}

static esp_err_t client_create(esp_tls_t *tls, const char *host)
{
    memset(tls, 0, sizeof(*tls));
    tls->sockfd = 1;
    return ops->create_ssl_handle(NULL, host, strlen(host), &client_cfg, tls, NULL);
}

/* esp_tls_server_session_delete() expects the stack to free the handle. */
static esp_tls_t *server_new(void)
{
    esp_tls_t *tls = calloc(1, sizeof(*tls));
    if((tls != NULL) && (ops->server_session_init(NULL, &server_cfg, 2, tls) != ESP_OK)) {
        ops->server_session_delete(NULL, tls);
        tls = NULL;
    }
    return tls;
}

static int drive(esp_tls_t *client, esp_tls_t *server)
{
    int c = 0;
    int s = -1;
    int i;

    for(i = 0; i < 1000; i++) {
        if(c != 1) {
            c = ops->handshake(NULL, client, &client_cfg);
        }
        if(s != 0) {
            s = ops->server_session_continue_async(NULL, server);
        }
        if((c < 0) || ((s != 0) && (s != ESP_TLS_ERR_SSL_WANT_READ) && (s != ESP_TLS_ERR_SSL_WANT_WRITE))) {
            return -1;
        }
        if((c == 1) && (s == 0)) {
            return 0;
        }
    }
    return -1;
}

static int test_session(void)
{
    esp_tls_t client;
    esp_tls_t *server;
    char buf[32];

    reset();
    CHECK(client_create(&client, "rsa.test") == ESP_OK);
    server = server_new();
    CHECK(server != NULL);
    CHECK(drive(&client, server) == 0);
    CHECK(client.conn_state == ESP_TLS_DONE);
    CHECK(ops->get_ssl_context(NULL, &client) != NULL);

    CHECK(ops->read(NULL, &client, buf, sizeof(buf)) == ESP_TLS_ERR_SSL_WANT_READ);
    CHECK(ops->write(NULL, &client, "hello", 5U) == 5);
    CHECK(server->read(server, buf, 2U) == 2);
    CHECK(ops->get_bytes_avail(NULL, server) == 3);
    CHECK(server->read(server, &buf[2], sizeof(buf) - 2U) == 3);
    CHECK(memcmp(buf, "hello", 5U) == 0);
    CHECK(server->write(server, "ok", 2U) == 2);
    CHECK(ops->read(NULL, &client, buf, sizeof(buf)) == 2);

    ops->server_session_delete(NULL, server);
    CHECK(trackers_destroyed == 1);
    CHECK(ops->read(NULL, &client, buf, sizeof(buf)) == 0); /* close_notify */
    ops->conn_delete(NULL, &client);
    CHECK(client.priv_ctx == NULL);
    ops->conn_delete(NULL, &client);
    return 0;
}

static int test_policy(void)
{
    esp_tls_t client;
    esp_tls_t *server;
    static const int suites[] = { 0x1301, 0 };

    reset();
    client_cfg.cacert_buf = NULL;
    CHECK(client_create(&client, "rsa.test") != ESP_OK); /* no anchors: no connection */
    CHECK(client.priv_ctx == NULL);
    reset();
    client_cfg.ciphersuites_list = suites;
    CHECK(client_create(&client, "rsa.test") == ESP_ERR_NOT_SUPPORTED);
    reset();
    client_cfg.use_secure_element = true;
    CHECK(client_create(&client, "rsa.test") == ESP_ERR_NOT_SUPPORTED);
    reset();
    client_cfg.use_global_ca_store = true;
    CHECK(client_create(&client, "rsa.test") != ESP_OK);
    CHECK(ops->set_global_ca_store(NULL, (const unsigned char *)"junk", 5U) != ESP_OK);
    CHECK(ops->set_global_ca_store(NULL, lb_rsa_root_cert, lb_rsa_root_cert_len) == ESP_OK);
    CHECK(ops->get_global_ca_store(NULL) != NULL);
    CHECK(client_create(&client, "rsa.test") == ESP_OK);
    ops->conn_delete(NULL, &client);
    ops->free_global_ca_store(NULL);
    CHECK(ops->get_global_ca_store(NULL) == NULL);

    /* Wrong host name fails; common_name replaces it; skip_common_name drops the check. */
    reset();
    CHECK(client_create(&client, "wrong.test") == ESP_OK);
    server = server_new();
    CHECK(drive(&client, server) != 0);
    CHECK(client.conn_state == ESP_TLS_FAIL);
    ops->conn_delete(NULL, &client);
    ops->server_session_delete(NULL, server);

    reset();
    client_cfg.common_name = "rsa.test";
    client_cfg.tls_version = ESP_TLS_VER_TLS_1_2;
    CHECK(client_create(&client, "10.0.0.1") == ESP_OK);
    server = server_new();
    CHECK(drive(&client, server) == 0);
    ops->conn_delete(NULL, &client);
    ops->server_session_delete(NULL, server);

    reset();
    client_cfg.skip_common_name = true;
    CHECK(client_create(&client, "wrong.test") == ESP_OK);
    server = server_new();
    CHECK(drive(&client, server) == 0);
    ops->conn_delete(NULL, &client);
    ops->server_session_delete(NULL, server);

    /* The blocking server call gives up when the peer stays silent. */
    reset();
    server = calloc(1, sizeof(*server));
    CHECK(server != NULL);
    CHECK(ops->server_session_create(NULL, &server_cfg, 2, server) != 0);
    CHECK(server->priv_ctx == NULL);
    ops->server_session_delete(NULL, server);
    return 0;
}

/* ALPN is offered, and a saved ticket resumes the next connection to the same name. */
static int test_alpn_and_resumption(void)
{
    static const char *protos[] = { "mqtt", NULL };
    esp_tls_t client;
    esp_tls_t *server;
    char buf[8];
    void *saved = NULL;
    int i;

    for(i = 0; i < 2; i++) {
        const uint8_t *protocol = NULL;
        uint16_t protocol_len = 0U;
        const noxtls_tls_connection_t *conn;

        reset();
        client_cfg.alpn_protos = protos;
        server_cfg.alpn_protos = protos;
        client_cfg.client_session = (esp_tls_client_session_t *)saved;
        CHECK(client_create(&client, "rsa.test") == ESP_OK);
        server = server_new();
        CHECK(server != NULL);
        CHECK(drive(&client, server) == 0);
        conn = ops->get_ssl_context(NULL, &client);
        CHECK(noxtls_tls_connection_get_alpn_protocol(conn, &protocol, &protocol_len) == NOXTLS_RETURN_SUCCESS);
        CHECK((protocol_len == 4U) && (memcmp(protocol, "mqtt", 4U) == 0));
        CHECK(noxtls_tls_connection_is_resumed(conn) == i);
        CHECK(server->write(server, "ok", 2U) == 2);
        CHECK(ops->read(NULL, &client, buf, sizeof(buf)) == 2);
        if(i == 0) {
            saved = ops->get_client_session(NULL, &client);
            CHECK(saved != NULL);
        }
        ops->conn_delete(NULL, &client);
        ops->server_session_delete(NULL, server);
    }
    ops->free_client_session(NULL, saved);
    return 0;
}

static int test_psk(void)
{
    static const uint8_t key[32] = { 1U, 2U, 3U, 4U };
    static const psk_hint_key_t psk = { key, sizeof(key), "device-1" };
    esp_tls_t client;
    esp_tls_t *server;

    reset();
    client_cfg.cacert_buf = NULL;
    client_cfg.psk_hint_key = &psk;
    server_cfg.servercert_buf = NULL;
    server_cfg.serverkey_buf = NULL;
    server_cfg.psk_hint_key = &psk;
#if NOXTLS_TLS_UNIFIED_PSK
    CHECK(client_create(&client, "broker.test") == ESP_OK);
    server = server_new();
    CHECK(server != NULL);
    CHECK(drive(&client, server) == 0);
    ops->conn_delete(NULL, &client);
    ops->server_session_delete(NULL, server);
#else
    (void)server;
    CHECK(client_create(&client, "broker.test") == ESP_ERR_NOT_SUPPORTED);
#endif
    return 0;
}

int main(int argc, char **argv)
{
    const char *name = (argc > 1) ? argv[1] : "";

    CHECK(noxtls_esp_tls_register() == ESP_OK);
    CHECK((ops != NULL) && (ops->version == ESP_TLS_STACK_OPS_VERSION));
    if(strcmp(name, "session") == 0) {
        CHECK(test_session() == 0);
    } else if(strcmp(name, "policy") == 0) {
        CHECK(test_policy() == 0);
    } else if(strcmp(name, "alpn_resumption") == 0) {
        CHECK(test_alpn_and_resumption() == 0);
    } else if(strcmp(name, "psk") == 0) {
        CHECK(test_psk() == 0);
    } else {
        printf("unknown test\n");
        return 2;
    }
    printf("PASS %s\n", name);
    return 0;
}

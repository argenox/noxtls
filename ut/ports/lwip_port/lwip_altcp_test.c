/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/*
 * altcp_tls_noxtls.c on a real lwIP stack (NO_SYS, loopback netif): a TLS server and a
 * client, plus the unmodified lwIP HTTP and MQTT clients as users of the backend.
 */

#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/timeouts.h"
#include "lwip/altcp.h"
#include "lwip/altcp_tls.h"
#include "lwip/apps/http_client.h"
#include "lwip/apps/mqtt.h"

#include "altcp_tls_noxtls.h"
#include "port_test_util.h"

#define PORT      443U
#define BULK_LEN  100000U

static u32_t fake_ms;
u32_t sys_now(void) { return fake_ms; }

typedef enum { SERVER_ECHO, SERVER_HTTP, SERVER_MQTT } server_mode_t;

static server_mode_t server_mode;
static struct altcp_pcb *server_conn;
static int server_errors;
static uint32_t server_received;

static uint8_t bulk_out[BULK_LEN];
static uint8_t bulk_in[BULK_LEN];
static uint32_t client_sent;
static uint32_t client_received;
static uint32_t client_acked;
static int client_connected;
static int client_errors;
static int client_eof;
static err_t client_connected_result = ERR_OK;

/* ------------------------------------------------------------------ server */

static uint8_t echo_buf[BULK_LEN];
static uint32_t echo_in;
static uint32_t echo_out;

static void server_pump(struct altcp_pcb *pcb)
{
    while(echo_out < echo_in) {
        uint32_t room = altcp_sndbuf(pcb);
        uint32_t n = echo_in - echo_out;

        if(n > room) {
            n = room;
        }
        if((n == 0U) || (altcp_write(pcb, &echo_buf[echo_out], (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK)) {
            break;
        }
        echo_out += n;
    }
    (void)altcp_output(pcb);
}

static err_t server_recv(void *arg, struct altcp_pcb *pcb, struct pbuf *p, err_t err)
{
    static const char http_reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    static const uint8_t connack[] = { 0x20, 0x02, 0x00, 0x00 };

    (void)arg;
    (void)err;
    if(p == NULL) {
        server_conn = NULL;
        return altcp_close(pcb);
    }
    server_received += p->tot_len;
    altcp_recved(pcb, p->tot_len);
    if(server_mode == SERVER_ECHO) {
        echo_in += pbuf_copy_partial(p, &echo_buf[echo_in], (u16_t)p->tot_len, 0);
        server_pump(pcb);
    } else if(server_mode == SERVER_HTTP) {
        (void)altcp_write(pcb, http_reply, (u16_t)(sizeof(http_reply) - 1U), TCP_WRITE_FLAG_COPY);
        (void)altcp_output(pcb);
        pbuf_free(p);
        server_conn = NULL;
        return altcp_close(pcb);
    } else {
        if(pbuf_get_at(p, 0) == 0x10) {
            (void)altcp_write(pcb, connack, sizeof(connack), TCP_WRITE_FLAG_COPY);
            (void)altcp_output(pcb);
        }
    }
    pbuf_free(p);
    return ERR_OK;
}

static err_t server_sent(void *arg, struct altcp_pcb *pcb, u16_t len)
{
    (void)arg;
    (void)len;
    server_pump(pcb);
    return ERR_OK;
}

static void server_err(void *arg, err_t err)
{
    (void)arg;
    (void)err;
    server_errors++;
    server_conn = NULL;
}

static err_t server_accept(void *arg, struct altcp_pcb *pcb, err_t err)
{
    (void)arg;
    if((err != ERR_OK) || (pcb == NULL)) {
        return ERR_VAL;
    }
    server_conn = pcb;
    altcp_recv(pcb, server_recv);
    altcp_sent(pcb, server_sent);
    altcp_err(pcb, server_err);
    return ERR_OK;
}

static struct altcp_pcb *server_start(struct altcp_tls_config *conf)
{
    struct altcp_pcb *pcb = altcp_tls_new(conf, IPADDR_TYPE_V4);
    struct altcp_pcb *lpcb;

    if((pcb == NULL) || (altcp_bind(pcb, IP_ADDR_ANY, PORT) != ERR_OK)) {
        return NULL;
    }
    lpcb = altcp_listen(pcb);
    if(lpcb != NULL) {
        altcp_accept(lpcb, server_accept);
    }
    return lpcb;
}

static struct altcp_tls_config *server_config(void)
{
    return altcp_tls_create_config_server_privkey_cert(lb_rsa_server_key, lb_rsa_server_key_len, NULL, 0,
                                                       lb_rsa_server_cert, lb_rsa_server_cert_len);
}

/* ------------------------------------------------------------------ client */

static void client_pump(struct altcp_pcb *pcb)
{
    while(client_sent < BULK_LEN) {
        uint32_t room = altcp_sndbuf(pcb);
        uint32_t n = BULK_LEN - client_sent;

        if(n > room) {
            n = room;
        }
        if((n == 0U) || (altcp_write(pcb, &bulk_out[client_sent], (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK)) {
            break;
        }
        client_sent += n;
    }
    (void)altcp_output(pcb);
}

static err_t client_recv(void *arg, struct altcp_pcb *pcb, struct pbuf *p, err_t err)
{
    static int refuse_once = 1;

    (void)arg;
    (void)err;
    if(p == NULL) {
        client_eof = 1;
        return ERR_OK;
    }
    if(refuse_once != 0) {
        refuse_once = 0;
        return ERR_MEM; /* the backend keeps the data and offers it again */
    }
    client_received += pbuf_copy_partial(p, &bulk_in[client_received], (u16_t)p->tot_len, 0);
    altcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static err_t client_sent_cb(void *arg, struct altcp_pcb *pcb, u16_t len)
{
    (void)arg;
    client_acked += len;
    client_pump(pcb);
    return ERR_OK;
}

static err_t client_on_connected(void *arg, struct altcp_pcb *pcb, err_t err)
{
    (void)arg;
    if(err == ERR_OK) {
        client_connected = 1;
        client_pump(pcb);
    }
    return client_connected_result;
}

static err_t client_poll(void *arg, struct altcp_pcb *pcb)
{
    (void)arg;
    if(client_connected != 0) {
        client_pump(pcb);
    }
    return ERR_OK;
}

static void client_err(void *arg, err_t err)
{
    (void)arg;
    (void)err;
    client_errors++;
}

static void run(const int *done, int limit)
{
    int i;

    for(i = 0; (i < limit) && ((done == NULL) || (*done == 0)); i++) {
        netif_poll_all();
        fake_ms += 5U;
        sys_check_timeouts();
    }
}

static struct altcp_pcb *client_start(struct altcp_tls_config *conf, const char *hostname)
{
    struct altcp_pcb *pcb = altcp_tls_new(conf, IPADDR_TYPE_V4);
    ip_addr_t addr;

    if(pcb == NULL) {
        return NULL;
    }
    if((hostname != NULL) && (altcp_tls_noxtls_set_hostname(pcb, hostname) != ERR_OK)) {
        return NULL;
    }
    altcp_recv(pcb, client_recv);
    altcp_sent(pcb, client_sent_cb);
    altcp_err(pcb, client_err);
    altcp_poll(pcb, client_poll, 1);
    IP_ADDR4(&addr, 127, 0, 0, 1);
    return (altcp_connect(pcb, &addr, PORT, client_on_connected) == ERR_OK) ? pcb : NULL;
}

/* ------------------------------------------------------------------- cases */

static int test_echo(int mutual)
{
    struct altcp_tls_config *sconf;
    struct altcp_tls_config *cconf;
    struct altcp_pcb *listener;
    struct altcp_pcb *client;
    uint32_t i;
    int n;

    server_mode = SERVER_ECHO;
    if(mutual != 0) {
        cconf = altcp_tls_create_config_client_2wayauth(lb_rsa_root_cert, lb_rsa_root_cert_len,
                                                        lb_rsa_client_key, lb_rsa_client_key_len, NULL, 0,
                                                        lb_rsa_client_cert, lb_rsa_client_cert_len);
    } else {
        cconf = altcp_tls_create_config_client(lb_rsa_root_cert, lb_rsa_root_cert_len);
    }
    sconf = server_config();
    CHECK((sconf != NULL) && (cconf != NULL));
    listener = server_start(sconf);
    CHECK(listener != NULL);

    for(i = 0U; i < BULK_LEN; i++) {
        bulk_out[i] = (uint8_t)(i * 13U);
    }
    client = client_start(cconf, "rsa.test");
    CHECK(client != NULL);
    CHECK(altcp_write(client, "x", 1, 0) != ERR_OK); /* not connected yet */
    for(n = 0; (n < 20000) && (client_received < BULK_LEN); n++) {
        run(NULL, 1);
    }
    printf("sent %u received %u acked %u server %u errors %d/%d\n", (unsigned)client_sent,
           (unsigned)client_received, (unsigned)client_acked, (unsigned)server_received,
           client_errors, server_errors);
    CHECK(client_received == BULK_LEN);
    CHECK(memcmp(bulk_in, bulk_out, BULK_LEN) == 0);
    run(NULL, 500);
    CHECK(client_acked == BULK_LEN);
    CHECK(altcp_tls_context(client) != NULL);
    CHECK(altcp_tls_noxtls_set_hostname(client, "late.test") == ERR_ISCONN);
    CHECK(altcp_close(client) == ERR_OK);
    run(NULL, 500);
    CHECK(server_conn == NULL);
    CHECK((client_errors == 0) && (server_errors == 0));
    CHECK(altcp_close(listener) == ERR_OK);
    altcp_tls_free_config(cconf);
    altcp_tls_free_config(sconf);
    return 0;
}

static int test_refused(const uint8_t *ca, uint32_t ca_len, const char *hostname)
{
    struct altcp_tls_config *sconf = server_config();
    struct altcp_tls_config *cconf = altcp_tls_create_config_client(ca, ca_len);

    server_mode = SERVER_ECHO;
    CHECK((sconf != NULL) && (cconf != NULL));
    CHECK(server_start(sconf) != NULL);
    CHECK(client_start(cconf, hostname) != NULL);
    run(&client_errors, 5000);
    CHECK(client_errors == 1);
    CHECK(client_connected == 0);
    return 0;
}

static int http_done;
static httpc_result_t http_result;
static u32_t http_status;
static char http_body[16];
static u16_t http_body_len;

static void http_result_cb(void *arg, httpc_result_t result, u32_t len, u32_t status, err_t err)
{
    (void)arg;
    (void)len;
    (void)err;
    http_result = result;
    http_status = status;
    http_done = 1;
}

static err_t http_body_cb(void *arg, struct altcp_pcb *pcb, struct pbuf *p, err_t err)
{
    (void)arg;
    (void)err;
    if(p != NULL) {
        http_body_len += pbuf_copy_partial(p, &http_body[http_body_len],
                                           (u16_t)(sizeof(http_body) - 1U - http_body_len), 0);
        altcp_recved(pcb, p->tot_len);
        pbuf_free(p);
    }
    return ERR_OK;
}

/* lwIP's HTTP client only needs an allocator; the server name comes from the config. */
static int test_http_client(void)
{
    static altcp_allocator_t allocator;
    static httpc_connection_t settings;
    httpc_state_t *state = NULL;
    struct altcp_tls_config *sconf = server_config();
    struct altcp_tls_config *cconf = altcp_tls_create_config_client(lb_rsa_root_cert, lb_rsa_root_cert_len);
    ip_addr_t addr;

    server_mode = SERVER_HTTP;
    CHECK((sconf != NULL) && (cconf != NULL));
    CHECK(altcp_tls_noxtls_config_set_hostname(cconf, "rsa.test") == ERR_OK);
    CHECK(server_start(sconf) != NULL);
    allocator.alloc = altcp_tls_alloc;
    allocator.arg = cconf;
    settings.altcp_allocator = &allocator;
    settings.result_fn = http_result_cb;
    IP_ADDR4(&addr, 127, 0, 0, 1);
    CHECK(httpc_get_file(&addr, PORT, "/", &settings, http_body_cb, NULL, &state) == ERR_OK);
    run(&http_done, 5000);
    CHECK(http_done == 1);
    printf("http result %d status %u body '%s' client-errors %d/%d\n", (int)http_result, (unsigned)http_status, http_body, client_errors, server_errors);
    CHECK(http_result == HTTPC_RESULT_OK);
    CHECK(http_status == 200U);
    CHECK(strcmp(http_body, "hello") == 0);
    return 0;
}

static int mqtt_done;
static mqtt_connection_status_t mqtt_status;

static void mqtt_status_cb(mqtt_client_t *client, void *arg, mqtt_connection_status_t status)
{
    (void)client;
    (void)arg;
    mqtt_status = status;
    mqtt_done = 1;
}

static int test_mqtt(void)
{
    struct mqtt_connect_client_info_t info;
    struct altcp_tls_config *sconf = server_config();
    struct altcp_tls_config *cconf = altcp_tls_create_config_client(lb_rsa_root_cert, lb_rsa_root_cert_len);
    mqtt_client_t *client = mqtt_client_new();
    ip_addr_t addr;

    server_mode = SERVER_MQTT;
    CHECK((sconf != NULL) && (cconf != NULL) && (client != NULL));
    CHECK(altcp_tls_noxtls_config_set_hostname(cconf, "rsa.test") == ERR_OK);
    CHECK(server_start(sconf) != NULL);
    memset(&info, 0, sizeof(info));
    info.client_id = "noxtls";
    info.tls_config = cconf;
    IP_ADDR4(&addr, 127, 0, 0, 1);
    CHECK(mqtt_client_connect(client, &addr, PORT, mqtt_status_cb, NULL, &info) == ERR_OK);
    run(&mqtt_done, 5000);
    CHECK(mqtt_done == 1);
    CHECK(mqtt_status == MQTT_CONNECT_ACCEPTED);
    mqtt_disconnect(client);
    run(NULL, 200);
    return 0;
}

/* ALPN is offered, and the saved ticket resumes the second connection. */
static int test_alpn_session(void)
{
    static const char *protos[] = { "mqtt", NULL };
    static struct altcp_tls_session saved;
    struct altcp_tls_config *sconf = server_config();
    struct altcp_tls_config *cconf = altcp_tls_create_config_client(lb_rsa_root_cert, lb_rsa_root_cert_len);
    struct altcp_pcb *listener;
    int round;

    server_mode = SERVER_ECHO;
    CHECK((sconf != NULL) && (cconf != NULL));
    CHECK(altcp_tls_configure_alpn_protocols(sconf, protos) == 0);
    CHECK(altcp_tls_configure_alpn_protocols(cconf, protos) == 0);
    altcp_tls_init_session(&saved);
    listener = server_start(sconf);
    CHECK(listener != NULL);
    for(round = 0; round < 2; round++) {
        struct altcp_pcb *client;
        const noxtls_tls_connection_t *conn;
        const uint8_t *protocol = NULL;
        uint16_t protocol_len = 0U;
        int n;

        client_sent = 0U;
        client_received = 0U;
        client_acked = 0U;
        client_connected = 0;
        server_received = 0U;
        echo_in = 0U;
        echo_out = 0U;
        client = client_start(cconf, "rsa.test");
        CHECK(client != NULL);
        if(round == 1) {
            CHECK(altcp_tls_set_session(client, &saved) == ERR_OK);
        }
        for(n = 0; (n < 20000) && (client_received < BULK_LEN); n++) {
            run(NULL, 1);
        }
        CHECK(client_received == BULK_LEN);
        conn = (const noxtls_tls_connection_t *)altcp_tls_context(client);
        CHECK(noxtls_tls_connection_get_alpn_protocol(conn, &protocol, &protocol_len) == NOXTLS_RETURN_SUCCESS);
        CHECK(protocol_len == 4U);
        CHECK(noxtls_tls_connection_is_resumed(conn) == round);
        CHECK(altcp_tls_get_session(client, &saved) == ERR_OK);
        CHECK(altcp_close(client) == ERR_OK);
        run(NULL, 500);
    }
    CHECK(altcp_close(listener) == ERR_OK);
    altcp_tls_free_session(&saved);
    altcp_tls_free_config(cconf);
    altcp_tls_free_config(sconf);
    return 0;
}

int main(int argc, char **argv)
{
    const char *name = (argc > 1) ? argv[1] : "";

    lwip_init();
    if(strcmp(name, "echo") == 0) {
        CHECK(test_echo(0) == 0);
    } else if(strcmp(name, "connected_error") == 0) {
        /* A refusing connected callback must not make the receive callback fail
         * after it consumed the pbuf: lwIP would keep the freed pbuf (issue 236). */
        client_connected_result = ERR_VAL;
        CHECK(test_echo(0) == 0);
    } else if(strcmp(name, "alpn_session") == 0) {
        CHECK(test_alpn_session() == 0);
    } else if(strcmp(name, "mtls") == 0) {
        CHECK(test_echo(1) == 0);
    } else if(strcmp(name, "wrong_hostname") == 0) {
        CHECK(test_refused(lb_rsa_root_cert, lb_rsa_root_cert_len, "other.test") == 0);
    } else if(strcmp(name, "untrusted_ca") == 0) {
        CHECK(test_refused(lb_rogue_root_cert, lb_rogue_root_cert_len, "rsa.test") == 0);
    } else if(strcmp(name, "no_hostname") == 0) {
        CHECK(test_refused(lb_rsa_root_cert, lb_rsa_root_cert_len, NULL) == 0);
    } else if(strcmp(name, "http_client") == 0) {
        CHECK(test_http_client() == 0);
    } else if(strcmp(name, "mqtt") == 0) {
        CHECK(test_mqtt() == 0);
    } else {
        printf("unknown test\n");
        return 2;
    }
    printf("PASS %s\n", name);
    return 0;
}

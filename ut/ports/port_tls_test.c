/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/* Tests of the TLS session layer shared by the platform ports. */

#include <stdlib.h>

#include "port_test_util.h"

typedef struct
{
    pipe_t c2s;
    pipe_t s2c;
    end_t client_end;
    end_t server_end;
    noxtls_port_tls_config_t client_cfg;
    noxtls_port_tls_config_t server_cfg;
    noxtls_port_tls_t client;
    noxtls_port_tls_t server;
} link_t;

static int lock_depth;
static int lock_calls;

static void test_lock(void *ctx)
{
    (void)ctx;
    lock_depth++;
    lock_calls++;
}

static void test_unlock(void *ctx)
{
    (void)ctx;
    lock_depth--;
}

static int configs_init(link_t *l)
{
    memset(l, 0, sizeof(*l));
    l->c2s.capacity = sizeof(l->c2s.data);
    l->s2c.capacity = sizeof(l->s2c.data);
    l->client_end.tx = &l->c2s;
    l->client_end.rx = &l->s2c;
    l->server_end.tx = &l->s2c;
    l->server_end.rx = &l->c2s;
    CHECK(noxtls_port_tls_config_init(&l->client_cfg, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_init(&l->server_cfg, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_set_own_cert(&l->server_cfg, lb_rsa_server_cert, lb_rsa_server_cert_len,
                                              lb_rsa_server_key, lb_rsa_server_key_len,
                                              NULL, 0U) == NOXTLS_RETURN_SUCCESS);
    return 0;
}

static int sessions_init(link_t *l, const char *hostname)
{
    CHECK(noxtls_port_tls_init(&l->client, &l->client_cfg, pipe_send, pipe_recv, &l->client_end) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_init(&l->server, &l->server_cfg, pipe_send, pipe_recv, &l->server_end) ==
          NOXTLS_RETURN_SUCCESS);
    if(hostname != NULL) {
        CHECK(noxtls_port_tls_set_hostname(&l->client, hostname, (uint32_t)strlen(hostname)) ==
              NOXTLS_RETURN_SUCCESS);
    }
    return 0;
}

static void link_free(link_t *l)
{
    noxtls_port_tls_free(&l->client);
    noxtls_port_tls_free(&l->server);
    noxtls_port_tls_config_free(&l->client_cfg);
    noxtls_port_tls_config_free(&l->server_cfg);
}

static int would_block(noxtls_return_t rc)
{
    return (rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE);
}

/* Run both handshakes; returns the client result, or the server error. */
static noxtls_return_t drive(link_t *l)
{
    noxtls_return_t crc = NOXTLS_RETURN_WANT_READ;
    noxtls_return_t src = NOXTLS_RETURN_WANT_READ;
    int i;

    for(i = 0; i < 10000; i++) {
        if(would_block(crc)) {
            crc = noxtls_port_tls_handshake(&l->client);
        } else {
            (void)noxtls_port_tls_flush(&l->client);
        }
        if(would_block(src)) {
            src = noxtls_port_tls_handshake(&l->server);
        } else {
            (void)noxtls_port_tls_flush(&l->server);
        }
        if(!would_block(crc) && (crc != NOXTLS_RETURN_SUCCESS)) {
            return crc;
        }
        if(!would_block(src) && (src != NOXTLS_RETURN_SUCCESS)) {
            return src;
        }
        if((crc == NOXTLS_RETURN_SUCCESS) && (src == NOXTLS_RETURN_SUCCESS)) {
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return NOXTLS_RETURN_TIMEOUT;
}

/* Move len patterned bytes from one session to the other through a small link. */
static int transfer(noxtls_port_tls_t *from, noxtls_port_tls_t *to, uint32_t len, int *saw_want_write)
{
    static uint8_t out[40000];
    static uint8_t in[40000];
    uint32_t sent = 0U;
    uint32_t got = 0U;
    uint32_t i;
    int spins;

    for(i = 0U; i < len; i++) {
        out[i] = (uint8_t)(i * 7U);
    }
    for(spins = 0; (spins < 100000) && (got < len); spins++) {
        uint32_t n = 0U;
        noxtls_return_t rc;

        if(sent < len) {
            rc = noxtls_port_tls_write(from, &out[sent], len - sent, &n);
            CHECK((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_WANT_WRITE));
            if((rc == NOXTLS_RETURN_WANT_WRITE) && (saw_want_write != NULL)) {
                *saw_want_write = 1;
            }
            sent += n;
        } else {
            (void)noxtls_port_tls_flush(from);
        }
        /* A short read buffer leaves plaintext pending inside the session. */
        rc = noxtls_port_tls_read(to, &in[got], ((len - got) > 1000U) ? 1000U : (len - got), &n);
        CHECK((rc == NOXTLS_RETURN_SUCCESS) || would_block(rc));
        got += n;
    }
    CHECK(got == len);
    CHECK(memcmp(out, in, len) == 0);
    CHECK(noxtls_port_tls_pending(to) == 0U);
    return 0;
}

static int echo_case(uint16_t version)
{
    static link_t l;
    uint8_t byte;
    uint32_t n = 1U;
    int saw_want_write = 0;

    CHECK(configs_init(&l) == 0);
    l.client_cfg.version = version;
    CHECK(noxtls_port_tls_config_add_ca(&l.client_cfg, lb_rsa_root_cert, lb_rsa_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(sessions_init(&l, "rsa.test") == 0);
    CHECK(noxtls_port_tls_write(&l.client, &byte, 1U, &n) == NOXTLS_RETURN_NOT_INITIALIZED);
    CHECK(drive(&l) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_connection_get_version(&l.client.conn) ==
          ((version != 0U) ? version : TLS_VERSION_1_3));
    /* The per-config anchors must not stay in the global store. */
    CHECK(noxtls_x509_trust_store_has_anchors() == 0);
    CHECK(lock_depth == 0);

    CHECK(transfer(&l.client, &l.server, 40000U, NULL) == 0);
    l.c2s.capacity = 700U;
    l.s2c.capacity = 700U;
    CHECK(transfer(&l.server, &l.client, 40000U, &saw_want_write) == 0);
    CHECK(saw_want_write == 1);
    l.s2c.capacity = sizeof(l.s2c.data);
    l.c2s.capacity = sizeof(l.c2s.data);

    CHECK(noxtls_port_tls_close(&l.server) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_read(&l.client, &byte, 1U, &n) == NOXTLS_RETURN_SUCCESS);
    CHECK(n == 0U);
    CHECK(l.client.eof == 1U);
    link_free(&l);
    return 0;
}

static int negative_case(const uint8_t *ca, uint32_t ca_len, const char *hostname, noxtls_return_t expected)
{
    static link_t l;
    noxtls_return_t rc;
    uint32_t n;
    uint8_t byte = 0U;

    CHECK(configs_init(&l) == 0);
    if(ca != NULL) {
        CHECK(noxtls_port_tls_config_add_ca(&l.client_cfg, ca, ca_len) == NOXTLS_RETURN_SUCCESS);
    }
    CHECK(sessions_init(&l, hostname) == 0);
    rc = drive(&l);
    CHECK(rc != NOXTLS_RETURN_SUCCESS);
    CHECK(rc != NOXTLS_RETURN_TIMEOUT);
    if(expected != NOXTLS_RETURN_SUCCESS) {
        CHECK(rc == expected);
    }
    CHECK(noxtls_port_tls_write(&l.client, &byte, 1U, &n) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_trust_store_has_anchors() == 0);
    link_free(&l);
    return 0;
}

static int test_no_hostname_opt_out(void)
{
    static link_t l;

    CHECK(configs_init(&l) == 0);
    l.client_cfg.allow_no_hostname = 1U;
    CHECK(noxtls_port_tls_config_add_ca(&l.client_cfg, lb_rsa_root_cert, lb_rsa_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(sessions_init(&l, NULL) == 0);
    CHECK(drive(&l) == NOXTLS_RETURN_SUCCESS);
    link_free(&l);
    return 0;
}

/* The server demands a client certificate; the client answers with an ECDSA key. */
static int test_mutual_auth(int with_client_cert)
{
    static link_t l;
    noxtls_return_t rc;

    CHECK(configs_init(&l) == 0);
    CHECK(noxtls_port_tls_config_add_ca(&l.client_cfg, lb_rsa_root_cert, lb_rsa_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_add_ca(&l.server_cfg, lb_ec_root_cert, lb_ec_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(l.server_cfg.require_client_auth == 1U);
    if(with_client_cert != 0) {
        CHECK(noxtls_port_tls_config_set_own_cert(&l.client_cfg, lb_ec_client_cert, lb_ec_client_cert_len,
                                                  lb_ec_client_key, lb_ec_client_key_len,
                                                  NULL, 0U) == NOXTLS_RETURN_SUCCESS);
    }
    CHECK(sessions_init(&l, "rsa.test") == 0);
    rc = drive(&l);
    if(with_client_cert != 0) {
        CHECK(rc == NOXTLS_RETURN_SUCCESS);
        CHECK(transfer(&l.client, &l.server, 100U, NULL) == 0);
    } else {
        CHECK(rc != NOXTLS_RETURN_SUCCESS);
    }
    link_free(&l);
    return 0;
}

/* ECDSA server key with its intermediate from one PEM buffer; the client trusts the root only. */
static int test_ecdsa_chain(uint16_t version)
{
    static link_t l;
    static char pem[8192];
    uint32_t len;

    CHECK(configs_init(&l) == 0);
    len = lb_ec_server_pem_len;
    memcpy(pem, lb_ec_server_pem, len);
    if(pem[len - 1U] == '\0') {
        len--;
    }
    memcpy(&pem[len], lb_ec_int_pem, lb_ec_int_pem_len);
    len += lb_ec_int_pem_len;
    CHECK(noxtls_port_tls_config_set_own_cert(&l.server_cfg, (const uint8_t *)pem, len,
                                              lb_ec_server_key, lb_ec_server_key_len,
                                              NULL, 0U) == NOXTLS_RETURN_SUCCESS);
    CHECK(l.server_cfg.chain_count == 1U);
    l.client_cfg.version = version;
    CHECK(noxtls_port_tls_config_add_ca(&l.client_cfg, lb_ec_root_cert, lb_ec_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(sessions_init(&l, "server.test") == 0);
    CHECK(drive(&l) == NOXTLS_RETURN_SUCCESS);
    CHECK(transfer(&l.client, &l.server, 100U, NULL) == 0);
    link_free(&l);
    return 0;
}

static int alpn_case(uint16_t version)
{
    static link_t l;
    static const uint8_t *offered[2] = { (const uint8_t *)"h2", (const uint8_t *)"mqtt" };
    static const uint8_t *accepted[1] = { (const uint8_t *)"mqtt" };
    const uint8_t *protocol = NULL;
    uint16_t protocol_len = 0U;

    CHECK(configs_init(&l) == 0);
    l.client_cfg.version = version;
    CHECK(noxtls_port_tls_config_add_ca(&l.client_cfg, lb_rsa_root_cert, lb_rsa_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_set_alpn(&l.client_cfg, offered, 2U) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_set_alpn(&l.server_cfg, accepted, 1U) == NOXTLS_RETURN_SUCCESS);
    CHECK(sessions_init(&l, "rsa.test") == 0);
    CHECK(drive(&l) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_connection_get_alpn_protocol(&l.client.conn, &protocol, &protocol_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK((protocol_len == 4U) && (memcmp(protocol, "mqtt", 4U) == 0));
    link_free(&l);
    return 0;
}

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
/* One handshake with the given client and server modes; ca may be NULL. */
static int verify_case(uint16_t version, uint8_t client_mode, const uint8_t *ca, uint32_t ca_len,
                       const char *hostname, int expect_success, int expect_finding)
{
    static link_t l;
    noxtls_return_t rc;

    CHECK(configs_init(&l) == 0);
    l.client_cfg.version = version;
    CHECK(noxtls_port_tls_config_set_verify_mode(&l.client_cfg, client_mode) == NOXTLS_RETURN_SUCCESS);
    if(ca != NULL) {
        CHECK(noxtls_port_tls_config_add_ca(&l.client_cfg, ca, ca_len) == NOXTLS_RETURN_SUCCESS);
    }
    CHECK(sessions_init(&l, hostname) == 0);
    rc = drive(&l);
    CHECK((rc == NOXTLS_RETURN_SUCCESS) == (expect_success != 0));
    if(expect_success != 0) {
        CHECK((l.client.verify_result != NOXTLS_RETURN_SUCCESS) == (expect_finding != 0));
        CHECK(transfer(&l.client, &l.server, 100U, NULL) == 0);
    }
    link_free(&l);
    return 0;
}

/* A server in OPTIONAL mode takes no certificate, or one it cannot verify. */
static int server_optional_case(uint16_t version, int with_client_cert)
{
    static link_t l;

    CHECK(configs_init(&l) == 0);
    l.client_cfg.version = version;
    CHECK(noxtls_port_tls_config_add_ca(&l.client_cfg, lb_rsa_root_cert, lb_rsa_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_add_ca(&l.server_cfg, lb_rogue_root_cert, lb_rogue_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_set_verify_mode(&l.server_cfg, NOXTLS_PORT_TLS_VERIFY_OPTIONAL) ==
          NOXTLS_RETURN_SUCCESS);
    if(with_client_cert != 0) {
        CHECK(noxtls_port_tls_config_set_own_cert(&l.client_cfg, lb_ec_client_cert, lb_ec_client_cert_len,
                                                  lb_ec_client_key, lb_ec_client_key_len,
                                                  NULL, 0U) == NOXTLS_RETURN_SUCCESS);
    }
    CHECK(sessions_init(&l, "rsa.test") == 0);
    CHECK(drive(&l) == NOXTLS_RETURN_SUCCESS);
    CHECK((l.server.verify_result != NOXTLS_RETURN_SUCCESS) == (with_client_cert != 0));
    CHECK(transfer(&l.client, &l.server, 100U, NULL) == 0);
    link_free(&l);
    return 0;
}
#endif

static int test_verify_modes(void)
{
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    static const uint16_t versions[2] = { TLS_VERSION_1_3, TLS_VERSION_1_2 };
    uint32_t i;

    for(i = 0U; i < 2U; i++) {
        uint16_t v = versions[i];

        CHECK(verify_case(v, NOXTLS_PORT_TLS_VERIFY_REQUIRED, lb_rogue_root_cert, lb_rogue_root_cert_len,
                          "rsa.test", 0, 0) == 0);
        CHECK(verify_case(v, NOXTLS_PORT_TLS_VERIFY_OPTIONAL, lb_rogue_root_cert, lb_rogue_root_cert_len,
                          "rsa.test", 1, 1) == 0);
        CHECK(verify_case(v, NOXTLS_PORT_TLS_VERIFY_OPTIONAL, lb_rsa_root_cert, lb_rsa_root_cert_len,
                          "other.test", 1, 1) == 0);
        CHECK(verify_case(v, NOXTLS_PORT_TLS_VERIFY_OPTIONAL, lb_rsa_root_cert, lb_rsa_root_cert_len,
                          "rsa.test", 1, 0) == 0);
        CHECK(verify_case(v, NOXTLS_PORT_TLS_VERIFY_NONE, NULL, 0U, NULL, 1, 1) == 0);
        /* A good chain, but no server name to check it against: reported, not fatal. */
        CHECK(verify_case(v, NOXTLS_PORT_TLS_VERIFY_OPTIONAL, lb_rsa_root_cert, lb_rsa_root_cert_len,
                          NULL, 1, 1) == 0);
        CHECK(server_optional_case(v, 0) == 0);
        CHECK(server_optional_case(v, 1) == 0);
    }
#else
    static noxtls_port_tls_config_t cfg;

    CHECK(noxtls_port_tls_config_init(&cfg, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_set_verify_mode(&cfg, NOXTLS_PORT_TLS_VERIFY_NONE) ==
          NOXTLS_RETURN_NOT_SUPPORTED);
    CHECK(noxtls_port_tls_config_set_verify_mode(&cfg, NOXTLS_PORT_TLS_VERIFY_REQUIRED) ==
          NOXTLS_RETURN_SUCCESS);
    noxtls_port_tls_config_free(&cfg);
#endif
    return 0;
}

#if NOXTLS_TLS_UNIFIED_PSK
static const uint8_t psk_id[] = "device-1";
static const uint8_t psk_key[32] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 14U, 15U, 16U };

/* PSK client without a name or anchors against a PSK-only server. */
static int psk_case(uint16_t version, int wrong_key)
{
    static link_t l;
    uint8_t other[32];

    memcpy(other, psk_key, sizeof(other));
    other[0] ^= (wrong_key != 0) ? 1U : 0U;
    CHECK(configs_init(&l) == 0);
    noxtls_port_tls_config_free(&l.server_cfg);
    CHECK(noxtls_port_tls_config_init(&l.server_cfg, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS);
    l.client_cfg.version = version;
    CHECK(noxtls_port_tls_config_set_psk(&l.client_cfg, psk_id, 8U, other, 32U) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_set_psk(&l.server_cfg, psk_id, 8U, psk_key, 32U) == NOXTLS_RETURN_SUCCESS);
    CHECK(sessions_init(&l, NULL) == 0);
    if(wrong_key == 0) {
        CHECK(drive(&l) == NOXTLS_RETURN_SUCCESS);
        CHECK(transfer(&l.client, &l.server, 100U, NULL) == 0);
    } else {
        CHECK(drive(&l) != NOXTLS_RETURN_SUCCESS);
    }
    link_free(&l);
    return 0;
}

/* A server that ignores the PSK must not get in through a certificate without a name check. */
static int psk_downgrade_case(uint16_t version)
{
    static link_t l;
    static x509_certificate_chain_t global;

    CHECK(configs_init(&l) == 0); /* certificate server, no PSK */
    l.client_cfg.version = version;
    CHECK(noxtls_port_tls_config_set_psk(&l.client_cfg, psk_id, 8U, psk_key, 32U) == NOXTLS_RETURN_SUCCESS);
    CHECK(sessions_init(&l, NULL) == 0);
    CHECK(drive(&l) != NOXTLS_RETURN_SUCCESS);
    link_free(&l);

    CHECK(noxtls_x509_certificate_chain_init(&global) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_certificate_chain_add_der(&global, lb_rsa_root_cert, lb_rsa_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_trust_store_set_borrowed(&global) == NOXTLS_RETURN_SUCCESS);
    CHECK(configs_init(&l) == 0);
    l.client_cfg.version = version;
    CHECK(noxtls_port_tls_config_set_psk(&l.client_cfg, psk_id, 8U, psk_key, 32U) == NOXTLS_RETURN_SUCCESS);
    CHECK(sessions_init(&l, NULL) == 0);
    CHECK(noxtls_port_tls_handshake(&l.client) == NOXTLS_RETURN_NOT_INITIALIZED);
    link_free(&l);
    noxtls_x509_trust_store_clear();
    (void)noxtls_x509_certificate_chain_free(&global);
    return 0;
}
#endif

static int test_psk(void)
{
#if NOXTLS_TLS_UNIFIED_PSK
#if NOXTLS_FEATURE_TLS13
    CHECK(psk_case(0U, 0) == 0);
    CHECK(psk_case(TLS_VERSION_1_3, 1) == 0);
    CHECK(psk_downgrade_case(TLS_VERSION_1_3) == 0);
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    CHECK(psk_case(TLS_VERSION_1_2, 0) == 0);
    CHECK(psk_case(TLS_VERSION_1_2, 1) == 0);
    CHECK(psk_downgrade_case(TLS_VERSION_1_2) == 0);
#endif
    {
        static noxtls_port_tls_config_t cfg;

        CHECK(noxtls_port_tls_config_init(&cfg, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
        CHECK(noxtls_port_tls_config_set_psk(&cfg, psk_id, 0U, psk_key, 32U) == NOXTLS_RETURN_INVALID_PARAM);
        CHECK(noxtls_port_tls_config_set_psk(&cfg, psk_id, 8U, psk_key, NOXTLS_TLS_PSK_MAX_KEY_LEN + 1U) ==
              NOXTLS_RETURN_INVALID_PARAM);
        noxtls_port_tls_config_free(&cfg);
    }
#else
    static noxtls_port_tls_config_t cfg;
    static const uint8_t byte[1] = { 1U };

    CHECK(noxtls_port_tls_config_init(&cfg, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_set_psk(&cfg, byte, 1U, byte, 1U) == NOXTLS_RETURN_NOT_SUPPORTED);
    noxtls_port_tls_config_free(&cfg);
#endif
    return 0;
}

#if NOXTLS_FEATURE_TLS13
/* Connect, move data so the ticket is read, and return whether the session was resumed. */
static int resume_connect(link_t *l, const noxtls_port_tls_session_t *offer, const char *hostname,
                          noxtls_port_tls_session_t *saved, int expect_resumed)
{
    CHECK(configs_init(l) == 0);
    CHECK(noxtls_port_tls_config_add_ca(&l->client_cfg, lb_rsa_root_cert, lb_rsa_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(sessions_init(l, hostname) == 0);
    if(offer != NULL) {
        CHECK(noxtls_port_tls_set_session(&l->client, offer) == NOXTLS_RETURN_SUCCESS);
    }
    CHECK(noxtls_port_tls_get_session(&l->client, saved) == NOXTLS_RETURN_FAILED);
    CHECK(drive(l) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_connection_is_resumed(&l->client.conn) == expect_resumed);
    CHECK(transfer(&l->server, &l->client, 100U, NULL) == 0);
    CHECK(noxtls_port_tls_get_session(&l->client, saved) == NOXTLS_RETURN_SUCCESS);
    link_free(l);
    return 0;
}
#endif

static int test_resumption(void)
{
#if NOXTLS_FEATURE_TLS13
    static link_t l;
    static noxtls_port_tls_session_t first;
    static noxtls_port_tls_session_t second;
    static noxtls_port_tls_session_t empty;

    CHECK(resume_connect(&l, NULL, "rsa.test", &first, 0) == 0);
    CHECK(resume_connect(&l, &first, "rsa.test", &second, 1) == 0);
    CHECK(configs_init(&l) == 0);
    CHECK(sessions_init(&l, "rsa.test") == 0);
    CHECK(noxtls_port_tls_set_session(&l.client, &empty) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_port_tls_set_session(&l.server, &first) == NOXTLS_RETURN_FAILED);
    link_free(&l);
    /* A session saved for another name is not offered. */
    memcpy(second.hostname, "xxx.test", 9U);
    CHECK(resume_connect(&l, &second, "rsa.test", &first, 0) == 0);
#endif
    return 0;
}

static int test_config_errors(void)
{
    static noxtls_port_tls_config_t cfg;
    static noxtls_port_tls_t session;
    static char pem_bundle[8192];
    static const uint8_t junk[] = "not a certificate";
    static const uint8_t cut[] = "-----BEGIN CERTIFICATE-----\nMIIB";
    const uint8_t *alpn[1] = { (const uint8_t *)"mqtt" };
    end_t end = { NULL, NULL };
    char long_name[300];
    uint32_t len;

    CHECK(noxtls_port_tls_config_init(NULL, TLS_ROLE_CLIENT) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_port_tls_config_init(&cfg, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_add_ca(&cfg, junk, (uint32_t)sizeof(junk)) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_add_ca(&cfg, cut, (uint32_t)sizeof(cut)) != NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_config_add_ca(&cfg, junk, 0U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(cfg.has_ca == 0U);

    /* A PEM bundle with two anchors and a trailing NUL. */
    memcpy(pem_bundle, lb_ec_root_pem, lb_ec_root_pem_len);
    len = lb_ec_root_pem_len;
    if(pem_bundle[len - 1U] == '\0') {
        len--;
    }
    memcpy(&pem_bundle[len], lb_ec_int_pem, lb_ec_int_pem_len);
    len += lb_ec_int_pem_len;
    pem_bundle[len++] = '\0';
    CHECK(noxtls_port_tls_config_add_ca(&cfg, (const uint8_t *)pem_bundle, len) == NOXTLS_RETURN_SUCCESS);
    CHECK(cfg.ca.count == 2U);

    /* A key that does not parse leaves no half configured identity. */
    CHECK(noxtls_port_tls_config_set_own_cert(&cfg, lb_ec_client_cert, lb_ec_client_cert_len,
                                              junk, (uint32_t)sizeof(junk), NULL, 0U) !=
          NOXTLS_RETURN_SUCCESS);
    CHECK(cfg.own_cert == NULL);
    CHECK(noxtls_port_tls_config_set_alpn(&cfg, alpn, 1U) == NOXTLS_RETURN_SUCCESS);

    CHECK(noxtls_port_tls_init(&session, &cfg, pipe_send, pipe_recv, &end) == NOXTLS_RETURN_SUCCESS);
    memset(long_name, 'a', sizeof(long_name));
    CHECK(noxtls_port_tls_set_hostname(&session, long_name, 254U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_port_tls_set_hostname(&session, "a\0b", 3U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_port_tls_handshake(&session) == NOXTLS_RETURN_NOT_INITIALIZED);
    noxtls_port_tls_free(&session);
    noxtls_port_tls_config_free(&cfg);

    /* A server without an identity cannot create a session. */
    CHECK(noxtls_port_tls_config_init(&cfg, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_port_tls_init(&session, &cfg, pipe_send, pipe_recv, &end) == NOXTLS_RETURN_NOT_INITIALIZED);
    noxtls_port_tls_config_free(&cfg);
    return 0;
}

int main(int argc, char **argv)
{
    const char *name = (argc > 1) ? argv[1] : "";

    noxtls_port_tls_set_lock(test_lock, test_unlock, NULL);
    if(strcmp(name, "tls13") == 0) {
        CHECK(echo_case(0U) == 0);
    } else if(strcmp(name, "tls12") == 0) {
        CHECK(echo_case(TLS_VERSION_1_2) == 0);
    } else if(strcmp(name, "untrusted_ca") == 0) {
        CHECK(negative_case(lb_rogue_root_cert, lb_rogue_root_cert_len, "rsa.test", NOXTLS_RETURN_SUCCESS) == 0);
    } else if(strcmp(name, "no_anchors") == 0) {
        CHECK(negative_case(NULL, 0U, "rsa.test", NOXTLS_RETURN_SUCCESS) == 0);
    } else if(strcmp(name, "wrong_hostname") == 0) {
        CHECK(negative_case(lb_rsa_root_cert, lb_rsa_root_cert_len, "other.test", NOXTLS_RETURN_SUCCESS) == 0);
    } else if(strcmp(name, "no_hostname") == 0) {
        CHECK(negative_case(lb_rsa_root_cert, lb_rsa_root_cert_len, NULL, NOXTLS_RETURN_NOT_INITIALIZED) == 0);
        CHECK(test_no_hostname_opt_out() == 0);
    } else if(strcmp(name, "mtls") == 0) {
        CHECK(test_mutual_auth(1) == 0);
    } else if(strcmp(name, "mtls_missing_cert") == 0) {
        CHECK(test_mutual_auth(0) == 0);
    } else if(strcmp(name, "ecdsa_chain") == 0) {
        CHECK(test_ecdsa_chain(0U) == 0);
        CHECK(test_ecdsa_chain(TLS_VERSION_1_2) == 0);
    } else if(strcmp(name, "alpn") == 0) {
        CHECK(alpn_case(0U) == 0);
        CHECK(alpn_case(TLS_VERSION_1_2) == 0);
    } else if(strcmp(name, "verify_modes") == 0) {
        CHECK(test_verify_modes() == 0);
    } else if(strcmp(name, "psk") == 0) {
        CHECK(test_psk() == 0);
    } else if(strcmp(name, "resumption") == 0) {
        CHECK(test_resumption() == 0);
    } else if(strcmp(name, "config_errors") == 0) {
        CHECK(test_config_errors() == 0);
    } else {
        printf("unknown test\n");
        return 2;
    }
    printf("PASS %s\n", name);
    return 0;
}

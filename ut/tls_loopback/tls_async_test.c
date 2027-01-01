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
* File:    tls_async_test.c
* Summary: Asynchronous private-key operations (NOXTLS_RETURN_WANT_ASYNC)
*****************************************************************************/
/** @file tls_async_test.c
 * @brief A mock provider that completes every operation on its second call.
 */
#include <stdlib.h>
#include <string.h>

#include "lb_fixture.h"
#include "noxtls_crypto_provider.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"

/* ---- Mock provider ---------------------------------------------------------------------- */

typedef struct
{
    uint32_t calls;        /* Callback invocations. */
    uint32_t completed;    /* Operations that produced a result. */
    int pending;           /* An operation is in flight. */
    int never;             /* Never complete. */
    int fail;              /* Complete with an error. */
    int mismatch;          /* The repeated call did not get the same input. */
    uint32_t in_len;
    uint8_t in[1024];
} mock_t;

static mock_t s_mock;

/** WANT_ASYNC on the first call of an operation; SUCCESS when the second one may complete. */
static noxtls_return_t mock_gate(const uint8_t *in, uint32_t in_len)
{
    s_mock.calls += 1U;
    if((s_mock.pending == 0) || (s_mock.never != 0)) {
        if(in_len > sizeof(s_mock.in)) {
            return NOXTLS_RETURN_FAILED;
        }
        memcpy(s_mock.in, in, in_len);
        s_mock.in_len = in_len;
        s_mock.pending = 1;
        return NOXTLS_RETURN_WANT_ASYNC;
    }
    s_mock.pending = 0;
    if((in_len != s_mock.in_len) || (memcmp(in, s_mock.in, in_len) != 0)) {
        s_mock.mismatch = 1;
        return NOXTLS_RETURN_FAILED;
    }
    if(s_mock.fail != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    s_mock.completed += 1U;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t mock_rsa_pss(noxtls_crypto_provider_ctx_t c, noxtls_crypto_key_handle_t key,
                                    const uint8_t *msg, uint32_t msg_len, uint8_t *sig, uint32_t *sig_len,
                                    noxtls_crypto_hash_algo_t hash)
{
    noxtls_return_t rc = mock_gate(msg, msg_len);
    (void)c;
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return noxtls_rsa_sign_pss((const rsa_key_t *)key, msg, msg_len, sig, sig_len, (noxtls_hash_algos_t)hash);
}

static noxtls_return_t mock_rsa_pkcs1(noxtls_crypto_provider_ctx_t c, noxtls_crypto_key_handle_t key,
                                      const uint8_t *msg, uint32_t msg_len, uint8_t *sig, uint32_t *sig_len,
                                      noxtls_crypto_hash_algo_t hash)
{
    noxtls_return_t rc = mock_gate(msg, msg_len);
    (void)c;
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(hash == NOXTLS_CRYPTO_HASH_PREHASHED) {
        return noxtls_rsa_sign_digest((const rsa_key_t *)key, msg, msg_len, sig, sig_len,
                                      (msg_len == 48U) ? NOXTLS_HASH_SHA_384 : NOXTLS_HASH_SHA_256);
    }
    return noxtls_rsa_sign((const rsa_key_t *)key, msg, msg_len, sig, sig_len, (noxtls_hash_algos_t)hash);
}

static noxtls_return_t mock_rsa_decrypt(noxtls_crypto_provider_ctx_t c, noxtls_crypto_key_handle_t key,
                                        const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t *out_len)
{
    noxtls_return_t rc = mock_gate(in, in_len);
    (void)c;
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return noxtls_rsa_decrypt((const rsa_key_t *)key, in, in_len, out, out_len);
}

/** DER INTEGER from a fixed-width big-endian value. */
static uint32_t der_int(uint8_t *out, const uint8_t *v, uint32_t n)
{
    uint32_t skip = 0U;
    uint32_t pad;
    while((skip + 1U < n) && (v[skip] == 0U)) {
        skip++;
    }
    pad = ((v[skip] & 0x80U) != 0U) ? 1U : 0U;
    out[0] = 0x02U;
    out[1] = (uint8_t)(n - skip + pad);
    out[2] = 0U;
    memcpy(&out[2U + pad], &v[skip], n - skip);
    return 2U + pad + (n - skip);
}

static noxtls_return_t mock_ecdsa(noxtls_crypto_provider_ctx_t c, noxtls_crypto_key_handle_t key,
                                  const uint8_t *msg, uint32_t msg_len, uint8_t *der, uint32_t *der_len,
                                  noxtls_crypto_hash_algo_t hash)
{
    const ecc_key_t *ec = (const ecc_key_t *)key;
    ecdsa_signature_t sig;
    uint8_t body[2U * 70U];
    uint32_t n;
    noxtls_return_t rc = mock_gate(msg, msg_len);

    (void)c;
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_ecdsa_signature_init(&sig, ec->curve->size);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = (hash == NOXTLS_CRYPTO_HASH_PREHASHED) ?
         noxtls_ecdsa_sign_digest(ec, msg, msg_len, &sig) :
         noxtls_ecdsa_sign(ec, msg, msg_len, &sig, (noxtls_hash_algos_t)hash);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        n = der_int(body, sig.r, ec->curve->size);
        n += der_int(&body[n], sig.s, ec->curve->size);
        if((n > 127U) || ((n + 2U) > *der_len)) {
            rc = NOXTLS_RETURN_FAILED;
        } else {
            der[0] = 0x30U;
            der[1] = (uint8_t)n;
            memcpy(&der[2], body, n);
            *der_len = n + 2U;
        }
    }
    (void)noxtls_ecdsa_signature_free(&sig);
    return rc;
}

static const noxtls_crypto_provider_ops_t s_ops = {
    .rsa_sign_pss = mock_rsa_pss,
    .rsa_sign = mock_rsa_pkcs1,
    .rsa_decrypt = mock_rsa_decrypt,
    .ecdsa_sign = mock_ecdsa,
};
static const noxtls_crypto_provider_t s_provider = { NULL, &s_ops };

/** Trust the test roots and forget cached sessions: a resumed handshake signs nothing. */
static int fresh_state(void)
{
    noxtls_tls12_session_stores_clear();
    return lb_trust_all_roots();
}

/* ---- Driver ----------------------------------------------------------------------------- */

typedef struct
{
    uint32_t client_async;
    uint32_t server_async;
    noxtls_return_t client_rc;
    noxtls_return_t server_rc;
} drive_t;

static int progress(noxtls_return_t rc)
{
    return ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE) ||
            (rc == NOXTLS_RETURN_WANT_ASYNC) || (rc == NOXTLS_RETURN_TIMEOUT)) ? 1 : 0;
}

/** Call both handshakes until both succeed or one fails. Returns 0 when both succeeded. */
static int drive(lb_pair_t *pair, drive_t *d)
{
    uint32_t i;

    d->client_rc = NOXTLS_RETURN_WANT_READ;
    d->server_rc = NOXTLS_RETURN_WANT_READ;
    for(i = 0U; i < 200U; i++) {
        lb_io_advance_ms(20U);
        if(progress(d->client_rc)) {
            d->client_rc = lb_end_step(&pair->client);
            d->client_async += (d->client_rc == NOXTLS_RETURN_WANT_ASYNC) ? 1U : 0U;
            (void)lb_end_flush(&pair->client);
        }
        if(progress(d->server_rc)) {
            d->server_rc = lb_end_step(&pair->server);
            d->server_async += (d->server_rc == NOXTLS_RETURN_WANT_ASYNC) ? 1U : 0U;
            (void)lb_end_flush(&pair->server);
        }
        if((d->client_rc == NOXTLS_RETURN_SUCCESS) && (d->server_rc == NOXTLS_RETURN_SUCCESS)) {
            return 0;
        }
        if((!progress(d->client_rc) && (d->client_rc != NOXTLS_RETURN_SUCCESS)) ||
           (!progress(d->server_rc) && (d->server_rc != NOXTLS_RETURN_SUCCESS))) {
            break;
        }
    }
    return 1;
}

static int exchange(lb_pair_t *pair)
{
    static const uint8_t c2s[] = "client data";
    static const uint8_t s2c[] = "server data!";
    LB_RUN(lb_transfer(pair, 1, c2s, sizeof(c2s), TLS_MAX_RECORD_SIZE, sizeof(c2s)));
    LB_RUN(lb_transfer(pair, 0, s2c, sizeof(s2c), TLS_MAX_RECORD_SIZE, sizeof(s2c)));
    return 0;
}

/* ---- Cases ------------------------------------------------------------------------------ */

/* Blocking connect()/accept(): the peer runs from the receive callback. */
static lb_end_t *s_blocking_peer;

static int32_t blocking_recv(void *user, uint8_t *data, uint32_t len)
{
    int32_t n = lb_io_recv(user, data, len);
    uint32_t i;

    for(i = 0U; (i < 8U) && (n == TLS_IO_WOULD_BLOCK); i++) {
        (void)lb_end_step(s_blocking_peer);
        (void)lb_end_flush(s_blocking_peer);
        n = lb_io_recv(user, data, len);
    }
    return n;
}

/** Call connect()/accept() on @p end until it succeeds or fails; count the WANT_ASYNC returns. */
static int run_blocking(lb_end_t *end, lb_end_t *peer, lb_port_t *port, uint32_t *async)
{
    tls12_context_t *t12 = end->t12;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t i;

    s_blocking_peer = peer;
    *async = 0U;
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&t12->base.base, lb_io_send, blocking_recv, port));
    for(i = 0U; i < 6U; i++) {
        rc = (end->role == TLS_ROLE_CLIENT) ? noxtls_tls12_connect(t12) : noxtls_tls12_accept(t12);
        if(rc != NOXTLS_RETURN_WANT_ASYNC) {
            break;
        }
        (*async)++;
    }
    LB_CHECK_OK(rc);
    for(i = 0U; i < 4U; i++) {
        if(lb_end_step(peer) == NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
    }
    return 1;
}

/** Server signs with a provider-held RSA key; no software key is configured as a fallback. */
static int server_rsa(lb_proto_t proto, int blocking)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    drive_t d;

    memset(&s_mock, 0, sizeof(s_mock));
    memset(&d, 0, sizeof(d));
    LB_RUN(fresh_state());
    lb_cfg_default(&cfg, proto);
    cfg.server_auth = LB_AUTH_RSA;
    LB_RUN(lb_pair_init(&pair, &cfg));
    if(proto == LB_PROTO_TLS12) {
        noxtls_tls12_set_crypto_provider_server(pair.server.t12, &s_provider, &g_lb_keys.rsa_server);
    } else {
        noxtls_tls13_set_crypto_provider_server(pair.server.t13, &s_provider, &g_lb_keys.rsa_server);
    }
    if(blocking != 0) {
        LB_RUN(run_blocking(&pair.server, &pair.client, &pair.link->server_port, &d.server_async));
    } else {
        LB_CHECK_EQ(drive(&pair, &d), 0);
    }
    LB_CHECK_EQ(d.server_async, 1U);
    LB_CHECK_EQ(d.client_async, 0U);
    LB_CHECK_EQ(s_mock.calls, 2U);
    LB_CHECK_EQ(s_mock.completed, 1U);
    LB_CHECK_EQ(s_mock.mismatch, 0);
    LB_RUN(exchange(&pair));
    lb_pair_free(&pair);
    return 0;
}

/** Client CertificateVerify with a provider-held key. */
static int client_auth(lb_proto_t proto, lb_auth_t key, int blocking_client);

static int t_tls13_server_rsa(void) { return server_rsa(LB_PROTO_TLS13, 0); }
static int t_dtls13_server_rsa(void) { return server_rsa(LB_PROTO_DTLS13, 0); }
static int t_tls12_server_rsa(void) { return server_rsa(LB_PROTO_TLS12, 0); }
static int t_tls12_blocking_server(void) { return server_rsa(LB_PROTO_TLS12, 1); }
static int t_tls13_client_rsa(void) { return client_auth(LB_PROTO_TLS13, LB_AUTH_RSA, 0); }
static int t_tls13_client_ecdsa(void) { return client_auth(LB_PROTO_TLS13, LB_AUTH_ECDSA, 0); }
static int t_tls12_client_rsa(void) { return client_auth(LB_PROTO_TLS12, LB_AUTH_RSA, 0); }
static int t_tls12_client_ecdsa(void) { return client_auth(LB_PROTO_TLS12, LB_AUTH_ECDSA, 0); }
static int t_tls12_blocking_client(void) { return client_auth(LB_PROTO_TLS12, LB_AUTH_RSA, 1); }

static int client_auth(lb_proto_t proto, lb_auth_t key, int blocking_client)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    drive_t d;
    void *handle;

    memset(&s_mock, 0, sizeof(s_mock));
    memset(&d, 0, sizeof(d));
    LB_RUN(fresh_state());
    lb_cfg_default(&cfg, proto);
    cfg.client_auth = 2;
    cfg.client_cert = key;
    LB_RUN(lb_pair_init(&pair, &cfg));
    handle = (key == LB_AUTH_RSA) ? (void *)&g_lb_keys.rsa_client : (void *)&g_lb_keys.ec_client;
    if(proto == LB_PROTO_TLS12) {
        noxtls_tls12_set_crypto_provider_client(pair.client.t12, &s_provider, handle);
    } else {
        noxtls_tls13_set_crypto_provider_client(pair.client.t13, &s_provider, handle);
    }
    if(blocking_client != 0) {
        uint32_t async = 0U;

        LB_RUN(run_blocking(&pair.client, &pair.server, &pair.link->client_port, &async));
        LB_CHECK_EQ(async, 1U);
    } else {
        LB_CHECK_EQ(drive(&pair, &d), 0);
        LB_CHECK_EQ(d.client_async, 1U);
        LB_CHECK_EQ(d.server_async, 0U);
    }
    LB_CHECK_EQ(s_mock.calls, 2U);
    LB_CHECK_EQ(s_mock.completed, 1U);
    LB_CHECK_EQ(s_mock.mismatch, 0);
    LB_RUN(exchange(&pair));
    lb_pair_free(&pair);
    return 0;
}

#if NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
/**
 * Post-handshake client authentication with a provider-held key: recv() reports WANT_ASYNC
 * without ending the connection, and the next call completes the authentication.
 */
static int pha_client(lb_proto_t proto, lb_auth_t key, int resume_by_send)
{
    static const uint8_t data[] = "post-handshake";
    lb_pair_t pair;
    lb_cfg_t cfg;
    drive_t d;
    uint8_t buf[64];
    uint32_t len;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    memset(&s_mock, 0, sizeof(s_mock));
    memset(&d, 0, sizeof(d));
    LB_RUN(fresh_state());
    lb_cfg_default(&cfg, proto);
    cfg.client_cert = key;
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls13_set_crypto_provider_client(pair.client.t13, &s_provider,
        (key == LB_AUTH_RSA) ? (void *)&g_lb_keys.rsa_client : (void *)&g_lb_keys.ec_client);
    LB_CHECK_OK(noxtls_tls13_enable_post_handshake_auth(pair.server.t13, 1));
    LB_CHECK_OK(noxtls_tls13_enable_post_handshake_auth(pair.client.t13, 1));
    LB_CHECK_EQ(drive(&pair, &d), 0);
    LB_RUN(exchange(&pair));
    LB_CHECK_EQ(s_mock.calls, 0U);

    LB_CHECK_OK(noxtls_tls13_request_post_handshake_auth(pair.server.t13, 1));
    (void)lb_end_flush(&pair.server);
    for(i = 0U; (i < 8U) && (rc != NOXTLS_RETURN_WANT_ASYNC); i++) {
        len = sizeof(buf);
        rc = lb_end_recv(&pair.client, buf, &len);
    }
    LB_CHECK_EQ(rc, NOXTLS_RETURN_WANT_ASYNC);
    LB_CHECK_EQ(pair.client.t13->base.base.state, TLS_STATE_CONNECTED);
    if(resume_by_send != 0) {
        /* The authentication messages go out before the application data. */
        LB_CHECK_OK(lb_end_send(&pair.client, data, sizeof(data)));
        (void)lb_end_flush(&pair.client);
        rc = NOXTLS_RETURN_FAILED;
        for(i = 0U; (i < 8U) && (rc != NOXTLS_RETURN_SUCCESS); i++) {
            len = sizeof(buf);
            rc = lb_end_recv(&pair.server, buf, &len);
        }
        LB_CHECK_EQ(rc, NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(len, sizeof(data));
    } else {
        len = sizeof(buf);
        rc = lb_end_recv(&pair.client, buf, &len);
        LB_CHECK_EQ(progress(rc), 1);
    }
    (void)lb_end_flush(&pair.client);
    LB_CHECK_EQ(s_mock.calls, 2U);
    LB_CHECK_EQ(s_mock.completed, 1U);
    LB_CHECK_EQ(s_mock.mismatch, 0);
    LB_RUN(exchange(&pair));
    LB_CHECK_EQ(noxtls_tls13_post_handshake_auth_status(pair.server.t13), NOXTLS_TLS13_PHA_AUTHENTICATED);
    lb_pair_free(&pair);
    return 0;
}

static int t_tls13_pha_rsa(void) { return pha_client(LB_PROTO_TLS13, LB_AUTH_RSA, 0); }
static int t_tls13_pha_ecdsa(void) { return pha_client(LB_PROTO_TLS13, LB_AUTH_ECDSA, 1); }
#if NOXTLS_FEATURE_DTLS
static int t_dtls13_pha_ecdsa(void) { return pha_client(LB_PROTO_DTLS13, LB_AUTH_ECDSA, 0); }
#endif
#endif

/** Static RSA key exchange: the ClientKeyExchange is kept while rsa_decrypt is pending. */
static int t_tls12_rsa_decrypt(void)
{
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    static const uint16_t suites[] = { 0x009CU }; /* TLS_RSA_WITH_AES_128_GCM_SHA256 */
    int blocking;

    for(blocking = 0; blocking < 2; blocking++) {
        lb_pair_t pair;
        lb_cfg_t cfg;
        drive_t d;

        memset(&s_mock, 0, sizeof(s_mock));
        memset(&d, 0, sizeof(d));
        LB_RUN(fresh_state());
        lb_cfg_default(&cfg, LB_PROTO_TLS12);
        cfg.server_auth = LB_AUTH_RSA;
        cfg.server_suites = suites;
        cfg.server_suite_count = 1U;
        LB_RUN(lb_pair_init(&pair, &cfg));
        noxtls_tls12_set_client_cipher_suites(pair.client.t12, suites, 1U);
        noxtls_tls12_set_crypto_provider_server(pair.server.t12, &s_provider, &g_lb_keys.rsa_server);
        if(blocking != 0) {
            /* The client must send its ClientHello before the blocking accept(). */
            (void)lb_end_step(&pair.client);
            LB_RUN(run_blocking(&pair.server, &pair.client, &pair.link->server_port, &d.server_async));
        } else {
            LB_CHECK_EQ(drive(&pair, &d), 0);
        }
        LB_CHECK_EQ(d.server_async, 1U);
        LB_CHECK_EQ(s_mock.calls, 2U);
        LB_CHECK_EQ(s_mock.completed, 1U);
        LB_CHECK_EQ(s_mock.mismatch, 0);
        LB_RUN(exchange(&pair));
        lb_pair_free(&pair);
        lb_trust_clear();
    }
    return 0;
#else
    return LB_SKIP;
#endif
}

/** Contexts freed while an operation is pending must not leak. */
static int t_abandoned(void)
{
    static const lb_proto_t protos[] = { LB_PROTO_TLS13, LB_PROTO_TLS12 };
    uint32_t p;

    for(p = 0U; p < 2U; p++) {
        lb_pair_t pair;
        lb_cfg_t cfg;
        drive_t d;

        memset(&s_mock, 0, sizeof(s_mock));
        memset(&d, 0, sizeof(d));
        s_mock.never = 1;
        LB_RUN(fresh_state());
        lb_cfg_default(&cfg, protos[p]);
        cfg.server_auth = LB_AUTH_RSA;
        LB_RUN(lb_pair_init(&pair, &cfg));
        if(protos[p] == LB_PROTO_TLS12) {
            noxtls_tls12_set_crypto_provider_server(pair.server.t12, &s_provider, &g_lb_keys.rsa_server);
        } else {
            noxtls_tls13_set_crypto_provider_server(pair.server.t13, &s_provider, &g_lb_keys.rsa_server);
        }
        LB_CHECK(drive(&pair, &d) != 0);
        LB_CHECK_EQ(d.server_rc, NOXTLS_RETURN_WANT_ASYNC);
        LB_CHECK(d.server_async > 2U);
        lb_pair_free(&pair);
        lb_trust_clear();
    }
    return 0;
}

/** An operation that completes with an error fails the handshake. */
static int t_failure(void)
{
    static const lb_proto_t protos[] = { LB_PROTO_TLS13, LB_PROTO_TLS12 };
    uint32_t p;

    for(p = 0U; p < 2U; p++) {
        lb_pair_t pair;
        lb_cfg_t cfg;
        drive_t d;

        memset(&s_mock, 0, sizeof(s_mock));
        memset(&d, 0, sizeof(d));
        s_mock.fail = 1;
        LB_RUN(fresh_state());
        lb_cfg_default(&cfg, protos[p]);
        cfg.server_auth = LB_AUTH_RSA;
        LB_RUN(lb_pair_init(&pair, &cfg));
        if(protos[p] == LB_PROTO_TLS12) {
            noxtls_tls12_set_crypto_provider_server(pair.server.t12, &s_provider, &g_lb_keys.rsa_server);
        } else {
            noxtls_tls13_set_crypto_provider_server(pair.server.t13, &s_provider, &g_lb_keys.rsa_server);
        }
        LB_CHECK(drive(&pair, &d) != 0);
        LB_CHECK_EQ(d.server_async, 1U);
        LB_CHECK(!progress(d.server_rc) && (d.server_rc != NOXTLS_RETURN_SUCCESS));
        lb_pair_free(&pair);
        lb_trust_clear();
    }
    return 0;
}

int main(int argc, char **argv)
{
    static const lb_test_case_t cases[] = {
        { "async_tls13_server_rsa", t_tls13_server_rsa },
        { "async_tls13_client_rsa", t_tls13_client_rsa },
        { "async_tls13_client_ecdsa", t_tls13_client_ecdsa },
        { "async_dtls13_server_rsa", t_dtls13_server_rsa },
        { "async_tls12_server_rsa", t_tls12_server_rsa },
        { "async_tls12_client_rsa", t_tls12_client_rsa },
        { "async_tls12_client_ecdsa", t_tls12_client_ecdsa },
        { "async_tls12_blocking_server", t_tls12_blocking_server },
        { "async_tls12_blocking_client", t_tls12_blocking_client },
        { "async_tls12_rsa_decrypt", t_tls12_rsa_decrypt },
        { "async_abandoned", t_abandoned },
        { "async_failure", t_failure },
#if NOXTLS_FEATURE_TLS13_POST_HANDSHAKE_AUTH
        { "async_tls13_pha_rsa", t_tls13_pha_rsa },
        { "async_tls13_pha_ecdsa", t_tls13_pha_ecdsa },
#if NOXTLS_FEATURE_DTLS
        { "async_dtls13_pha_ecdsa", t_dtls13_pha_ecdsa },
#endif
#endif
    };
    return lb_main(argc, argv, "tls_async_test", cases, sizeof(cases) / sizeof(cases[0]));
}

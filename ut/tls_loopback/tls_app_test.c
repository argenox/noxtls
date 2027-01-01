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
* File:    tls_app_test.c
* Summary: Client ALPN, TLS 1.2 client verify policy, application callbacks, SPKI pins
*****************************************************************************/
/** @file tls_app_test.c
 * @brief Loopback tests of noxtls_tls_app.h and the related TLS 1.2 / 1.3 / unified setters.
 */
#include <string.h>
#include <time.h>

#include "lb_fixture.h"
#include "common/noxtls_time.h"
#include "noxtls_tls_app.h"
#include "noxtls_x509_pin.h"

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static uint16_t app_alert_sent(lb_end_t *end)
{
    noxtls_tls_alert_info_t alert;

    memset(&alert, 0, sizeof(alert));
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(end), &alert);
    return (alert.valid != 0U) ? (uint16_t)alert.description : 0xFFFFU;
}

static int app_alpn_is(const uint8_t *got, uint16_t got_len, const char *want)
{
    if(want == NULL) {
        return ((got == NULL) && (got_len == 0U)) ? 1 : 0;
    }
    return ((got != NULL) && ((size_t)got_len == strlen(want)) && (memcmp(got, want, got_len) == 0)) ? 1 : 0;
}

static noxtls_return_t app_get_alpn(lb_end_t *end, const uint8_t **p, uint16_t *len)
{
    switch(end->proto) {
        case LB_PROTO_TLS13:
        case LB_PROTO_DTLS13:
            return noxtls_tls13_get_alpn_protocol(end->t13, p, len);
        case LB_PROTO_TLS12:
        case LB_PROTO_DTLS12:
            return noxtls_tls12_get_alpn_protocol(end->t12, p, len);
        default:
            return noxtls_tls_connection_get_alpn_protocol(end->uni, p, len);
    }
}

static noxtls_return_t app_set_client_alpn(lb_end_t *end, const uint8_t **list, uint32_t count)
{
    switch(end->proto) {
        case LB_PROTO_TLS13:
        case LB_PROTO_DTLS13:
            return noxtls_tls13_set_client_alpn_protocols(end->t13, list, count);
        case LB_PROTO_TLS12:
        case LB_PROTO_DTLS12:
            return noxtls_tls12_set_client_alpn_protocols(end->t12, list, count);
        default:
            return noxtls_tls_connection_set_client_alpn_protocols(end->uni, list, count);
    }
}

static void app_set_server_alpn(lb_end_t *end, const uint8_t **list, uint32_t count)
{
    switch(end->proto) {
        case LB_PROTO_TLS13:
        case LB_PROTO_DTLS13:
            noxtls_tls13_set_server_alpn_protocols(end->t13, list, count);
            break;
        case LB_PROTO_TLS12:
        case LB_PROTO_DTLS12:
            noxtls_tls12_set_server_alpn_protocols(end->t12, list, count);
            break;
        default:
            (void)noxtls_tls_connection_set_server_alpn_protocols(end->uni, list, count);
            break;
    }
}

static const uint8_t *s_client_list[2];
static const uint8_t *s_server_list[1];

/** ALPN handshake with a two-entry client list and an optional one-entry server list. */
static int app_alpn_run(lb_proto_t proto, uint16_t unified_version, const char *server_choice,
                        const char *expect)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    const uint8_t *p = NULL;
    uint16_t len = 0U;

    /* The fixture's unified server has an RSA identity. */
    LB_RUN(lb_trust_all_roots());
    lb_cfg_default(&cfg, proto);
    cfg.unified_client_version = unified_version;
    LB_RUN(lb_pair_init(&pair, &cfg));
    s_client_list[0] = (const uint8_t *)"h2";
    s_client_list[1] = (const uint8_t *)"http/1.1";
    LB_CHECK_OK(app_set_client_alpn(&pair.client, s_client_list, 2U));
    if(server_choice != NULL) {
        s_server_list[0] = (const uint8_t *)server_choice;
        app_set_server_alpn(&pair.server, s_server_list, 1U);
    }
    LB_RUN(lb_pair_handshake(&pair));
    LB_CHECK_OK(app_get_alpn(&pair.client, &p, &len));
    LB_CHECK(app_alpn_is(p, len, expect));
    LB_CHECK_OK(app_get_alpn(&pair.server, &p, &len));
    LB_CHECK(app_alpn_is(p, len, expect));
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

static int app_alpn_versions(lb_proto_t proto, uint16_t unified_version)
{
    LB_RUN(app_alpn_run(proto, unified_version, "http/1.1", "http/1.1"));
    LB_RUN(app_alpn_run(proto, unified_version, "h2", "h2"));
    LB_RUN(app_alpn_run(proto, unified_version, NULL, NULL));
    return 0;
}

static int app_alpn_no_overlap(lb_proto_t proto)
{
    lb_cfg_t cfg;
    lb_pair_t pair;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    s_client_list[0] = (const uint8_t *)"h2";
    s_server_list[0] = (const uint8_t *)"spdy/1";
    LB_CHECK_OK(app_set_client_alpn(&pair.client, s_client_list, 1U));
    app_set_server_alpn(&pair.server, s_server_list, 1U);
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK_EQ(app_alert_sent(&pair.server), TLS_ALERT_NO_APPLICATION_PROTOCOL);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

/* The server selects "h2" from the ClientHello; before the client reads the answer its list is
 * changed, so the selection is one the client does not (any more) offer. */
static int app_alpn_unoffered(lb_proto_t proto)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    static uint8_t name[4];

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    LB_RUN(lb_pair_init(&pair, &cfg));
    memcpy(name, "h2", 3U);
    s_client_list[0] = name;
    s_server_list[0] = (const uint8_t *)"h2";
    LB_CHECK_OK(app_set_client_alpn(&pair.client, s_client_list, 1U));
    app_set_server_alpn(&pair.server, s_server_list, 1U);
    (void)lb_end_step(&pair.client);
    (void)lb_end_step(&pair.server);
    memcpy(name, "zz", 3U);
    LB_CHECK(lb_pair_handshake(&pair) != 0);
    LB_CHECK_EQ(app_alert_sent(&pair.client), TLS_ALERT_ILLEGAL_PARAMETER);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

static int t_alpn_tls13(void) { return app_alpn_versions(LB_PROTO_TLS13, 0U); }
static int t_alpn_tls12(void) { return app_alpn_versions(LB_PROTO_TLS12, 0U); }
static int t_alpn_no_overlap(void)
{
    LB_RUN(app_alpn_no_overlap(LB_PROTO_TLS13));
    LB_RUN(app_alpn_no_overlap(LB_PROTO_TLS12));
    return 0;
}
static int t_alpn_unoffered(void)
{
    LB_RUN(app_alpn_unoffered(LB_PROTO_TLS13));
    LB_RUN(app_alpn_unoffered(LB_PROTO_TLS12));
    return 0;
}
static int t_alpn_unified(void)
{
    LB_RUN(app_alpn_versions(LB_PROTO_UNIFIED, 0U));
    LB_RUN(app_alpn_versions(LB_PROTO_UNIFIED, TLS_VERSION_1_2));
    return 0;
}
#if NOXTLS_FEATURE_DTLS
static int t_alpn_dtls(void)
{
    LB_RUN(app_alpn_run(LB_PROTO_DTLS13, 0U, "h2", "h2"));
    LB_RUN(app_alpn_run(LB_PROTO_DTLS12, 0U, "h2", "h2"));
    return 0;
}
#endif

static int t_alpn_setter_validation(void)
{
    static uint8_t longname[260];
    const uint8_t *list[2];
    tls13_context_t c13;
    tls12_context_t c12;
    const uint8_t *p = NULL;
    uint16_t len = 1U;

    memset(longname, 'a', sizeof(longname) - 1U);
    longname[sizeof(longname) - 1U] = 0U;

    LB_CHECK_OK(noxtls_tls13_context_init(&c13, TLS_ROLE_CLIENT));
    LB_CHECK_OK(noxtls_tls12_context_init(&c12, TLS_ROLE_SERVER));
    list[0] = (const uint8_t *)"";
    LB_CHECK_EQ(noxtls_tls13_set_client_alpn_protocols(&c13, list, 1U), NOXTLS_RETURN_INVALID_PARAM);
    list[0] = longname;
    LB_CHECK_EQ(noxtls_tls13_set_client_alpn_protocols(&c13, list, 1U), NOXTLS_RETURN_INVALID_PARAM);
    longname[255] = 0U;
    list[1] = longname;
    LB_CHECK_EQ(noxtls_tls13_set_client_alpn_protocols(&c13, list, 2U), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(noxtls_tls13_set_client_alpn_protocols(&c13, list, 1U));
    LB_CHECK_EQ(noxtls_tls13_set_client_alpn_protocols(&c13, NULL, 1U), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(noxtls_tls13_set_client_alpn_protocols(&c13, NULL, 0U));
    LB_CHECK_EQ(noxtls_tls13_set_client_alpn_protocols(NULL, list, 1U), NOXTLS_RETURN_NULL);
    list[0] = (const uint8_t *)"h2";
    LB_CHECK_EQ(noxtls_tls12_set_client_alpn_protocols(&c12, list, 1U), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(noxtls_tls13_get_alpn_protocol(&c13, &p, &len));
    LB_CHECK((p == NULL) && (len == 0U));
    (void)noxtls_tls13_context_free(&c13);
    (void)noxtls_tls12_context_free(&c12);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* TLS 1.2 client trust and time policy                                      */
/* ------------------------------------------------------------------------- */

static x509_certificate_chain_t s_anchors;
static noxtls_x509_verify_policy_t s_policy;

static int app_policy_make(const uint8_t *der, uint32_t len, int64_t when)
{
    LB_CHECK_OK(noxtls_x509_certificate_chain_init(&s_anchors));
    LB_CHECK_OK(noxtls_x509_certificate_chain_add_der(&s_anchors, der, len));
    memset(&s_policy, 0, sizeof(s_policy));
    s_policy.trust_anchors = &s_anchors;
    s_policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    s_policy.verify_time = when;
    return 0;
}

static void app_policy_free(void)
{
    (void)noxtls_x509_certificate_chain_free(&s_anchors);
}

static int app_tls12_policy_run(int expect_ok, uint16_t expect_alert)
{
    lb_cfg_t cfg;
    lb_pair_t pair;

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    noxtls_tls12_set_server_verify_policy(pair.client.t12, &s_policy);
    if(expect_ok != 0) {
        LB_RUN(lb_pair_handshake(&pair));
    } else {
        LB_CHECK(lb_pair_handshake(&pair) != 0);
        LB_CHECK_EQ(app_alert_sent(&pair.client), expect_alert);
    }
    lb_pair_free(&pair);
    return 0;
}

static int t_tls12_client_policy(void)
{
    /* The policy is the only source of trust: the global store is empty. */
    LB_RUN(app_policy_make(lb_ec_root_cert, lb_ec_root_cert_len, LB_PKI_NOT_BEFORE + 10));
    LB_RUN(app_tls12_policy_run(1, 0U));
    s_policy.verify_time = LB_PKI_NOT_BEFORE - 10;
    LB_RUN(app_tls12_policy_run(0, TLS_ALERT_CERTIFICATE_EXPIRED));
    s_policy.required_eku = X509_EKU_CLIENT_AUTH;
    s_policy.verify_time = LB_PKI_NOT_BEFORE + 10;
    LB_RUN(app_tls12_policy_run(0, TLS_ALERT_BAD_CERTIFICATE));
    app_policy_free();

    /* A wrong anchor is not rescued by a global store that would accept the server. */
    LB_RUN(lb_trust_ec_root());
    LB_RUN(app_policy_make(lb_ec_root2_cert, lb_ec_root2_cert_len, LB_PKI_NOT_BEFORE + 10));
    LB_RUN(app_tls12_policy_run(0, TLS_ALERT_UNKNOWN_CA));
    app_policy_free();
    lb_trust_clear();
    return 0;
}

static int t_unified_policy_tls12(void)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    int good = 0;

    int fixed = 0;

    for(fixed = 0; fixed < 4; fixed++) {
        good = fixed & 1;
        LB_RUN(app_policy_make((good != 0) ? lb_rsa_root_cert : lb_ec_root2_cert,
                               (good != 0) ? lb_rsa_root_cert_len : lb_ec_root2_cert_len,
                               LB_PKI_NOT_BEFORE + 10));
        lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
        cfg.unified_server_version = TLS_VERSION_1_2;
        cfg.unified_client_version = ((fixed & 2) != 0) ? TLS_VERSION_1_2 : 0U;
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_OK(noxtls_tls_connection_set_tls13_peer_verify_policy(pair.client.uni, &s_policy));
        if(good != 0) {
            LB_RUN(lb_pair_handshake(&pair));
            LB_CHECK_EQ(lb_end_version(&pair.client), TLS_VERSION_1_2);
        } else {
            LB_CHECK(lb_pair_handshake(&pair) != 0);
        }
        lb_pair_free(&pair);
        app_policy_free();
    }
    return 0;
}

/* A client with its own policy must not resume the process-global TLS 1.2 session. */
static int t_tls12_policy_no_global_resume(void)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    int round = 0;

    noxtls_tls12_session_stores_clear();
    LB_RUN(lb_trust_ec_root());
    LB_RUN(app_policy_make(lb_ec_root_cert, lb_ec_root_cert_len, LB_PKI_NOT_BEFORE + 10));
    for(round = 0; round < 3; round++) {
        lb_cfg_default(&cfg, LB_PROTO_TLS12);
        LB_RUN(lb_pair_init(&pair, &cfg));
        if(round == 2) {
            noxtls_tls12_set_server_verify_policy(pair.client.t12, &s_policy);
        }
        LB_RUN(lb_pair_handshake(&pair));
        if(round == 2) {
            LB_CHECK_EQ(lb_field_tls12_resumed(pair.client.t12), 0);
        }
        lb_pair_free(&pair);
    }
    app_policy_free();
    lb_trust_clear();
    noxtls_tls12_session_stores_clear();
    return 0;
}

/* A unified client that falls back to TLS 1.2 keeps its ALPN list, policy and hooks. */
static int t_unified_downgrade(void)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    const uint8_t *p = NULL;
    uint16_t len = 0U;
    int good = 0;

    for(good = 0; good < 2; good++) {
        LB_RUN(app_policy_make((good != 0) ? lb_ec_root_cert : lb_ec_root2_cert,
                               (good != 0) ? lb_ec_root_cert_len : lb_ec_root2_cert_len,
                               LB_PKI_NOT_BEFORE + 10));
        lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
        cfg.server_proto_override = 1;
        cfg.server_proto = LB_PROTO_TLS12;
        LB_RUN(lb_pair_init(&pair, &cfg));
        LB_CHECK_OK(noxtls_tls_connection_set_tls13_peer_verify_policy(pair.client.uni, &s_policy));
        s_client_list[0] = (const uint8_t *)"h2";
        s_server_list[0] = (const uint8_t *)"h2";
        LB_CHECK_OK(app_set_client_alpn(&pair.client, s_client_list, 1U));
        app_set_server_alpn(&pair.server, s_server_list, 1U);
        if(good != 0) {
            LB_RUN(lb_pair_handshake(&pair));
            LB_CHECK_EQ(lb_end_version(&pair.client), TLS_VERSION_1_2);
            LB_CHECK_OK(app_get_alpn(&pair.client, &p, &len));
            LB_CHECK(app_alpn_is(p, len, "h2"));
        } else {
            LB_CHECK(lb_pair_handshake(&pair) != 0);
        }
        lb_pair_free(&pair);
        app_policy_free();
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* SPKI helpers                                                              */
/* ------------------------------------------------------------------------- */

static int t_spki_pin_helpers(void)
{
    const uint8_t *spki = NULL;
    uint32_t spki_len = 0U;
    uint8_t pins[2][NOXTLS_X509_SPKI_PIN_LEN];
    uint8_t other[NOXTLS_X509_SPKI_PIN_LEN];
    noxtls_x509_spki_pin_set_t set;

    LB_CHECK_OK(noxtls_x509_der_get_spki(lb_ec_server_cert, lb_ec_server_cert_len, &spki, &spki_len));
    /* A P-256 SubjectPublicKeyInfo is 91 bytes. */
    LB_CHECK_EQ(spki_len, 91U);
    LB_CHECK_EQ(spki[0], 0x30);
    LB_CHECK_OK(noxtls_x509_spki_sha256(lb_ec_root_cert, lb_ec_root_cert_len, pins[0]));
    LB_CHECK_OK(noxtls_x509_spki_sha256(lb_ec_server_cert, lb_ec_server_cert_len, pins[1]));
    LB_CHECK_OK(noxtls_x509_spki_sha256(lb_ec_int_cert, lb_ec_int_cert_len, other));
    set.pins = (const uint8_t (*)[NOXTLS_X509_SPKI_PIN_LEN])pins;
    set.count = 2U;
    set.leaf_only = 0U;
    LB_CHECK_OK(noxtls_x509_spki_pin_check(lb_ec_server_cert, lb_ec_server_cert_len, &set));
    LB_CHECK_EQ(noxtls_x509_spki_pin_check(lb_ec_int_cert, lb_ec_int_cert_len, &set),
                NOXTLS_RETURN_CERT_VERIFY_FAILED);
    set.count = 0U;
    LB_CHECK_EQ(noxtls_x509_spki_pin_check(lb_ec_server_cert, lb_ec_server_cert_len, &set),
                NOXTLS_RETURN_CERT_VERIFY_FAILED);
    /* Truncated certificates are refused at every length. */
    {
        uint32_t cut = 0U;
        for(cut = 0U; cut < lb_ec_server_cert_len; cut++) {
            LB_CHECK(noxtls_x509_der_get_spki(lb_ec_server_cert, cut, &spki, &spki_len) !=
                     NOXTLS_RETURN_SUCCESS);
        }
    }
    LB_CHECK_EQ(noxtls_x509_der_get_spki(NULL, 1U, &spki, &spki_len), NOXTLS_RETURN_NULL);
    return 0;
}

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
/* ------------------------------------------------------------------------- */
/* Application callbacks                                                     */
/* ------------------------------------------------------------------------- */

#define APP_LOG_MAX 16U

typedef struct
{
    /* Behaviour. */
    int reject_depth;                /* -1: never */
    noxtls_return_t accept;          /* failure to override, or SUCCESS for none */
    noxtls_return_t accept2;         /* second failure to override */
    /* Record. */
    uint32_t calls;
    uint32_t depth[APP_LOG_MAX];
    noxtls_return_t result[APP_LOG_MAX];
    uint8_t in_path[APP_LOG_MAX];
    uint8_t time_not_checked;
} app_verify_t;

static noxtls_tls_verify_action_t app_verify_cb(void *user, const noxtls_tls_verify_info_t *info)
{
    app_verify_t *v = (app_verify_t *)user;

    if(v->calls < APP_LOG_MAX) {
        v->depth[v->calls] = info->depth;
        v->result[v->calls] = info->result;
        v->in_path[v->calls] = info->in_verified_path;
        v->time_not_checked = info->time_not_checked;
    }
    v->calls++;
    if((v->reject_depth >= 0) && (info->depth == (uint32_t)v->reject_depth)) {
        return NOXTLS_TLS_VERIFY_REJECT;
    }
    if((info->result != NOXTLS_RETURN_SUCCESS) && ((info->result == v->accept) || (info->result == v->accept2))) {
        return NOXTLS_TLS_VERIFY_ACCEPT_FAILURE;
    }
    return NOXTLS_TLS_VERIFY_CONTINUE;
}

static app_verify_t s_verify;
static noxtls_tls_app_hooks_t s_client_hooks;
static noxtls_tls_app_hooks_t s_server_hooks;

static void app_hooks_reset(void)
{
    memset(&s_verify, 0, sizeof(s_verify));
    s_verify.reject_depth = -1;
    memset(&s_client_hooks, 0, sizeof(s_client_hooks));
    memset(&s_server_hooks, 0, sizeof(s_server_hooks));
}

static void app_set_hooks(lb_end_t *end, const noxtls_tls_app_hooks_t *hooks)
{
    switch(end->proto) {
        case LB_PROTO_TLS13:
        case LB_PROTO_DTLS13:
            noxtls_tls13_set_app_hooks(end->t13, hooks);
            break;
        case LB_PROTO_TLS12:
        case LB_PROTO_DTLS12:
            noxtls_tls12_set_app_hooks(end->t12, hooks);
            break;
        default:
            (void)noxtls_tls_connection_set_app_hooks(end->uni, hooks);
            break;
    }
}

/** Handshake with the current hooks; returns 1 on unexpected outcome. */
static int app_run(const lb_cfg_t *cfg, int expect_ok, lb_pair_t *pair)
{
    LB_RUN(lb_pair_init(pair, cfg));
    app_set_hooks(&pair->client, &s_client_hooks);
    app_set_hooks(&pair->server, &s_server_hooks);
    if(expect_ok != 0) {
        LB_RUN(lb_pair_handshake(pair));
    } else {
        LB_CHECK(lb_pair_handshake(pair) != 0);
    }
    return 0;
}

static int app_run_free(const lb_cfg_t *cfg, int expect_ok)
{
    lb_pair_t pair;

    LB_RUN(app_run(cfg, expect_ok, &pair));
    lb_pair_free(&pair);
    return 0;
}

static int app_verify_accept_reject(lb_proto_t proto, uint16_t reject_alert)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    int depth = 0;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);

    app_hooks_reset();
    s_client_hooks.verify_callback = app_verify_cb;
    s_client_hooks.verify_user_data = &s_verify;
    LB_RUN(app_run_free(&cfg, 1));
    /* Root, intermediate, leaf: all part of the verified path. */
    LB_CHECK_EQ(s_verify.calls, 3U);
    LB_CHECK((s_verify.depth[0] == 2U) && (s_verify.depth[1] == 1U) && (s_verify.depth[2] == 0U));
    LB_CHECK((s_verify.in_path[0] == 1U) && (s_verify.in_path[1] == 1U) && (s_verify.in_path[2] == 1U));
    LB_CHECK_EQ(s_verify.result[2], NOXTLS_RETURN_SUCCESS);

    for(depth = 0; depth <= 2; depth++) {
        s_verify.calls = 0U;
        s_verify.reject_depth = depth;
        LB_RUN(app_run(&cfg, 0, &pair));
        LB_CHECK_EQ(app_alert_sent(&pair.client), reject_alert);
        lb_pair_free(&pair);
    }
    lb_trust_clear();
    return 0;
}

static int64_t app_host_clock(void)
{
    return (int64_t)time(NULL);
}

/* #317: the callback is told when no clock judged the validity periods. */
static int app_verify_time_report(lb_proto_t proto)
{
    lb_cfg_t cfg;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    app_hooks_reset();
    s_client_hooks.verify_callback = app_verify_cb;
    s_client_hooks.verify_user_data = &s_verify;
    /* lb_main() left the library a clock: the host's, or its own libc time(). */
    LB_RUN(app_run_free(&cfg, 1));
    LB_CHECK(s_verify.calls > 0U);
    LB_CHECK_EQ(s_verify.time_not_checked, 0U);
    noxtls_platform_set_time(NULL);
    s_verify.calls = 0U;
    LB_RUN(app_run_free(&cfg, 1));
    LB_CHECK(s_verify.calls > 0U);
    LB_CHECK_EQ(s_verify.time_not_checked, (noxtls_time_source_configured() != 0) ? 0U : 1U);
    lb_trust_clear();
    return 0;
}

static int t_verify_time_report(void)
{
    /* One process per case: the clock stays removed for TLS 1.2 only after TLS 1.3 ran. */
    LB_RUN(app_verify_time_report(LB_PROTO_TLS13));
    noxtls_platform_set_time(app_host_clock); /* removed by the round above */
    LB_RUN(app_verify_time_report(LB_PROTO_TLS12));
    return 0;
}

static int t_verify_accept_reject(void)
{
    LB_RUN(app_verify_accept_reject(LB_PROTO_TLS13, TLS_ALERT_BAD_CERTIFICATE));
    LB_RUN(app_verify_accept_reject(LB_PROTO_TLS12, TLS_ALERT_BAD_CERTIFICATE));
    return 0;
}

static int app_verify_override(lb_proto_t proto)
{
    lb_cfg_t cfg;

    /* Untrusted chain: fails, unless the callback accepts exactly that failure. */
    lb_trust_clear();
    LB_RUN(lb_trust_set((const uint8_t *const[]){ lb_ec_root2_cert }, (const uint32_t[]){ lb_ec_root2_cert_len }, 1U));
    lb_cfg_default(&cfg, proto);
    app_hooks_reset();
    s_client_hooks.verify_callback = app_verify_cb;
    s_client_hooks.verify_user_data = &s_verify;
    LB_RUN(app_run_free(&cfg, 0));
    LB_CHECK_EQ(s_verify.result[0], NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
    LB_CHECK_EQ(s_verify.in_path[0], 0U);
    s_verify.accept = NOXTLS_RETURN_CERT_EXPIRED;
    LB_RUN(app_run_free(&cfg, 0));
    s_verify.accept = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    LB_RUN(app_run_free(&cfg, 1));

    /* Host name mismatch is a failure of its own. */
    cfg.sni = "nope.test";
    LB_RUN(app_run_free(&cfg, 0));
    s_verify.accept2 = NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH;
    LB_RUN(app_run_free(&cfg, 1));
    lb_trust_clear();
    LB_RUN(lb_trust_ec_root());
    s_verify.accept = NOXTLS_RETURN_SUCCESS;
    LB_RUN(app_run_free(&cfg, 1));
    s_verify.accept2 = NOXTLS_RETURN_SUCCESS;
    LB_RUN(app_run_free(&cfg, 0));
    lb_trust_clear();
    return 0;
}

static int t_verify_override(void)
{
    LB_RUN(app_verify_override(LB_PROTO_TLS13));
    LB_RUN(app_verify_override(LB_PROTO_TLS12));
    return 0;
}

/* #255: what ACCEPT_FAILURE on an untrusted chain cannot override. */
enum { OL_REVOKED, OL_REVOKED_POLICY_CRL, OL_UNREVOKED, OL_WRONG_PURPOSE };

static int app_override_limit(lb_proto_t proto, int what)
{
    static noxtls_x509_crl_t crl;
    lb_cfg_t cfg;
    lb_pair_t pair;

    lb_trust_clear();
    LB_RUN(lb_trust_set((const uint8_t *const[]){ lb_ec_root2_cert }, (const uint32_t[]){ lb_ec_root2_cert_len }, 1U));
    lb_cfg_default(&cfg, proto);
    if((what == OL_REVOKED) || (what == OL_REVOKED_POLICY_CRL)) {
        cfg.sni = "revoked.test";
        cfg.send_chain = 0; /* no issuer on any path, so path building never looks at the CRL */
    }
    app_hooks_reset();
    s_client_hooks.verify_callback = app_verify_cb;
    s_client_hooks.verify_user_data = &s_verify;
    s_verify.accept = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    s_verify.accept2 = NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH;
    LB_CHECK_OK(noxtls_x509_crl_init(&crl));
    LB_CHECK_OK(noxtls_x509_crl_parse_der(&crl, lb_ec_int_crl, lb_ec_int_crl_len));
    LB_RUN(lb_pair_init(&pair, &cfg));
    app_set_hooks(&pair.client, &s_client_hooks);
    if((what == OL_REVOKED) || (what == OL_REVOKED_POLICY_CRL)) {
        if(proto == LB_PROTO_TLS13) {
            lb_field_tls13_set_server_cert(pair.server.t13, lb_ec_revoked_cert, lb_ec_revoked_cert_len);
        } else {
            lb_field_tls12_set_server_cert(pair.server.t12, lb_ec_revoked_cert, lb_ec_revoked_cert_len);
            noxtls_tls12_set_server_ecdsa_leaf_certificate(pair.server.t12, lb_ec_revoked_cert, lb_ec_revoked_cert_len);
        }
    } else if(what == OL_WRONG_PURPOSE) {
        /* A clientAuth-only leaf, signing with its own key, as the server certificate. */
        if(proto == LB_PROTO_TLS13) {
            lb_field_tls13_set_server_cert(pair.server.t13, lb_ec_client_cert, lb_ec_client_cert_len);
            noxtls_tls13_set_server_private_ecdsa(pair.server.t13, &g_lb_keys.ec_client);
        } else {
            lb_field_tls12_set_server_cert(pair.server.t12, lb_ec_client_cert, lb_ec_client_cert_len);
            noxtls_tls12_set_server_ecdsa_leaf_certificate(pair.server.t12, lb_ec_client_cert, lb_ec_client_cert_len);
            noxtls_tls12_set_server_private_ecdsa(pair.server.t12, &g_lb_keys.ec_client);
        }
    } else {
        /* MISRA 15.7: the default leaf */
    }
    if(what == OL_REVOKED_POLICY_CRL) {
        LB_RUN(app_policy_make(lb_ec_root2_cert, lb_ec_root2_cert_len, LB_PKI_NOT_BEFORE + 10));
        s_policy.crl = &crl;
        if(proto == LB_PROTO_TLS13) {
            noxtls_tls13_set_server_verify_policy(pair.client.t13, &s_policy);
        } else {
            noxtls_tls12_set_server_verify_policy(pair.client.t12, &s_policy);
        }
    } else {
        if(proto == LB_PROTO_TLS13) {
            noxtls_tls13_set_verify_crl(pair.client.t13, &crl);
        } else {
            noxtls_tls12_set_verify_crl(pair.client.t12, &crl);
        }
    }
    if(what == OL_UNREVOKED) {
        LB_RUN(lb_pair_handshake(&pair));
    } else {
        LB_CHECK(lb_pair_handshake(&pair) != 0);
        LB_CHECK_EQ(pair.client.last_rc, (what == OL_WRONG_PURPOSE) ? NOXTLS_RETURN_CERT_VERIFY_PURPOSE :
                                                                      NOXTLS_RETURN_CERT_REVOKED);
    }
    lb_pair_free(&pair);
    if(what == OL_REVOKED_POLICY_CRL) {
        app_policy_free();
    }
    noxtls_x509_crl_free(&crl);
    lb_trust_clear();
    return 0;
}

static int t_verify_override_limits(void)
{
    static const lb_proto_t protos[] = { LB_PROTO_TLS13, LB_PROTO_TLS12 };
    int failures = 0;
    uint32_t i;
    int what;

    for(i = 0U; i < 2U; i++) {
        for(what = OL_REVOKED; what <= OL_WRONG_PURPOSE; what++) {
            if(app_override_limit(protos[i], what) != 0) {
                lb_log("override limit: proto %d case %d", (int)protos[i], what);
                failures++;
            }
        }
    }
    LB_CHECK_EQ(failures, 0);
    return 0;
}

/* #275: with CRL coverage required, an untrusted chain is accepted only when a CRL covers it.
 * The presented intermediate has no CRL here, so the override must be refused. */
static int app_override_coverage(lb_proto_t proto, int how)
{
    static noxtls_x509_crl_t crl;
    lb_cfg_t cfg;
    lb_pair_t pair;
    int failed;

    lb_trust_clear();
    LB_RUN(lb_trust_set((const uint8_t *const[]){ lb_ec_root2_cert }, (const uint32_t[]){ lb_ec_root2_cert_len }, 1U));
    lb_cfg_default(&cfg, proto);
    app_hooks_reset();
    s_client_hooks.verify_callback = app_verify_cb;
    s_client_hooks.verify_user_data = &s_verify;
    s_verify.accept = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    LB_CHECK_OK(noxtls_x509_crl_init(&crl));
    LB_CHECK_OK(noxtls_x509_crl_parse_der(&crl, lb_ec_int_crl, lb_ec_int_crl_len));
    LB_RUN(lb_pair_init(&pair, &cfg));
    app_set_hooks(&pair.client, &s_client_hooks);
    if(how == 1) { /* the process-wide setting */
        noxtls_x509_set_crl_require_coverage(1);
    }
    if(how == 2) { /* the policy's own setting */
        LB_RUN(app_policy_make(lb_ec_root2_cert, lb_ec_root2_cert_len, LB_PKI_NOT_BEFORE + 10));
        s_policy.time_mode = NOXTLS_X509_TIME_SYSTEM;
        s_policy.crl = &crl;
        s_policy.require_crl_coverage = 1U;
        if(proto == LB_PROTO_TLS13) {
            noxtls_tls13_set_server_verify_policy(pair.client.t13, &s_policy);
        } else {
            noxtls_tls12_set_server_verify_policy(pair.client.t12, &s_policy);
        }
    } else if(proto == LB_PROTO_TLS13) {
        noxtls_tls13_set_verify_crl(pair.client.t13, &crl);
    } else {
        noxtls_tls12_set_verify_crl(pair.client.t12, &crl);
    }
    failed = lb_pair_handshake(&pair);
    noxtls_x509_set_crl_require_coverage(0);
    if(how == 0) {
        LB_CHECK_EQ(failed, 0);
    } else {
        LB_CHECK(failed != 0);
        LB_CHECK_EQ(pair.client.last_rc, NOXTLS_RETURN_CRL_VERIFY_FAILED);
    }
    lb_pair_free(&pair);
    if(how == 2) {
        app_policy_free();
    }
    noxtls_x509_crl_free(&crl);
    lb_trust_clear();
    return 0;
}

/* The check itself, where coverage can be complete: the leaf alone, its issuer known. */
static int override_coverage_unit(void)
{
    x509_certificate_t leaf;
    x509_certificate_chain_t anchors;
    noxtls_x509_verify_policy_t policy;
    noxtls_x509_verify_params_t params;
    noxtls_x509_crl_t crl;

    (void)noxtls_x509_certificate_init(&leaf);
    LB_CHECK_OK(noxtls_x509_certificate_parse_der_nocopy(&leaf, lb_ec_server_cert, lb_ec_server_cert_len));
    LB_CHECK_OK(noxtls_x509_certificate_chain_init(&anchors));
    LB_CHECK_OK(noxtls_x509_certificate_chain_add_der_nocopy(&anchors, lb_ec_int_cert, lb_ec_int_cert_len));
    LB_CHECK_OK(noxtls_x509_crl_init(&crl));
    LB_CHECK_OK(noxtls_x509_crl_parse_der(&crl, lb_ec_int_crl, lb_ec_int_crl_len));
    memset(&policy, 0, sizeof(policy));
    policy.trust_anchors = &anchors;
    policy.required_eku = X509_EKU_SERVER_AUTH;
    policy.require_crl_coverage = 1U;
    memset(&params, 0, sizeof(params));
    params.policy = &policy;
    /* No CRL at all. */
    LB_CHECK_EQ(noxtls_x509_check_untrusted_chain(&leaf, NULL, &params), NOXTLS_RETURN_CRL_VERIFY_FAILED);
    params.crl = &crl;
    LB_CHECK_OK(noxtls_x509_check_untrusted_chain(&leaf, NULL, &params));
    /* The issuer is presented instead of trusted: still enough to check the CRL. */
    (void)noxtls_x509_certificate_chain_free(&anchors);
    LB_CHECK_OK(noxtls_x509_certificate_chain_init(&anchors));
    LB_CHECK_OK(noxtls_x509_certificate_chain_add_der_nocopy(&anchors, lb_ec_root2_cert, lb_ec_root2_cert_len));
    LB_CHECK_EQ(noxtls_x509_check_untrusted_chain(&leaf, NULL, &params), NOXTLS_RETURN_CRL_VERIFY_FAILED);
    (void)noxtls_x509_certificate_chain_free(&anchors);
    noxtls_x509_crl_free(&crl);
    (void)noxtls_x509_certificate_free(&leaf);
    return 0;
}

static int t_verify_override_coverage(void)
{
    static const lb_proto_t protos[] = { LB_PROTO_TLS13, LB_PROTO_TLS12 };
    int failures = 0;
    uint32_t i;
    int how;

    for(i = 0U; i < 2U; i++) {
        for(how = 0; how < 3; how++) {
            if(app_override_coverage(protos[i], how) != 0) {
                lb_log("override coverage: proto %d case %d", (int)protos[i], how);
                failures++;
            }
        }
    }
    noxtls_x509_set_crl_require_coverage(0);
    LB_CHECK_EQ(failures, 0);
    LB_RUN(override_coverage_unit());
    return 0;
}

/* Accepting a validity failure must not accept an untrusted chain with it. */
static int app_verify_date(lb_proto_t proto)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    int trusted = 0;

    for(trusted = 0; trusted < 2; trusted++) {
        LB_RUN(app_policy_make((trusted != 0) ? lb_ec_root_cert : lb_ec_root2_cert,
                               (trusted != 0) ? lb_ec_root_cert_len : lb_ec_root2_cert_len,
                               LB_PKI_NOT_BEFORE - 10));
        lb_cfg_default(&cfg, proto);
        app_hooks_reset();
        s_client_hooks.verify_callback = app_verify_cb;
        s_client_hooks.verify_user_data = &s_verify;
        s_verify.accept = NOXTLS_RETURN_CERT_NOT_YET_VALID;
        LB_RUN(lb_pair_init(&pair, &cfg));
        app_set_hooks(&pair.client, &s_client_hooks);
        if(proto == LB_PROTO_TLS13) {
            noxtls_tls13_set_server_verify_policy(pair.client.t13, &s_policy);
        } else {
            noxtls_tls12_set_server_verify_policy(pair.client.t12, &s_policy);
        }
        if(trusted != 0) {
            LB_RUN(lb_pair_handshake(&pair));
            /* Second round reports the path verified without validity periods. */
            LB_CHECK(s_verify.calls >= 4U);
            LB_CHECK_EQ(s_verify.result[s_verify.calls - 1U], NOXTLS_RETURN_SUCCESS);
            LB_CHECK_EQ(s_verify.in_path[s_verify.calls - 1U], 1U);
        } else {
            LB_CHECK(lb_pair_handshake(&pair) != 0);
            LB_CHECK_EQ(s_verify.result[s_verify.calls - 1U], NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED);
        }
        lb_pair_free(&pair);
        app_policy_free();
    }
    return 0;
}

static int t_verify_date_override(void)
{
    LB_RUN(app_verify_date(LB_PROTO_TLS13));
    LB_RUN(app_verify_date(LB_PROTO_TLS12));
    return 0;
}

/* mTLS: the server's callback sees the client certificate. */
static int app_verify_server(lb_proto_t proto)
{
    lb_cfg_t cfg;

    lb_cfg_default(&cfg, proto);
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    app_hooks_reset();
    s_server_hooks.verify_callback = app_verify_cb;
    s_server_hooks.verify_user_data = &s_verify;

    LB_RUN(lb_trust_ec_root());
    /* Both peers use the global store: the client needs it for the server. */
    LB_RUN(app_run_free(&cfg, 1));
    LB_CHECK_EQ(s_verify.calls, 2U);
    LB_CHECK((s_verify.depth[0] == 1U) && (s_verify.depth[1] == 0U));
    s_verify.calls = 0U;
    s_verify.reject_depth = 0;
    LB_RUN(app_run_free(&cfg, 0));
    LB_CHECK_EQ(s_verify.calls, 2U);
    lb_trust_clear();
    return 0;
}

static int t_verify_server(void)
{
    LB_RUN(app_verify_server(LB_PROTO_TLS13));
    LB_RUN(app_verify_server(LB_PROTO_TLS12));
    return 0;
}

typedef struct
{
    const uint8_t *der;
    uint32_t len;
    uint32_t calls;
} app_ca_t;

static noxtls_return_t app_ca_lookup(void *user, const x509_certificate_t *cert, uint32_t index,
                                     const uint8_t **der, uint32_t *len)
{
    app_ca_t *ca = (app_ca_t *)user;

    (void)cert;
    ca->calls++;
    if(index != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *der = ca->der;
    *len = ca->len;
    return NOXTLS_RETURN_SUCCESS;
}

static int app_ca_run(lb_proto_t proto)
{
    lb_cfg_t cfg;
    app_ca_t ca;

    memset(&ca, 0, sizeof(ca));
    ca.der = lb_ec_root_cert;
    ca.len = lb_ec_root_cert_len;
    lb_cfg_default(&cfg, proto);
    app_hooks_reset();
    s_client_hooks.ca_lookup.callback = app_ca_lookup;
    s_client_hooks.ca_lookup.user_data = &ca;

    /* The looked-up anchor is the only one. */
    lb_trust_clear();
    LB_RUN(app_run_free(&cfg, 1));
    LB_CHECK(ca.calls > 0U);

    ca.der = lb_ec_root2_cert;
    ca.len = lb_ec_root2_cert_len;
    LB_RUN(app_run_free(&cfg, 0));
    /* Not exclusive: the global store still applies. Exclusive: it does not. */
    LB_RUN(lb_trust_ec_root());
    LB_RUN(app_run_free(&cfg, 1));
    s_client_hooks.ca_lookup.exclusive = 1U;
    LB_RUN(app_run_free(&cfg, 0));
    lb_trust_clear();

    /* Server side (mTLS). */
    ca.der = lb_ec_root_cert;
    ca.len = lb_ec_root_cert_len;
    s_client_hooks.ca_lookup.exclusive = 0U;
    s_server_hooks.ca_lookup = s_client_hooks.ca_lookup;
    cfg.client_auth = 2;
    cfg.client_cert = LB_AUTH_ECDSA;
    LB_RUN(app_run_free(&cfg, 1));
    return 0;
}

static int t_ca_lookup(void)
{
    LB_RUN(app_ca_run(LB_PROTO_TLS13));
    LB_RUN(app_ca_run(LB_PROTO_TLS12));
    return 0;
}

static int app_pins(lb_proto_t proto, uint16_t fail_alert)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    static uint8_t pin[1][NOXTLS_X509_SPKI_PIN_LEN];
    static noxtls_x509_spki_pin_set_t set;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    app_hooks_reset();
    set.pins = (const uint8_t (*)[NOXTLS_X509_SPKI_PIN_LEN])pin;
    set.count = 1U;
    set.leaf_only = 0U;
    s_client_hooks.spki_pins = &set;

    LB_CHECK_OK(noxtls_x509_spki_sha256(lb_ec_server_cert, lb_ec_server_cert_len, pin[0]));
    LB_RUN(app_run_free(&cfg, 1));
    /* Trust anchor of the path, not sent by the server. */
    LB_CHECK_OK(noxtls_x509_spki_sha256(lb_ec_root_cert, lb_ec_root_cert_len, pin[0]));
    LB_RUN(app_run_free(&cfg, 1));
    set.leaf_only = 1U;
    LB_RUN(app_run(&cfg, 0, &pair));
    LB_CHECK_EQ(app_alert_sent(&pair.client), fail_alert);
    lb_pair_free(&pair);
    set.leaf_only = 0U;
    LB_CHECK_OK(noxtls_x509_spki_sha256(lb_ec_root2_cert, lb_ec_root2_cert_len, pin[0]));
    LB_RUN(app_run_free(&cfg, 0));

    /* With an overridden chain only the leaf can satisfy a pin: a presented certificate
     * with the pinned key proves nothing. */
    lb_trust_clear();
    s_client_hooks.verify_callback = app_verify_cb;
    s_client_hooks.verify_user_data = &s_verify;
    s_verify.accept = NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED;
    LB_CHECK_OK(noxtls_x509_spki_sha256(lb_ec_int_cert, lb_ec_int_cert_len, pin[0]));
    LB_RUN(app_run_free(&cfg, 0));
    LB_CHECK_OK(noxtls_x509_spki_sha256(lb_ec_server_cert, lb_ec_server_cert_len, pin[0]));
    LB_RUN(app_run_free(&cfg, 1));
    return 0;
}

static int t_spki_pins(void)
{
    LB_RUN(app_pins(LB_PROTO_TLS13, TLS_ALERT_BAD_CERTIFICATE));
    LB_RUN(app_pins(LB_PROTO_TLS12, TLS_ALERT_BAD_CERTIFICATE));
    return 0;
}

typedef struct
{
    uint32_t calls;
    uint16_t version;
    uint32_t schemes;
    const uint8_t *chain[1];
    uint32_t chain_len[1];
} app_select_t;

static noxtls_return_t app_select_cb(void *user, const noxtls_tls_client_hello_info_t *hello,
                                     noxtls_tls_server_identity_t *id)
{
    app_select_t *s = (app_select_t *)user;

    s->calls++;
    s->version = hello->version;
    s->schemes = hello->signature_scheme_count;
    if((hello->server_name != NULL) && (hello->server_name_len == 8U) &&
       (memcmp(hello->server_name, "rsa.test", 8U) == 0)) {
        id->cert_der = (uint8_t *)(uintptr_t)lb_rsa_server_cert;
        id->cert_len = lb_rsa_server_cert_len;
        id->rsa_key = &g_lb_keys.rsa_server;
        return NOXTLS_RETURN_SUCCESS;
    }
    if((hello->server_name != NULL) && (hello->server_name_len == 11U) &&
       (memcmp(hello->server_name, "server.test", 11U) == 0)) {
        s->chain[0] = lb_ec_int_cert;
        s->chain_len[0] = lb_ec_int_cert_len;
        id->cert_der = (uint8_t *)(uintptr_t)lb_ec_server_cert;
        id->cert_len = lb_ec_server_cert_len;
        id->chain = s->chain;
        id->chain_lens = s->chain_len;
        id->chain_count = 1U;
        id->ecdsa_key = &g_lb_keys.ec_server;
        return NOXTLS_RETURN_SUCCESS;
    }
    if((hello->server_name != NULL) && (hello->server_name_len == 8U) &&
       (memcmp(hello->server_name, "alt.test", 8U) == 0)) {
        return NOXTLS_RETURN_SUCCESS;  /* keep the static identity */
    }
    return NOXTLS_RETURN_FAILED;
}

static int app_select_run(lb_proto_t proto)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    app_select_t sel;
    const uint8_t *der = NULL;
    uint32_t der_len = 0U;
    int rsa = 0;

    LB_RUN(lb_trust_all_roots());
    app_hooks_reset();
    memset(&sel, 0, sizeof(sel));
    s_server_hooks.cert_select_callback = app_select_cb;
    s_server_hooks.cert_select_user_data = &sel;
    s_client_hooks.verify_callback = app_verify_cb;
    s_client_hooks.verify_user_data = &s_verify;

    for(rsa = 0; rsa < 2; rsa++) {
        lb_cfg_default(&cfg, proto);
        cfg.server_auth = LB_AUTH_NONE;
        cfg.sni = (rsa != 0) ? "rsa.test" : "server.test";
        s_verify.calls = 0U;
        LB_RUN(app_run(&cfg, 1, &pair));
        if(proto == LB_PROTO_TLS13) {
            der = pair.client.t13->server_cert;
            der_len = pair.client.t13->server_cert_len;
        } else {
            der = pair.client.t12->server_cert;
            der_len = pair.client.t12->server_cert_len;
        }
        LB_CHECK_EQ(der_len, (rsa != 0) ? lb_rsa_server_cert_len : lb_ec_server_cert_len);
        LB_CHECK(memcmp(der, (rsa != 0) ? lb_rsa_server_cert : lb_ec_server_cert, der_len) == 0);
        /* RSA: leaf + root; ECDSA: leaf + intermediate + root. */
        LB_CHECK_EQ(s_verify.calls, (rsa != 0) ? 2U : 3U);
        lb_pair_free(&pair);
    }
    LB_CHECK(sel.calls >= 2U);
    LB_CHECK(sel.schemes > 0U);
    LB_CHECK_EQ(sel.version, (proto == LB_PROTO_TLS13) ? TLS_VERSION_1_3 : TLS_VERSION_1_2);

    /* Static configuration keeps working when the callback supplies nothing. */
    lb_cfg_default(&cfg, proto);
    cfg.sni = "alt.test";
    LB_RUN(app_run_free(&cfg, 1));

    lb_cfg_default(&cfg, proto);
    cfg.sni = "unknown.test";
    LB_RUN(app_run(&cfg, 0, &pair));
    LB_CHECK_EQ(app_alert_sent(&pair.server), TLS_ALERT_UNRECOGNIZED_NAME);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

static int t_cert_select(void)
{
    LB_RUN(app_select_run(LB_PROTO_TLS13));
    LB_RUN(app_select_run(LB_PROTO_TLS12));
    return 0;
}

typedef struct
{
    int mode;              /* 0 pick last offered, 1 unoffered, 2 ignore, 3 refuse */
    uint32_t calls;
} app_alpn_cb_t;

static noxtls_return_t app_alpn_cb(void *user, const uint8_t *list, uint16_t list_len,
                                   const uint8_t **selected, uint8_t *selected_len)
{
    app_alpn_cb_t *a = (app_alpn_cb_t *)user;
    uint32_t off = 0U;

    a->calls++;
    if(a->mode == 1) {
        *selected = (const uint8_t *)"nope";
        *selected_len = 4U;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(a->mode == 2) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(a->mode == 3) {
        return NOXTLS_RETURN_FAILED;
    }
    while(off < list_len) {
        *selected = &list[off + 1U];
        *selected_len = list[off];
        off += 1U + (uint32_t)list[off];
    }
    return NOXTLS_RETURN_SUCCESS;
}

static int app_alpn_select_run(lb_proto_t proto)
{
    lb_cfg_t cfg;
    lb_pair_t pair;
    app_alpn_cb_t a;
    const uint8_t *p = NULL;
    uint16_t len = 0U;
    int mode = 0;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, proto);
    for(mode = 0; mode < 4; mode++) {
        app_hooks_reset();
        memset(&a, 0, sizeof(a));
        a.mode = mode;
        s_server_hooks.alpn_select_callback = app_alpn_cb;
        s_server_hooks.alpn_select_user_data = &a;
        LB_RUN(lb_pair_init(&pair, &cfg));
        app_set_hooks(&pair.server, &s_server_hooks);
        s_client_list[0] = (const uint8_t *)"h2";
        s_client_list[1] = (const uint8_t *)"mqtt";
        LB_CHECK_OK(app_set_client_alpn(&pair.client, s_client_list, 2U));
        if((mode == 0) || (mode == 2)) {
            LB_RUN(lb_pair_handshake(&pair));
            LB_CHECK_OK(app_get_alpn(&pair.client, &p, &len));
            LB_CHECK(app_alpn_is(p, len, (mode == 0) ? "mqtt" : NULL));
        } else {
            LB_CHECK(lb_pair_handshake(&pair) != 0);
            LB_CHECK_EQ(app_alert_sent(&pair.server), TLS_ALERT_NO_APPLICATION_PROTOCOL);
        }
        LB_CHECK(a.calls > 0U);
        lb_pair_free(&pair);
    }
    lb_trust_clear();
    return 0;
}

static int t_alpn_select_callback(void)
{
    LB_RUN(app_alpn_select_run(LB_PROTO_TLS13));
    LB_RUN(app_alpn_select_run(LB_PROTO_TLS12));
    return 0;
}

/* The unified connection passes the hooks to whichever version is negotiated. */
static int t_unified_hooks(void)
{
    lb_cfg_t cfg;
    int tls12 = 0;

    for(tls12 = 0; tls12 < 2; tls12++) {
        LB_RUN(lb_trust_all_roots());
        lb_cfg_default(&cfg, LB_PROTO_UNIFIED);
        cfg.unified_server_version = (tls12 != 0) ? TLS_VERSION_1_2 : 0U;
        app_hooks_reset();
        s_client_hooks.verify_callback = app_verify_cb;
        s_client_hooks.verify_user_data = &s_verify;
        LB_RUN(app_run_free(&cfg, 1));
        LB_CHECK_EQ(s_verify.calls, 2U);
        s_verify.reject_depth = 0;
        LB_RUN(app_run_free(&cfg, 0));
        lb_trust_clear();
    }
    return 0;
}

#if NOXTLS_FEATURE_DTLS
static int t_dtls_hooks(void)
{
    static const lb_proto_t protos[2] = { LB_PROTO_DTLS13, LB_PROTO_DTLS12 };
    lb_cfg_t cfg;
    uint32_t i = 0U;

    for(i = 0U; i < 2U; i++) {
        LB_RUN(lb_trust_ec_root());
        lb_cfg_default(&cfg, protos[i]);
        app_hooks_reset();
        s_client_hooks.verify_callback = app_verify_cb;
        s_client_hooks.verify_user_data = &s_verify;
        LB_RUN(app_run_free(&cfg, 1));
        LB_CHECK_EQ(s_verify.calls, 3U);
        s_verify.reject_depth = 0;
        LB_RUN(app_run_free(&cfg, 0));
        lb_trust_clear();
    }
    return 0;
}
#endif
#endif /* NOXTLS_FEATURE_TLS_APP_CALLBACKS */

static const lb_test_case_t k_cases[] = {
    { "tls_app_alpn_tls13", t_alpn_tls13 },
    { "tls_app_alpn_tls12", t_alpn_tls12 },
    { "tls_app_alpn_no_overlap", t_alpn_no_overlap },
    { "tls_app_alpn_unoffered", t_alpn_unoffered },
    { "tls_app_alpn_unified", t_alpn_unified },
#if NOXTLS_FEATURE_DTLS
    { "tls_app_alpn_dtls", t_alpn_dtls },
#endif
    { "tls_app_alpn_setter_validation", t_alpn_setter_validation },
    { "tls_app_tls12_client_policy", t_tls12_client_policy },
    { "tls_app_unified_policy_tls12", t_unified_policy_tls12 },
    { "tls_app_tls12_policy_no_global_resume", t_tls12_policy_no_global_resume },
    { "tls_app_unified_downgrade", t_unified_downgrade },
    { "tls_app_spki_pin_helpers", t_spki_pin_helpers },
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    { "tls_app_verify_accept_reject", t_verify_accept_reject },
    { "tls_app_verify_time_report", t_verify_time_report },
    { "tls_app_verify_override", t_verify_override },
    { "tls_app_verify_override_limits", t_verify_override_limits },
    { "tls_app_verify_override_coverage", t_verify_override_coverage },
    { "tls_app_verify_date_override", t_verify_date_override },
    { "tls_app_verify_server", t_verify_server },
    { "tls_app_ca_lookup", t_ca_lookup },
    { "tls_app_spki_pins", t_spki_pins },
    { "tls_app_cert_select", t_cert_select },
    { "tls_app_alpn_select", t_alpn_select_callback },
    { "tls_app_unified_hooks", t_unified_hooks },
#if NOXTLS_FEATURE_DTLS
    { "tls_app_dtls_hooks", t_dtls_hooks },
#endif
#endif
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "tls_app", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

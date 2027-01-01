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
* File:    session_test.c
* Summary: Server session state (stateless tickets, cache callbacks) end to end
*****************************************************************************/
#include "lb_fixture.h"

#include <string.h>

#include "noxtls_tls_ticket.h"
#include "common/noxtls_time.h"

#define CACHE_SLOTS 16U

#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
typedef struct
{
    int used;
    noxtls_tls_cache_type_t type;
    uint8_t id[64];
    uint32_t id_len;
    uint8_t value[NOXTLS_TLS_SESSION_CACHE_VALUE_MAX];
    uint32_t value_len;
} cache_slot_t;

static cache_slot_t s_cache[CACHE_SLOTS];
static uint32_t s_puts[4];
static uint32_t s_hits[4];
static uint32_t s_removes[4];

static cache_slot_t *cache_find(noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len)
{
    uint32_t i;
    for(i = 0U; i < CACHE_SLOTS; i++) {
        if((s_cache[i].used != 0) && (s_cache[i].type == type) && (s_cache[i].id_len == id_len) &&
           (memcmp(s_cache[i].id, id, id_len) == 0)) {
            return &s_cache[i];
        }
    }
    return NULL;
}

static noxtls_return_t cache_put(void *user, noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len,
                                 const uint8_t *value, uint32_t value_len, uint32_t lifetime_s)
{
    uint32_t i;
    (void)user;
    (void)lifetime_s;
    if((id_len > sizeof(s_cache[0].id)) || (value_len > sizeof(s_cache[0].value))) {
        return NOXTLS_RETURN_FAILED;
    }
    for(i = 0U; i < CACHE_SLOTS; i++) {
        if(s_cache[i].used == 0) {
            s_cache[i].used = 1;
            s_cache[i].type = type;
            memcpy(s_cache[i].id, id, id_len);
            s_cache[i].id_len = id_len;
            memcpy(s_cache[i].value, value, value_len);
            s_cache[i].value_len = value_len;
            s_puts[type]++;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return NOXTLS_RETURN_FAILED;
}

static noxtls_return_t cache_get(void *user, noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len,
                                 uint8_t *value, uint32_t value_cap, uint32_t *value_len)
{
    cache_slot_t *slot = cache_find(type, id, id_len);
    (void)user;
    if((slot == NULL) || (slot->value_len > value_cap)) {
        return NOXTLS_RETURN_FAILED;
    }
    memcpy(value, slot->value, slot->value_len);
    *value_len = slot->value_len;
    s_hits[type]++;
    return NOXTLS_RETURN_SUCCESS;
}

static void cache_remove(void *user, noxtls_tls_cache_type_t type, const uint8_t *id, uint32_t id_len)
{
    cache_slot_t *slot = cache_find(type, id, id_len);
    (void)user;
    if(slot != NULL) {
        memset(slot, 0, sizeof(*slot));
        s_removes[type]++;
    }
}

static const noxtls_tls_session_cache_t s_cache_ops = { cache_put, cache_get, cache_remove };
#endif

static noxtls_tls12_session_t s_s12;
static noxtls_tls13_session_t s_s13;

/** One TLS 1.2 connection: optionally resume from s_s12, export the new session into it. */
static int connect12(int resume, int *resumed)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    static const uint8_t msg[] = "hello";

    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_tls12_set_global_session_cache(pair.client.t12, 0));
    if(resume != 0) {
        LB_CHECK_OK(noxtls_tls12_session_import(pair.client.t12, &s_s12));
    }
    LB_RUN(lb_pair_handshake(&pair));
    LB_RUN(lb_transfer(&pair, 1, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
    *resumed = lb_field_tls12_resumed(pair.server.t12);
    LB_CHECK_EQ(lb_field_tls12_resumed(pair.client.t12), *resumed);
    LB_CHECK_OK(noxtls_tls12_session_export(pair.client.t12, &s_s12));
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);
    return 0;
}

/** One TLS 1.3 connection, optionally resuming s_s13; the new ticket replaces s_s13 if @p keep. */
static int connect13(int resume, int keep, const char *sni, int *resumed)
{
    lb_pair_t pair;
    lb_cfg_t cfg;
    static const uint8_t msg[] = "hello";

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    if(sni != NULL) {
        cfg.sni = sni;
    }
    if(resume != 0) {
        cfg.tls13_session = &s_s13;
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    LB_RUN(lb_transfer(&pair, 0, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
    *resumed = lb_field_tls13_psk_in_use(pair.server.t13);
    if(keep != 0) {
        LB_CHECK_OK(noxtls_tls13_session_export(pair.client.t13, &s_s13));
    }
    LB_RUN(lb_close_and_observe(&pair, 1));
    lb_pair_free(&pair);
    return 0;
}

#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
static int t_stateless_rotation(void)
{
    static noxtls_tls12_session_t first12;
    static noxtls_tls13_session_t first13;
    int resumed = 0;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_all_roots());
    noxtls_tls12_session_stores_clear();
    noxtls_tls13_psk_ticket_store_clear();

    LB_RUN(connect12(0, &resumed));
    LB_CHECK_EQ(resumed, 0);
    LB_CHECK_EQ(s_s12.ticket_len, NOXTLS_TLS_STATELESS_TICKET_LEN);
    first12 = s_s12;
    LB_RUN(connect13(0, 1, NULL, &resumed));
    LB_CHECK_EQ(s_s13.ticket_identity_len, NOXTLS_TLS_STATELESS_TICKET_LEN);
    first13 = s_s13;

    /* Reusable, and still accepted after one rotation (previous key). */
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 1);
    LB_RUN(connect13(1, 0, NULL, &resumed));
    LB_CHECK_EQ(resumed, 1);
    LB_CHECK_OK(noxtls_tls_ticket_rotate_key(NULL));
    s_s12 = first12;
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 1);
    s_s13 = first13;
    LB_RUN(connect13(1, 0, NULL, &resumed));
    LB_CHECK_EQ(resumed, 1);

    /* Gone after the second rotation. */
    LB_CHECK_OK(noxtls_tls_ticket_rotate_key(NULL));
    s_s12 = first12;
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 0);
    s_s13 = first13;
    LB_RUN(connect13(1, 0, NULL, &resumed));
    LB_CHECK_EQ(resumed, 0);

    /* A modified ticket does not open. */
    LB_RUN(connect12(0, &resumed));
    s_s12.ticket[s_s12.ticket_len - 1U] ^= 1U;
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 0);
    LB_RUN(connect13(0, 1, NULL, &resumed));
    s_s13.ticket_identity[20] ^= 1U;
    LB_RUN(connect13(1, 0, NULL, &resumed));
    LB_CHECK_EQ(resumed, 0);

    /* Clearing the stores retires the keys too. */
    LB_RUN(connect12(0, &resumed));
    LB_RUN(connect13(0, 1, NULL, &resumed));
    noxtls_tls12_session_stores_clear();
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 0);
    LB_RUN(connect13(1, 0, NULL, &resumed));
    LB_CHECK_EQ(resumed, 0);

    noxtls_tls12_session_stores_clear();
    lb_trust_clear();
    return lb_expect_no_leak(base, "stateless rotation");
}

static noxtls_tls_ticket_key_t s_app_key;
static int s_app_key_fail = 0;

static noxtls_return_t app_key_cb(void *user, noxtls_tls_ticket_key_t *current, noxtls_tls_ticket_key_t *previous,
                                  int *has_previous)
{
    (void)user;
    (void)previous;
    if(s_app_key_fail != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    *current = s_app_key;
    *has_previous = 0;
    return NOXTLS_RETURN_SUCCESS;
}

static int t_stateless_app_key(void)
{
    int resumed = 0;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_all_roots());
    lb_fill_pattern(s_app_key.name, sizeof(s_app_key.name), 1U);
    lb_fill_pattern(s_app_key.key, sizeof(s_app_key.key), 2U);
    noxtls_tls_ticket_set_key_callback(app_key_cb, NULL);
    LB_RUN(connect12(0, &resumed));
    LB_CHECK_EQ(memcmp(s_s12.ticket, s_app_key.name, sizeof(s_app_key.name)), 0);
    /* The built-in keys play no part. */
    noxtls_tls_ticket_keys_clear();
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 1);
    /* Same name, another key: authentication fails. */
    lb_fill_pattern(s_app_key.key, sizeof(s_app_key.key), 3U);
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 0);
    noxtls_tls_ticket_set_key_callback(NULL, NULL);
    noxtls_tls12_session_stores_clear();
    lb_trust_clear();
    return lb_expect_no_leak(base, "app ticket key");
}
static int64_t s_clock = 0;

static noxtls_unix_time_t test_clock(void)
{
    return (noxtls_unix_time_t)s_clock;
}

/* Seal a state that lives for @p lifetime seconds from now. */
static noxtls_return_t seal_state(uint32_t lifetime, uint8_t *ticket)
{
    noxtls_tls_server_state_t state;

    memset(&state, 0, sizeof(state));
    state.kind = NOXTLS_TLS_STATE_TLS13;
    state.secret_len = 32U;
    state.issued_at = s_clock;
    state.lifetime = lifetime;
    return noxtls_tls_ticket_seal(&state, ticket);
}

static int opens(const uint8_t *ticket)
{
    noxtls_tls_server_state_t state;

    return noxtls_tls_ticket_open(ticket, NOXTLS_TLS_STATELESS_TICKET_LEN, NOXTLS_TLS_STATE_TLS13, &state);
}

static uint32_t ticket_number(const uint8_t *ticket)
{
    const uint8_t *nonce = &ticket[NOXTLS_TLS_TICKET_KEY_NAME_LEN];

    return ((uint32_t)nonce[0] << 24U) | ((uint32_t)nonce[1] << 16U) | ((uint32_t)nonce[2] << 8U) |
           (uint32_t)nonce[3];
}

static int same_key(const uint8_t *a, const uint8_t *b)
{
    return (memcmp(a, b, NOXTLS_TLS_TICKET_KEY_NAME_LEN) == 0) ? 1 : 0;
}

static uint8_t s_ticket[4][NOXTLS_TLS_STATELESS_TICKET_LEN];

/* #296: a key seals a bounded number of tickets, numbered in the nonce. */
static int t_ticket_key_count(void)
{
    size_t base = lb_alloc_live_bytes();

    s_clock = 1000000;
    noxtls_platform_set_time(test_clock);
    noxtls_tls_ticket_keys_clear();
    LB_CHECK_OK(noxtls_tls_ticket_set_key_limits(2U, 0U));
    LB_CHECK_EQ(noxtls_tls_ticket_set_key_limits(0x40000001U, 0U), NOXTLS_RETURN_INVALID_PARAM);

    /* The library's own key is rotated; the replaced one still opens its tickets. */
    LB_CHECK_OK(seal_state(7200U, s_ticket[0]));
    LB_CHECK_OK(seal_state(7200U, s_ticket[1]));
    LB_CHECK_OK(seal_state(7200U, s_ticket[2]));
    LB_CHECK_EQ(ticket_number(s_ticket[0]), 0U);
    LB_CHECK_EQ(ticket_number(s_ticket[1]), 1U);
    LB_CHECK_EQ(ticket_number(s_ticket[2]), 0U);
    LB_CHECK_EQ(same_key(s_ticket[0], s_ticket[1]), 1);
    LB_CHECK_EQ(same_key(s_ticket[1], s_ticket[2]), 0);
    LB_CHECK_EQ(opens(s_ticket[0]), 1);
    LB_CHECK_EQ(opens(s_ticket[2]), 1);

    /* An application key is refused instead; giving it again does not reset the count. */
    lb_fill_pattern(s_app_key.name, sizeof(s_app_key.name), 31U);
    lb_fill_pattern(s_app_key.key, sizeof(s_app_key.key), 32U);
    LB_CHECK_OK(noxtls_tls_ticket_rotate_key(&s_app_key));
    LB_CHECK_OK(seal_state(7200U, s_ticket[0]));
    LB_CHECK_OK(seal_state(7200U, s_ticket[1]));
    LB_CHECK_EQ(seal_state(7200U, s_ticket[2]), NOXTLS_RETURN_BAD_STATE);
    LB_CHECK_OK(noxtls_tls_ticket_rotate_key(&s_app_key));
    LB_CHECK_EQ(seal_state(7200U, s_ticket[2]), NOXTLS_RETURN_BAD_STATE);
    LB_CHECK_EQ(opens(s_ticket[1]), 1);

    /* The same for keys of the callback, until it returns a new one. */
    noxtls_tls_ticket_set_key_callback(app_key_cb, NULL);
    LB_CHECK_OK(seal_state(7200U, s_ticket[0]));
    LB_CHECK_OK(seal_state(7200U, s_ticket[1]));
    LB_CHECK_EQ(seal_state(7200U, s_ticket[2]), NOXTLS_RETURN_BAD_STATE);
    LB_CHECK_EQ(opens(s_ticket[0]), 1);
    lb_fill_pattern(s_app_key.name, sizeof(s_app_key.name), 33U);
    LB_CHECK_OK(seal_state(7200U, s_ticket[2]));
    LB_CHECK_EQ(ticket_number(s_ticket[2]), 0U);

    noxtls_tls_ticket_set_key_callback(NULL, NULL);
    noxtls_tls_ticket_keys_clear();
    LB_CHECK_OK(noxtls_tls_ticket_set_key_limits(0U, 0U));
    noxtls_platform_set_time(NULL);
    return lb_expect_no_leak(base, "ticket key count");
}

/* #296: maximum key age, and a bounded grace period for the previous key. */
static int t_ticket_key_age(void)
{
    const uint32_t week = 604800U;
    size_t base = lb_alloc_live_bytes();

    s_clock = 1000000;
    noxtls_platform_set_time(test_clock);
    noxtls_tls_ticket_keys_clear();

    /* A replaced key is refused after the grace period, whatever its tickets claim. The new
     * key lives long enough not to rotate during this part. */
    LB_CHECK_OK(noxtls_tls_ticket_set_key_limits(0U, 4U * NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S));
    lb_fill_pattern(s_app_key.name, sizeof(s_app_key.name), 41U);
    lb_fill_pattern(s_app_key.key, sizeof(s_app_key.key), 42U);
    LB_CHECK_OK(noxtls_tls_ticket_rotate_key(&s_app_key));
    LB_CHECK_OK(seal_state(week, s_ticket[0]));
    LB_CHECK_OK(noxtls_tls_ticket_rotate_key(NULL));
    s_clock += (int64_t)NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S;
    LB_CHECK_EQ(opens(s_ticket[0]), 1);
    s_clock += 1;
    LB_CHECK_EQ(opens(s_ticket[0]), 0);

    /* The library rotates its key at the maximum age. */
    LB_CHECK_OK(noxtls_tls_ticket_set_key_limits(0U, 100U));
    noxtls_tls_ticket_keys_clear();
    LB_CHECK_OK(seal_state(week, s_ticket[0]));
    s_clock += 99;
    LB_CHECK_OK(seal_state(week, s_ticket[1]));
    LB_CHECK_EQ(same_key(s_ticket[0], s_ticket[1]), 1);
    s_clock += 1;
    LB_CHECK_OK(seal_state(week, s_ticket[2]));
    LB_CHECK_EQ(same_key(s_ticket[0], s_ticket[2]), 0);
    LB_CHECK_EQ(opens(s_ticket[0]), 1);
    /* The grace period runs from the end of the key's life, also when nothing rotated then. */
    noxtls_tls_ticket_keys_clear();
    LB_CHECK_OK(seal_state(week, s_ticket[0]));
    s_clock += 101 + (int64_t)NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S;
    LB_CHECK_EQ(opens(s_ticket[0]), 0);

    /* An application key stops issuing at the maximum age. */
    lb_fill_pattern(s_app_key.key, sizeof(s_app_key.key), 43U);
    LB_CHECK_OK(noxtls_tls_ticket_rotate_key(&s_app_key));
    LB_CHECK_OK(seal_state(week, s_ticket[0]));
    s_clock += 100;
    LB_CHECK_EQ(seal_state(week, s_ticket[1]), NOXTLS_RETURN_BAD_STATE);
    LB_CHECK_EQ(opens(s_ticket[0]), 1);
    s_clock += (int64_t)NOXTLS_TLS_TICKET_PREVIOUS_KEY_GRACE_S;
    LB_CHECK_EQ(opens(s_ticket[0]), 0);

    noxtls_tls_ticket_keys_clear();
    LB_CHECK_OK(noxtls_tls_ticket_set_key_limits(0U, 0U));
    noxtls_platform_set_time(NULL);
    return lb_expect_no_leak(base, "ticket key age");
}
#endif /* NOXTLS_FEATURE_TLS_STATELESS_TICKETS */

#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
static int t_cache_callbacks(void)
{
    static noxtls_tls13_session_t first13;
    noxtls_tls_session_cache_t incomplete = s_cache_ops;
    int resumed = 0;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_all_roots());
    noxtls_tls12_session_stores_clear();
    noxtls_tls13_psk_ticket_store_clear();
    incomplete.remove = NULL;
    LB_CHECK_EQ(noxtls_tls_set_session_cache(&incomplete, NULL), NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(noxtls_tls_set_session_cache(&s_cache_ops, NULL));
#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
    /* No ticket key: the server falls back to stored tickets. */
    s_app_key_fail = 1;
    noxtls_tls_ticket_set_key_callback(app_key_cb, NULL);
#endif

    LB_RUN(connect12(0, &resumed));
    LB_CHECK_EQ(s_puts[NOXTLS_TLS_CACHE_TLS12_SESSION_ID], 1U);
    LB_CHECK_EQ(s_puts[NOXTLS_TLS_CACHE_TLS12_TICKET], 1U);
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 1);
    LB_CHECK_EQ(s_hits[NOXTLS_TLS_CACHE_TLS12_TICKET], 1U);

    LB_RUN(connect13(0, 1, NULL, &resumed));
    LB_CHECK_EQ(s_puts[NOXTLS_TLS_CACHE_TLS13_PSK], 1U);
    first13 = s_s13;
    LB_RUN(connect13(1, 0, NULL, &resumed));
    LB_CHECK_EQ(resumed, 1);
    LB_CHECK_EQ(s_removes[NOXTLS_TLS_CACHE_TLS13_PSK], 1U);
    /* Used once. */
    s_s13 = first13;
    LB_RUN(connect13(1, 0, NULL, &resumed));
    LB_CHECK_EQ(resumed, 0);
    /* Another server_name does not resume. */
    memset(s_cache, 0, sizeof(s_cache));
    LB_RUN(connect13(0, 1, NULL, &resumed));
    LB_RUN(connect13(1, 0, "alt.test", &resumed));
    LB_CHECK_EQ(resumed, 0);
    /* Entries the application dropped do not resume. */
    memset(s_cache, 0, sizeof(s_cache));
    LB_RUN(connect12(1, &resumed));
    LB_CHECK_EQ(resumed, 0);

    LB_CHECK_OK(noxtls_tls_set_session_cache(NULL, NULL));
#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
    s_app_key_fail = 0;
    noxtls_tls_ticket_set_key_callback(NULL, NULL);
#endif
    memset(s_cache, 0, sizeof(s_cache));
    noxtls_tls12_session_stores_clear();
    lb_trust_clear();
    return lb_expect_no_leak(base, "session cache callbacks");
}
#endif /* NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS */

#if NOXTLS_FEATURE_DTLS12_CID
static const uint8_t k_client_cid[4] = { 0xC1U, 0xC2U, 0xC3U, 0xC4U };
static const uint8_t k_server_cid[8] = { 0x51U, 0x52U, 0x53U, 0x54U, 0x55U, 0x56U, 0x57U, 0x58U };

/** DTLS 1.2 handshake; a CID length of 0xFF leaves that side without the extension. */
static int cid_pair(lb_pair_t *pair, uint8_t client_len, uint8_t server_len)
{
    lb_cfg_t cfg;

    lb_cfg_default(&cfg, LB_PROTO_DTLS12);
    LB_RUN(lb_pair_init(pair, &cfg));
    if(client_len != 0xFFU) {
        LB_CHECK_OK(noxtls_dtls12_set_connection_id(pair->client.t12, k_client_cid, client_len));
    }
    if(server_len != 0xFFU) {
        LB_CHECK_OK(noxtls_dtls12_set_connection_id(pair->server.t12, k_server_cid, server_len));
    }
    LB_RUN(lb_pair_handshake(pair));
    return 0;
}

/** Content type of the next datagram on the wire towards the client or the server. */
static int next_wire_type(const lb_pair_t *pair, int to_client)
{
    const lb_pipe_t *p = (to_client != 0) ? &pair->link->to_client : &pair->link->to_server;
    return (p->dgram_count > 0U) ? (int)p->data[p->rd] : -1;
}

/** Send one message and check the record format it used on the wire. */
static int cid_exchange(lb_pair_t *pair, int client_to_server, int expect_type)
{
    static const uint8_t msg[] = "connection id payload";
    uint8_t buf[64];
    uint32_t len = sizeof(buf);
    lb_end_t *tx = (client_to_server != 0) ? &pair->client : &pair->server;
    lb_end_t *rx = (client_to_server != 0) ? &pair->server : &pair->client;

    LB_CHECK_OK(lb_end_send(tx, msg, sizeof(msg)));
    LB_CHECK_EQ(next_wire_type(pair, (client_to_server != 0) ? 0 : 1), expect_type);
    LB_CHECK_OK(lb_recv_some(pair, rx, buf, &len));
    LB_CHECK_EQ(len, sizeof(msg));
    LB_CHECK(memcmp(buf, msg, sizeof(msg)) == 0);
    LB_CHECK_EQ(noxtls_dtls12_last_record_is_newest(rx->t12), (expect_type == 25) ? 1 : 0);
    return 0;
}

static int t_dtls12_cid(void)
{
    lb_pair_t pair;
    const uint8_t *cid = NULL;
    uint8_t cid_len = 0U;
    size_t base = lb_alloc_live_bytes();
    static const uint8_t msg[] = "to be damaged";
    uint8_t buf[64];
    uint32_t len;

    LB_RUN(lb_trust_ec_root());

    /* Both directions use a CID. */
    LB_RUN(cid_pair(&pair, 4U, 8U));
    LB_CHECK_OK(noxtls_dtls12_get_peer_connection_id(pair.client.t12, &cid, &cid_len));
    LB_CHECK_EQ(cid_len, 8U);
    LB_CHECK(memcmp(cid, k_server_cid, 8U) == 0);
    LB_CHECK_OK(noxtls_dtls12_get_peer_connection_id(pair.server.t12, &cid, &cid_len));
    LB_CHECK_EQ(cid_len, 4U);
    LB_RUN(cid_exchange(&pair, 1, 25));
    LB_RUN(cid_exchange(&pair, 0, 25));

    /* The CID on the wire selects the connection. */
    LB_CHECK_OK(lb_end_send(&pair.client, msg, sizeof(msg)));
    LB_CHECK_OK(noxtls_dtls12_datagram_connection_id(&pair.link->to_server.data[pair.link->to_server.rd],
                                                     pair.link->to_server.dgram_len[pair.link->to_server.dgram_head],
                                                     8U, &cid));
    LB_CHECK(memcmp(cid, k_server_cid, 8U) == 0);
    /* A damaged record is discarded and does not move the peer address. */
    pair.link->to_server.data[pair.link->to_server.wr - 1U] ^= 1U;
    len = sizeof(buf);
    LB_CHECK(lb_end_recv(&pair.server, buf, &len) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(noxtls_dtls12_last_record_is_newest(pair.server.t12), 0);
    LB_RUN(cid_exchange(&pair, 1, 25));
    /* So is a record with another CID. */
    LB_CHECK_OK(lb_end_send(&pair.client, msg, sizeof(msg)));
    pair.link->to_server.data[pair.link->to_server.rd + 11U] ^= 1U;
    len = sizeof(buf);
    LB_CHECK(lb_end_recv(&pair.server, buf, &len) != NOXTLS_RETURN_SUCCESS);
    LB_RUN(cid_exchange(&pair, 1, 25));
    lb_pair_free(&pair);

    /* An empty client CID: only client-to-server records carry one. */
    LB_RUN(cid_pair(&pair, 0U, 8U));
    LB_RUN(cid_exchange(&pair, 1, 25));
    LB_RUN(cid_exchange(&pair, 0, 23));
    lb_pair_free(&pair);

    /* One side without the extension: classic records. */
    LB_RUN(cid_pair(&pair, 4U, 0xFFU));
    LB_CHECK_EQ(noxtls_dtls12_get_peer_connection_id(pair.client.t12, &cid, &cid_len), NOXTLS_RETURN_BAD_STATE);
    LB_RUN(cid_exchange(&pair, 1, 23));
    LB_RUN(cid_exchange(&pair, 0, 23));
    lb_pair_free(&pair);
    LB_RUN(cid_pair(&pair, 0xFFU, 8U));
    LB_RUN(cid_exchange(&pair, 1, 23));
    lb_pair_free(&pair);

    lb_trust_clear();
    return lb_expect_no_leak(base, "dtls12 cid");
}
#endif /* NOXTLS_FEATURE_DTLS12_CID */

#if NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
static uint8_t s_blob_key[NOXTLS_TLS12_CONTEXT_KEY_LEN];

/** Re-create the context of one endpoint and wire it to the same link. */
static int fresh_context(lb_pair_t *pair, int client, int datagram, tls_role_t role)
{
    tls12_context_t *ctx = (client != 0) ? pair->client.t12 : pair->server.t12;
    lb_port_t *port = (client != 0) ? &pair->link->client_port : &pair->link->server_port;

    LB_CHECK_OK(noxtls_tls12_context_free(ctx));
    if(datagram != 0) {
        LB_CHECK_OK(noxtls_dtls12_context_init(ctx, role));
        LB_CHECK_OK(noxtls_tls_set_time_callback(&ctx->base.base, lb_io_now_ms));
    } else {
        LB_CHECK_OK(noxtls_tls12_context_init(ctx, role));
    }
    LB_CHECK_OK(noxtls_tls_set_io_callbacks(&ctx->base.base, lb_io_send, lb_io_recv, port));
    LB_CHECK_OK(noxtls_tls_set_io_mode(&ctx->base.base, TLS_IO_MODE_NON_BLOCKING));
    return 0;
}

static int save_and_load(lb_pair_t *pair, int client, int datagram)
{
    static uint8_t blob[NOXTLS_TLS12_CONTEXT_BLOB_MAX];
    static const uint8_t msg[] = "after save";
    tls_role_t role = (client != 0) ? TLS_ROLE_CLIENT : TLS_ROLE_SERVER;
    tls12_context_t *ctx = (client != 0) ? pair->client.t12 : pair->server.t12;
    uint32_t len = 0U;
    uint32_t needed = 0U;

    LB_CHECK_EQ(noxtls_tls12_context_save(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, 16U, &needed),
                NOXTLS_RETURN_BUFFER_TOO_SMALL);
    LB_CHECK(needed > 16U);
    LB_CHECK_EQ(noxtls_tls12_context_save(ctx, s_blob_key, 16U, 1U, blob, sizeof(blob), &len),
                NOXTLS_RETURN_INVALID_PARAM);
    LB_CHECK_OK(noxtls_tls12_context_save(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, sizeof(blob), &len));
    LB_CHECK_EQ(len, needed);
    /* The saved context is closed and its secrets are gone. */
    LB_CHECK(noxtls_tls12_send(ctx, msg, sizeof(msg)) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(ctx->master_secret[0] | ctx->master_secret[1] | ctx->client_write_key[0] |
                ctx->server_write_key[0], 0);
    LB_CHECK_EQ(noxtls_tls12_context_save(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, sizeof(blob), &needed),
                NOXTLS_RETURN_BAD_STATE);

    /* Wrong key, modified blob, wrong role, wrong protocol. */
    LB_RUN(fresh_context(pair, client, datagram, role));
    s_blob_key[0] ^= 1U;
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, len), NOXTLS_RETURN_BAD_DATA);
    s_blob_key[0] ^= 1U;
    blob[len - 1U] ^= 1U;
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, len), NOXTLS_RETURN_BAD_DATA);
    blob[len - 1U] ^= 1U;
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, len - 1U),
                NOXTLS_RETURN_BAD_DATA);
    LB_RUN(fresh_context(pair, client, datagram, (role == TLS_ROLE_CLIENT) ? TLS_ROLE_SERVER : TLS_ROLE_CLIENT));
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, len), NOXTLS_RETURN_BAD_DATA);
    LB_RUN(fresh_context(pair, client, (datagram == 0) ? 1 : 0, role));
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, len), NOXTLS_RETURN_BAD_DATA);

    LB_RUN(fresh_context(pair, client, datagram, role));
    LB_CHECK_OK(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, len));
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), 1U, blob, len),
                NOXTLS_RETURN_BAD_STATE);
    LB_CHECK_EQ(noxtls_tls12_send_change_cipher_spec(ctx), NOXTLS_RETURN_BAD_STATE);
    return 0;
}

static int t_context_save_load(void)
{
    static const uint8_t msg[] = "data across save and load";
    lb_pair_t pair;
    lb_cfg_t cfg;
    int datagram;
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());
    lb_fill_pattern(s_blob_key, sizeof(s_blob_key), 5U);
    for(datagram = 0; datagram <= NOXTLS_FEATURE_DTLS; datagram++) {
        uint32_t round;
        lb_cfg_default(&cfg, (datagram != 0) ? LB_PROTO_DTLS12 : LB_PROTO_TLS12);
        LB_RUN(lb_pair_init(&pair, &cfg));
#if NOXTLS_FEATURE_DTLS12_CID
        if(datagram != 0) {
            LB_CHECK_OK(noxtls_dtls12_set_connection_id(pair.client.t12, k_client_cid, 4U));
            LB_CHECK_OK(noxtls_dtls12_set_connection_id(pair.server.t12, k_server_cid, 8U));
        }
#endif
        {
            static uint8_t early_blob[NOXTLS_TLS12_CONTEXT_BLOB_MAX];
            uint32_t early_len = 0U;
            LB_CHECK_EQ(noxtls_tls12_context_save(pair.client.t12, s_blob_key, sizeof(s_blob_key), 1U, early_blob,
                                                  sizeof(early_blob), &early_len), NOXTLS_RETURN_BAD_STATE);
        }
        LB_RUN(lb_pair_handshake(&pair));
        LB_RUN(lb_transfer(&pair, 1, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
        LB_RUN(lb_transfer(&pair, 0, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
        for(round = 0U; round < 2U; round++) {
            LB_RUN(save_and_load(&pair, 1, datagram));
            LB_RUN(lb_transfer(&pair, 1, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
            LB_RUN(save_and_load(&pair, 0, datagram));
            LB_RUN(lb_transfer(&pair, 1, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
            LB_RUN(lb_transfer(&pair, 0, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
        }
        LB_RUN(lb_close_and_observe(&pair, 1));
        lb_pair_free(&pair);
    }
    lb_trust_clear();
    return lb_expect_no_leak(base, "context save/load");
}
/* Save the client at @p generation, then give the endpoint a fresh context. */
static int save_generation(lb_pair_t *pair, uint64_t generation, uint8_t *blob, uint32_t cap, uint32_t *len)
{
    LB_CHECK_OK(noxtls_tls12_context_save(pair->client.t12, s_blob_key, sizeof(s_blob_key), generation,
                                          blob, cap, len));
    LB_RUN(fresh_context(pair, 1, 0, TLS_ROLE_CLIENT));
    return 0;
}

/* #292: a blob is accepted only with the generation the application expects. */
static int t_context_generation(void)
{
    static uint8_t older[NOXTLS_TLS12_CONTEXT_BLOB_MAX];
    static uint8_t newer[NOXTLS_TLS12_CONTEXT_BLOB_MAX];
    static const uint8_t msg[] = "generation";
    lb_pair_t pair;
    lb_cfg_t cfg;
    tls12_context_t *ctx;
    uint32_t older_len = 0U;
    uint32_t newer_len = 0U;
    uint64_t stored = 0x100000000ULL; /* the application's durable counter */
    size_t base = lb_alloc_live_bytes();

    LB_RUN(lb_trust_ec_root());
    lb_fill_pattern(s_blob_key, sizeof(s_blob_key), 7U);
    lb_cfg_default(&cfg, LB_PROTO_TLS12);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    ctx = pair.client.t12;

    stored++;
    LB_RUN(save_generation(&pair, stored, older, sizeof(older), &older_len));
    /* Another generation is refused and leaves the context unused. */
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), stored + 1U, older, older_len),
                NOXTLS_RETURN_BAD_DATA);
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), stored & 0xFFFFFFFFULL,
                                          older, older_len), NOXTLS_RETURN_BAD_DATA);
    /* The correct generation works; the application then advances its counter. */
    LB_CHECK_OK(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), stored, older, older_len));
    stored++;
    LB_RUN(lb_transfer(&pair, 1, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));

    /* The same blob a second time: the generation has advanced, so it is refused. */
    LB_RUN(fresh_context(&pair, 1, 0, TLS_ROLE_CLIENT));
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), stored, older, older_len),
                NOXTLS_RETURN_BAD_DATA);

    /* Rollback: after a newer save the older blob is refused. */
    lb_pair_free(&pair);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_RUN(lb_pair_handshake(&pair));
    ctx = pair.client.t12;
    stored++;
    LB_RUN(save_generation(&pair, stored, older, sizeof(older), &older_len));
    LB_CHECK_OK(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), stored, older, older_len));
    stored++;
    LB_RUN(save_generation(&pair, stored, newer, sizeof(newer), &newer_len));
    LB_CHECK_EQ(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), stored, older, older_len),
                NOXTLS_RETURN_BAD_DATA);
    LB_CHECK_OK(noxtls_tls12_context_load(ctx, s_blob_key, sizeof(s_blob_key), stored, newer, newer_len));
    LB_RUN(lb_transfer(&pair, 1, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
    LB_RUN(lb_transfer(&pair, 0, msg, sizeof(msg), TLS_MAX_RECORD_SIZE, sizeof(msg)));
    lb_pair_free(&pair);
    lb_trust_clear();
    return lb_expect_no_leak(base, "context generation");
}
#endif /* NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION */

static const lb_test_case_t k_cases[] = {
#if NOXTLS_FEATURE_DTLS12_CID
    { "session_dtls12_cid", t_dtls12_cid },
#endif
#if NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
    { "session_context_save_load", t_context_save_load },
    { "session_context_generation", t_context_generation },
#endif
#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
    { "session_stateless_rotation", t_stateless_rotation },
    { "session_stateless_app_key", t_stateless_app_key },
    { "session_ticket_key_count", t_ticket_key_count },
    { "session_ticket_key_age", t_ticket_key_age },
#endif
#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
    { "session_cache_callbacks", t_cache_callbacks },
#endif
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "session", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

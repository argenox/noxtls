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
* File:    tls_empty_record_test.c
* Summary: An empty handshake record is answered with exactly one fatal alert
*****************************************************************************/
/** @file tls_empty_record_test.c
 * @brief An empty handshake record is injected before every record one endpoint (the target)
 * receives, and after the handshake. RFC 5246 6.2.1 forbids it: the target must fail and send
 * exactly one fatal alert. Protected empty fragments (after ChangeCipherSpec) are sealed with
 * the peer's own keys.
 *
 * Each endpoint runs on its own thread; only one thread runs at a time and control changes
 * hands when a receive finds nothing to read. The target uses the blocking entry points or
 * connect_poll()/accept_poll(); the peer does the same, so blocking DTLS works too.
 */
#include "lb_fixture.h"

#include <stdlib.h>
#include <string.h>

#include "noxtls_tls.h"
#include "noxtls_tls_common.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

#define ER_QUEUE_CAPACITY   (64U * 1024U)
#define ER_RECORDS          64U
#define ER_IDLE_LIMIT       400U

typedef enum
{
    ER_INJECT_NONE = 0,
    ER_INJECT_RAW,          /* a 0-length handshake record before the n-th record */
    ER_INJECT_PROTECTED,    /* the n-th record becomes a sealed empty handshake fragment */
    ER_INJECT_ALERT,        /* a plaintext fatal alert before the n-th record */
    ER_INJECT_SEALED_ALERT, /* the n-th record becomes a sealed fatal alert */
    ER_INJECT_SHORT,        /* DTLS: a plaintext handshake record below the 12-byte header */
    ER_INJECT_SEALED_WRONG, /* TLS 1.3: the n-th record becomes a sealed message of type wrong_message */
    ER_INJECT_OVERSIZE      /* a record of over_len bytes of junk before the n-th record */
} er_inject_t;

/** One direction: whole records (TLS) or datagrams (DTLS) waiting to be read. */
typedef struct
{
    uint8_t data[ER_QUEUE_CAPACITY];
    uint32_t len[ER_RECORDS];
    uint32_t wr;
    uint32_t rd;
    uint32_t count;
    uint32_t next;
    uint32_t taken;         /* bytes of record `next` already read (stream mode) */
} er_queue_t;

typedef struct
{
    lb_end_t *end;
    int id;                 /* 0 target, 1 peer */
    int poll;
    int finished;
    int connected;
    uint32_t idle;
    noxtls_return_t rc;
    er_queue_t rx;
} er_side_t;

typedef struct
{
    int datagram;
    int dtls;
    er_inject_t mode;
    uint32_t at;            /* index of the record towards the target that is attacked */
    uint32_t seen;          /* records sent towards the target so far */
    int injected;           /* the empty record has been queued */
    int delivered;          /* the target has read it */
    uint32_t inject_slot;
    int ccs_from_target;    /* the target's write protection is on */
    int ccs_from_peer;
    int write_protected;    /* ccs_from_target when the empty record was read */
    int read_connected;     /* the target was already connected when it read it */
    int post_handshake;     /* the record at `at` was application data */
    int dtls13;             /* datagrams are passed on whole: protected headers vary */
    uint32_t short_len;     /* ER_INJECT_SHORT: length of the record */
    uint8_t wrong_message;  /* ER_INJECT_SEALED_WRONG: the handshake type to send */
    uint32_t over_len;      /* ER_INJECT_OVERSIZE: length of the record */
    int capture;            /* DTLS 1.3: the peer is sealing the alert that replaces a datagram */
    int bad;                /* harness failure */
    uint32_t sent_after;    /* records the target sent after reading the empty record */
    uint8_t alert_wire[64];
    uint32_t alert_wire_len;
    er_side_t side[2];
} er_run_t;

static er_run_t g_er;
static int s_turn;

#if defined(_WIN32)
static SRWLOCK s_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE s_cv = CONDITION_VARIABLE_INIT;
#define ER_LOCK() AcquireSRWLockExclusive(&s_lock)
#define ER_UNLOCK() ReleaseSRWLockExclusive(&s_lock)
#define ER_WAIT() (void)SleepConditionVariableSRW(&s_cv, &s_lock, INFINITE, 0)
#define ER_WAKE() WakeAllConditionVariable(&s_cv)
#else
static pthread_mutex_t s_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_cv = PTHREAD_COND_INITIALIZER;
#define ER_LOCK() (void)pthread_mutex_lock(&s_lock)
#define ER_UNLOCK() (void)pthread_mutex_unlock(&s_lock)
#define ER_WAIT() (void)pthread_cond_wait(&s_cv, &s_lock)
#define ER_WAKE() (void)pthread_cond_broadcast(&s_cv)
#endif

/** Give the other side a turn. */
static void er_yield(int me)
{
    ER_LOCK();
    lb_io_advance_ms(50U);
    if(g_er.side[1 - me].finished == 0) {
        s_turn = 1 - me;
        ER_WAKE();
        while(s_turn != me) {
            ER_WAIT();
        }
    }
    ER_UNLOCK();
}

static int er_push(er_queue_t *q, const uint8_t *data, uint32_t len)
{
    if((q->count >= ER_RECORDS) || ((ER_QUEUE_CAPACITY - q->wr) < len)) {
        g_er.bad = 1;
        return 1;
    }
    memcpy(&q->data[q->wr], data, len);
    q->wr += len;
    q->len[q->count] = len;
    q->count++;
    return 0;
}

/** An unprotected DTLS handshake record of short_len bytes: too short to hold a fragment. */
static void er_inject_short(er_queue_t *q)
{
    uint8_t out[13U + 11U] = { TLS_RECORD_HANDSHAKE, 0xFEU, 0xFDU, 0U, 0U, 0U, 0U, 0U, 0U, 3U, 0U };

    out[12] = (uint8_t)g_er.short_len;
    g_er.inject_slot = q->count;
    g_er.injected = 1;
    (void)er_push(q, out, 13U + g_er.short_len);
}

/** A record of over_len bytes before @p record, with its content type. */
static void er_inject_oversize(er_queue_t *q, const uint8_t *record)
{
    static uint8_t out[5U + 19000U];

    memset(out, 0, sizeof(out));
    out[0] = (record[0] == TLS_RECORD_CHANGE_CIPHER_SPEC) ? (uint8_t)TLS_RECORD_HANDSHAKE : record[0];
    out[1] = 3U;
    out[2] = 3U;
    out[3] = (uint8_t)(g_er.over_len >> 8U);
    out[4] = (uint8_t)g_er.over_len;
    g_er.inject_slot = q->count;
    g_er.injected = 1;
    (void)er_push(q, out, 5U + g_er.over_len);
}

/** Queue the empty (or sealed empty) handshake record in place of / before @p record. */
static void er_inject(er_queue_t *q, const uint8_t *record, uint32_t header)
{
    uint8_t out[512];
    uint32_t body = 0U;

    static const uint8_t content[2] = { TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE };
    int alert = ((g_er.mode == ER_INJECT_ALERT) || (g_er.mode == ER_INJECT_SEALED_ALERT)) ? 1 : 0;
    int sealed = ((g_er.mode == ER_INJECT_PROTECTED) || (g_er.mode == ER_INJECT_SEALED_ALERT) ||
                  (g_er.mode == ER_INJECT_SEALED_WRONG)) ? 1 : 0;
    uint8_t type = (alert != 0) ? (uint8_t)TLS_RECORD_ALERT : (uint8_t)TLS_RECORD_HANDSHAKE;

    memcpy(out, record, header);
    out[0] = type;
    if((sealed != 0) && (g_er.side[1].end->proto == LB_PROTO_TLS13)) {
        static const uint8_t inner_alert[3] = { TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE,
                                                TLS_RECORD_ALERT };
        /* A one-byte message of a type the step does not expect. */
        const uint8_t inner_wrong[6] = { g_er.wrong_message, 0U, 0U, 1U, 0U, TLS_RECORD_HANDSHAKE };
        const uint8_t *inner = (g_er.mode == ER_INJECT_SEALED_WRONG) ? inner_wrong : inner_alert;
        uint32_t inner_len = (g_er.mode == ER_INJECT_SEALED_WRONG) ? (uint32_t)sizeof(inner_wrong)
                                                                   : (uint32_t)sizeof(inner_alert);
        tls13_context_t *peer13 = g_er.side[1].end->t13;
        uint32_t cap13 = (uint32_t)sizeof(out) - header;

        /* The real record is already sealed: take its sequence number again. */
        if(peer13->base.base.role == TLS_ROLE_CLIENT) {
            peer13->client_seq_num -= 1U;
        } else {
            peer13->server_seq_num -= 1U;
        }
        if(noxtls_tls13_encrypt_record(peer13, TLS_RECORD_APPLICATION_DATA, inner, inner_len,
                                       &out[header], &cap13) != NOXTLS_RETURN_SUCCESS) {
            g_er.bad = 1;
            return;
        }
        out[0] = TLS_RECORD_APPLICATION_DATA;
        out[header - 2U] = (uint8_t)(cap13 >> 8U);
        out[header - 1U] = (uint8_t)(cap13 & 0xFFU);
        g_er.inject_slot = q->count;
        g_er.injected = 1;
        (void)er_push(q, out, header + cap13);
        return;
    }
    if(g_er.datagram != 0) {
        /* A sequence number no real record of this run uses. */
        if(sealed == 0) {
            out[9] = 3U;
        }
    }
    if((alert != 0) && (sealed == 0)) {
        memcpy(&out[header], content, sizeof(content));
        body = (uint32_t)sizeof(content);
    }
    if(sealed != 0) {
        uint32_t cap = (uint32_t)sizeof(out) - header;
        tls12_context_t *peer = g_er.side[1].end->t12;
        if(g_er.dtls == 0) {
            /* The real record is already sealed: take its sequence number again. */
            if(peer->base.base.role == TLS_ROLE_CLIENT) {
                peer->client_seq_num -= 1U;
            } else {
                peer->server_seq_num -= 1U;
            }
        }
        if(noxtls_tls12_encrypt_record(peer, type, content, (alert != 0) ? 2U : 0U,
                                       &out[header], &cap) != NOXTLS_RETURN_SUCCESS) {
            g_er.bad = 1;
            return;
        }
        body = cap;
    }
    out[header - 2U] = (uint8_t)(body >> 8U);
    out[header - 1U] = (uint8_t)(body & 0xFFU);
    g_er.inject_slot = q->count;
    g_er.injected = 1;
    (void)er_push(q, out, header + body);
}

static int32_t er_send(void *user, const uint8_t *data, uint32_t len)
{
    er_side_t *from = (er_side_t *)user;
    er_queue_t *to = &g_er.side[1 - from->id].rx;
    uint32_t header = (g_er.dtls != 0) ? 13U : 5U;
    uint32_t off = 0U;

    if(g_er.dtls13 != 0) {
        if(from->id == 0) {
            (void)er_push(to, data, len);
            return (int32_t)len;
        }
        if(g_er.capture != 0) {
            g_er.inject_slot = to->count;
            g_er.injected = 1;
            (void)er_push(to, data, len);
            return (int32_t)len;
        }
        if((g_er.mode == ER_INJECT_SEALED_ALERT) && (g_er.seen == g_er.at)) {
            static const uint8_t inner[3] = { TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE,
                                              TLS_RECORD_ALERT };
            int32_t handshake_keys = ((data[0] & 0x03U) == 2U) ? 1 : 0;

            g_er.capture = 1;
            if(noxtls_tls13_send_dtls13_encrypted_record(g_er.side[1].end->t13, handshake_keys, TLS_RECORD_ALERT,
                                                         inner, (uint32_t)sizeof(inner), 1) != NOXTLS_RETURN_SUCCESS) {
                g_er.bad = 1;
            }
            g_er.capture = 0;
            g_er.seen++;
            return (int32_t)len;
        }
        if(((g_er.mode == ER_INJECT_SHORT) || (g_er.mode == ER_INJECT_ALERT)) && (g_er.seen == g_er.at)) {
            if(g_er.mode == ER_INJECT_SHORT) {
                er_inject_short(to);
            } else {
                static const uint8_t alert[15] = { TLS_RECORD_ALERT, 0xFEU, 0xFDU, 0U, 0U, 0U, 0U, 0U, 0U, 3U, 0U,
                                                   0U, 2U, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE };
                g_er.inject_slot = to->count;
                g_er.injected = 1;
                (void)er_push(to, alert, (uint32_t)sizeof(alert));
            }
        }
        (void)er_push(to, data, len);
        g_er.seen++;
        return (int32_t)len;
    }
    /* The record layer hands over whole records (the transport here never writes short). */
    while((off + header) <= len) {
        const uint8_t *rec = &data[off];
        uint32_t total = header + (((uint32_t)rec[header - 2U] << 8U) | (uint32_t)rec[header - 1U]);

        if((off + total) > len) {
            break;
        }
        off += total;
        if(from->id == 0) {
            if(g_er.delivered != 0) {
                g_er.sent_after++;
                g_er.alert_wire_len = (total < sizeof(g_er.alert_wire)) ? total : (uint32_t)sizeof(g_er.alert_wire);
                memcpy(g_er.alert_wire, rec, g_er.alert_wire_len);
            }
            if(rec[0] == TLS_RECORD_CHANGE_CIPHER_SPEC) {
                g_er.ccs_from_target = 1;
            }
            (void)er_push(to, rec, total);
            continue;
        }
        if((g_er.mode != ER_INJECT_NONE) && (g_er.seen == g_er.at)) {
            g_er.post_handshake = (rec[0] == TLS_RECORD_APPLICATION_DATA) ? 1 : 0;
            if(g_er.mode == ER_INJECT_SHORT) {
                er_inject_short(to);
            } else if(g_er.mode == ER_INJECT_OVERSIZE) {
                er_inject_oversize(to, rec);
            } else {
                er_inject(to, rec, header);
            }
            if((g_er.mode == ER_INJECT_RAW) || (g_er.mode == ER_INJECT_ALERT) || (g_er.mode == ER_INJECT_SHORT) ||
               (g_er.mode == ER_INJECT_OVERSIZE)) {
                (void)er_push(to, rec, total);
            }
        } else {
            (void)er_push(to, rec, total);
        }
        if(rec[0] == TLS_RECORD_CHANGE_CIPHER_SPEC) {
            g_er.ccs_from_peer = 1;
        }
        g_er.seen++;
    }
    if(off != len) {
        g_er.bad = 1;
    }
    return (int32_t)len;
}

static void er_record_read(er_side_t *side)
{
    er_queue_t *q = &side->rx;

    if((side->id == 0) && (g_er.injected != 0) && (q->next == g_er.inject_slot) && (g_er.delivered == 0)) {
        g_er.delivered = 1;
        g_er.write_protected = g_er.ccs_from_target;
        g_er.read_connected = g_er.side[0].connected;
    }
    q->rd += q->len[q->next];
    q->next++;
    q->taken = 0U;
}

static int32_t er_recv(void *user, uint8_t *data, uint32_t len)
{
    er_side_t *side = (er_side_t *)user;
    er_queue_t *q = &side->rx;
    uint32_t got = 0U;

    while(q->next >= q->count) {
        if((side->poll != 0) || (g_er.side[1 - side->id].finished != 0) || (side->idle >= ER_IDLE_LIMIT)) {
            if(g_er.datagram != 0) {
                /* Polled: nothing has arrived. Blocking: the receive timed out. */
                return (side->poll != 0) ? 0 : TLS_IO_WOULD_BLOCK;
            }
            return (side->poll != 0) ? TLS_IO_WOULD_BLOCK : -1;
        }
        side->idle++;
        er_yield(side->id);
    }
    side->idle = 0U;
    if(g_er.datagram != 0) {
        uint32_t dlen = q->len[q->next];
        if(dlen > len) {
            return -1;
        }
        memcpy(data, &q->data[q->rd], dlen);
        er_record_read(side);
        return (int32_t)dlen;
    }
    /* Stream: serve up to len bytes, crossing record boundaries only between calls. */
    got = q->len[q->next] - q->taken;
    if(got > len) {
        got = len;
    }
    memcpy(data, &q->data[q->rd + q->taken], got);
    q->taken += got;
    /* An oversized record is refused at its header: the rest may never be read. */
    if((side->id == 0) && (g_er.mode == ER_INJECT_OVERSIZE) && (g_er.injected != 0) && (q->next == g_er.inject_slot) &&
       (q->taken >= 5U) && (g_er.delivered == 0)) {
        g_er.delivered = 1;
        g_er.read_connected = side->connected;
    }
    /* The empty record counts as read once its header has been taken. */
    if(q->taken == q->len[q->next]) {
        er_record_read(side);
    }
    return (int32_t)got;
}

static noxtls_return_t er_handshake_once(er_side_t *side)
{
    if((side->end->proto == LB_PROTO_TLS13) || (side->end->proto == LB_PROTO_DTLS13)) {
        return (side->end->role == TLS_ROLE_CLIENT) ? noxtls_tls13_connect(side->end->t13) :
                                                      noxtls_tls13_accept(side->end->t13);
    }
    if(side->poll != 0) {
        return (side->end->role == TLS_ROLE_CLIENT) ? noxtls_tls12_connect_poll(side->end->t12) :
                                                      noxtls_tls12_accept_poll(side->end->t12);
    }
    return (side->end->role == TLS_ROLE_CLIENT) ? noxtls_tls12_connect(side->end->t12) :
                                                  noxtls_tls12_accept(side->end->t12);
}

static int er_waiting(noxtls_return_t rc)
{
    return ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE) ||
            ((g_er.datagram != 0) && (rc == NOXTLS_RETURN_TIMEOUT))) ? 1 : 0;
}

/** Handshake, then one application record from the peer to the target. */
static void er_side_run(er_side_t *side)
{
    static const uint8_t ping[4] = { 'p', 'i', 'n', 'g' };
    uint8_t buf[64];
    uint32_t got = 0U;
    uint32_t round;

    side->rc = er_handshake_once(side);
    for(round = 0U; (round < ER_IDLE_LIMIT) && (er_waiting(side->rc) != 0); round++) {
        er_yield(side->id);
        side->rc = er_handshake_once(side);
    }
    if(side->rc != NOXTLS_RETURN_SUCCESS) {
        return;
    }
    side->connected = 1;
    if(side->id != 0) {
        side->rc = ((side->end->proto == LB_PROTO_TLS13) || (side->end->proto == LB_PROTO_DTLS13)) ? noxtls_tls13_send(side->end->t13, ping, 4U) :
                                                          noxtls_tls12_send(side->end->t12, ping, 4U);
        return;
    }
    round = 0U;
    do {
        got = (uint32_t)sizeof(buf);
        side->rc = ((side->end->proto == LB_PROTO_TLS13) || (side->end->proto == LB_PROTO_DTLS13)) ? noxtls_tls13_recv(side->end->t13, buf, &got) :
                                                          noxtls_tls12_recv(side->end->t12, buf, &got);
        if(er_waiting(side->rc) == 0) {
            break;
        }
        er_yield(side->id);
        round++;
    } while(round < ER_IDLE_LIMIT);
    if((side->rc == NOXTLS_RETURN_SUCCESS) && ((got != 4U) || (memcmp(buf, ping, 4U) != 0))) {
        side->rc = NOXTLS_RETURN_FAILED;
    }
}

#if defined(_WIN32)
static DWORD WINAPI er_thread(LPVOID arg)
#else
static void *er_thread(void *arg)
#endif
{
    er_side_t *side = (er_side_t *)arg;

    ER_LOCK();
    while(s_turn != side->id) {
        ER_WAIT();
    }
    ER_UNLOCK();
    er_side_run(side);
    ER_LOCK();
    side->finished = 1;
    s_turn = 1 - side->id;
    ER_WAKE();
    ER_UNLOCK();
#if defined(_WIN32)
    return 0;
#else
    return NULL;
#endif
}

static int er_run_threads(int first)
{
    int i;
#if defined(_WIN32)
    HANDLE threads[2];
    s_turn = first;
    for(i = 0; i < 2; i++) {
        threads[i] = CreateThread(NULL, 1024U * 1024U, er_thread, &g_er.side[i], 0, NULL);
        if(threads[i] == NULL) {
            return 1;
        }
    }
    (void)WaitForMultipleObjects(2U, threads, TRUE, INFINITE);
    (void)CloseHandle(threads[0]);
    (void)CloseHandle(threads[1]);
#else
    pthread_t threads[2];
    s_turn = first;
    for(i = 0; i < 2; i++) {
        if(pthread_create(&threads[i], NULL, er_thread, &g_er.side[i]) != 0) {
            return 1;
        }
    }
    (void)pthread_join(threads[0], NULL);
    (void)pthread_join(threads[1], NULL);
#endif
    return 0;
}

typedef struct
{
    lb_proto_t proto;
    tls_role_t target;
    int poll;
    int resume;             /* abbreviated handshake: the server changes cipher spec first */
    uint32_t short_len;
    uint8_t wrong_message;
    uint32_t over_len;
    uint8_t mfl;            /* TLS 1.2: max_fragment_length code of the client (0 = off) */
} er_case_t;

/** One handshake with the empty record at position @p at; the pair is left for inspection. */
static int er_attempt(const er_case_t *tc, lb_pair_t *pair, er_inject_t mode, uint32_t at)
{
    lb_cfg_t cfg;
    int i;

    lb_cfg_default(&cfg, tc->proto);
    if(tc->resume == 0) {
        /* Full handshake with client authentication: the most steps. */
        cfg.client_auth = 2;
        cfg.client_cert = LB_AUTH_ECDSA;
    }
    cfg.max_fragment_code = tc->mfl;
    LB_RUN(lb_pair_init(pair, &cfg));

    memset(&g_er, 0, sizeof(g_er));
    g_er.dtls13 = (tc->proto == LB_PROTO_DTLS13) ? 1 : 0;
    g_er.dtls = ((tc->proto == LB_PROTO_DTLS12) || (g_er.dtls13 != 0)) ? 1 : 0;
    g_er.short_len = tc->short_len;
    g_er.wrong_message = tc->wrong_message;
    g_er.over_len = tc->over_len;
    g_er.datagram = g_er.dtls;
    g_er.mode = mode;
    g_er.at = at;
    g_er.side[0].end = (tc->target == TLS_ROLE_CLIENT) ? &pair->client : &pair->server;
    g_er.side[1].end = (tc->target == TLS_ROLE_CLIENT) ? &pair->server : &pair->client;
    for(i = 0; i < 2; i++) {
        er_side_t *side = &g_er.side[i];
        tls_context_t *base = lb_end_base(side->end);

        side->id = i;
        side->poll = tc->poll;
        LB_CHECK_OK(noxtls_tls_set_io_callbacks(base, er_send, er_recv, side));
        if(g_er.dtls == 0) {
            LB_CHECK_OK(noxtls_tls_set_io_mode(base, (tc->poll != 0) ? TLS_IO_MODE_NON_BLOCKING :
                                                                       TLS_IO_MODE_BLOCKING));
        }
    }
    /* The client speaks first. */
    LB_RUN(er_run_threads((tc->target == TLS_ROLE_CLIENT) ? 0 : 1));
    LB_CHECK(g_er.bad == 0);
    return 0;
}

/** The target failed on the empty record with exactly one fatal alert. */
static int er_check_alert(const er_case_t *tc, lb_pair_t *pair)
{
    noxtls_tls_alert_info_t sent;
    uint32_t header = (tc->proto == LB_PROTO_DTLS12) ? 13U : 5U;

    if(getenv("LB_VERBOSE") != NULL) {
        noxtls_tls_alert_info_t info = { 0U, 0U, 0U };
        (void)noxtls_tls_get_last_alert_sent(lb_end_base(g_er.side[0].end), &info);
        lb_log("rc=%d delivered=%d records_sent_after=%u alert=%u/%u/%u", (int)g_er.side[0].rc, g_er.delivered,
               g_er.sent_after, info.valid, info.level, info.description);
    }
    LB_CHECK(g_er.delivered != 0);
    LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_BAD_DATA);
    LB_CHECK_EQ(g_er.sent_after, 1U);
    LB_CHECK_OK(noxtls_tls_get_last_alert_sent(lb_end_base(g_er.side[0].end), &sent));
    LB_CHECK_EQ(sent.valid, 1);
    LB_CHECK_EQ(sent.level, TLS_ALERT_LEVEL_FATAL);
    if(tc->proto == LB_PROTO_TLS13) {
        LB_CHECK((sent.description == TLS_ALERT_UNEXPECTED_MESSAGE) || (sent.description == TLS_ALERT_DECODE_ERROR));
        return 0;
    }
    LB_CHECK_EQ(sent.description, TLS_ALERT_UNEXPECTED_MESSAGE);
    LB_CHECK_EQ(g_er.alert_wire[0], TLS_RECORD_ALERT);
    if(g_er.write_protected == 0) {
        LB_CHECK_EQ(g_er.alert_wire_len, header + 2U);
        LB_CHECK_EQ(g_er.alert_wire[header], TLS_ALERT_LEVEL_FATAL);
        LB_CHECK_EQ(g_er.alert_wire[header + 1U], TLS_ALERT_UNEXPECTED_MESSAGE);
    } else {
        LB_CHECK(g_er.alert_wire_len > (header + 2U));
    }
    (void)pair;
    return 0;
}

/** A resumption case needs a first handshake that leaves a session behind. */
static int er_prime(const er_case_t *tc)
{
    lb_pair_t pair;

    noxtls_tls12_session_stores_clear();
    if(tc->resume != 0) {
        LB_RUN(er_attempt(tc, &pair, ER_INJECT_NONE, 0U));
        LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_SUCCESS);
        lb_pair_free(&pair);
    }
    return 0;
}

/** Whether record @p at towards the target is sealed (it follows the peer's ChangeCipherSpec). */
static int er_is_protected(const er_case_t *tc, uint32_t at, int *protected_record)
{
    lb_pair_t pair;
    uint32_t i;
    uint32_t off = 0U;
    int ccs = 0;

    LB_RUN(er_prime(tc));
    LB_RUN(er_attempt(tc, &pair, ER_INJECT_NONE, 0U));
    *protected_record = 0;
    for(i = 0U; i <= at; i++) {
        uint8_t type = g_er.side[0].rx.data[off];
        *protected_record = ((ccs != 0) && ((type == TLS_RECORD_HANDSHAKE) ||
                                            (type == TLS_RECORD_APPLICATION_DATA))) ? 1 : 0;
        if(type == TLS_RECORD_CHANGE_CIPHER_SPEC) {
            ccs = 1;
        }
        off += g_er.side[0].rx.len[i];
    }
    lb_pair_free(&pair);
    return 0;
}

/**
 * The peer's fatal alert arrives before record @p at. It is never answered: the target records
 * it, and either ends the handshake or (DTLS, unauthenticated) discards it.
 */
static int er_check_peer_alert(const er_case_t *tc, uint32_t at, int protected_record)
{
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    noxtls_tls_alert_info_t got = { 0U, 0U, 0U };
    tls_context_t *base = lb_end_base(g_er.side[0].end);

    (void)noxtls_tls_get_last_alert_sent(base, &sent);
    (void)noxtls_tls_get_last_alert_received(base, &got);
    if(getenv("LB_VERBOSE") != NULL) {
        lb_log("record %u: rc=%d alert sent=%u/%u/%u received=%u/%u/%u", at, (int)g_er.side[0].rc,
               sent.valid, sent.level, sent.description, got.valid, got.level, got.description);
    }
    LB_CHECK(g_er.delivered != 0);
    LB_CHECK_EQ(sent.valid, 0);
    if((tc->proto == LB_PROTO_DTLS13) && (protected_record == 0)) {
        /* Unprotected, so anyone can send it: a server records it and keeps waiting. */
        LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_SUCCESS);
        if(tc->target == TLS_ROLE_SERVER) {
            LB_CHECK_EQ(got.valid, 1);
            LB_CHECK_EQ(got.description, TLS_ALERT_HANDSHAKE_FAILURE);
        }
    } else if(tc->proto != LB_PROTO_DTLS12) {
        LB_CHECK(g_er.side[0].rc != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(g_er.sent_after, 0U);
        LB_CHECK_EQ(got.valid, 1);
        LB_CHECK_EQ(got.description, TLS_ALERT_HANDSHAKE_FAILURE);
    } else {
        /* MISRA 15.7: DTLS 1.2 may discard it */
    }
    return 0;
}

/** TLS 1.3: whether record or datagram @p at towards the target is protected. */
static int er_is_protected13(const er_case_t *tc, uint32_t at, int *protected_record)
{
    lb_pair_t pair;
    uint32_t i;
    uint32_t off = 0U;
    uint8_t first;

    LB_RUN(er_attempt(tc, &pair, ER_INJECT_NONE, 0U));
    for(i = 0U; i < at; i++) {
        off += g_er.side[0].rx.len[i];
    }
    first = g_er.side[0].rx.data[off];
    *protected_record = (tc->proto == LB_PROTO_DTLS13) ? (((first & 0xE0U) == 0x20U) ? 1 : 0)
                                                       : ((first == TLS_RECORD_APPLICATION_DATA) ? 1 : 0);
    lb_pair_free(&pair);
    return 0;
}

static int er_alert_sweep(const er_case_t *tc)
{
    lb_pair_t pair;
    uint32_t records;
    uint32_t at;
    uint32_t failed = 0U;
    uint32_t sealed = 0U;

    LB_RUN(er_prime(tc));
    LB_RUN(er_attempt(tc, &pair, ER_INJECT_NONE, 0U));
    LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_SUCCESS);
    records = g_er.seen;
    lb_pair_free(&pair);

    /* Every position is tried, so one run lists every step that answers an alert. */
    for(at = 0U; at < records; at++) {
        int protected_record = 0;

        if((tc->proto == LB_PROTO_TLS13) || (tc->proto == LB_PROTO_DTLS13)) {
            LB_RUN(er_is_protected13(tc, at, &protected_record));
            /* TLS 1.3 refuses a plaintext alert once it has keys: only the first is plaintext. */
            if((protected_record == 0) && (at != 0U) && (tc->proto == LB_PROTO_TLS13)) {
                continue;
            }
            sealed += (uint32_t)protected_record;
        } else {
            LB_RUN(er_is_protected(tc, at, &protected_record));
        }
        LB_RUN(er_prime(tc));
        LB_RUN(er_attempt(tc, &pair, (protected_record != 0) ? ER_INJECT_SEALED_ALERT : ER_INJECT_ALERT, at));
        if(er_check_peer_alert(tc, at, protected_record) != 0) {
            lb_log("peer alert before record %u of %u (protected=%d)", at, records, protected_record);
            failed++;
        }
        lb_pair_free(&pair);
    }
    noxtls_tls12_session_stores_clear();
    if((tc->proto == LB_PROTO_TLS13) || (tc->proto == LB_PROTO_DTLS13)) {
        LB_CHECK(sealed >= 2U); /* a later handshake step and the application data, at least */
    }
    LB_CHECK_EQ(failed, 0U);
    return 0;
}

/**
 * RFC 6347 4.1.2.7 and RFC 9147 4.5.2: an unprotected record that cannot hold a handshake
 * fragment is discarded at every step; the handshake completes and nothing is sent about it.
 */
static int er_short_sweep(lb_proto_t proto, tls_role_t target, int poll)
{
    /* An empty DTLS 1.2 record is answered (the TLS rule); DTLS 1.3 discards that one too. */
    static const uint32_t k_lengths[] = { 0U, 1U, 11U };
    er_case_t tc;
    lb_pair_t pair;
    uint32_t i;

    memset(&tc, 0, sizeof(tc));
    tc.proto = proto;
    tc.target = target;
    tc.poll = poll;
    LB_RUN(lb_trust_ec_root());
    for(i = (proto == LB_PROTO_DTLS13) ? 0U : 1U; i < 3U; i++) {
        uint32_t records;
        uint32_t at;

        tc.short_len = k_lengths[i];
        LB_RUN(er_attempt(&tc, &pair, ER_INJECT_NONE, 0U));
        LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_SUCCESS);
        records = g_er.seen;
        lb_pair_free(&pair);
        LB_CHECK(records >= 3U);
        for(at = 0U; at < records; at++) {
            noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };

            LB_RUN(er_attempt(&tc, &pair, ER_INJECT_SHORT, at));
            (void)noxtls_tls_get_last_alert_sent(lb_end_base(g_er.side[0].end), &sent);
            if((g_er.delivered == 0) || (g_er.side[0].rc != NOXTLS_RETURN_SUCCESS) || (sent.valid != 0U)) {
                lb_log("%u-byte record before datagram %u of %u: rc=%d delivered=%d alert=%u/%u", tc.short_len, at,
                       records, (int)g_er.side[0].rc, g_er.delivered, sent.valid, sent.description);
                return 1;
            }
            lb_pair_free(&pair);
        }
    }
    lb_trust_clear();
    return 0;
}

/**
 * Issue 320: a plaintext alert received once the target has handshake keys is the peer's alert.
 * It is recorded, nothing is sent and the handshake ends. (After the handshake NX-B11 applies:
 * an unprotected alert cannot close an established connection gracefully.)
 */
static int er_plain_alert_sweep(lb_proto_t proto, tls_role_t target, int poll)
{
    er_case_t tc;
    lb_pair_t pair;
    uint32_t records;
    uint32_t at;
    uint32_t tried = 0U;
    uint32_t failed = 0U;

    memset(&tc, 0, sizeof(tc));
    tc.proto = proto;
    tc.target = target;
    tc.poll = poll;
    LB_RUN(lb_trust_ec_root());
    LB_RUN(er_attempt(&tc, &pair, ER_INJECT_NONE, 0U));
    LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_SUCCESS);
    records = g_er.seen;
    lb_pair_free(&pair);

    for(at = 0U; at < records; at++) {
        noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
        noxtls_tls_alert_info_t got = { 0U, 0U, 0U };
        int protected_record = 0;

        /* A position ahead of a protected record: the target has its handshake keys. */
        LB_RUN(er_is_protected13(&tc, at, &protected_record));
        if(protected_record == 0) {
            continue;
        }
        LB_RUN(er_attempt(&tc, &pair, ER_INJECT_ALERT, at));
        (void)noxtls_tls_get_last_alert_sent(lb_end_base(g_er.side[0].end), &sent);
        (void)noxtls_tls_get_last_alert_received(lb_end_base(g_er.side[0].end), &got);
        if(g_er.read_connected == 0) {
            int bad = ((g_er.delivered == 0) || (sent.valid != 0U)) ? 1 : 0;

            /* DTLS may also discard it: an unprotected record of an old epoch. */
            if(proto == LB_PROTO_TLS13) {
                bad |= ((g_er.side[0].rc == NOXTLS_RETURN_SUCCESS) || (g_er.sent_after != 0U) ||
                        (got.valid == 0U) || (got.description != TLS_ALERT_HANDSHAKE_FAILURE)) ? 1 : 0;
            }
            if(bad != 0) {
                lb_log("plaintext alert before record %u of %u: rc=%d sent=%u/%u received=%u/%u", at, records,
                       (int)g_er.side[0].rc, sent.valid, sent.description, got.valid, got.description);
                failed++;
            }
            tried++;
        }
        lb_pair_free(&pair);
    }
    lb_trust_clear();
    LB_CHECK(tried >= 1U);
    LB_CHECK_EQ(failed, 0U);
    return 0;
}

/* ---- A ClientHello split over records (issue 320) --------------------------- */

typedef enum
{
    ER_HELLO_TLS13 = 0,     /* noxtls_tls13_accept() */
    ER_HELLO_AUTO,          /* tls_accept_auto() */
    ER_HELLO_UNIFIED        /* the unified connection API */
} er_hello_server_t;

/**
 * The first bytes of a ClientHello, unless @p split is 0, then one record of @p type. An alert
 * is recorded and nothing is sent; anything else is answered with unexpected_message.
 */
static int er_hello_continuation(er_hello_server_t server, int split, uint8_t type, uint32_t body_len)
{
    static const uint8_t first[13] = { TLS_RECORD_HANDSHAKE, 3U, 1U, 0U, 8U,
                                       TLS_HANDSHAKE_CLIENT_HELLO, 0U, 0U, 100U, 3U, 3U, 0U, 0U };
    static tls12_context_t t12;
    static uint8_t reply[64];
    uint8_t next[7] = { 0U, 3U, 3U, 0U, 0U, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE };
    noxtls_tls_alert_info_t got = { 0U, 0U, 0U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    tls_context_t base_ctx;
    tls_context_t *base = NULL;
    uint16_t version = 0U;
    noxtls_return_t rc;
    int32_t replied;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    if(server == ER_HELLO_UNIFIED) {
        cfg.server_proto_override = 1;
        cfg.server_proto = LB_PROTO_UNIFIED;
        cfg.server_auth = LB_AUTH_RSA;
    }
    LB_RUN(lb_pair_init(&pair, &cfg));
    next[0] = type;
    next[4] = (uint8_t)body_len;
    if(split != 0) {
        LB_CHECK_EQ(lb_io_send(&pair.link->client_port, first, (uint32_t)sizeof(first)), (long)sizeof(first));
    }
    LB_CHECK_EQ(lb_io_send(&pair.link->client_port, next, 5U + body_len), (long)(5U + body_len));

    if(server == ER_HELLO_UNIFIED) {
        base = &pair.server.uni->base;
        rc = noxtls_tls_connection_handshake(pair.server.uni);
    } else if(server == ER_HELLO_AUTO) {
        LB_CHECK_OK(noxtls_tls12_context_init(&t12, TLS_ROLE_SERVER));
        LB_CHECK_OK(noxtls_tls_context_init(&base_ctx, TLS_ROLE_SERVER, TLS_VERSION_1_2));
        LB_CHECK_OK(noxtls_tls_set_io_callbacks(&base_ctx, lb_io_send, lb_io_recv, &pair.link->server_port));
        LB_CHECK_OK(noxtls_tls_set_io_mode(&base_ctx, TLS_IO_MODE_NON_BLOCKING));
        base = &base_ctx;
        rc = tls_accept_auto(&base_ctx, NULL, NULL, &t12, pair.server.t13, &version);
    } else {
        base = lb_end_base(&pair.server);
        rc = noxtls_tls13_accept(pair.server.t13);
    }
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    (void)noxtls_tls_get_last_alert_received(base, &got);
    replied = lb_io_recv(&pair.link->client_port, reply, (uint32_t)sizeof(reply));
    if(type == TLS_RECORD_ALERT) {
        LB_CHECK_EQ(replied, TLS_IO_WOULD_BLOCK);
        LB_CHECK_EQ(got.valid, 1);
        LB_CHECK_EQ(got.description, TLS_ALERT_HANDSHAKE_FAILURE);
    } else {
        LB_CHECK_EQ(replied, 7);
        LB_CHECK_EQ(reply[0], TLS_RECORD_ALERT);
        LB_CHECK_EQ(reply[6], TLS_ALERT_UNEXPECTED_MESSAGE);
    }
    if(server == ER_HELLO_AUTO) {
        (void)noxtls_tls12_context_free(&t12);
    }
    lb_pair_free(&pair);
    return 0;
}

static int er_hello_cases(er_hello_server_t server)
{
    int failed = 0;

    failed += er_hello_continuation(server, 1, TLS_RECORD_ALERT, 2U);
    failed += er_hello_continuation(server, 0, TLS_RECORD_ALERT, 2U);
    failed += er_hello_continuation(server, 1, TLS_RECORD_APPLICATION_DATA, 2U);
    failed += er_hello_continuation(server, 1, TLS_RECORD_CHANGE_CIPHER_SPEC, 1U);
    failed += er_hello_continuation(server, 1, TLS_RECORD_HANDSHAKE, 0U);
    LB_CHECK_EQ(failed, 0);
    return 0;
}

static int t_hello_tls13(void) { return er_hello_cases(ER_HELLO_TLS13); }
static int t_hello_auto(void) { return er_hello_cases(ER_HELLO_AUTO); }
static int t_hello_unified(void) { return er_hello_cases(ER_HELLO_UNIFIED); }

/*
 * Issue 321: the client's ServerHello is cut short by a record of @p type. It answers with
 * exactly one fatal unexpected_message. @p wait: the client first sees the fragment alone.
 */
static int er_server_hello_continuation(uint8_t type, uint32_t body_len, int wait)
{
    static uint8_t first[5U + 40U];
    static uint8_t reply[64];
    uint8_t next[7] = { 0U, 3U, 3U, 0U, 0U, 1U, 1U };
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    int32_t replied;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls13_connect(pair.client.t13), NOXTLS_RETURN_WANT_READ);
    LB_CHECK_EQ(noxtls_tls13_accept(pair.server.t13), NOXTLS_RETURN_WANT_READ);
    /* Keep the first 40 bytes of the ServerHello, in a record of their own. */
    LB_CHECK(lb_link_pending(pair.link, 1) > (uint32_t)sizeof(first));
    memcpy(first, &pair.link->to_client.data[pair.link->to_client.rd], sizeof(first));
    first[3] = 0U;
    first[4] = 40U;
    pair.link->to_client.wr = pair.link->to_client.rd;
    LB_CHECK_EQ(lb_io_send(&pair.link->server_port, first, (uint32_t)sizeof(first)), (long)sizeof(first));
    if(wait != 0) {
        LB_CHECK_EQ(noxtls_tls13_connect(pair.client.t13), NOXTLS_RETURN_WANT_READ);
    }
    next[0] = type;
    next[4] = (uint8_t)body_len;
    LB_CHECK_EQ(lb_io_send(&pair.link->server_port, next, 5U + body_len), (long)(5U + body_len));

    rc = noxtls_tls13_connect(pair.client.t13);
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(&pair.client), &sent);
    LB_CHECK_EQ(sent.valid, 1);
    LB_CHECK_EQ(sent.description, TLS_ALERT_UNEXPECTED_MESSAGE);
    /* The server has read the ClientHello: all that is queued for it is the one alert. */
    replied = lb_io_recv(&pair.link->server_port, reply, (uint32_t)sizeof(reply));
    LB_CHECK_EQ(replied, 7);
    LB_CHECK_EQ(reply[0], TLS_RECORD_ALERT);
    LB_CHECK_EQ(reply[5], TLS_ALERT_LEVEL_FATAL);
    LB_CHECK_EQ(reply[6], TLS_ALERT_UNEXPECTED_MESSAGE);
    lb_pair_free(&pair);
    return 0;
}

static int t_server_hello_continuation(void)
{
    int failed = 0;
    int wait;

    LB_RUN(lb_trust_ec_root());
    for(wait = 0; wait < 2; wait++) {
        failed += er_server_hello_continuation(TLS_RECORD_APPLICATION_DATA, 2U, wait);
        failed += er_server_hello_continuation(TLS_RECORD_CHANGE_CIPHER_SPEC, 1U, wait);
        failed += er_server_hello_continuation(99U, 2U, wait);
        failed += er_server_hello_continuation(TLS_RECORD_HANDSHAKE, 0U, wait);
    }
    lb_trust_clear();
    LB_CHECK_EQ(failed, 0);
    return 0;
}

/* ---- The first server record a TLS 1.3 client reads (issue 322) ------------- */

typedef enum
{
    SH_RAW_TYPE = 0,        /* a record of another type */
    SH_OTHER_MESSAGE,       /* a handshake message of another type */
    SH_SHORT,               /* a ServerHello too short to hold its fields */
    SH_SESSION_ID,          /* legacy_session_id_echo runs past the message */
    SH_NO_EXT_LEN,          /* the message ends before the extension list */
    SH_HALF_EXT_LEN,        /* one byte of the extension list length */
    SH_VERSIONS_LENGTH,     /* supported_versions of one byte */
    SH_NO_VERSIONS,         /* a TLS 1.3 suite without supported_versions */
    SH_SHORT_KEY_SHARE,     /* a key_share of two bytes */
    SH_SECOND_HRR,          /* HelloRetryRequest twice */
    SH_OVERSIZE             /* a record longer than 2^14 + 256 */
} sh_kind_t;

typedef struct
{
    const char *name;
    sh_kind_t kind;
    uint8_t type;           /* SH_RAW_TYPE: record type; SH_OTHER_MESSAGE: message type */
    uint32_t length;        /* SH_RAW_TYPE: record length; SH_OTHER_MESSAGE: body length */
    uint8_t alert;
} sh_case_t;

/* A ServerHello (or HelloRetryRequest) record echoing @p sid; returns its length. */
static uint32_t sh_build(uint8_t *out, const uint8_t *sid, sh_kind_t kind)
{
    static const uint8_t hrr_random[32] = {
        0xCFU, 0x21U, 0xADU, 0x74U, 0xE5U, 0x9AU, 0x61U, 0x11U, 0xBEU, 0x1DU, 0x8CU, 0x02U, 0x1EU, 0x65U,
        0xB8U, 0x91U, 0xC2U, 0xA2U, 0x11U, 0x16U, 0x7AU, 0xBBU, 0x8CU, 0x5EU, 0x07U, 0x9EU, 0x09U, 0xE2U,
        0xC8U, 0xA8U, 0x33U, 0x9CU
    };
    static const uint8_t versions[6] = { 0U, 43U, 0U, 2U, 3U, 4U };
    static const uint8_t short_versions[5] = { 0U, 43U, 0U, 1U, 3U };
    static const uint8_t cookie[10] = { 0U, 44U, 0U, 6U, 0U, 4U, 1U, 2U, 3U, 4U };
    static const uint8_t short_key_share[6] = { 0U, 51U, 0U, 2U, 0U, 29U };
    uint32_t o = 9U;
    uint32_t ext;

    out[o++] = 3U;
    out[o++] = 3U;
    if(kind == SH_SECOND_HRR) {
        memcpy(&out[o], hrr_random, 32U);
    } else {
        lb_fill_pattern(&out[o], 32U, 0x322U);
    }
    o += 32U;
    out[o++] = (kind == SH_SESSION_ID) ? 200U : 32U;
    memcpy(&out[o], sid, 32U);
    o += 32U;
    out[o++] = 0x13U;
    out[o++] = 0x01U;
    out[o++] = 0U;
    if(kind == SH_HALF_EXT_LEN) {
        out[o++] = 0U;
    } else if(kind != SH_NO_EXT_LEN) {
        ext = o;
        o += 2U;
        if(kind == SH_VERSIONS_LENGTH) {
            memcpy(&out[o], short_versions, sizeof(short_versions));
            o += (uint32_t)sizeof(short_versions);
        } else if(kind != SH_NO_VERSIONS) {
            memcpy(&out[o], versions, sizeof(versions));
            o += (uint32_t)sizeof(versions);
        }
        if(kind == SH_SECOND_HRR) {
            memcpy(&out[o], cookie, sizeof(cookie));
            o += (uint32_t)sizeof(cookie);
        } else {
            memcpy(&out[o], short_key_share, sizeof(short_key_share));
            o += (uint32_t)sizeof(short_key_share);
        }
        out[ext] = 0U;
        out[ext + 1U] = (uint8_t)(o - ext - 2U);
    }
    out[0] = TLS_RECORD_HANDSHAKE;
    out[1] = 3U;
    out[2] = 3U;
    out[3] = 0U;
    out[4] = (uint8_t)(o - 5U);
    out[5] = TLS_HANDSHAKE_SERVER_HELLO;
    out[6] = 0U;
    out[7] = 0U;
    out[8] = (uint8_t)(o - 9U);
    return o;
}

/* The client answers the first server record with exactly one fatal alert. */
static int sh_case(const sh_case_t *tc)
{
    static uint8_t rec[20000];
    static uint8_t hello[1024];
    uint8_t sid[32];
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    noxtls_return_t rc;
    uint32_t len = 0U;
    uint32_t off = 0U;
    uint32_t alerts = 0U;
    uint8_t wire = 0U;
    int32_t got;
    int failed = 0;

    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls13_connect(pair.client.t13), NOXTLS_RETURN_WANT_READ);
    got = lb_io_recv(&pair.link->server_port, hello, (uint32_t)sizeof(hello));
    LB_CHECK(got > 76);
    LB_CHECK_EQ(hello[43], 32);
    memcpy(sid, &hello[44], sizeof(sid));
    /* A ClientHello with post-quantum key shares is longer than the buffer: take all of it. */
    while(lb_io_recv(&pair.link->server_port, hello, (uint32_t)sizeof(hello)) > 0) {
    }
    LB_CHECK_EQ(lb_link_pending(pair.link, 0), 0U);

    memset(rec, 0, sizeof(rec));
    if(tc->kind == SH_RAW_TYPE) {
        len = 5U + tc->length;
        rec[0] = tc->type;
        rec[5] = 2U; /* a bad ChangeCipherSpec payload, or any data */
    } else if(tc->kind == SH_OTHER_MESSAGE) {
        len = 9U + tc->length;
        rec[0] = TLS_RECORD_HANDSHAKE;
        rec[5] = tc->type;
        rec[8] = (uint8_t)tc->length;
    } else if(tc->kind == SH_SHORT) {
        len = 19U;
        rec[0] = TLS_RECORD_HANDSHAKE;
        rec[5] = TLS_HANDSHAKE_SERVER_HELLO;
        rec[8] = 10U;
    } else if(tc->kind == SH_OVERSIZE) {
        len = 5U + 16385U;
        rec[0] = TLS_RECORD_HANDSHAKE;
    } else {
        len = sh_build(rec, sid, tc->kind);
    }
    if(tc->kind != SH_SECOND_HRR) {
        rec[1] = 3U;
        rec[2] = 3U;
        rec[3] = (uint8_t)((len - 5U) >> 8U);
        rec[4] = (uint8_t)(len - 5U);
    }
    LB_CHECK_EQ(lb_io_send(&pair.link->server_port, rec, len), (long)len);
    rc = noxtls_tls13_connect(pair.client.t13);
    if(tc->kind == SH_SECOND_HRR) {
        LB_CHECK_EQ(rc, NOXTLS_RETURN_WANT_READ);
        /* The second ClientHello is on its way; drop it and ask again. */
        while(lb_io_recv(&pair.link->server_port, hello, (uint32_t)sizeof(hello)) > 0) {
        }
        LB_CHECK_EQ(lb_io_send(&pair.link->server_port, rec, len), (long)len);
        rc = noxtls_tls13_connect(pair.client.t13);
    }

    /* Everything queued for the server after that: one plaintext alert, perhaps a CCS. */
    got = lb_io_recv(&pair.link->server_port, rec, (uint32_t)sizeof(rec));
    while((got > 0) && ((off + 5U) <= (uint32_t)got)) {
        if(rec[off] == TLS_RECORD_ALERT) {
            alerts++;
            wire = rec[off + 6U];
        }
        off += 5U + (((uint32_t)rec[off + 3U] << 8U) | (uint32_t)rec[off + 4U]);
    }
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(&pair.client), &sent);
    if((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_WANT_READ) || (alerts != 1U) ||
       (wire != tc->alert) || (sent.valid == 0U) || (sent.description != tc->alert)) {
        lb_log("%s: rc=%d alerts=%u sent=%u/%u expected %u", tc->name, (int)rc, alerts, sent.valid,
               sent.description, tc->alert);
        failed = 1;
    }
    lb_pair_free(&pair);
    return failed;
}

static int t_first_server_record(void)
{
    static const sh_case_t cases[] = {
        { "application data", SH_RAW_TYPE, TLS_RECORD_APPLICATION_DATA, 40U, TLS_ALERT_UNEXPECTED_MESSAGE },
        { "unknown record type", SH_RAW_TYPE, 99U, 4U, TLS_ALERT_UNEXPECTED_MESSAGE },
        { "bad ChangeCipherSpec", SH_RAW_TYPE, TLS_RECORD_CHANGE_CIPHER_SPEC, 1U, TLS_ALERT_UNEXPECTED_MESSAGE },
        { "another message", SH_OTHER_MESSAGE, TLS_HANDSHAKE_CERTIFICATE, 46U, TLS_ALERT_UNEXPECTED_MESSAGE },
        { "another short message", SH_OTHER_MESSAGE, TLS_HANDSHAKE_ENCRYPTED_EXTENSIONS, 2U,
          TLS_ALERT_UNEXPECTED_MESSAGE },
        { "short ServerHello", SH_SHORT, 0U, 0U, TLS_ALERT_DECODE_ERROR },
        { "session id", SH_SESSION_ID, 0U, 0U, TLS_ALERT_DECODE_ERROR },
        /* No extension block at all is TLS 1.2, where a TLS 1.3 suite is not allowed. */
        { "no extension block", SH_NO_EXT_LEN, 0U, 0U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "half an extension length", SH_HALF_EXT_LEN, 0U, 0U, TLS_ALERT_DECODE_ERROR },
        { "supported_versions length", SH_VERSIONS_LENGTH, 0U, 0U, TLS_ALERT_DECODE_ERROR },
        { "no supported_versions", SH_NO_VERSIONS, 0U, 0U, TLS_ALERT_ILLEGAL_PARAMETER },
        { "short key_share", SH_SHORT_KEY_SHARE, 0U, 0U, TLS_ALERT_DECODE_ERROR },
        { "second HelloRetryRequest", SH_SECOND_HRR, 0U, 0U, TLS_ALERT_UNEXPECTED_MESSAGE },
        { "oversized record", SH_OVERSIZE, 0U, 0U, TLS_ALERT_RECORD_OVERFLOW },
    };
    uint32_t i;
    int failed = 0;

    LB_RUN(lb_trust_ec_root());
    for(i = 0U; i < (uint32_t)(sizeof(cases) / sizeof(cases[0])); i++) {
        failed += sh_case(&cases[i]);
    }
    lb_trust_clear();
    LB_CHECK_EQ(failed, 0);
    return 0;
}

/*
 * Issue 323: a sealed message of another type where each step expects its own gets exactly one
 * fatal unexpected_message (RFC 8446 4).
 */
static int er_wrong_message(tls_role_t target, uint32_t steps)
{
    /* KeyUpdate (refused by the message reader); the others reach the step's own check. */
    static const uint8_t k_types[] = { 24U, TLS_HANDSHAKE_CLIENT_HELLO, TLS_HANDSHAKE_SERVER_HELLO, 4U };
    er_case_t tc;
    lb_pair_t pair;
    uint32_t records;
    uint32_t t;
    uint32_t at;
    uint32_t tried = 0U;
    int failed = 0;

    memset(&tc, 0, sizeof(tc));
    tc.proto = LB_PROTO_TLS13;
    tc.target = target;
    LB_RUN(lb_trust_ec_root());
    LB_RUN(er_attempt(&tc, &pair, ER_INJECT_NONE, 0U));
    records = g_er.seen;
    lb_pair_free(&pair);
    for(t = 0U; t < (uint32_t)sizeof(k_types); t++) {
        tc.wrong_message = k_types[t];
        for(at = 0U; at < records; at++) {
            noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
            int protected_record = 0;

            LB_RUN(er_is_protected13(&tc, at, &protected_record));
            if(protected_record == 0) {
                continue;
            }
            LB_RUN(er_attempt(&tc, &pair, ER_INJECT_SEALED_WRONG, at));
            (void)noxtls_tls_get_last_alert_sent(lb_end_base(g_er.side[0].end), &sent);
            if(g_er.read_connected == 0) {
                if((g_er.delivered == 0) || (g_er.side[0].rc == NOXTLS_RETURN_SUCCESS) || (g_er.sent_after != 1U) ||
                   (sent.valid == 0U) || (sent.level != TLS_ALERT_LEVEL_FATAL) ||
                   (sent.description != TLS_ALERT_UNEXPECTED_MESSAGE)) {
                    lb_log("type %u as record %u of %u: rc=%d records sent=%u alert=%u/%u", tc.wrong_message, at,
                           records, (int)g_er.side[0].rc, g_er.sent_after, sent.valid, sent.description);
                    failed++;
                }
                tried++;
            }
            lb_pair_free(&pair);
        }
    }
    lb_trust_clear();
    LB_CHECK_EQ(tried, steps * (uint32_t)sizeof(k_types));
    LB_CHECK_EQ(failed, 0);
    return 0;
}

/* EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and Finished. */
static int t_wrong_message_client(void) { return er_wrong_message(TLS_ROLE_CLIENT, 5U); }
/* The client's Certificate, CertificateVerify and Finished. */
static int t_wrong_message_server(void) { return er_wrong_message(TLS_ROLE_SERVER, 3U); }

/* ---- Record size limits on receive (issue 325) ------------------------------ */

typedef enum
{
    ER_EVERY_POSITION = 0,
    ER_PLAINTEXT_POSITIONS,
    ER_PROTECTED_POSITIONS
} er_positions_t;

/*
 * A record of @p length bytes before every record from @p first on that the target reads before it
 * is connected, plaintext or protected: refused with one record_overflow. @p positions: every
 * one, only those before the peer's keys (a protected record may be longer), or only those
 * after them.
 */
static int er_oversize_sweep(er_case_t *tc, uint32_t length, uint32_t first, er_positions_t positions)
{
    lb_pair_t pair;
    uint32_t records;
    uint32_t at;
    uint32_t tried = 0U;
    uint32_t failed = 0U;

    tc->over_len = length;
    LB_RUN(er_attempt(tc, &pair, ER_INJECT_NONE, 0U));
    LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_SUCCESS);
    records = g_er.seen;
    lb_pair_free(&pair);
    for(at = first; at < records; at++) {
        noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
        int protected_record = 0;

        if(positions != ER_EVERY_POSITION) {
            LB_RUN((tc->proto == LB_PROTO_TLS13) ? er_is_protected13(tc, at, &protected_record)
                                                 : er_is_protected(tc, at, &protected_record));
            if(protected_record != ((positions == ER_PROTECTED_POSITIONS) ? 1 : 0)) {
                continue;
            }
        }
        LB_RUN(er_attempt(tc, &pair, ER_INJECT_OVERSIZE, at));
        (void)noxtls_tls_get_last_alert_sent(lb_end_base(g_er.side[0].end), &sent);
        if(g_er.read_connected == 0) {
            if((g_er.delivered == 0) || (g_er.side[0].rc == NOXTLS_RETURN_SUCCESS) || (g_er.sent_after != 1U) ||
               (sent.valid == 0U) || (sent.description != TLS_ALERT_RECORD_OVERFLOW)) {
                lb_log("%u bytes before record %u of %u: rc=%d records sent=%u alert=%u/%u", length, at, records,
                       (int)g_er.side[0].rc, g_er.sent_after, sent.valid, sent.description);
                failed++;
            }
            tried++;
        }
        lb_pair_free(&pair);
    }
    LB_CHECK(tried >= 1U);
    LB_CHECK_EQ(failed, 0U);
    return 0;
}

static int er_record_limits(lb_proto_t proto, tls_role_t target, int poll)
{
    er_case_t tc;
    uint32_t wire = (proto == LB_PROTO_TLS13) ? (16384U + 256U) : (16384U + 2048U);

    memset(&tc, 0, sizeof(tc));
    tc.proto = proto;
    tc.target = target;
    tc.poll = poll;
    LB_RUN(lb_trust_ec_root());
    /* Plaintext: 2^14 (RFC 8446 5.1, RFC 5246 6.2.1). */
    LB_RUN(er_oversize_sweep(&tc, 16385U, 0U, ER_PLAINTEXT_POSITIONS));
    /* Protected: the ciphertext limit, at every position. */
    LB_RUN(er_oversize_sweep(&tc, wire + 1U, 0U, ER_EVERY_POSITION));
    if(proto == LB_PROTO_TLS12) {
        /* A protected record within the ciphertext limit that opens to more than 2^14. */
        LB_RUN(er_oversize_sweep(&tc, 16500U, 0U, ER_PROTECTED_POSITIONS));
        /* RFC 6066: the negotiated max_fragment_length, from the ServerHello on. */
        tc.mfl = 1U;    /* 512 bytes */
        LB_RUN(er_oversize_sweep(&tc, 513U, 1U, ER_PLAINTEXT_POSITIONS));
    }
    lb_trust_clear();
    return 0;
}

static int er_sweep(const er_case_t *tc)
{
    lb_pair_t pair;
    uint32_t records;
    uint32_t at;
    uint32_t protected_alerts = 0U;
    uint32_t plain_alerts = 0U;
    uint32_t sealed = 0U;
    int resumed;

    LB_RUN(er_prime(tc));
    LB_RUN(er_attempt(tc, &pair, ER_INJECT_NONE, 0U));
    LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_SUCCESS);
    LB_CHECK_EQ(g_er.side[1].rc, NOXTLS_RETURN_SUCCESS);
    records = g_er.seen;    /* handshake records towards the target, then the application data */
    resumed = (tc->resume != 0) ? lb_field_tls12_resumed(pair.server.t12) : 0;
    lb_pair_free(&pair);
    LB_CHECK_EQ(resumed, tc->resume);
    LB_CHECK(records >= 3U);

    for(at = 0U; at < records; at++) {
        /* at == records - 1 is the application data record: the handshake is over. */
        int discard = ((tc->proto == LB_PROTO_DTLS12) && (at == (records - 1U))) ? 1 : 0;

        /* A DTLS server before the cookie is verified answers nothing (RFC 6347 4.2.1): the
         * record sent ahead of either ClientHello is dropped and the handshake completes. */
        if((tc->proto == LB_PROTO_DTLS12) && (tc->target == TLS_ROLE_SERVER) && (at < 2U)) {
            discard = 1;
        }
        LB_RUN(er_prime(tc));
        LB_RUN(er_attempt(tc, &pair, ER_INJECT_RAW, at));
        if(discard != 0) {
            /* RFC 6347 4.1.2.7: after the handshake an unprotected record is discarded. */
            LB_CHECK(g_er.delivered != 0);
            LB_CHECK_EQ(g_er.side[0].rc, NOXTLS_RETURN_SUCCESS);
            if(at == (records - 1U)) {
                LB_CHECK_EQ(g_er.sent_after, 0U);
            }
            {
                noxtls_tls_alert_info_t none = { 0U, 0U, 0U };
                (void)noxtls_tls_get_last_alert_sent(lb_end_base(g_er.side[0].end), &none);
                LB_CHECK_EQ(none.valid, 0);
            }
        } else if(er_check_alert(tc, &pair) != 0) {
            lb_log("raw empty record before record %u of %u (connected=%d)", at, records,
                   g_er.side[0].connected);
            return 1;
        } else if(g_er.write_protected != 0) {
            protected_alerts++;
        } else {
            plain_alerts++;
        }
        lb_pair_free(&pair);
    }

    /* After the peer's ChangeCipherSpec: an authenticated record with an empty fragment. */
    for(at = 0U; (tc->proto != LB_PROTO_TLS13) && (at < records); at++) {
        int protected_record;

        LB_RUN(er_is_protected(tc, at, &protected_record));
        if(protected_record == 0) {
            continue;
        }
        LB_RUN(er_prime(tc));
        LB_RUN(er_attempt(tc, &pair, ER_INJECT_PROTECTED, at));
        if(er_check_alert(tc, &pair) != 0) {
            lb_log("sealed empty fragment as record %u of %u (connected=%d)", at, records,
                   g_er.side[0].connected);
            return 1;
        }
        sealed++;
        lb_pair_free(&pair);
    }

    if(tc->proto != LB_PROTO_TLS13) {
        /* The peer's Finished and the application data. */
        LB_CHECK_EQ(sealed, 2U);
        /* Both write states were exercised where the role has them during the handshake. */
        LB_CHECK((plain_alerts > 0U) && ((protected_alerts > 0U) || (tc->proto == LB_PROTO_DTLS12)));
    }
    noxtls_tls12_session_stores_clear();
    return 0;
}

static int er_case(lb_proto_t proto, tls_role_t target, int poll, int resume, int alert)
{
    er_case_t tc;

    tc.proto = proto;
    tc.target = target;
    tc.poll = poll;
    tc.resume = resume;
    tc.short_len = 0U;
    LB_RUN(lb_trust_ec_root());
    LB_RUN((alert != 0) ? er_alert_sweep(&tc) : er_sweep(&tc));
    lb_trust_clear();
    return 0;
}

#define ER_TEST(fn, proto, role, poll, resume) \
    static int fn(void) { return er_case((proto), (role), (poll), (resume), 0); } \
    static int fn##_alert(void) { return er_case((proto), (role), (poll), (resume), 1); }

ER_TEST(t_tls12_client_block, LB_PROTO_TLS12, TLS_ROLE_CLIENT, 0, 0)
ER_TEST(t_tls12_client_poll, LB_PROTO_TLS12, TLS_ROLE_CLIENT, 1, 0)
ER_TEST(t_tls12_server_block, LB_PROTO_TLS12, TLS_ROLE_SERVER, 0, 0)
ER_TEST(t_tls12_server_poll, LB_PROTO_TLS12, TLS_ROLE_SERVER, 1, 0)
ER_TEST(t_tls12_client_resume_block, LB_PROTO_TLS12, TLS_ROLE_CLIENT, 0, 1)
ER_TEST(t_tls12_client_resume_poll, LB_PROTO_TLS12, TLS_ROLE_CLIENT, 1, 1)
ER_TEST(t_tls12_server_resume_block, LB_PROTO_TLS12, TLS_ROLE_SERVER, 0, 1)
ER_TEST(t_tls12_server_resume_poll, LB_PROTO_TLS12, TLS_ROLE_SERVER, 1, 1)
#if NOXTLS_FEATURE_DTLS
ER_TEST(t_dtls12_client_block, LB_PROTO_DTLS12, TLS_ROLE_CLIENT, 0, 0)
ER_TEST(t_dtls12_server_block, LB_PROTO_DTLS12, TLS_ROLE_SERVER, 0, 0)
#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
ER_TEST(t_dtls12_client_poll, LB_PROTO_DTLS12, TLS_ROLE_CLIENT, 1, 0)
ER_TEST(t_dtls12_server_poll, LB_PROTO_DTLS12, TLS_ROLE_SERVER, 1, 0)
#endif
#endif
#if NOXTLS_FEATURE_TLS13
ER_TEST(t_tls13_client_block, LB_PROTO_TLS13, TLS_ROLE_CLIENT, 0, 0)
ER_TEST(t_tls13_client_poll, LB_PROTO_TLS13, TLS_ROLE_CLIENT, 1, 0)
ER_TEST(t_tls13_server_block, LB_PROTO_TLS13, TLS_ROLE_SERVER, 0, 0)
ER_TEST(t_tls13_server_poll, LB_PROTO_TLS13, TLS_ROLE_SERVER, 1, 0)
#endif

#define ER_SHORT(fn, proto, role, poll) \
    static int fn(void) { return er_short_sweep((proto), (role), (poll)); }

#if NOXTLS_FEATURE_DTLS
ER_SHORT(t_short_dtls12_client_block, LB_PROTO_DTLS12, TLS_ROLE_CLIENT, 0)
ER_SHORT(t_short_dtls12_server_block, LB_PROTO_DTLS12, TLS_ROLE_SERVER, 0)
#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
ER_SHORT(t_short_dtls12_client_poll, LB_PROTO_DTLS12, TLS_ROLE_CLIENT, 1)
ER_SHORT(t_short_dtls12_server_poll, LB_PROTO_DTLS12, TLS_ROLE_SERVER, 1)
#endif
#if NOXTLS_FEATURE_TLS13
ER_SHORT(t_short_dtls13_client, LB_PROTO_DTLS13, TLS_ROLE_CLIENT, 0)
ER_SHORT(t_short_dtls13_server, LB_PROTO_DTLS13, TLS_ROLE_SERVER, 0)
#endif
#endif

#if NOXTLS_FEATURE_TLS13
#if NOXTLS_FEATURE_DTLS
static int t_alert_dtls13_client(void) { return er_case(LB_PROTO_DTLS13, TLS_ROLE_CLIENT, 0, 0, 1); }
static int t_alert_dtls13_server(void) { return er_case(LB_PROTO_DTLS13, TLS_ROLE_SERVER, 0, 0, 1); }
#endif

/* The first @p keep bytes of the one hello record in @p pipe, then the sender's fatal alert. */
static int er_split_hello(lb_link_t *link, lb_pipe_t *pipe, lb_port_t *from, uint32_t keep)
{
    static const uint8_t alert[7] = { TLS_RECORD_ALERT, 3U, 3U, 0U, 2U, TLS_ALERT_LEVEL_FATAL,
                                      TLS_ALERT_HANDSHAKE_FAILURE };
    uint8_t rec[128];

    (void)link;
    LB_CHECK((pipe->wr - pipe->rd) > (5U + keep));
    memcpy(rec, &pipe->data[pipe->rd], 5U + keep);
    rec[3] = 0U;
    rec[4] = (uint8_t)keep;
    pipe->wr = pipe->rd;
    LB_CHECK_EQ(lb_io_send(from, rec, 5U + keep), (long)(5U + keep));
    LB_CHECK_EQ(lb_io_send(from, alert, (uint32_t)sizeof(alert)), (long)sizeof(alert));
    return 0;
}

/* A hello cut short by the peer's alert: the alert is recorded, not answered. */
static int er_hello_alert(tls_role_t target)
{
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    noxtls_tls_alert_info_t got = { 0U, 0U, 0U };
    lb_pair_t pair;
    lb_cfg_t cfg;
    lb_end_t *end;
    noxtls_return_t rc;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_TLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_EQ(noxtls_tls13_connect(pair.client.t13), NOXTLS_RETURN_WANT_READ);
    if(target == TLS_ROLE_SERVER) {
        LB_RUN(er_split_hello(pair.link, &pair.link->to_server, &pair.link->client_port, 40U));
        end = &pair.server;
        rc = noxtls_tls13_accept(pair.server.t13);
    } else {
        uint8_t record[4096];
        uint32_t first;

        LB_CHECK_EQ(noxtls_tls13_accept(pair.server.t13), NOXTLS_RETURN_WANT_READ);
        /* Keep the ServerHello record only. */
        first = 5U + (((uint32_t)pair.link->to_client.data[pair.link->to_client.rd + 3U] << 8U) |
                      (uint32_t)pair.link->to_client.data[pair.link->to_client.rd + 4U]);
        LB_CHECK(first < sizeof(record));
        pair.link->to_client.wr = pair.link->to_client.rd + first;
        LB_RUN(er_split_hello(pair.link, &pair.link->to_client, &pair.link->server_port, 40U));
        end = &pair.client;
        rc = noxtls_tls13_connect(pair.client.t13);
    }
    LB_CHECK(rc != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(rc != NOXTLS_RETURN_WANT_READ);
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(end), &sent);
    (void)noxtls_tls_get_last_alert_received(lb_end_base(end), &got);
    LB_CHECK_EQ(sent.valid, 0);
    LB_CHECK_EQ(got.valid, 1);
    LB_CHECK_EQ(got.description, TLS_ALERT_HANDSHAKE_FAILURE);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}

#if NOXTLS_FEATURE_DTLS
/*
 * Without the cookie exchange nothing suppresses the server's alerts: an unprotected alert in
 * place of the ClientHello is recorded, not answered, and the server keeps waiting.
 */
static int t_alert_dtls13_server_no_cookie(void)
{
    static const uint8_t alert[15] = { TLS_RECORD_ALERT, 0xFEU, 0xFDU, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 2U,
                                       TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE };
    noxtls_tls_alert_info_t sent = { 0U, 0U, 0U };
    noxtls_tls_alert_info_t got = { 0U, 0U, 0U };
    lb_pair_t pair;
    lb_cfg_t cfg;

    LB_RUN(lb_trust_ec_root());
    lb_cfg_default(&cfg, LB_PROTO_DTLS13);
    LB_RUN(lb_pair_init(&pair, &cfg));
    LB_CHECK_OK(noxtls_dtls13_set_cookie_exchange(pair.server.t13, 0U));
    LB_CHECK_EQ(lb_io_send(&pair.link->client_port, alert, (uint32_t)sizeof(alert)), (long)sizeof(alert));
    LB_CHECK_EQ(noxtls_tls13_accept(pair.server.t13), NOXTLS_RETURN_TIMEOUT);
    (void)noxtls_tls_get_last_alert_sent(lb_end_base(&pair.server), &sent);
    (void)noxtls_tls_get_last_alert_received(lb_end_base(&pair.server), &got);
    LB_CHECK_EQ(sent.valid, 0);
    LB_CHECK_EQ(got.valid, 1);
    LB_CHECK_EQ(got.description, TLS_ALERT_HANDSHAKE_FAILURE);
    LB_CHECK_EQ(lb_link_pending(pair.link, 1), 0U);
    lb_pair_free(&pair);
    lb_trust_clear();
    return 0;
}
#endif

static int t_alert_split_client_hello(void) { return er_hello_alert(TLS_ROLE_SERVER); }
static int t_alert_split_server_hello(void) { return er_hello_alert(TLS_ROLE_CLIENT); }
#endif

#define ER_PLAIN(fn, proto, role, poll) \
    static int fn(void) { return er_plain_alert_sweep((proto), (role), (poll)); }

#if NOXTLS_FEATURE_TLS13
ER_PLAIN(t_plain_tls13_client_block, LB_PROTO_TLS13, TLS_ROLE_CLIENT, 0)
ER_PLAIN(t_plain_tls13_client_poll, LB_PROTO_TLS13, TLS_ROLE_CLIENT, 1)
ER_PLAIN(t_plain_tls13_server_block, LB_PROTO_TLS13, TLS_ROLE_SERVER, 0)
ER_PLAIN(t_plain_tls13_server_poll, LB_PROTO_TLS13, TLS_ROLE_SERVER, 1)
#if NOXTLS_FEATURE_DTLS
ER_PLAIN(t_plain_dtls13_client, LB_PROTO_DTLS13, TLS_ROLE_CLIENT, 0)
ER_PLAIN(t_plain_dtls13_server, LB_PROTO_DTLS13, TLS_ROLE_SERVER, 0)
#endif
#endif

#define ER_LIMITS(fn, proto, role, poll) \
    static int fn(void) { return er_record_limits((proto), (role), (poll)); }

ER_LIMITS(t_limits_tls12_client_block, LB_PROTO_TLS12, TLS_ROLE_CLIENT, 0)
ER_LIMITS(t_limits_tls12_client_poll, LB_PROTO_TLS12, TLS_ROLE_CLIENT, 1)
ER_LIMITS(t_limits_tls12_server_block, LB_PROTO_TLS12, TLS_ROLE_SERVER, 0)
ER_LIMITS(t_limits_tls12_server_poll, LB_PROTO_TLS12, TLS_ROLE_SERVER, 1)
#if NOXTLS_FEATURE_TLS13
ER_LIMITS(t_limits_tls13_client_block, LB_PROTO_TLS13, TLS_ROLE_CLIENT, 0)
ER_LIMITS(t_limits_tls13_client_poll, LB_PROTO_TLS13, TLS_ROLE_CLIENT, 1)
ER_LIMITS(t_limits_tls13_server_block, LB_PROTO_TLS13, TLS_ROLE_SERVER, 0)
ER_LIMITS(t_limits_tls13_server_poll, LB_PROTO_TLS13, TLS_ROLE_SERVER, 1)
#endif

static const lb_test_case_t k_cases[] = {
    { "empty_record_tls12_client_blocking", t_tls12_client_block },
    { "empty_record_tls12_client_poll", t_tls12_client_poll },
    { "empty_record_tls12_server_blocking", t_tls12_server_block },
    { "empty_record_tls12_server_poll", t_tls12_server_poll },
    { "empty_record_tls12_client_resume_blocking", t_tls12_client_resume_block },
    { "empty_record_tls12_client_resume_poll", t_tls12_client_resume_poll },
    { "empty_record_tls12_server_resume_blocking", t_tls12_server_resume_block },
    { "empty_record_tls12_server_resume_poll", t_tls12_server_resume_poll },
#if NOXTLS_FEATURE_DTLS
    { "empty_record_dtls12_client_blocking", t_dtls12_client_block },
    { "empty_record_dtls12_server_blocking", t_dtls12_server_block },
#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
    { "empty_record_dtls12_client_poll", t_dtls12_client_poll },
    { "empty_record_dtls12_server_poll", t_dtls12_server_poll },
#endif
#endif
#if NOXTLS_FEATURE_TLS13
    { "empty_record_tls13_client_blocking", t_tls13_client_block },
    { "empty_record_tls13_client_poll", t_tls13_client_poll },
    { "empty_record_tls13_server_blocking", t_tls13_server_block },
    { "empty_record_tls13_server_poll", t_tls13_server_poll },
#endif
    { "peer_alert_tls12_client_blocking", t_tls12_client_block_alert },
    { "peer_alert_tls12_client_poll", t_tls12_client_poll_alert },
    { "peer_alert_tls12_server_blocking", t_tls12_server_block_alert },
    { "peer_alert_tls12_server_poll", t_tls12_server_poll_alert },
    { "peer_alert_tls12_client_resume_blocking", t_tls12_client_resume_block_alert },
    { "peer_alert_tls12_client_resume_poll", t_tls12_client_resume_poll_alert },
    { "peer_alert_tls12_server_resume_blocking", t_tls12_server_resume_block_alert },
    { "peer_alert_tls12_server_resume_poll", t_tls12_server_resume_poll_alert },
#if NOXTLS_FEATURE_DTLS
    { "peer_alert_dtls12_client_blocking", t_dtls12_client_block_alert },
    { "peer_alert_dtls12_server_blocking", t_dtls12_server_block_alert },
#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
    { "peer_alert_dtls12_client_poll", t_dtls12_client_poll_alert },
    { "peer_alert_dtls12_server_poll", t_dtls12_server_poll_alert },
#endif
#endif
#if NOXTLS_FEATURE_TLS13
    { "peer_alert_tls13_client_blocking", t_tls13_client_block_alert },
    { "peer_alert_tls13_client_poll", t_tls13_client_poll_alert },
    { "peer_alert_tls13_server_blocking", t_tls13_server_block_alert },
    { "peer_alert_tls13_server_poll", t_tls13_server_poll_alert },
#endif
#if NOXTLS_FEATURE_DTLS
    { "dtls_short_record_dtls12_client_blocking", t_short_dtls12_client_block },
    { "dtls_short_record_dtls12_server_blocking", t_short_dtls12_server_block },
#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
    { "dtls_short_record_dtls12_client_poll", t_short_dtls12_client_poll },
    { "dtls_short_record_dtls12_server_poll", t_short_dtls12_server_poll },
#endif
#if NOXTLS_FEATURE_TLS13
    { "dtls_short_record_dtls13_client", t_short_dtls13_client },
    { "dtls_short_record_dtls13_server", t_short_dtls13_server },
#endif
#endif
#if NOXTLS_FEATURE_TLS13
    { "peer_alert_tls13_split_client_hello", t_alert_split_client_hello },
    { "peer_alert_tls13_split_server_hello", t_alert_split_server_hello },
#if NOXTLS_FEATURE_DTLS
    { "peer_alert_dtls13_client", t_alert_dtls13_client },
    { "peer_alert_dtls13_server", t_alert_dtls13_server },
    { "peer_alert_dtls13_server_no_cookie", t_alert_dtls13_server_no_cookie },
#endif
#endif
#if NOXTLS_FEATURE_TLS13
    { "plain_alert_tls13_client_blocking", t_plain_tls13_client_block },
    { "plain_alert_tls13_client_poll", t_plain_tls13_client_poll },
    { "plain_alert_tls13_server_blocking", t_plain_tls13_server_block },
    { "plain_alert_tls13_server_poll", t_plain_tls13_server_poll },
#if NOXTLS_FEATURE_DTLS
    { "plain_alert_dtls13_client", t_plain_dtls13_client },
    { "plain_alert_dtls13_server", t_plain_dtls13_server },
#endif
#if NOXTLS_FEATURE_TLS12
    { "split_hello_tls13_accept", t_hello_tls13 },
    { "split_hello_tls13_connect", t_server_hello_continuation },
    { "first_record_tls13_client", t_first_server_record },
    { "wrong_message_tls13_client", t_wrong_message_client },
    { "wrong_message_tls13_server", t_wrong_message_server },
    { "split_hello_accept_auto", t_hello_auto },
    { "split_hello_unified", t_hello_unified },
#endif
#endif
    { "record_limits_tls12_client_blocking", t_limits_tls12_client_block },
    { "record_limits_tls12_client_poll", t_limits_tls12_client_poll },
    { "record_limits_tls12_server_blocking", t_limits_tls12_server_block },
    { "record_limits_tls12_server_poll", t_limits_tls12_server_poll },
#if NOXTLS_FEATURE_TLS13
    { "record_limits_tls13_client_blocking", t_limits_tls13_client_block },
    { "record_limits_tls13_client_poll", t_limits_tls13_client_poll },
    { "record_limits_tls13_server_blocking", t_limits_tls13_server_block },
    { "record_limits_tls13_server_poll", t_limits_tls13_server_poll },
#endif
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "tls_empty_record", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}

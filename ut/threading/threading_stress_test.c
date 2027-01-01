/*
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Concurrent stress of the library's process-global state: TLS 1.2 session and
 * ticket caches, TLS 1.3 server ticket store, global trust store, shared PKC
 * DRBG and the allocator hooks.
 *
 * Built twice. With NOXTLS_FEATURE_THREADING the threads run unsynchronized and
 * the library locks protect the shared state (arguments "pthread" or "win32"
 * select the adapter). With "serial" no operations are installed and the test
 * holds one application lock around every operation, which is the documented
 * contract without NOXTLS_FEATURE_THREADING.
 *
 * Usage: threading_stress_test <serial|pthread|win32> <tls12|tls13|stores|trust|drbg|ecc>
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

#include "noxtls_common.h"
#include "noxtls_memory.h"
#include "noxtls_threading.h"
#include "noxtls_tls12.h"
#include "noxtls_tls13.h"
#include "noxtls_tls13_psk.h"
#include "noxtls_x509.h"
#include "drbg/noxtls_drbg.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/noxtls_pkc_rng.h"
#include "loopback_pki.h"

#define SKIP_CODE      77
#define THREADS        4U
#define PIPE_CAPACITY  (64U * 1024U)

/* ---- threads and the test's own atomics -------------------------------- */

#if defined(_WIN32)
typedef HANDLE thread_t;
#else
typedef pthread_t thread_t;
#endif

/* "serial" runs (no operations installed) hold one application lock per operation. */
static int s_serialize;
#if defined(_WIN32)
static SRWLOCK s_app_lock = SRWLOCK_INIT;
static void op_begin(void) { if(s_serialize != 0) { AcquireSRWLockExclusive(&s_app_lock); } }
static void op_end(void) { if(s_serialize != 0) { ReleaseSRWLockExclusive(&s_app_lock); } }
#else
static pthread_mutex_t s_app_lock = PTHREAD_MUTEX_INITIALIZER;
static void op_begin(void) { if(s_serialize != 0) { (void)pthread_mutex_lock(&s_app_lock); } }
static void op_end(void) { if(s_serialize != 0) { (void)pthread_mutex_unlock(&s_app_lock); } }
#endif

typedef struct
{
    int (*fn)(uint32_t index);
    uint32_t index;
    int result;
    thread_t handle;
} worker_t;

#if defined(_WIN32)
static DWORD WINAPI worker_main(LPVOID arg)
#else
static void *worker_main(void *arg)
#endif
{
    worker_t *w = (worker_t *)arg;

    w->result = w->fn(w->index);
#if defined(_WIN32)
    return 0U;
#else
    return NULL;
#endif
}

static int run_threads(int (*fn)(uint32_t index), uint32_t count)
{
    worker_t w[THREADS];
    uint32_t i;
    int failed = 0;

    for(i = 0U; i < count; i += 1U) {
        w[i].fn = fn;
        w[i].index = i;
        w[i].result = 1;
#if defined(_WIN32)
        w[i].handle = CreateThread(NULL, 4U * 1024U * 1024U, worker_main, &w[i], 0U, NULL);
        if(w[i].handle == NULL) {
            return 1;
        }
#else
        if(pthread_create(&w[i].handle, NULL, worker_main, &w[i]) != 0) {
            return 1;
        }
#endif
    }
    for(i = 0U; i < count; i += 1U) {
#if defined(_WIN32)
        (void)WaitForSingleObject(w[i].handle, INFINITE);
        (void)CloseHandle(w[i].handle);
#else
        (void)pthread_join(w[i].handle, NULL);
#endif
        if(w[i].result != 0) {
            fprintf(stderr, "thread %u failed\n", (unsigned)i);
            failed = 1;
        }
    }
    return failed;
}

#define CHECK(cond) do { if(!(cond)) { \
    fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); return 1; } } while(0)

/* ---- counting allocator hooks ------------------------------------------ */

static long s_live_blocks;

static void count_block(long delta)
{
#if defined(_WIN32)
    (void)InterlockedExchangeAdd(&s_live_blocks, delta);
#else
    (void)__atomic_fetch_add(&s_live_blocks, delta, __ATOMIC_SEQ_CST);
#endif
}

static void *counting_calloc(size_t n, size_t size)
{
    void *p = calloc(n, size);
    if(p != NULL) {
        count_block(1);
    }
    return p;
}

static void counting_free(void *p)
{
    count_block(-1);
    free(p);
}

/* ---- in-memory link ---------------------------------------------------- */

typedef struct
{
    uint8_t data[PIPE_CAPACITY];
    uint32_t rd;
    uint32_t wr;
} pipe_t;

typedef struct
{
    pipe_t *tx;
    pipe_t *rx;
} port_t;

static int32_t io_send(void *user, const uint8_t *data, uint32_t len)
{
    pipe_t *p = ((port_t *)user)->tx;
    uint32_t room;

    if(p->rd == p->wr) {
        p->rd = 0U;
        p->wr = 0U;
    }
    room = PIPE_CAPACITY - p->wr;
    if(room == 0U) {
        return TLS_IO_WOULD_BLOCK;
    }
    if(len > room) {
        len = room;
    }
    memcpy(&p->data[p->wr], data, len);
    p->wr += len;
    return (int32_t)len;
}

static int32_t io_recv(void *user, uint8_t *data, uint32_t len)
{
    pipe_t *p = ((port_t *)user)->rx;
    uint32_t avail = p->wr - p->rd;

    if(avail == 0U) {
        return TLS_IO_WOULD_BLOCK;
    }
    if(len > avail) {
        len = avail;
    }
    memcpy(data, &p->data[p->rd], len);
    p->rd += len;
    return (int32_t)len;
}

typedef struct
{
    pipe_t to_server;
    pipe_t to_client;
    port_t client;
    port_t server;
} link_t;

static void link_reset(link_t *l)
{
    l->to_server.rd = l->to_server.wr = 0U;
    l->to_client.rd = l->to_client.wr = 0U;
    l->client.tx = &l->to_server;
    l->client.rx = &l->to_client;
    l->server.tx = &l->to_client;
    l->server.rx = &l->to_server;
}

static int in_progress(noxtls_return_t rc)
{
    return (rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE);
}

/* Server key, shared read-only by all server contexts. */
static ecc_key_t s_server_key;
static const uint8_t *s_chain_ders[1];
static uint32_t s_chain_lens[1];
static const char s_sni[] = "server.test";

/* ---- TLS 1.2 ----------------------------------------------------------- */

static int tls12_once(link_t *link, tls12_context_t *c, tls12_context_t *s, int *resumed)
{
    noxtls_return_t crc = NOXTLS_RETURN_WANT_READ;
    noxtls_return_t src = NOXTLS_RETURN_WANT_READ;
    uint32_t rounds;

    link_reset(link);
    CHECK(noxtls_tls12_context_init(c, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls12_context_init(s, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_set_io_callbacks(&c->base.base, io_send, io_recv, &link->client) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_set_io_callbacks(&s->base.base, io_send, io_recv, &link->server) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_set_io_mode(&c->base.base, TLS_IO_MODE_NON_BLOCKING) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_set_io_mode(&s->base.base, TLS_IO_MODE_NON_BLOCKING) == NOXTLS_RETURN_SUCCESS);
    c->server_name = (const uint8_t *)s_sni;
    c->server_name_len = (uint16_t)(sizeof(s_sni) - 1U);
    s->server_cert = (uint8_t *)(uintptr_t)lb_ec_server_cert;
    s->server_cert_len = lb_ec_server_cert_len;
    noxtls_tls12_set_server_certificate_chain(s, s_chain_ders, s_chain_lens, 1U);
    noxtls_tls12_set_server_private_ecdsa(s, &s_server_key);
    noxtls_tls12_set_server_ecdsa_leaf_certificate(s, lb_ec_server_cert, lb_ec_server_cert_len);

    for(rounds = 0U; rounds < 1000U; rounds += 1U) {
        if(in_progress(crc)) {
            crc = noxtls_tls12_connect_poll(c);
        }
        (void)noxtls_tls_flush(&c->base.base);
        if(in_progress(src)) {
            src = noxtls_tls12_accept_poll(s);
        }
        (void)noxtls_tls_flush(&s->base.base);
        if(!in_progress(crc) && !in_progress(src)) {
            break;
        }
        if(((crc != NOXTLS_RETURN_SUCCESS) && !in_progress(crc)) ||
           ((src != NOXTLS_RETURN_SUCCESS) && !in_progress(src))) {
            break;
        }
    }
    if((crc != NOXTLS_RETURN_SUCCESS) || (src != NOXTLS_RETURN_SUCCESS)) {
        fprintf(stderr, "tls12 handshake: client %d server %d offered %d\n", (int)crc, (int)src,
                (int)c->client_offered_session_ticket);
        return 1;
    }
    *resumed = (s->session_resume != 0U) ? 1 : 0;
    (void)noxtls_tls12_context_free(c);
    (void)noxtls_tls12_context_free(s);
    return 0;
}

static int tls12_worker(uint32_t index)
{
    link_t *link = (link_t *)malloc(sizeof(*link));
    tls12_context_t *c = (tls12_context_t *)malloc(sizeof(*c));
    tls12_context_t *s = (tls12_context_t *)malloc(sizeof(*s));
    uint32_t i;
    int rc = 0;

    CHECK((link != NULL) && (c != NULL) && (s != NULL));
    for(i = 0U; (i < 12U) && (rc == 0); i += 1U) {
        int resumed = 0;

        op_begin();
        rc = tls12_once(link, c, s, &resumed);
        /* One thread empties the caches while the others look up and store. */
        if((index == 0U) && ((i % 4U) == 3U)) {
            noxtls_tls12_session_stores_clear();
        }
        (void)noxtls_tls12_client_session_has_ticket();
        op_end();
    }
    free(link);
    free(c);
    free(s);
    return rc;
}

/* ---- TLS 1.3 with tickets ---------------------------------------------- */

static int tls13_once(link_t *link, tls13_context_t *c, tls13_context_t *s,
                      noxtls_tls13_session_t *session, int *have_session, int *psk_used)
{
    noxtls_return_t crc = NOXTLS_RETURN_WANT_READ;
    noxtls_return_t src = NOXTLS_RETURN_WANT_READ;
    static const uint8_t ping[5] = { 'h', 'e', 'l', 'l', 'o' };
    uint8_t buf[64];
    uint32_t len;
    uint32_t rounds;

    link_reset(link);
    CHECK(noxtls_tls13_context_init(c, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls13_context_init(s, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_set_io_callbacks(&c->base.base, io_send, io_recv, &link->client) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_set_io_callbacks(&s->base.base, io_send, io_recv, &link->server) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_set_io_mode(&c->base.base, TLS_IO_MODE_NON_BLOCKING) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_tls_set_io_mode(&s->base.base, TLS_IO_MODE_NON_BLOCKING) == NOXTLS_RETURN_SUCCESS);
    c->server_name = (const uint8_t *)s_sni;
    c->server_name_len = (uint16_t)(sizeof(s_sni) - 1U);
    if(*have_session != 0) {
        CHECK(noxtls_tls13_session_import(c, session) == NOXTLS_RETURN_SUCCESS);
    }
    s->server_cert = (uint8_t *)(uintptr_t)lb_ec_server_cert;
    s->server_cert_len = lb_ec_server_cert_len;
    noxtls_tls13_set_server_certificate_chain(s, s_chain_ders, s_chain_lens, 1U);
    noxtls_tls13_set_server_private_ecdsa(s, &s_server_key);

    for(rounds = 0U; rounds < 1000U; rounds += 1U) {
        if(in_progress(crc)) {
            crc = noxtls_tls13_connect(c);
        }
        (void)noxtls_tls_flush(&c->base.base);
        if(in_progress(src)) {
            src = noxtls_tls13_accept(s);
        }
        (void)noxtls_tls_flush(&s->base.base);
        if(!in_progress(crc) && !in_progress(src)) {
            break;
        }
        if(((crc != NOXTLS_RETURN_SUCCESS) && !in_progress(crc)) ||
           ((src != NOXTLS_RETURN_SUCCESS) && !in_progress(src))) {
            break;
        }
    }
    if((crc != NOXTLS_RETURN_SUCCESS) || (src != NOXTLS_RETURN_SUCCESS)) {
        fprintf(stderr, "tls13 handshake: client %d server %d\n", (int)crc, (int)src);
        return 1;
    }
    *psk_used = (s->psk_in_use != 0U) ? 1 : 0;
    /* Server data lets the client process the NewSessionTicket that precedes it. */
    CHECK(noxtls_tls13_send(s, ping, (uint32_t)sizeof(ping)) == NOXTLS_RETURN_SUCCESS);
    (void)noxtls_tls_flush(&s->base.base);
    for(rounds = 0U; rounds < 64U; rounds += 1U) {
        len = (uint32_t)sizeof(buf);
        crc = noxtls_tls13_recv(c, buf, &len);
        if(((crc == NOXTLS_RETURN_SUCCESS) && (len > 0U)) ||
           ((crc != NOXTLS_RETURN_SUCCESS) && !in_progress(crc))) {
            break;
        }
    }
    CHECK((crc == NOXTLS_RETURN_SUCCESS) && (len == sizeof(ping)));
    *have_session = 0;
    if(c->ticket_stored != 0U) {
        memset(session, 0, sizeof(*session));
        CHECK(noxtls_tls13_session_export(c, session) == NOXTLS_RETURN_SUCCESS);
        *have_session = 1;
    }
    (void)noxtls_tls13_context_free(c);
    (void)noxtls_tls13_context_free(s);
    return 0;
}

static int tls13_worker(uint32_t index)
{
    link_t *link = (link_t *)malloc(sizeof(*link));
    tls13_context_t *c = (tls13_context_t *)malloc(sizeof(*c));
    tls13_context_t *s = (tls13_context_t *)malloc(sizeof(*s));
    noxtls_tls13_session_t *session = (noxtls_tls13_session_t *)malloc(sizeof(*session));
    int have_session = 0;
    int resumptions = 0;
    uint32_t i;
    int rc = 0;

    (void)index;
    CHECK((link != NULL) && (c != NULL) && (s != NULL) && (session != NULL));
    for(i = 0U; (i < 10U) && (rc == 0); i += 1U) {
        int psk_used = 0;

        op_begin();
        rc = tls13_once(link, c, s, session, &have_session, &psk_used);
        op_end();
        resumptions += psk_used;
    }
    /* The store holds more tickets than there are threads, so resumption happens. */
    if((rc == 0) && (resumptions == 0)) {
        fprintf(stderr, "no TLS 1.3 resumption\n");
        rc = 1;
    }
    free(link);
    free(c);
    free(s);
    free(session);
    return rc;
}

/* ---- ticket store and TLS 1.2 cache accessors -------------------------- */

#define STORE_ITERATIONS 4000U

static int stores_worker(uint32_t index)
{
    uint8_t id[TLS13_PSK_TICKET_ID_LEN];
    uint8_t binding[TLS13_PSK_TICKET_BINDING_LEN];
    uint8_t psk[32];
    uint8_t nonce[8];
    uint8_t ticket[512];
    uint16_t ticket_len;
    uint32_t i;
    uint32_t j;

    memset(binding, 0x5A, sizeof(binding));
    memset(nonce, 0x11, sizeof(nonce));
    for(i = 0U; i < STORE_ITERATIONS; i += 1U) {
        tls13_psk_ticket_t out;
        noxtls_return_t rc;
        const uint8_t tag = (uint8_t)((index << 6U) | (i & 0x3FU));

        memset(id, tag, sizeof(id));
        memset(psk, tag, sizeof(psk));
        op_begin();
        rc = tls13_psk_ticket_store_add(id, (uint8_t)sizeof(id), psk, (uint8_t)sizeof(psk), nonce,
                                        (uint8_t)sizeof(nonce), i, 0x1301U, binding, 3600U);
        CHECK(rc == NOXTLS_RETURN_SUCCESS);
        /* Another thread may have evicted the entry, but a hit is never torn. */
        if(tls13_psk_ticket_store_get(id, (uint32_t)sizeof(id), binding, &out) == NOXTLS_RETURN_SUCCESS) {
            CHECK(out.resumption_psk_len == sizeof(psk));
            for(j = 0U; j < sizeof(psk); j += 1U) {
                CHECK(out.resumption_psk[j] == tag);
            }
        }
        if((i % 3U) == 0U) {
            tls13_psk_ticket_store_remove(id, (uint32_t)sizeof(id));
        }
        if((index == 0U) && ((i % 500U) == 499U)) {
            noxtls_tls13_psk_ticket_store_clear();
            noxtls_tls12_session_stores_clear();
        }
        (void)noxtls_tls12_client_session_has_ticket();
        (void)noxtls_tls12_client_session_ticket_len();
        (void)noxtls_tls12_client_session_matches_name((const uint8_t *)s_sni, (uint16_t)(sizeof(s_sni) - 1U));
        (void)noxtls_tls12_client_session_copy_ticket(ticket, (uint16_t)sizeof(ticket), &ticket_len);
        op_end();
    }
    return 0;
}

/* ---- global trust store ------------------------------------------------ */

static x509_certificate_t s_root;
static x509_certificate_chain_t s_borrowed;

static int trust_install(uint32_t which)
{
    static const uint8_t *ders[1];
    uint32_t len = lb_ec_root_cert_len;

    ders[0] = lb_ec_root_cert;
    switch(which % 4U) {
        case 0U:
            return (noxtls_x509_trust_store_set_der_nocopy(ders, &len, 1U) == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
        case 1U:
            return (noxtls_x509_trust_store_set(&s_borrowed) == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
        case 2U:
            return (noxtls_x509_trust_store_set_borrowed(&s_borrowed) == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
        default:
            noxtls_x509_trust_store_clear();
            return 0;
    }
}

static int trust_worker(uint32_t index)
{
    x509_certificate_t leaf;
    x509_certificate_chain_t presented;
    uint32_t i;

    if(index == 0U) {
        /* Writer: replaces and clears the anchors under the readers' feet. */
        for(i = 0U; i < 400U; i += 1U) {
            int rc;
            op_begin();
            rc = trust_install(i);
            op_end();
            CHECK(rc == 0);
        }
        op_begin();
        CHECK(trust_install(0U) == 0);
        op_end();
        return 0;
    }
    op_begin();
    CHECK(noxtls_x509_certificate_init(&leaf) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_certificate_parse_der(&leaf, lb_ec_server_cert, lb_ec_server_cert_len) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_certificate_chain_init(&presented) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_certificate_chain_add_der_nocopy(&presented, lb_ec_int_cert, lb_ec_int_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    op_end();
    for(i = 0U; i < 60U; i += 1U) {
        noxtls_return_t rc;

        op_begin();
        rc = noxtls_x509_verify_server_cert_trust(&leaf, &presented);
        (void)noxtls_x509_trust_store_has_anchors();
        op_end();
        /* Anchors may be cleared at this instant; anything but a trust verdict is a failure. */
        CHECK((rc != NOXTLS_RETURN_NULL) && (rc != NOXTLS_RETURN_BAD_DATA));
    }
    op_begin();
    (void)noxtls_x509_certificate_free(&leaf);
    (void)noxtls_x509_certificate_chain_free(&presented);
    op_end();
    return 0;
}

/* ---- shared DRBG and allocator ------------------------------------------ */

#define DRBG_ITERATIONS 1500U

static uint8_t s_drbg_out[THREADS][DRBG_ITERATIONS][16];

static int drbg_worker(uint32_t index)
{
    uint32_t i;

    for(i = 0U; i < DRBG_ITERATIONS; i += 1U) {
        void *p;
        noxtls_return_t rc;

        op_begin();
        rc = noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_ECDSA, s_drbg_out[index][i], 128U);
        p = noxtls_malloc(32U + (i % 512U));
        if(p != NULL) {
            memset(p, (int)index, 32U + (i % 512U));
            p = noxtls_realloc(p, 64U + (i % 700U));
        }
        CHECK(p != NULL);
        noxtls_free(p);
        op_end();
        CHECK(rc == NOXTLS_RETURN_SUCCESS);
    }
    return 0;
}

static int compare16(const void *a, const void *b)
{
    return memcmp(a, b, 16U);
}

/* A DRBG state shared without exclusion repeats output blocks. */
static int drbg_outputs_distinct(void)
{
    uint8_t (*all)[16] = &s_drbg_out[0][0];
    const size_t n = (size_t)THREADS * DRBG_ITERATIONS;
    size_t i;

    qsort(all, n, 16U, compare16);
    for(i = 1U; i < n; i += 1U) {
        CHECK(memcmp(all[i - 1U], all[i], 16U) != 0);
    }
    return 0;
}

/* ---- ECC with the opt-in precompute caches ------------------------------ */

/* Two curves where the profile has them (some leave P-384 and P-224 out). */
#if NOXTLS_ECC_ENABLE_SECP384R1 && NOXTLS_ECC_ENABLE_SECP224R1
#define ECC_CURVES 2U
static const ecc_curve_t s_curve_ids[ECC_CURVES] = { NOXTLS_ECC_SECP384R1, NOXTLS_ECC_SECP224R1 };
#else
#define ECC_CURVES 1U
static const ecc_curve_t s_curve_ids[ECC_CURVES] = { NOXTLS_ECC_SECP256R1 };
#endif
static ecc_point_t s_ecc_expected[ECC_CURVES];
static ecc_point_t s_ecc_joint[ECC_CURVES];

static void ecc_scalar(uint8_t *k, uint32_t size)
{
    uint32_t i;

    for(i = 0U; i < size; i += 1U) {
        k[i] = (uint8_t)(i + 1U);
    }
}

/* k*G and k*G + k*(k*G) on curve @p which. */
static int ecc_once(uint32_t which, ecc_point_t *mul, ecc_point_t *joint)
{
    ecc_curve_params_t curve;
    uint8_t k[ECC_MAX_KEY_SIZE];

    CHECK(noxtls_ecc_curve_init(&curve, s_curve_ids[which]) == NOXTLS_RETURN_SUCCESS);
    ecc_scalar(k, curve.size);
    CHECK(noxtls_ecc_point_init(mul, curve.size) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_ecc_point_init(joint, curve.size) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_ecc_point_multiply(mul, k, &curve.G, &curve) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_ecc_point_muladd(joint, k, &curve.G, k, mul, &curve) == NOXTLS_RETURN_SUCCESS);
    (void)noxtls_ecc_curve_free(&curve);
    return 0;
}

static int ecc_worker(uint32_t index)
{
    uint32_t i;

    for(i = 0U; i < 12U; i += 1U) {
        const uint32_t which = (index + i) % ECC_CURVES;
        ecc_point_t mul;
        ecc_point_t joint;
        int rc;

        op_begin();
        rc = ecc_once(which, &mul, &joint);
        op_end();
        CHECK(rc == 0);
        CHECK(memcmp(mul.x, s_ecc_expected[which].x, mul.size) == 0);
        CHECK(memcmp(mul.y, s_ecc_expected[which].y, mul.size) == 0);
        CHECK(memcmp(joint.x, s_ecc_joint[which].x, joint.size) == 0);
    }
    return 0;
}

/* ---- main -------------------------------------------------------------- */

static int setup(void)
{
    x509_private_key_t pk;

    CHECK(noxtls_x509_private_key_init(&pk) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_private_key_parse_der(&pk, lb_ec_server_key, lb_ec_server_key_len) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_private_key_to_ecc_key(&pk, &s_server_key) == NOXTLS_RETURN_SUCCESS);
    (void)noxtls_x509_private_key_free(&pk);
    s_chain_ders[0] = lb_ec_int_cert;
    s_chain_lens[0] = lb_ec_int_cert_len;
    CHECK(noxtls_x509_certificate_init(&s_root) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_certificate_chain_init(&s_borrowed) == NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_x509_certificate_chain_add_der_nocopy(&s_borrowed, lb_ec_root_cert, lb_ec_root_cert_len) ==
          NOXTLS_RETURN_SUCCESS);
    CHECK(trust_install(0U) == 0);
    return 0;
}

static void teardown(void)
{
    noxtls_x509_trust_store_clear();
    noxtls_tls12_session_stores_clear();
    noxtls_tls13_psk_ticket_store_clear();
    (void)noxtls_x509_certificate_chain_free(&s_borrowed);
    (void)noxtls_ecc_key_free(&s_server_key);
}

int main(int argc, char **argv)
{
    const noxtls_threading_ops_t *ops = NULL;
    int rc;

    if(argc != 3) {
        fprintf(stderr, "usage: %s <serial|pthread|win32> <tls12|tls13|stores|trust|drbg|ecc>\n", argv[0]);
        return 2;
    }
    if(strcmp(argv[1], "pthread") == 0) {
        ops = noxtls_threading_pthread_ops();
    } else if(strcmp(argv[1], "win32") == 0) {
        ops = noxtls_threading_win32_ops();
    }
    s_serialize = (strcmp(argv[1], "serial") == 0) ? 1 : 0;
    if((s_serialize == 0) && (ops == NULL)) {
        return SKIP_CODE;
    }
    CHECK(noxtls_platform_set_allocator(counting_calloc, counting_free) == NOXTLS_RETURN_SUCCESS);
    if(ops != NULL) {
        CHECK(noxtls_threading_set_ops(ops) == NOXTLS_RETURN_SUCCESS);
    }
    if(setup() != 0) {
        return 1;
    }
    if(strcmp(argv[2], "tls12") == 0) {
        rc = run_threads(tls12_worker, THREADS);
    } else if(strcmp(argv[2], "tls13") == 0) {
        rc = run_threads(tls13_worker, THREADS);
    } else if(strcmp(argv[2], "stores") == 0) {
        rc = run_threads(stores_worker, THREADS);
    } else if(strcmp(argv[2], "trust") == 0) {
        rc = run_threads(trust_worker, THREADS);
        if((rc == 0) && (noxtls_x509_trust_store_has_anchors() != 1)) {
            rc = 1;
        }
    } else if(strcmp(argv[2], "ecc") == 0) {
        uint32_t c;

        rc = 0;
        for(c = 0U; c < ECC_CURVES; c += 1U) {
            rc |= ecc_once(c, &s_ecc_expected[c], &s_ecc_joint[c]);
        }
        if(rc == 0) {
            rc = run_threads(ecc_worker, THREADS);
        }
    } else if(strcmp(argv[2], "drbg") == 0) {
        rc = run_threads(drbg_worker, THREADS);
        if(rc == 0) {
            rc = drbg_outputs_distinct();
        }
    } else {
        rc = 2;
    }
    teardown();
    CHECK(noxtls_threading_set_ops(NULL) == NOXTLS_RETURN_SUCCESS);
    printf("%s %s: %s (hooked blocks still live: %ld)\n", argv[1], argv[2], (rc == 0) ? "PASS" : "FAIL",
           s_live_blocks);
    return rc;
}

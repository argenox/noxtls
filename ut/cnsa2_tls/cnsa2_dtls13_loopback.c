/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/*
 * NoxTLS DTLS 1.3 client/server conformance loopback. The datagram link keeps
 * the library single-threaded with a cooperative baton, while both endpoints
 * perform real ML-DSA-87 path validation and mTLS over 1200-byte datagrams.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#define CNSA_THREAD_RETURN DWORD WINAPI
#define CNSA_THREAD_ARG LPVOID
static SRWLOCK s_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE s_cv = CONDITION_VARIABLE_INIT;
#define CNSA_LOCK() AcquireSRWLockExclusive(&s_lock)
#define CNSA_UNLOCK() ReleaseSRWLockExclusive(&s_lock)
#define CNSA_WAIT() (void)SleepConditionVariableSRW(&s_cv, &s_lock, INFINITE, 0)
#define CNSA_WAKE() WakeAllConditionVariable(&s_cv)
#else
#include <pthread.h>
#define CNSA_THREAD_RETURN void *
#define CNSA_THREAD_ARG void *
static pthread_mutex_t s_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_cv = PTHREAD_COND_INITIALIZER;
#define CNSA_LOCK() (void)pthread_mutex_lock(&s_lock)
#define CNSA_UNLOCK() (void)pthread_mutex_unlock(&s_lock)
#define CNSA_WAIT() (void)pthread_cond_wait(&s_cv, &s_lock)
#define CNSA_WAKE() (void)pthread_cond_broadcast(&s_cv)
#endif

#include "noxtls_tls13.h"
#include "noxtls_x509.h"
#include "noxtls_debug_printf.h"

#define CNSA_DTLS_QUEUE_SLOTS 64U
#define CNSA_DTLS_DATAGRAM_MAX 1500U

typedef struct {
    uint8_t data[CNSA_DTLS_DATAGRAM_MAX];
    uint32_t len;
} queued_datagram_t;

typedef struct {
    queued_datagram_t entries[CNSA_DTLS_QUEUE_SLOTS];
    uint32_t head;
    uint32_t count;
} datagram_queue_t;

typedef struct {
    datagram_queue_t to_server;
    datagram_queue_t to_client;
} datagram_link_t;

typedef struct {
    datagram_link_t *link;
    int is_client;
    int id;
    int finished;
    noxtls_return_t result;
    tls13_context_t *ctx;
    uint32_t attempts;
    uint32_t sends;
    uint32_t receives;
    uint32_t empty_receives;
    uint32_t max_sent;
    uint32_t max_received;
    uint32_t last_sent;
    uint32_t last_received;
    uint8_t last_sent_prefix[4];
    uint8_t last_received_prefix[4];
    char fail_step[48];
} endpoint_t;

static datagram_link_t s_link;
static endpoint_t s_endpoints[2];
static int s_turn;
static int s_active;
static uint64_t s_now_ms;

static int read_file(const char *path, uint8_t **out, uint32_t *out_len)
{
    FILE *file;
    long size;
    uint8_t *data;
    if((path == NULL) || (out == NULL) || (out_len == NULL)) return 0;
    *out = NULL;
    *out_len = 0U;
    file = fopen(path, "rb");
    if(file == NULL) return 0;
    if((fseek(file, 0, SEEK_END) != 0) || ((size = ftell(file)) <= 0L) ||
       (fseek(file, 0, SEEK_SET) != 0) || ((unsigned long)size > 16UL * 1024UL * 1024UL)) {
        fclose(file);
        return 0;
    }
    data = (uint8_t *)malloc((size_t)size);
    if(data == NULL) {
        fclose(file);
        return 0;
    }
    if(fread(data, 1U, (size_t)size, file) != (size_t)size) {
        free(data);
        fclose(file);
        return 0;
    }
    fclose(file);
    *out = data;
    *out_len = (uint32_t)size;
    return 1;
}

static int32_t datagram_send(void *user, const uint8_t *data, uint32_t len)
{
    endpoint_t *end = (endpoint_t *)user;
    datagram_queue_t *queue;
    uint32_t index;
    if((end == NULL) || (data == NULL) || (len > CNSA_DTLS_DATAGRAM_MAX)) return -1;
    CNSA_LOCK();
    queue = (end->is_client != 0) ? &end->link->to_server : &end->link->to_client;
    if(queue->count >= CNSA_DTLS_QUEUE_SLOTS) {
        CNSA_UNLOCK();
        return -1;
    }
    index = (queue->head + queue->count) % CNSA_DTLS_QUEUE_SLOTS;
    memcpy(queue->entries[index].data, data, len);
    queue->entries[index].len = len;
    queue->count++;
    end->sends++;
    end->last_sent = len;
    if(len > end->max_sent) end->max_sent = len;
    memset(end->last_sent_prefix, 0, sizeof(end->last_sent_prefix));
    memcpy(end->last_sent_prefix, data, (len < sizeof(end->last_sent_prefix)) ? len : sizeof(end->last_sent_prefix));
    CNSA_UNLOCK();
    return (int32_t)len;
}

static int32_t datagram_recv(void *user, uint8_t *data, uint32_t cap)
{
    endpoint_t *end = (endpoint_t *)user;
    datagram_queue_t *queue;
    int id;
    if((end == NULL) || (data == NULL)) return -1;
    id = end->id;
    CNSA_LOCK();
    queue = (end->is_client != 0) ? &end->link->to_client : &end->link->to_server;
    if((queue->count == 0U) && (s_active != 0)) {
        end->empty_receives++;
        s_now_ms += 50U;
        if(s_endpoints[1 - id].finished == 0) {
            s_turn = 1 - id;
            CNSA_WAKE();
            while(s_turn != id) CNSA_WAIT();
        }
    }
    if(queue->count == 0U) {
        CNSA_UNLOCK();
        return 0;
    }
    if(queue->entries[queue->head].len > cap) {
        CNSA_UNLOCK();
        return -1;
    }
    {
        uint32_t len = queue->entries[queue->head].len;
        memcpy(data, queue->entries[queue->head].data, len);
        queue->head = (queue->head + 1U) % CNSA_DTLS_QUEUE_SLOTS;
        queue->count--;
        end->receives++;
        end->last_received = len;
        if(len > end->max_received) end->max_received = len;
        memset(end->last_received_prefix, 0, sizeof(end->last_received_prefix));
        memcpy(end->last_received_prefix, data,
               (len < sizeof(end->last_received_prefix)) ? len : sizeof(end->last_received_prefix));
        CNSA_UNLOCK();
        return (int32_t)len;
    }
}

static uint64_t datagram_now_ms(void *user)
{
    uint64_t now;
    (void)user;
    CNSA_LOCK();
    now = s_now_ms;
    CNSA_UNLOCK();
    return now;
}

#ifdef _WIN32
static CNSA_THREAD_RETURN datagram_endpoint_thread(CNSA_THREAD_ARG arg)
#else
static CNSA_THREAD_RETURN datagram_endpoint_thread(CNSA_THREAD_ARG arg)
#endif
{
    endpoint_t *end = (endpoint_t *)arg;
    uint32_t attempt;
    end->result = NOXTLS_RETURN_TIMEOUT;
    for(attempt = 0U; attempt < 64U; attempt++) {
        CNSA_LOCK();
        while((s_turn != end->id) && (s_endpoints[1 - end->id].finished == 0)) CNSA_WAIT();
        if(s_endpoints[1 - end->id].finished != 0) {
            CNSA_UNLOCK();
            break;
        }
        CNSA_UNLOCK();
        end->attempts = attempt + 1U;
        end->result = (end->is_client != 0) ? noxtls_tls13_connect(end->ctx) : noxtls_tls13_accept(end->ctx);
        if(end->result != NOXTLS_RETURN_SUCCESS) {
            const uint8_t *step = (end->is_client != 0) ?
                                  noxtls_tls13_last_connect_fail_step() :
                                  noxtls_tls13_last_accept_fail_step();
            uint32_t i = 0U;
            if(step != NULL) {
                while((i < (uint32_t)(sizeof(end->fail_step) - 1U)) && (step[i] != 0U)) {
                    end->fail_step[i] = (char)step[i];
                    i++;
                }
            }
            end->fail_step[i] = '\0';
        }
        if((end->result != NOXTLS_RETURN_TIMEOUT) &&
           (end->result != NOXTLS_RETURN_WANT_READ) &&
           (end->result != NOXTLS_RETURN_WANT_WRITE)) break;
        /* DTLS HRR/cookie and retransmission paths are resumable. Give the peer
         * one turn, then retry this endpoint on the same context. */
        CNSA_LOCK();
        if(s_endpoints[1 - end->id].finished != 0) {
            CNSA_UNLOCK();
            break;
        }
        s_turn = 1 - end->id;
        CNSA_WAKE();
        while((s_turn != end->id) && (s_endpoints[1 - end->id].finished == 0)) CNSA_WAIT();
        CNSA_UNLOCK();
    }
    CNSA_LOCK();
    end->finished = 1;
    s_turn = 1 - end->id;
    CNSA_WAKE();
    CNSA_UNLOCK();
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static noxtls_return_t load_trust(x509_certificate_chain_t *anchors,
                                 noxtls_x509_crl_t *leaf_crl,
                                 noxtls_x509_crl_t *issuer_crl,
                                 noxtls_x509_verify_policy_t *policy,
                                 const uint8_t *root_der, uint32_t root_len,
                                 const uint8_t *leaf_crl_der, uint32_t leaf_crl_len,
                                 const uint8_t *issuer_crl_der, uint32_t issuer_crl_len,
                                 uint32_t eku)
{
    noxtls_return_t rc;
    rc = noxtls_x509_certificate_chain_init(anchors);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    rc = noxtls_x509_certificate_chain_add_der_nocopy(anchors, root_der, root_len);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    rc = noxtls_x509_crl_init(leaf_crl);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    rc = noxtls_x509_crl_parse_der_nocopy(leaf_crl, leaf_crl_der, leaf_crl_len);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    rc = noxtls_x509_crl_init(issuer_crl);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    rc = noxtls_x509_crl_parse_der_nocopy(issuer_crl, issuer_crl_der, issuer_crl_len);
    if(rc != NOXTLS_RETURN_SUCCESS) return rc;
    leaf_crl->next = issuer_crl;
    memset(policy, 0, sizeof(*policy));
    policy->trust_anchors = anchors;
    policy->crl = leaf_crl;
    policy->required_eku = eku;
    policy->time_mode = NOXTLS_X509_TIME_EXPLICIT;
    policy->verify_time = (int64_t)time(NULL);
    policy->require_crl_coverage = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

static int run_dtls_loopback(int argc, char **argv)
{
    /* dtls-loopback server.der server-key.der client.der client-key.der intermediate.der root.der intermediate.crl.der root.crl.der */
    tls13_context_t client, server;
    x509_certificate_t server_cert;
    x509_certificate_chain_t anchors;
    noxtls_x509_crl_t leaf_crl, issuer_crl;
    noxtls_x509_verify_policy_t server_policy, client_policy;
    x509_private_key_t server_key, client_key;
    uint8_t *server_der = NULL, *server_key_der = NULL, *client_der = NULL, *client_key_der = NULL;
    uint8_t *intermediate_der = NULL, *root_der = NULL, *leaf_crl_der = NULL, *issuer_crl_der = NULL;
    uint32_t server_len = 0U, server_key_len = 0U, client_len = 0U, client_key_len = 0U;
    uint32_t intermediate_len = 0U, root_len = 0U, leaf_crl_len = 0U, issuer_crl_len = 0U;
    const uint8_t *server_chain[1], *client_chain[1];
    static const uint8_t peer_identity[] = "cnsa2-dtls-loopback-client";
    uint32_t server_chain_lens[1], client_chain_lens[1];
    uint8_t received[64];
    uint32_t received_len;
    int client_ctx_init = 0, server_ctx_init = 0, server_cert_init = 0;
    int server_key_init = 0, client_key_init = 0, anchors_init = 0;
    int leaf_crl_init = 0, issuer_crl_init = 0, crls_linked = 0;
    int result = 1;
    if(argc != 10) return 2;
    {
        const char *debug = getenv("NOXTLS_CNSA2_DTLS_DEBUG");
        if((debug != NULL) && (strcmp(debug, "0") != 0)) noxtls_debug_set_level(2U);
    }
    if(!read_file(argv[2], &server_der, &server_len) ||
       !read_file(argv[3], &server_key_der, &server_key_len) ||
       !read_file(argv[4], &client_der, &client_len) ||
       !read_file(argv[5], &client_key_der, &client_key_len) ||
       !read_file(argv[6], &intermediate_der, &intermediate_len) ||
       !read_file(argv[7], &root_der, &root_len) ||
       !read_file(argv[8], &leaf_crl_der, &leaf_crl_len) ||
       !read_file(argv[9], &issuer_crl_der, &issuer_crl_len)) goto done;
    if(noxtls_x509_private_key_init(&server_key) != NOXTLS_RETURN_SUCCESS) goto done;
    server_key_init = 1;
    if((noxtls_x509_private_key_parse_der(&server_key, server_key_der, server_key_len) != NOXTLS_RETURN_SUCCESS) ||
       (server_key.key_type != X509_PRIVATE_KEY_ML_DSA) ||
       (server_key.pqc_param != (uint32_t)NOXTLS_MLDSA_87)) goto done;
    if(noxtls_x509_private_key_init(&client_key) != NOXTLS_RETURN_SUCCESS) goto done;
    client_key_init = 1;
    if((noxtls_x509_private_key_parse_der(&client_key, client_key_der, client_key_len) != NOXTLS_RETURN_SUCCESS) ||
       (client_key.key_type != X509_PRIVATE_KEY_ML_DSA) ||
       (client_key.pqc_param != (uint32_t)NOXTLS_MLDSA_87)) goto done;
    if(noxtls_x509_certificate_init(&server_cert) != NOXTLS_RETURN_SUCCESS) goto done;
    server_cert_init = 1;
    if(noxtls_x509_certificate_parse_der(&server_cert, server_der, server_len) != NOXTLS_RETURN_SUCCESS) goto done;
    if(load_trust(&anchors, &leaf_crl, &issuer_crl, &server_policy, root_der, root_len,
                  leaf_crl_der, leaf_crl_len, issuer_crl_der, issuer_crl_len,
                  X509_EKU_SERVER_AUTH) != NOXTLS_RETURN_SUCCESS) goto done;
    anchors_init = leaf_crl_init = issuer_crl_init = crls_linked = 1;
    client_policy = server_policy;
    client_policy.required_eku = X509_EKU_CLIENT_AUTH;

    memset(&s_link, 0, sizeof(s_link));
    memset(s_endpoints, 0, sizeof(s_endpoints));
    s_endpoints[0].link = &s_link; s_endpoints[0].id = 0; s_endpoints[0].is_client = 1;
    s_endpoints[1].link = &s_link; s_endpoints[1].id = 1; s_endpoints[1].is_client = 0;
    s_endpoints[0].ctx = &client; s_endpoints[1].ctx = &server;
    s_turn = 0; s_active = 0; s_now_ms = 1U;
    if(noxtls_dtls13_context_init(&client, TLS_ROLE_CLIENT) != NOXTLS_RETURN_SUCCESS) goto done;
    client_ctx_init = 1;
    if(noxtls_dtls13_context_init(&server, TLS_ROLE_SERVER) != NOXTLS_RETURN_SUCCESS) goto done;
    server_ctx_init = 1;
    client.server_name = (const uint8_t *)"localhost";
    client.server_name_len = 9U;
    noxtls_tls13_set_server_verify_policy(&client, &server_policy);
    noxtls_tls13_set_client_verify_policy(&server, &client_policy);
    noxtls_tls13_request_client_auth(&server, 1);
    noxtls_tls13_require_client_auth(&server, 1);
    if(noxtls_tls_set_io_callbacks(&client.base.base, datagram_send, datagram_recv, &s_endpoints[0]) !=
       NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_tls_set_io_callbacks(&server.base.base, datagram_send, datagram_recv, &s_endpoints[1]) !=
       NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_tls_set_time_callback(&client.base.base, datagram_now_ms) != NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_tls_set_time_callback(&server.base.base, datagram_now_ms) != NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_dtls_set_mtu(&client.base, 1200U) != NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_dtls_set_mtu(&server.base, 1200U) != NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_dtls_set_peer_identity(&server.base, peer_identity,
                                     (uint32_t)(sizeof(peer_identity) - 1U)) != NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_tls13_set_cnsa2_mode(&client, NOXTLS_TLS13_CNSA2_STRICT) != NOXTLS_RETURN_SUCCESS) goto done;
    if(noxtls_tls13_set_cnsa2_mode(&server, NOXTLS_TLS13_CNSA2_STRICT) != NOXTLS_RETURN_SUCCESS) goto done;
    if(tls13_set_client_cert_mldsa(&client, client_der, client_len, NOXTLS_MLDSA_87,
                                   client_key.pqc_secret_key) != NOXTLS_RETURN_SUCCESS) goto done;
    client_chain[0] = intermediate_der;
    client_chain_lens[0] = intermediate_len;
    if(noxtls_tls13_set_client_certificate_chain(&client, client_chain, client_chain_lens, 1U) !=
       NOXTLS_RETURN_SUCCESS) goto done;
    /* The server context borrows the DER while the client-side slot is mutable/owned. */
    server.server_cert = (uint8_t *)server_cert.raw_data;
    server.server_cert_len = server_cert.raw_data_len;
    server_chain[0] = intermediate_der;
    server_chain_lens[0] = intermediate_len;
    noxtls_tls13_set_server_certificate_chain(&server, server_chain, server_chain_lens, 1U);
    if(noxtls_tls13_set_server_private_mldsa(&server, NOXTLS_MLDSA_87,
                                             server_key.pqc_secret_key) != NOXTLS_RETURN_SUCCESS) goto done;

    s_turn = 0;
    s_active = 1;
#ifdef _WIN32
    {
        HANDLE threads[2];
        threads[0] = CreateThread(NULL, 1024U * 1024U, datagram_endpoint_thread, &s_endpoints[0], 0, NULL);
        threads[1] = CreateThread(NULL, 1024U * 1024U, datagram_endpoint_thread, &s_endpoints[1], 0, NULL);
        if((threads[0] == NULL) || (threads[1] == NULL)) {
            s_active = 0;
            if(threads[0] != NULL) CloseHandle(threads[0]);
            if(threads[1] != NULL) CloseHandle(threads[1]);
            goto done;
        }
        (void)WaitForMultipleObjects(2U, threads, TRUE, INFINITE);
        CloseHandle(threads[0]); CloseHandle(threads[1]);
    }
#else
    {
        pthread_t threads[2];
        if(pthread_create(&threads[0], NULL, datagram_endpoint_thread, &s_endpoints[0]) != 0) goto done;
        if(pthread_create(&threads[1], NULL, datagram_endpoint_thread, &s_endpoints[1]) != 0) {
            CNSA_LOCK(); s_endpoints[0].finished = 1; s_turn = 1; CNSA_WAKE(); CNSA_UNLOCK();
            (void)pthread_join(threads[0], NULL);
            goto done;
        }
        (void)pthread_join(threads[0], NULL);
        (void)pthread_join(threads[1], NULL);
    }
#endif
    s_active = 0;
    if((s_endpoints[0].result != NOXTLS_RETURN_SUCCESS) ||
       (s_endpoints[1].result != NOXTLS_RETURN_SUCCESS)) {
        (void)printf("DTLS_HANDSHAKE_FAILED client=%d server=%d\n",
                     (int)s_endpoints[0].result, (int)s_endpoints[1].result);
        (void)printf("DTLS_DIAG client state=%u hs_step=%u/%u alert=%u result=%d fail_step=%s attempts=%u epoch=%u read_epoch=%u conn_epoch=%llu read_conn_epoch=%llu msg_seq=%u expected_seq=%u last_rx_seq=%u bytes=%llu/%llu flight=%u retransmits=%u timeout_ms=%u last_flight_ms=%llu\n",
                     (unsigned)client.base.base.state, (unsigned)client.client_handshake_step,
                     (unsigned)client.server_handshake_step, (unsigned)client.peer_alert_received,
                     (int)s_endpoints[0].result, s_endpoints[0].fail_step,
                     (unsigned)s_endpoints[0].attempts,
                     (unsigned)client.base.epoch, (unsigned)client.base.read_epoch,
                     (unsigned long long)client.base.connection_epoch,
                     (unsigned long long)client.base.read_connection_epoch,
                     (unsigned)client.base.send_message_seq, (unsigned)client.base.expected_message_seq,
                     (unsigned)client.base.last_rx_message_seq,
                     (unsigned long long)client.base.bytes_sent, (unsigned long long)client.base.bytes_received,
                     (unsigned)client.base.flight_buffer_len, (unsigned)client.base.retransmit_count,
                     (unsigned)client.base.retransmit_timeout_ms,
                     (unsigned long long)client.base.last_flight_sent_ms);
        (void)printf("DTLS_IO client tx=%u max=%u last=%u prefix=%02x%02x%02x%02x rx=%u max=%u last=%u prefix=%02x%02x%02x%02x empty=%u now_ms=%llu\n",
                     (unsigned)s_endpoints[0].sends, (unsigned)s_endpoints[0].max_sent,
                     (unsigned)s_endpoints[0].last_sent, s_endpoints[0].last_sent_prefix[0],
                     s_endpoints[0].last_sent_prefix[1], s_endpoints[0].last_sent_prefix[2],
                     s_endpoints[0].last_sent_prefix[3], (unsigned)s_endpoints[0].receives,
                     (unsigned)s_endpoints[0].max_received, (unsigned)s_endpoints[0].last_received,
                     s_endpoints[0].last_received_prefix[0], s_endpoints[0].last_received_prefix[1],
                     s_endpoints[0].last_received_prefix[2], s_endpoints[0].last_received_prefix[3],
                     (unsigned)s_endpoints[0].empty_receives, (unsigned long long)s_now_ms);
        (void)printf("DTLS_DIAG server state=%u hs_step=%u/%u alert=%u result=%d fail_step=%s attempts=%u epoch=%u read_epoch=%u conn_epoch=%llu read_conn_epoch=%llu msg_seq=%u expected_seq=%u last_rx_seq=%u bytes=%llu/%llu flight=%u retransmits=%u timeout_ms=%u last_flight_ms=%llu\n",
                     (unsigned)server.base.base.state, (unsigned)server.client_handshake_step,
                     (unsigned)server.server_handshake_step, (unsigned)server.peer_alert_received,
                     (int)s_endpoints[1].result, s_endpoints[1].fail_step,
                     (unsigned)s_endpoints[1].attempts,
                     (unsigned)server.base.epoch, (unsigned)server.base.read_epoch,
                     (unsigned long long)server.base.connection_epoch,
                     (unsigned long long)server.base.read_connection_epoch,
                     (unsigned)server.base.send_message_seq, (unsigned)server.base.expected_message_seq,
                     (unsigned)server.base.last_rx_message_seq,
                     (unsigned long long)server.base.bytes_sent, (unsigned long long)server.base.bytes_received,
                     (unsigned)server.base.flight_buffer_len, (unsigned)server.base.retransmit_count,
                     (unsigned)server.base.retransmit_timeout_ms,
                     (unsigned long long)server.base.last_flight_sent_ms);
        (void)printf("DTLS_IO server tx=%u max=%u last=%u prefix=%02x%02x%02x%02x rx=%u max=%u last=%u prefix=%02x%02x%02x%02x empty=%u now_ms=%llu\n",
                     (unsigned)s_endpoints[1].sends, (unsigned)s_endpoints[1].max_sent,
                     (unsigned)s_endpoints[1].last_sent, s_endpoints[1].last_sent_prefix[0],
                     s_endpoints[1].last_sent_prefix[1], s_endpoints[1].last_sent_prefix[2],
                     s_endpoints[1].last_sent_prefix[3], (unsigned)s_endpoints[1].receives,
                     (unsigned)s_endpoints[1].max_received, (unsigned)s_endpoints[1].last_received,
                     s_endpoints[1].last_received_prefix[0], s_endpoints[1].last_received_prefix[1],
                     s_endpoints[1].last_received_prefix[2], s_endpoints[1].last_received_prefix[3],
                     (unsigned)s_endpoints[1].empty_receives, (unsigned long long)s_now_ms);
        goto done;
    }
    if((noxtls_tls13_is_cnsa2(&client) != 1) || (noxtls_tls13_is_cnsa2(&server) != 1) ||
       (client.cipher_suite != (uint16_t)0x1302U) || (server.cipher_suite != (uint16_t)0x1302U) ||
       (client.selected_kex_group != (uint16_t)0x0202U) || (server.selected_kex_group != (uint16_t)0x0202U)) goto done;
    if(noxtls_tls13_send(&client, (const uint8_t *)"dtls-c2s", 8U) != NOXTLS_RETURN_SUCCESS) goto done;
    received_len = (uint32_t)sizeof(received);
    if((noxtls_tls13_recv(&server, received, &received_len) != NOXTLS_RETURN_SUCCESS) ||
       (received_len != 8U) || (memcmp(received, "dtls-c2s", 8U) != 0)) goto done;
    if(noxtls_tls13_send(&server, (const uint8_t *)"dtls-s2c", 8U) != NOXTLS_RETURN_SUCCESS) goto done;
    received_len = (uint32_t)sizeof(received);
    if((noxtls_tls13_recv(&client, received, &received_len) != NOXTLS_RETURN_SUCCESS) ||
       (received_len != 8U) || (memcmp(received, "dtls-s2c", 8U) != 0)) goto done;
    if((s_endpoints[0].max_sent > 1200U) || (s_endpoints[0].max_received > 1200U) ||
       (s_endpoints[1].max_sent > 1200U) || (s_endpoints[1].max_received > 1200U)) {
        (void)printf("DTLS_MTU_ASSERTION_FAILED client_tx=%u client_rx=%u server_tx=%u server_rx=%u limit=1200\n",
                     (unsigned)s_endpoints[0].max_sent, (unsigned)s_endpoints[0].max_received,
                     (unsigned)s_endpoints[1].max_sent, (unsigned)s_endpoints[1].max_received);
        goto done;
    }
    (void)printf("DTLS_HANDSHAKE_OK cnsa2=1 suite=0x1302 group=0x0202 mtu=1200 client_max_tx=%u client_max_rx=%u server_max_tx=%u server_max_rx=%u mtls=1\n",
                 (unsigned)s_endpoints[0].max_sent, (unsigned)s_endpoints[0].max_received,
                 (unsigned)s_endpoints[1].max_sent, (unsigned)s_endpoints[1].max_received);
    result = 0;
done:
    s_active = 0;
    if(client_ctx_init) noxtls_tls13_context_free(&client);
    if(server_ctx_init) noxtls_tls13_context_free(&server);
    if(server_cert_init) noxtls_x509_certificate_free(&server_cert);
    if(server_key_init) noxtls_x509_private_key_free(&server_key);
    if(client_key_init) noxtls_x509_private_key_free(&client_key);
    if(crls_linked) noxtls_x509_crl_free(&leaf_crl);
    else {
        if(leaf_crl_init) noxtls_x509_crl_free(&leaf_crl);
        if(issuer_crl_init) noxtls_x509_crl_free(&issuer_crl);
    }
    if(anchors_init) noxtls_x509_certificate_chain_free(&anchors);
    free(server_der); free(server_key_der); free(client_der); free(client_key_der);
    free(intermediate_der); free(root_der); free(leaf_crl_der); free(issuer_crl_der);
    return result;
}

int main(int argc, char **argv)
{
    if((argc != 10) || (strcmp(argv[1], "dtls-loopback") != 0)) return 2;
    return run_dtls_loopback(argc, argv);
}

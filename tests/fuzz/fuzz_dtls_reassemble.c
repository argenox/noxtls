/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_dtls_reassemble.c
* Summary: libFuzzer target for DTLS 1.2/1.3 datagram record parsing, replay
*          window handling, handshake fragment reassembly, and stateless HRR.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "tls/noxtls_tls_common.h"
#include "tls/noxtls_dtls_common.h"
#include "tls/noxtls_tls13.h"

#define FUZZ_MAX_DTLS_INPUT 32768U
#define FUZZ_DTLS_MAX_LOOPS 32U

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
    int framed; /* 1 = 2-byte big-endian length-prefixed datagrams, 0 = single datagram */
} fuzz_dtls_io_t;

static int32_t fuzz_dtls_send(void *user_data, const uint8_t *send_data, uint32_t send_len)
{
    (void)user_data;
    (void)send_data;
    return (int32_t)send_len;
}

static int32_t fuzz_dtls_recv(void *user_data, uint8_t *recv_data, uint32_t recv_len)
{
    fuzz_dtls_io_t *io = (fuzz_dtls_io_t *)user_data;
    size_t avail;
    size_t dgram_len;

    if (io == NULL || recv_data == NULL || recv_len == 0U) {
        return -1;
    }
    if (io->pos >= io->len) {
        return -1;
    }

    if (io->framed) {
        if (io->len - io->pos < 2U) {
            io->pos = io->len;
            return -1;
        }
        dgram_len = ((size_t)io->data[io->pos] << 8U) | (size_t)io->data[io->pos + 1U];
        io->pos += 2U;
        avail = io->len - io->pos;
        if (dgram_len > avail) {
            dgram_len = avail;
        }
        if (dgram_len == 0U) {
            return -1;
        }
        if (dgram_len > (size_t)recv_len) {
            dgram_len = (size_t)recv_len;
        }
        memcpy(recv_data, io->data + io->pos, dgram_len);
        io->pos += dgram_len;
        return (int32_t)dgram_len;
    }

    avail = io->len - io->pos;
    dgram_len = (avail < (size_t)recv_len) ? avail : (size_t)recv_len;
    memcpy(recv_data, io->data + io->pos, dgram_len);
    io->pos = io->len;
    return (int32_t)dgram_len;
}

static uint64_t fuzz_dtls_time(void *user_data)
{
    (void)user_data;
    return 1000ULL;
}

static void drain_queued_handshakes(dtls_context_t *ctx)
{
    uint32_t i;
    for (i = 0U; i < DTLS_REASSEMBLY_QUEUE_SIZE + 2U; i++) {
        uint8_t msg_type = 0U;
        uint8_t *complete_msg = NULL;
        uint32_t complete_len = 0U;
        noxtls_return_t rc = noxtls_dtls_take_queued_handshake(ctx, &msg_type,
                                                               &complete_msg, &complete_len);
        if (complete_msg != NULL) {
            noxtls_free(complete_msg);
        }
        if (rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
    }
}

static void fuzz_dtls_fragment_reassembly_stream(const uint8_t *payload, size_t payload_len,
                                                 uint16_t version, int framed)
{
    dtls_context_t ctx;
    fuzz_dtls_io_t io;
    uint32_t iter;

    if (noxtls_dtls_context_init(&ctx, TLS_ROLE_SERVER, version) != NOXTLS_RETURN_SUCCESS) {
        return;
    }

    io.data = payload;
    io.len = payload_len;
    io.pos = 0U;
    io.framed = framed;

    (void)noxtls_tls_set_io_callbacks(&ctx.base, fuzz_dtls_send, fuzz_dtls_recv, &io);
    (void)noxtls_tls_set_time_callback(&ctx.base, fuzz_dtls_time);

    for (iter = 0U; iter < FUZZ_DTLS_MAX_LOOPS && io.pos < io.len; iter++) {
        dtls_handshake_fragment_t frag;
        uint8_t *complete_msg = NULL;
        uint32_t complete_len = 0U;
        noxtls_return_t rc;

        memset(&frag, 0, sizeof(frag));
        rc = noxtls_dtls_recv_handshake_fragment(&ctx, &frag);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_dtls_reassemble_handshake(&ctx, &frag, &complete_msg, &complete_len);
            if (complete_msg != NULL) {
                noxtls_free(complete_msg);
            }
            drain_queued_handshakes(&ctx);
        }
        if (frag.data != NULL) {
            noxtls_free(frag.data);
        }
        if (rc == NOXTLS_RETURN_FAILED || rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
            break;
        }
    }

    (void)noxtls_dtls_context_free(&ctx);
}

static void fuzz_dtls_direct_fragments(const uint8_t *payload, size_t payload_len)
{
    dtls_context_t ctx;
    size_t pos = 0U;
    uint32_t iter;

    if (noxtls_dtls_context_init(&ctx, TLS_ROLE_SERVER, DTLS_VERSION_1_2) != NOXTLS_RETURN_SUCCESS) {
        return;
    }

    /* Consume packed 12-byte DTLS handshake fragment headers + body directly */
    for (iter = 0U; iter < FUZZ_DTLS_MAX_LOOPS && (payload_len - pos) >= DTLS_HANDSHAKE_HEADER_SIZE; iter++) {
        dtls_handshake_fragment_t frag;
        uint8_t *complete_msg = NULL;
        uint32_t complete_len = 0U;
        const uint8_t *hdr = payload + pos;
        size_t avail;

        memset(&frag, 0, sizeof(frag));
        frag.msg_type = hdr[0];
        frag.length = ((uint32_t)hdr[1] << 16U) | ((uint32_t)hdr[2] << 8U) | (uint32_t)hdr[3];
        frag.message_seq = (uint16_t)(((uint16_t)hdr[4] << 8U) | (uint16_t)hdr[5]);
        frag.fragment_offset = ((uint32_t)hdr[6] << 16U) | ((uint32_t)hdr[7] << 8U) | (uint32_t)hdr[8];
        frag.fragment_length = ((uint32_t)hdr[9] << 16U) | ((uint32_t)hdr[10] << 8U) | (uint32_t)hdr[11];

        pos += DTLS_HANDSHAKE_HEADER_SIZE;
        avail = payload_len - pos;
        if (frag.fragment_length > avail) {
            frag.fragment_length = (uint32_t)avail;
        }
        /* Keep allocation bounded during fuzzing while still testing large rejected lengths */
        if (frag.length > 16384U && (hdr[0] & 0x01U) != 0U) {
            frag.length &= 0x3FFFU;
        }
        frag.data = (frag.fragment_length > 0U) ? (uint8_t *)(uintptr_t)(payload + pos) : NULL;
        pos += (size_t)frag.fragment_length;

        (void)noxtls_dtls_reassemble_handshake(&ctx, &frag, &complete_msg, &complete_len);
        if (complete_msg != NULL) {
            noxtls_free(complete_msg);
        }
        drain_queued_handshakes(&ctx);
    }

    noxtls_dtls_reassembly_discard(&ctx);
    (void)noxtls_dtls_context_free(&ctx);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t mode;
    const uint8_t *payload;
    size_t payload_len;

    if (size < 2U || size > FUZZ_MAX_DTLS_INPUT) {
        return 0;
    }

    mode = (uint8_t)(data[0] % 4U);
    payload = data + 1U;
    payload_len = size - 1U;

    switch (mode) {
    case 0U:
        /* Multi-datagram DTLS 1.2 record + fragment + reassembly */
        fuzz_dtls_fragment_reassembly_stream(payload, payload_len, DTLS_VERSION_1_2, 1);
        break;

    case 1U:
        /* Direct fragment reassembly (out-of-order, overlapping, wrong length/seq) */
        fuzz_dtls_direct_fragments(payload, payload_len);
        break;

    case 2U:
        /* Raw DTLS 1.2 & 1.3 noxtls_dtls_recv_record + stateless DTLS 1.3 helpers */
        {
            dtls_context_t ctx;
            fuzz_dtls_io_t io;
            uint8_t hash[32];
            uint8_t hrr_out[NOXTLS_DTLS13_STATELESS_HRR_MAX(32U)];
            uint32_t hrr_len = 0U;
            static const uint8_t cookie[16] = {
                0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U,
                0x09U, 0x0AU, 0x0BU, 0x0CU, 0x0DU, 0x0EU, 0x0FU, 0x10U
            };

            if (noxtls_dtls_context_init(&ctx, TLS_ROLE_SERVER, DTLS_VERSION_1_2) == NOXTLS_RETURN_SUCCESS) {
                uint32_t iter;
                io.data = payload;
                io.len = payload_len;
                io.pos = 0U;
                io.framed = 0;
                (void)noxtls_tls_set_io_callbacks(&ctx.base, fuzz_dtls_send, fuzz_dtls_recv, &io);
                (void)noxtls_tls_set_time_callback(&ctx.base, fuzz_dtls_time);
                for (iter = 0U; iter < 8U; iter++) {
                    dtls_record_t rec;
                    memset(&rec, 0, sizeof(rec));
                    noxtls_return_t rc = noxtls_dtls_recv_record(&ctx, &rec);
                    if (rec.data != NULL) {
                        noxtls_free(rec.data);
                    }
                    if (rc != NOXTLS_RETURN_SUCCESS) {
                        break;
                    }
                }
                (void)noxtls_dtls_context_free(&ctx);
            }

            (void)noxtls_dtls13_client_hello_hash(payload, (uint32_t)payload_len, hash);
            (void)noxtls_dtls13_stateless_hrr(payload, (uint32_t)payload_len,
                                              cookie, (uint16_t)sizeof(cookie),
                                              TLS_CIPHER_SUITE_AES_128_GCM_SHA256,
                                              0U, hrr_out, (uint32_t)sizeof(hrr_out), &hrr_len);
            (void)noxtls_tls13_dtls13_record_size(payload, (uint32_t)payload_len, 0U);
            (void)noxtls_tls13_dtls13_record_size(payload, (uint32_t)payload_len, 8U);
        }
        break;

    case 3U:
    default:
        /* Multi-datagram DTLS 1.3 record + fragment reassembly + cookie generation/verify */
        fuzz_dtls_fragment_reassembly_stream(payload, payload_len, DTLS_VERSION_1_3, 1);
        {
            dtls_context_t ctx;
            uint8_t cookie_buf[TLS_COOKIE_MAX_LEN];
            uint32_t cookie_len = (uint32_t)sizeof(cookie_buf);

            if (noxtls_dtls_context_init(&ctx, TLS_ROLE_SERVER, DTLS_VERSION_1_2) == NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_dtls_inject_datagram(&ctx, payload, (uint32_t)payload_len);
                (void)noxtls_dtls_generate_cookie(&ctx, payload, (uint32_t)payload_len,
                                                  cookie_buf, &cookie_len);
                (void)noxtls_dtls_verify_cookie(&ctx, payload, (uint32_t)payload_len);
                (void)noxtls_dtls_context_free(&ctx);
            }
        }
        break;
    }

    return 0;
}

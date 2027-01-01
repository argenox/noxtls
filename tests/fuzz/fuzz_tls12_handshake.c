/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_tls12_handshake.c
* Summary: libFuzzer target for TLS 1.2 client/server handshake parsing and
*          TLS record layer parsing.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "tls/noxtls_tls_common.h"
#include "tls/noxtls_tls12.h"

#define FUZZ_MAX_TLS12_INPUT 32768U

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} fuzz_tls12_io_t;

static int32_t fuzz_mock_send(void *user_data, const uint8_t *send_data, uint32_t send_len)
{
    (void)user_data;
    (void)send_data;
    return (int32_t)send_len;
}

static int32_t fuzz_mock_recv(void *user_data, uint8_t *recv_data, uint32_t recv_len)
{
    fuzz_tls12_io_t *io = (fuzz_tls12_io_t *)user_data;
    size_t avail;
    size_t to_copy;

    if (io == NULL || recv_data == NULL || recv_len == 0U) {
        return -1;
    }
    if (io->pos >= io->len) {
        return -1;
    }

    avail = io->len - io->pos;
    to_copy = (avail < (size_t)recv_len) ? avail : (size_t)recv_len;
    memcpy(recv_data, io->data + io->pos, to_copy);
    io->pos += to_copy;
    return (int32_t)to_copy;
}

static uint64_t fuzz_mock_time(void *user_data)
{
    (void)user_data;
    return 1000ULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t mode;
    const uint8_t *payload;
    size_t payload_len;
    fuzz_tls12_io_t io;
    tls12_context_t ctx;

    if (size < 2U || size > FUZZ_MAX_TLS12_INPUT) {
        return 0;
    }

    mode = (uint8_t)(data[0] % 5U);
    payload = data + 1U;
    payload_len = size - 1U;

    io.data = payload;
    io.len = payload_len;
    io.pos = 0U;

    switch (mode) {
    case 0U:
        /* TLS 1.2 server full accept state machine */
        if (noxtls_tls12_context_init(&ctx, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            (void)noxtls_tls12_accept(&ctx);
            (void)noxtls_tls12_context_free(&ctx);
        }
        break;

    case 1U:
        /* TLS 1.2 server ClientHello parser */
        if (noxtls_tls12_context_init(&ctx, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            (void)noxtls_tls12_recv_client_hello(&ctx);
            (void)noxtls_tls12_context_free(&ctx);
        }
        break;

    case 2U:
        /* TLS 1.2 client: ClientHello -> ServerHello -> Certificate -> ServerKeyExchange */
        if (noxtls_tls12_context_init(&ctx, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            if (noxtls_tls12_send_client_hello(&ctx) == NOXTLS_RETURN_SUCCESS) {
                if (noxtls_tls12_recv_server_hello(&ctx) == NOXTLS_RETURN_SUCCESS) {
                    if (noxtls_tls12_recv_certificate(&ctx) == NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_tls12_recv_server_key_exchange(&ctx);
                    }
                }
            }
            (void)noxtls_tls12_context_free(&ctx);
        }
        break;

    case 3U:
        /* TLS 1.2 client full connect state machine */
        if (noxtls_tls12_context_init(&ctx, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            (void)noxtls_tls12_connect(&ctx);
            (void)noxtls_tls12_context_free(&ctx);
        }
        break;

    case 4U:
    default:
        /* TLS record layer framing + TLS 1.2 recv path */
        if (noxtls_tls12_context_init(&ctx, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS) {
            uint32_t iter;
            uint8_t app_buf[256];
            uint32_t app_len = (uint32_t)sizeof(app_buf);

            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);

            for (iter = 0U; iter < 8U && io.pos < io.len; iter++) {
                tls_record_t record;
                memset(&record, 0, sizeof(record));
                if (noxtls_tls_recv_record(&ctx.base.base, &record) != NOXTLS_RETURN_SUCCESS) {
                    if (record.data != NULL) {
                        noxtls_free(record.data);
                    }
                    break;
                }
                if (record.data != NULL) {
                    noxtls_free(record.data);
                }
            }

            io.pos = 0U;
            (void)noxtls_tls12_recv(&ctx, app_buf, &app_len);
            (void)noxtls_tls12_context_free(&ctx);
        }
        break;
    }

    return 0;
}

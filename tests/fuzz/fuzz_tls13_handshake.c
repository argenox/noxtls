/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_tls13_handshake.c
* Summary: libFuzzer target for TLS 1.3 handshake state machine (client and
*          server), record parsing, and TLS extension parsers.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "tls/noxtls_tls_common.h"
#include "tls/noxtls_tls13.h"

#define FUZZ_MAX_TLS13_INPUT 32768U

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} fuzz_stream_io_t;

static int32_t fuzz_mock_send(void *user_data, const uint8_t *send_data, uint32_t send_len)
{
    (void)user_data;
    (void)send_data;
    return (int32_t)send_len;
}

static int32_t fuzz_mock_recv(void *user_data, uint8_t *recv_data, uint32_t recv_len)
{
    fuzz_stream_io_t *io = (fuzz_stream_io_t *)user_data;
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

static void fuzz_extensions_direct(const uint8_t *payload, uint32_t payload_len)
{
    tls_extensions_t exts;

    memset(&exts, 0, sizeof(exts));
    (void)noxtls_tls_parse_extensions(payload, payload_len, &exts);
    (void)noxtls_tls_extensions_free(&exts);

    memset(&exts, 0, sizeof(exts));
    (void)noxtls_tls_parse_server_extensions(payload, payload_len, &exts);
    (void)noxtls_tls_extensions_free(&exts);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t mode;
    const uint8_t *payload;
    uint32_t payload_len;
    fuzz_stream_io_t io;
    tls13_context_t ctx;
    static const uint16_t fast_groups[] = { TLS_NAMED_GROUP_X25519 };

    if (size < 2U || size > FUZZ_MAX_TLS13_INPUT) {
        return 0;
    }

    mode = (uint8_t)(data[0] % 6U);
    payload = data + 1U;
    payload_len = (uint32_t)(size - 1U);

    io.data = payload;
    io.len = (size_t)payload_len;
    io.pos = 0U;

    switch (mode) {
    case 0U:
        /* Direct ClientHello & ServerHello extension parsers */
        fuzz_extensions_direct(payload, payload_len);
        break;

    case 1U:
        /* TLS 1.3 server full accept state machine */
        if (noxtls_tls13_context_init(&ctx, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            (void)noxtls_tls13_accept(&ctx);
            (void)noxtls_tls13_context_free(&ctx);
        }
        break;

    case 2U:
        /* TLS 1.3 server ClientHello parser */
        if (noxtls_tls13_context_init(&ctx, TLS_ROLE_SERVER) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            (void)noxtls_tls13_recv_client_hello(&ctx);
            (void)noxtls_tls13_context_free(&ctx);
        }
        break;

    case 3U:
        /* TLS 1.3 client: ClientHello -> ServerHello -> EncryptedExtensions / Cert / CertVerify */
        if (noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            noxtls_tls13_set_client_supported_groups(&ctx, fast_groups, 1U);
            if (noxtls_tls13_send_client_hello(&ctx) == NOXTLS_RETURN_SUCCESS) {
                if (noxtls_tls13_recv_server_hello(&ctx) == NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_tls13_recv_encrypted_extensions(&ctx);
                }
            }
            (void)noxtls_tls13_context_free(&ctx);
        }
        break;

    case 4U:
        /* TLS 1.3 client CertificateVerify + application record recv path */
        if (noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS) {
            uint8_t app_buf[256];
            uint32_t app_len = (uint32_t)sizeof(app_buf);

            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            (void)noxtls_tls13_recv_certificate_verify(&ctx);

            io.pos = 0U;
            (void)noxtls_tls13_recv(&ctx, app_buf, &app_len);
            (void)noxtls_tls13_context_free(&ctx);
        }
        break;

    case 5U:
    default:
        /* TLS 1.3 client full connect state machine */
        if (noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_set_io_callbacks(&ctx.base.base, fuzz_mock_send, fuzz_mock_recv, &io);
            (void)noxtls_tls_set_time_callback(&ctx.base.base, fuzz_mock_time);
            noxtls_tls13_set_client_supported_groups(&ctx, fast_groups, 1U);
            (void)noxtls_tls13_connect(&ctx);
            (void)noxtls_tls13_context_free(&ctx);
        }
        break;
    }

    return 0;
}

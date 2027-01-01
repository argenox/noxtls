/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from
* Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxtls_tls_common.c
* Summary: TLS Common Implementation
*
*
*****************************************************************************/

#include <stdint.h>
#include <string.h>
#include "common/noxtls_memory.h"
#include "common/noxtls_debug_printf.h"
#include "noxtls_tls_common.h"
#include "noxtls_connection_memory.h"

#if NOXTLS_DEBUG_PRINTF_ENABLED
/* Alert level names; only referenced by the tls_recv_record debug trace. */
static const uint8_t s_u8txt_noxtls_tls_common_865[] = { (uint8_t)'w', (uint8_t)'a', (uint8_t)'r', (uint8_t)'n', (uint8_t)'i', (uint8_t)'n', (uint8_t)'g', 0 };
static const uint8_t s_u8txt_noxtls_tls_common_867[] = { (uint8_t)'f', (uint8_t)'a', (uint8_t)'t', (uint8_t)'a', (uint8_t)'l', 0 };
static const uint8_t s_u8txt_noxtls_tls_common_869[] = { (uint8_t)'u', (uint8_t)'n', (uint8_t)'k', (uint8_t)'n', (uint8_t)'o', (uint8_t)'w', (uint8_t)'n', 0 };
#endif

#if NOXTLS_FEATURE_DTLS
#include "noxtls_dtls_common.h"
#endif
#include "noxtls_tls_noxsight.h"
#include "certs/noxtls_x509.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/noxtls_hash.h"

/* Records up to this many payload bytes (alerts, ChangeCipherSpec, HelloRequest, ...) are
 * framed on the stack so they never force allocation of the record TX buffer. */
#define TLS_SEND_RECORD_STACK_MAX 64U

/* Direction labels of the record dump. */
static const uint8_t s_dump_send[] = { (uint8_t)'S', (uint8_t)'E', (uint8_t)'N', (uint8_t)'D', 0U };
static const uint8_t s_dump_recv[] = { (uint8_t)'R', (uint8_t)'E', (uint8_t)'C', (uint8_t)'V', 0U };

#if NOXTLS_FEATURE_KEYLOG && NOXTLS_HAVE_FILE_IO
#include <stdio.h>
#include <stdlib.h>
static uint8_t s_keylog_path[512] = {0};
#endif

/* Optional TLS record hex dump to a file (stdio); off by default for MISRA 21.6. */
#ifndef NOXTLS_TLS_RECORD_DUMP
#define NOXTLS_TLS_RECORD_DUMP 0
#endif
#if NOXTLS_TLS_RECORD_DUMP
#include <stdio.h>
#include "noxtls_ct.h"
static FILE *tls_record_dump_fp = NULL;

/**
 * @brief Dump TLS fopen.
 * @internal
 *
 * @param[in] filename Filename.
 * @param[in] mode Mode.
 * @return Pointer to the result on success, or NULL on failure.
 */
static FILE *noxtls_tls_dump_fopen(const uint8_t *filename, const uint8_t *mode)
{
#ifdef _MSC_VER
    FILE *fp = NULL;
    if (fopen_s(&fp, (const char *)filename, (const char *)mode) != 0) {
        return NULL;
    }
    return fp;
#else
    return fopen((const char *)filename, (const char *)mode);
#endif
}
#endif

#if NOXTLS_FEATURE_DTLS
/**
 * @brief Return whether a wire version constant denotes DTLS (1.0, 1.2, or 1.3).
 * @internal
 *
 * @param[in] version Record-layer version from `tls_context_t.version`.
 * @return 1 if DTLS; 0 for TLS versions.
 */
static uint8_t tls_is_dtls_version(uint16_t version)
{
    if ((version == (uint16_t)DTLS_VERSION_1_0)
        || (version == (uint16_t)DTLS_VERSION_1_2)
        || (version == (uint16_t)DTLS_VERSION_1_3)) {
        return 1U;
    }
    return 0U;
}
#endif

/**
 * @brief Enable hex dumping of TLS records sent/received to a file (debugging).
 *
 * @param[in] path Append-only log file path, or NULL/empty to disable dumping.
 */
void noxtls_tls_set_record_dump_file(const uint8_t *path)
{
#if !NOXTLS_TLS_RECORD_DUMP
    (void)path;
#else
    if (tls_record_dump_fp != NULL) {
        (void)fclose(tls_record_dump_fp);
        tls_record_dump_fp = NULL;
    }
    if ((path == NULL) || (*path == 0U)) {
        return;
    }
    tls_record_dump_fp = noxtls_tls_dump_fopen(path, (const uint8_t *)"a");
#endif
}

/**
 * @brief Append one record dump line when record dumping is enabled.
 * @internal
 *
 * @param[in] direction Label such as "SEND" or "RECV".
 * @param[in] data Record bytes (header or payload).
 * @param[in] len Length of @p data.
 */
static void tls_dump_record(const uint8_t *direction, const uint8_t *data, uint32_t len)
{
#if !NOXTLS_TLS_RECORD_DUMP
    (void)direction;
    (void)data;
    (void)len;
#else
    uint32_t i = 0U;
    if ((tls_record_dump_fp == NULL) || (direction == NULL) || (data == NULL)) {
        return;
    }
    (void)fprintf(tls_record_dump_fp, "%s %lu ", direction, (unsigned long)len);
    for (i = 0U; i < len; i += 1U) {
        (void)fprintf(tls_record_dump_fp, "%02X", data[i]);
    }
    (void)fprintf(tls_record_dump_fp, "\n");
#endif
}

#if NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
/**
 * @brief Internal: 1 when @p list is a sequence of non-empty, length-prefixed DistinguishedNames.
 *
 * @param[in] list List.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_ca_names_valid(const uint8_t *list, uint32_t len)
{
    uint32_t off = 0U;

    if((list == NULL) && (len != 0U)) {
        return 0;
    }
    while(off < len) {
        uint32_t entry;

        if((len - off) < 2U) {
            return 0;
        }
        entry = ((uint32_t)list[off] << 8U) | (uint32_t)list[off + 1U];
        off += 2U;
        if((entry == 0U) || (entry > (len - off))) {
            return 0;
        }
        off += entry;
    }
    return 1;
}

/**
 * @brief Internal: 1 when @p list is a sequence of well-formed OIDFilter entries.
 *
 * @param[in] list List.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_oid_filters_valid(const uint8_t *list, uint32_t len)
{
    uint32_t off = 0U;

    if((list == NULL) && (len != 0U)) {
        return 0;
    }
    while(off < len) {
        uint32_t oid_len = (uint32_t)list[off];
        uint32_t values_len;

        off += 1U;
        if((oid_len == 0U) || (oid_len > (len - off)) || ((len - off - oid_len) < 2U)) {
            return 0;
        }
        off += oid_len;
        values_len = ((uint32_t)list[off] << 8U) | (uint32_t)list[off + 1U];
        off += 2U;
        if(values_len > (len - off)) {
            return 0;
        }
        off += values_len;
    }
    return 1;
}
#endif /* NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES */

/**
 * @brief Internal: add bytes sent (@p sent non-zero) or received to the record dump, if enabled.
 *
 * @param[in] sent Sent.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 */
void noxtls_tls_record_dump(uint8_t sent, const uint8_t *data, uint32_t len)
{
    tls_dump_record((sent != 0U) ? s_dump_send : s_dump_recv, data, len);
}

#if NOXTLS_FEATURE_KEYLOG
/** Longest label of the NSS key log format in use ("CLIENT_HANDSHAKE_TRAFFIC_SECRET"). */
#define TLS_KEYLOG_LABEL_MAX  31U
#define TLS_KEYLOG_RANDOM_LEN 32U
#define TLS_KEYLOG_SECRET_MAX 64U
/* Label, space, random in hex, space, secret in hex, terminator. */
#define TLS_KEYLOG_BUF_LEN    226U

/**
 * @brief Handle TLS keylog hex.
 * @internal
 *
 * @param[out] out Output buffer.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t tls_keylog_hex(char *out, const uint8_t *data, uint32_t len)
{
    static const char digits[] = "0123456789ABCDEF";
    uint32_t i = 0U;

    for (i = 0U; i < len; i += 1U) {
        out[2U * i] = digits[(uint32_t)data[i] >> 4U];
        out[(2U * i) + 1U] = digits[(uint32_t)data[i] & 0x0FU];
    }
    return 2U * len;
}
#endif

/**
 * @brief Internal: key log file used instead of SSLKEYLOGFILE; NULL or empty restores the variable.
 *
 * @param[in] path Path.
 */
void noxtls_tls_keylog_set_file(const uint8_t *path)
{
#if NOXTLS_FEATURE_KEYLOG && NOXTLS_HAVE_FILE_IO
    size_t len = 0U;

    if (path != NULL) {
        len = noxtls_u8_strlen(path);
        if (len > (sizeof(s_keylog_path) - 1U)) {
            len = sizeof(s_keylog_path) - 1U;
        }
        noxtls_copy_u8(s_keylog_path, sizeof(s_keylog_path), path, len);
    }
    s_keylog_path[len] = 0U;
#else
    (void)path;
#endif
}

/* cppcheck-suppress constParameterPointer ; written when NOXTLS_FEATURE_KEYLOG is set */
/**
 * @brief Set the key log callback of a connection (debugging, packet capture analysis).
 *
 * Works without a filesystem, for TLS and DTLS, 1.2 and 1.3: pass &ctx->base.base of a
 * tls12_context_t or tls13_context_t after its init and before the handshake.
 * The secrets it receives decrypt the connection: never enable it in production.
 *
 * @param[in,out] ctx Context.
 * @param[in] callback Callback, or NULL to remove it.
 * @param[in] user_data Passed to the callback.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL; NOXTLS_RETURN_NOT_SUPPORTED when built with NOXTLS_FEATURE_KEYLOG 0.
 */
noxtls_return_t noxtls_tls_set_keylog_callback(tls_context_t *ctx, noxtls_tls_keylog_callback_t callback,
                                               void *user_data)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_KEYLOG
    ctx->keylog_callback = callback;
    ctx->keylog_user_data = user_data;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)callback;
    (void)user_data;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Internal: log one secret to the callback and the key log file.
 *
 * @param[in] ctx Connection or operation context.
 * @param[in] label Label.
 * @param[in] client_random Client random.
 * @param[in] secret Secret.
 * @param[in] secret_len Secret length.
 */
void noxtls_tls_keylog(const tls_context_t *ctx, const char *label, const uint8_t *client_random,
                       const uint8_t *secret, uint32_t secret_len)
{
#if NOXTLS_FEATURE_KEYLOG
    char line[TLS_KEYLOG_BUF_LEN];
    uint32_t n = 0U;

    if ((ctx == NULL) || (label == NULL) || (client_random == NULL) || (secret == NULL) ||
        (secret_len == 0U) || (secret_len > TLS_KEYLOG_SECRET_MAX)) {
        return;
    }
    while ((n < TLS_KEYLOG_LABEL_MAX) && (label[n] != '\0')) {
        line[n] = label[n];
        n += 1U;
    }
    line[n] = ' ';
    n += 1U;
    n += tls_keylog_hex(&line[n], client_random, TLS_KEYLOG_RANDOM_LEN);
    line[n] = ' ';
    n += 1U;
    n += tls_keylog_hex(&line[n], secret, secret_len);
    line[n] = '\0';

    if (ctx->keylog_callback != NULL) {
        ctx->keylog_callback(ctx->keylog_user_data, line);
    }
#if NOXTLS_HAVE_FILE_IO
    {
        const char *path = (s_keylog_path[0] != 0U) ? (const char *)s_keylog_path : getenv("SSLKEYLOGFILE");
        FILE *fp = NULL;

        if (path != NULL) {
#ifdef _MSC_VER
            if (fopen_s(&fp, path, "a") != 0) {
                fp = NULL;
            }
#else
            fp = fopen(path, "a");
#endif
        }
        if (fp != NULL) {
            (void)fprintf(fp, "%s\n", line);
            (void)fclose(fp);
        }
    }
#endif
    noxtls_secure_zero(line, sizeof(line));
#else
    (void)ctx;
    (void)label;
    (void)client_random;
    (void)secret;
    (void)secret_len;
#endif
}

/**
 * @brief Initialize a base TLS or DTLS transport context.
 *
 * @param[in,out] ctx Context structure to zero and initialize.
 * @param[in] role `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.
 * @param[in] version Protocol version (`TLS_VERSION_*` or `DTLS_VERSION_*`).
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx is NULL.
 */
noxtls_return_t noxtls_tls_context_init(tls_context_t *ctx, tls_role_t role, uint16_t version) /* NOLINT(bugprone-easily-swappable-parameters) */
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    /* Roles compiled out of this build (NOXTLS_FEATURE_TLS_CLIENT / _SERVER) are refused. */
    if (!NOXTLS_TLS_ROLE_BUILT(role)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    
    noxtls_secure_zero((ctx), sizeof(tls_context_t));
    ctx->role = role;
    ctx->version = version;
    ctx->state = TLS_STATE_INIT;
    ctx->io_mode = TLS_IO_MODE_BLOCKING;
    ctx->time_callback = NULL;
    ctx->pending_client_hello = NULL;
    ctx->pending_client_hello_len = 0U;
    ctx->io_tx_queue_limit = NOXTLS_TLS_IO_TX_QUEUE_LIMIT;
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Release pending handshake buffers and zero a TLS context.
 *
 * @param[in,out] ctx Context to free; safe to call with NULL.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx is NULL.
 */
noxtls_return_t noxtls_tls_context_free(tls_context_t *ctx)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if (ctx->pending_client_hello != NULL) {
        (void)noxtls_free(ctx->pending_client_hello);
        ctx->pending_client_hello = NULL;
        ctx->pending_client_hello_len = 0U;
    }
    if (ctx->pending_server_hello != NULL) {
        (void)noxtls_free(ctx->pending_server_hello);
        ctx->pending_server_hello = NULL;
        ctx->pending_server_hello_len = 0U;
    }
    if (ctx->io_tx_pending != NULL) {
        (void)noxtls_free(ctx->io_tx_pending);
        ctx->io_tx_pending = NULL;
    }
    if (ctx->io_rx_payload != NULL) {
        (void)noxtls_free(ctx->io_rx_payload);
        ctx->io_rx_payload = NULL;
    }
    if (ctx->record_send_buf != NULL) {
        /* Records are protected in place: wipe any plaintext left by a failed send. */
        noxtls_secure_zero(ctx->record_send_buf, (size_t)noxtls_tls_record_tx_buffer_size(ctx));
        (void)noxtls_free(ctx->record_send_buf);
        ctx->record_send_buf = NULL;
    }

    noxtls_secure_zero((ctx), sizeof(tls_context_t));

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Register send/receive callbacks for record-layer I/O.
 *
 * @param[in,out] ctx TLS context.
 * @param[in] send_cb Callback to transmit bytes (must send full buffer or return error).
 * @param[in] recv_cb Callback to receive bytes.
 * @param[in] user_data Opaque pointer passed to both callbacks.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx is NULL.
 */
noxtls_return_t noxtls_tls_set_io_callbacks(tls_context_t *ctx, 
                                        tls_send_callback_t send_cb, 
                                        tls_recv_callback_t recv_cb, 
                                        void *user_data)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    ctx->send_callback = send_cb;
    ctx->recv_callback = recv_cb;
    ctx->user_data = user_data;
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Register a millisecond time source (used by DTLS timers and timeouts).
 *
 * @param[in,out] ctx TLS context.
 * @param[in] time_cb Callback returning current time in milliseconds, or NULL to clear.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx is NULL.
 */
noxtls_return_t noxtls_tls_set_time_callback(tls_context_t *ctx, tls_time_callback_t time_cb)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    ctx->time_callback = time_cb;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Select blocking or caller-polled nonblocking stream behavior.
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in] mode Mode.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_set_io_mode(tls_context_t *ctx, tls_io_mode_t mode)
{
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if ((mode != TLS_IO_MODE_BLOCKING) && (mode != TLS_IO_MODE_NON_BLOCKING)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->io_mode = mode;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Override the encrypted-output queue limit used in nonblocking mode.
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in] limit Limit.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_set_io_tx_queue_limit(tls_context_t *ctx, uint32_t limit)
{
    uint32_t pending = 0U;
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    pending = ctx->io_tx_pending_len - ctx->io_tx_pending_offset;
    if ((limit < pending) || (limit < (5U + TLS_MAX_PROTECTED_RECORD_FRAGMENT))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->io_tx_queue_limit = limit;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Return nonzero while encrypted output remains queued.
 *
 * @param[in] ctx Connection or operation context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_has_pending_output(const tls_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->io_tx_pending_len > ctx->io_tx_pending_offset)) ? 1 : 0;
}

/**
 * @brief Flush TLS body.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_flush_body(tls_context_t *ctx)
{
    int32_t sent = 0;
    uint32_t remaining = 0U;

    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if (noxtls_tls_has_pending_output(ctx) == 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if (ctx->send_callback == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    remaining = ctx->io_tx_pending_len - ctx->io_tx_pending_offset;
    sent = ctx->send_callback(ctx->user_data,
                              &ctx->io_tx_pending[ctx->io_tx_pending_offset],
                              remaining);
    if ((sent == TLS_IO_WOULD_BLOCK) || (sent == 0)) {
        return NOXTLS_RETURN_WANT_WRITE;
    }
    if ((sent < 0) || ((uint32_t)sent > remaining)) {
        return NOXTLS_RETURN_FAILED;
    }
    ctx->io_tx_pending_offset += (uint32_t)sent;
    if (ctx->io_tx_pending_offset == ctx->io_tx_pending_len) {
        (void)noxtls_free(ctx->io_tx_pending);
        ctx->io_tx_pending = NULL;
        ctx->io_tx_pending_len = 0U;
        ctx->io_tx_pending_offset = 0U;
        return NOXTLS_RETURN_SUCCESS;
    }
    return NOXTLS_RETURN_WANT_WRITE;
}

/**
 * @brief Attempt to flush encrypted output previously accepted by the record layer.
 *
 * @param[in,out] ctx Connection or operation context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_flush(tls_context_t *ctx)
{
    noxtls_return_t rc;
    NOXTLS_CONN_SCOPE_BEGIN(ctx);
    rc = tls_flush_body(ctx);
    NOXTLS_CONN_SCOPE_END(ctx);
    return rc;
}

/**
 * @brief Queue TLS pending output.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_queue_pending_output(tls_context_t *ctx,
                                                 const uint8_t *data,
                                                 uint32_t len)
{
    uint32_t pending = 0U;
    uint8_t *next = NULL;

    if (len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    pending = ctx->io_tx_pending_len - ctx->io_tx_pending_offset;
    if ((len > ctx->io_tx_queue_limit) || (pending > (ctx->io_tx_queue_limit - len))) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
#if NOXTLS_CONN_MEMORY
    {
        /* Static memory: the queue is a fixed slot; compact it and append in place. */
        uint32_t capacity = 0U;
        uint8_t *slot = noxtls_conn_mem_tx_queue(ctx, &capacity);
        if (slot != NULL) {
            uint32_t i;
            if ((pending + len) > capacity) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            if ((ctx->io_tx_pending == slot) && (ctx->io_tx_pending_offset > 0U)) {
                /* Forward copy: the destination precedes the source. */
                for (i = 0U; i < pending; i++) {
                    slot[i] = slot[ctx->io_tx_pending_offset + i];
                }
            } else if ((ctx->io_tx_pending != NULL) && (ctx->io_tx_pending != slot)) {
                noxtls_copy_u8(slot, (size_t)capacity, &ctx->io_tx_pending[ctx->io_tx_pending_offset], (size_t)pending);
                (void)noxtls_free(ctx->io_tx_pending);
            } else {
                /* Empty queue or already compact. */
            }
            noxtls_copy_u8(&slot[pending], (size_t)(capacity - pending), data, (size_t)len);
            ctx->io_tx_pending = slot;
            ctx->io_tx_pending_len = pending + len;
            ctx->io_tx_pending_offset = 0U;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
#endif
    next = (uint8_t *)NOXTLS_MALLOC(pending + len);
    if (next == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if (pending > 0U) {
        noxtls_copy_u8(next, (size_t)pending, &ctx->io_tx_pending[ctx->io_tx_pending_offset], (size_t)pending);
    }
    noxtls_copy_u8(&next[pending], (size_t)len, data, (size_t)len);
    if (ctx->io_tx_pending != NULL) {
        (void)noxtls_free(ctx->io_tx_pending);
    }
    ctx->io_tx_pending = next;
    ctx->io_tx_pending_len = pending + len;
    ctx->io_tx_pending_offset = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle TLS nonblocking send record.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in] record Input data buffer.
 * @param[in] record_len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_nonblocking_send_record(tls_context_t *ctx,
                                                    const uint8_t *record,
                                                    uint32_t record_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    int32_t sent = 0;

    rc = noxtls_tls_flush(ctx);
    if ((rc != NOXTLS_RETURN_SUCCESS) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
        return rc;
    }
    if (noxtls_tls_has_pending_output(ctx) != 0) {
        return tls_queue_pending_output(ctx, record, record_len);
    }

    sent = ctx->send_callback(ctx->user_data, record, record_len);
    if ((sent == TLS_IO_WOULD_BLOCK) || (sent == 0)) {
        return tls_queue_pending_output(ctx, record, record_len);
    }
    if ((sent < 0) || ((uint32_t)sent > record_len)) {
        return NOXTLS_RETURN_FAILED;
    }
    if ((uint32_t)sent < record_len) {
        return tls_queue_pending_output(ctx, &record[sent], record_len - (uint32_t)sent);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Send one TLS or DTLS record via the configured send callback.
 * @internal
 *
 * Builds a five-byte record header, copies @p data as the fragment, and invokes
 * `send_callback`. For DTLS, handshake messages may be fragmented automatically.
 *
 * @param[in,out] ctx TLS context with `send_callback` set.
 * @param[in] type Record content type (`TLS_RECORD_*`).
 * @param[in] data Record fragment bytes.
 * @param[in] len Length of @p data (max `TLS_MAX_PROTECTED_RECORD_FRAGMENT`).
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx or @p data is NULL; `NOXTLS_RETURN_FAILED` if no callback or partial send; `NOXTLS_RETURN_INVALID_PARAM` if @p len is too large.
 */
static noxtls_return_t tls_send_record_body(tls_context_t *ctx, uint8_t type, const uint8_t *data, uint32_t len)
{
    uint8_t *record = NULL;
    uint8_t small_record[TLS_RECORD_HEADER_LEN + TLS_SEND_RECORD_STACK_MAX];
    uint8_t owned = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    int32_t sent = 0;
    
    if ((ctx == NULL) || (data == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if (ctx->send_callback == NULL) {
        return NOXTLS_RETURN_FAILED;  /* No send callback set */
    }
    
    if (len > TLS_MAX_PROTECTED_RECORD_FRAGMENT) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

#if NOXTLS_FEATURE_DTLS
    if (tls_is_dtls_version(ctx->version) != 0U) {
        dtls_context_t *dctx = (dtls_context_t *)(void *)ctx;
        /* Before the cookie exchange a server answers nothing but the cookie request. */
        if ((type == TLS_RECORD_ALERT) && (ctx->suppress_alerts != 0U) && (dctx->validated == 0U)) {
            return NOXTLS_RETURN_SUCCESS;
        }
        /*
         * DTLS 1.2 handshake data of epoch >= 1 has already been protected by the TLS 1.2
         * engine: send it as one record and never sniff the ciphertext for a handshake header
         * (it could match one by chance and would then be fragmented as plaintext).
         */
        if ((type == TLS_RECORD_HANDSHAKE) &&
            !((ctx->version == DTLS_VERSION_1_2) && (dctx->epoch != (uint16_t)DTLS_EPOCH_UNENCRYPTED))) {
            uint32_t msg_len = 0U;
            if (len < 4U) {
                rc = noxtls_dtls_send_record(dctx, type, data, len);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                                    NOXTLS_EVT_RECORD_TX, type, len);
                }
                return rc;
            }
            msg_len = ((uint32_t)data[1] <<16U) | ((uint32_t)data[2] <<8U) | (uint16_t)data[3];
            /* Complete handshake messages, CertificateStatus (22) included, get the 12-byte DTLS
             * handshake header and the next message_seq (RFC 6347 4.2.2). */
            if((((msg_len + 4U) == len) &&
               (data[0] >= TLS_HANDSHAKE_CLIENT_HELLO) &&
               ((data[0] <= TLS_HANDSHAKE_FINISHED) || (data[0] == TLS_HANDSHAKE_CERTIFICATE_STATUS)))) {
                rc = dtls_send_handshake_fragment(dctx, data[0], &data[4], msg_len,
                                                                 dctx->send_message_seq);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    dctx->send_message_seq += 1U;
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                                    NOXTLS_EVT_RECORD_TX, type, len);
                }
                return rc;
            }
            {
                rc = noxtls_dtls_send_record(dctx, type, data, len);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                                    NOXTLS_EVT_RECORD_TX, type, len);
                }
                return rc;
            }
        }
        {
            rc = noxtls_dtls_send_record(dctx, type, data, len);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                                NOXTLS_EVT_RECORD_TX, type, len);
            }
            return rc;
        }
    }
#endif /* NOXTLS_FEATURE_DTLS */
    
    if ((ctx->record_send_buf != NULL) && (data == &ctx->record_send_buf[TLS_RECORD_HEADER_LEN])) {
        /* Prebuilt in the TX buffer (e.g. protected in place): no copy. */
        record = ctx->record_send_buf;
    } else if (len <= TLS_SEND_RECORD_STACK_MAX) {
        /* Alerts, ChangeCipherSpec and similar short records never need the TX buffer. */
        record = small_record;
    } else {
        uint32_t capacity = 0U;
        record = noxtls_tls_record_tx_buffer(ctx, &capacity);
        if ((record == NULL) || (len > capacity)) {
            /* Larger than any record this endpoint protects (e.g. a plaintext handshake
             * message above TLS_MAX_RECORD_SIZE): use a one-off buffer. */
            record = (uint8_t*)NOXTLS_MALLOC(TLS_RECORD_HEADER_LEN + len);
            if (record == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            owned = 1U;
        }
    }

    /* Build TLS record header */
    tls_record_header_t header;
    header.type = type;
    header.version[0] = (uint8_t)((((uint32_t)ctx->version) >> 8U) & 0xFFU);
    header.version[1] = (uint8_t)(ctx->version & 0xFFU);
    header.length[0] = (uint8_t)((((uint32_t)len) >>8U) & 0xFFU);
    header.length[1] = (uint8_t)(len & 0xFFU);
    record[0U] = header.type;
    record[1U] = header.version[0U];
    record[2U] = header.version[1U];
    record[3U] = header.length[0U];
    record[4U] = header.length[1U];
    
    /* Copy record data (overlap-safe; skipped when the payload was built in place). */
    if (len > 0U) {
        noxtls_move_u8(&record[TLS_RECORD_HEADER_LEN], (size_t)len, data, (size_t)len);
    }

    tls_dump_record(s_dump_send, record, TLS_RECORD_HEADER_LEN + len);

    /* Send via callback. Nonblocking streams atomically accept the record into
     * the bounded context queue, even when the carrier only writes a prefix. */
    if (ctx->io_mode == TLS_IO_MODE_NON_BLOCKING) {
        rc = tls_nonblocking_send_record(ctx, record, TLS_RECORD_HEADER_LEN + len);
    } else {
        sent = ctx->send_callback(ctx->user_data, record, TLS_RECORD_HEADER_LEN + len);
        if ((sent < 0) || ((uint32_t)sent != (TLS_RECORD_HEADER_LEN + len))) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    if (owned != 0U) {
        noxtls_secure_zero(record, (size_t)(TLS_RECORD_HEADER_LEN + len));
        (void)noxtls_free(record);
    } else if (record == small_record) {
        noxtls_secure_zero(small_record, sizeof(small_record));
    } else {
        /* MISRA 15.7: the TX buffer stays allocated for the next record. */
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_IO, NOXSIGHT_SEVERITY_ERROR,
                        NOXTLS_EVT_INTERNAL_ERROR, (uint32_t)type, (uint32_t)rc);
        return rc;
    }

    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                    NOXTLS_EVT_RECORD_TX, type, len);

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Send TLS record.
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in] type Type.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_send_record(tls_context_t *ctx, uint8_t type, const uint8_t *data, uint32_t len)
{
    noxtls_return_t rc;
    NOXTLS_CONN_SCOPE_BEGIN(ctx);
    rc = tls_send_record_body(ctx, type, data, len);
    NOXTLS_CONN_SCOPE_END(ctx);
    return rc;
}

/**
 * @brief Return the record TX buffer, allocating it on first use.
 *
 * The buffer holds one record: TLS_RECORD_TX_HEADROOM header bytes followed by up to
 * TLS_MAX_RECORD_SIZE + TLS_TX_RECORD_EXPANSION protected payload bytes. It is kept for
 * the connection lifetime and released (wiped) by noxtls_tls_context_free().
 *
 * @param[in,out] ctx TLS context.
 * @param[out] payload_capacity Optional: bytes available at &buf[TLS_RECORD_HEADER_LEN].
 * @return The buffer, or NULL if @p ctx is NULL or the allocation failed.
 */
uint8_t *noxtls_tls_record_tx_buffer(tls_context_t *ctx, uint32_t *payload_capacity)
{
    if (payload_capacity != NULL) {
        *payload_capacity = 0U;
    }
    if (ctx == NULL) {
        return NULL;
    }
    if (ctx->record_send_buf == NULL) {
        ctx->record_send_buf = (uint8_t *)NOXTLS_MALLOC((size_t)noxtls_tls_record_tx_buffer_size(ctx));
        if (ctx->record_send_buf == NULL) {
            return NULL;
        }
    }
    if (payload_capacity != NULL) {
        *payload_capacity = noxtls_tls_record_tx_buffer_size(ctx) - (uint32_t)TLS_RECORD_HEADER_LEN;
    }
    return ctx->record_send_buf;
}

/**
 * @brief Largest record plaintext of @p ctx: its record budget, else TLS_MAX_RECORD_SIZE.
 *
 * @param[in] ctx Connection or operation context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls_record_max(const tls_context_t *ctx)
{
    if ((ctx != NULL) && (ctx->record_budget != 0U) && ((uint32_t)ctx->record_budget < (uint32_t)TLS_MAX_RECORD_SIZE)) {
        return (uint32_t)ctx->record_budget;
    }
    return (uint32_t)TLS_MAX_RECORD_SIZE;
}

/**
 * @brief Bytes of the record TX buffer of @p ctx (TLS_RECORD_TX_BUFFER_SIZE without a record budget).
 *
 * @param[in] ctx Connection or operation context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls_record_tx_buffer_size(const tls_context_t *ctx)
{
    return (uint32_t)TLS_RECORD_TX_HEADROOM + noxtls_tls_record_max(ctx) + (uint32_t)TLS_TX_RECORD_EXPANSION;
}

/**
 * @brief Handle TLS nonblocking read.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in,out] data Input data buffer.
 * @param[in,out] offset Offset.
 * @param[in] total Total.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_nonblocking_read(tls_context_t *ctx,
                                            uint8_t *data,
                                            uint32_t *offset,
                                            uint32_t total)
{
    while (*offset < total) {
        uint32_t remaining = (uint32_t)(total - *offset);
        int32_t received = ctx->recv_callback(ctx->user_data, &data[*offset], remaining);
        if ((received == TLS_IO_WOULD_BLOCK) || (received == 0)) {
            return NOXTLS_RETURN_WANT_READ;
        }
        if ((received < 0) || ((uint32_t)received > remaining)) {
            return NOXTLS_RETURN_FAILED;
        }
        *offset += (uint32_t)received;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle TLS nonblocking reset receive.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 */
static void tls_nonblocking_reset_rx(tls_context_t *ctx)
{
    ctx->io_rx_header_len = 0U;
    ctx->io_rx_payload = NULL;
    ctx->io_rx_payload_len = 0U;
    ctx->io_rx_payload_offset = 0U;
}

/**
 * @brief Name of a NoxTLS return code for logs (for example "RECORD_OVERFLOW" for 27), or "UNKNOWN". The string is constant and carries no connection data.
 *
 * @param[in] rc Rc.
 * @return Pointer to the result on success, or NULL on failure.
 */
const char *noxtls_tls_return_name(noxtls_return_t rc)
{
    const char *name;

    switch (rc) {
        case NOXTLS_RETURN_SUCCESS:
            name = "SUCCESS";
            break;
        case NOXTLS_RETURN_FAILED:
            name = "FAILED";
            break;
        case NOXTLS_RETURN_NULL:
            name = "NULL";
            break;
        case NOXTLS_RETURN_INVALID_PARAM:
            name = "INVALID_PARAM";
            break;
        case NOXTLS_RETURN_INVALID_BLOCK_SIZE:
            name = "INVALID_BLOCK_SIZE";
            break;
        case NOXTLS_RETURN_INVALID_KEY_SIZE:
            name = "INVALID_KEY_SIZE";
            break;
        case NOXTLS_RETURN_INVALID_MODE:
            name = "INVALID_MODE";
            break;
        case NOXTLS_RETURN_INVALID_ALGORITHM:
            name = "INVALID_ALGORITHM";
            break;
        case NOXTLS_RETURN_BAD_DATA:
            name = "BAD_DATA";
            break;
        case NOXTLS_RETURN_TIMEOUT:
            name = "TIMEOUT";
            break;
        case NOXTLS_RETURN_NOT_SUPPORTED:
            name = "NOT_SUPPORTED";
            break;
        case NOXTLS_RETURN_NOT_INITIALIZED:
            name = "NOT_INITIALIZED";
            break;
        case NOXTLS_RETURN_NOT_ENOUGH_MEMORY:
            name = "NOT_ENOUGH_MEMORY";
            break;
        case NOXTLS_RETURN_NOT_ENOUGH_ENTROPY:
            name = "NOT_ENOUGH_ENTROPY";
            break;
        case NOXTLS_RETURN_CERT_PARSE_FAILED:
            name = "CERT_PARSE_FAILED";
            break;
        case NOXTLS_RETURN_CERT_VERIFY_FAILED:
            name = "CERT_VERIFY_FAILED";
            break;
        case NOXTLS_RETURN_TLS_ERROR:
            name = "TLS_ERROR";
            break;
        case NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED:
            name = "CERT_VERIFY_SIGNATURE_FAILED";
            break;
        case NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH:
            name = "CERT_VERIFY_HOSTNAME_MISMATCH";
            break;
        case NOXTLS_RETURN_CERT_EXPIRED:
            name = "CERT_EXPIRED";
            break;
        case NOXTLS_RETURN_CERT_NOT_YET_VALID:
            name = "CERT_NOT_YET_VALID";
            break;
        case NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED:
            name = "CERT_VERIFY_CHAIN_FAILED";
            break;
        case NOXTLS_RETURN_CERT_VERIFY_PURPOSE:
            name = "CERT_VERIFY_PURPOSE";
            break;
        case NOXTLS_RETURN_CERT_REVOKED:
            name = "CERT_REVOKED";
            break;
        case NOXTLS_RETURN_CRL_PARSE_FAILED:
            name = "CRL_PARSE_FAILED";
            break;
        case NOXTLS_RETURN_CRL_VERIFY_FAILED:
            name = "CRL_VERIFY_FAILED";
            break;
        case NOXTLS_RETURN_CRL_EXPIRED:
            name = "CRL_EXPIRED";
            break;
        case NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS:
            name = "TLS_WEAK_DHE_PARAMS";
            break;
        case NOXTLS_RETURN_RECORD_OVERFLOW:
            name = "RECORD_OVERFLOW";
            break;
        case NOXTLS_RETURN_CERT_REQUIRED:
            name = "CERT_REQUIRED";
            break;
        case NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR:
            name = "TLS_ALERT_DECODE_ERROR";
            break;
        case NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER:
            name = "TLS_ALERT_ILLEGAL_PARAMETER";
            break;
        case NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED:
            name = "TLS_RECORD_AUTH_FAILED";
            break;
        case NOXTLS_RETURN_TLS_FINISHED_VERIFY_FAILED:
            name = "TLS_FINISHED_VERIFY_FAILED";
            break;
        case NOXTLS_RETURN_NEGOTIATED_TLS12:
            name = "NEGOTIATED_TLS12";
            break;
        case NOXTLS_RETURN_WANT_READ:
            name = "WANT_READ";
            break;
        case NOXTLS_RETURN_WANT_ASYNC:
            name = "WANT_ASYNC";
            break;
        case NOXTLS_RETURN_WANT_WRITE:
            name = "WANT_WRITE";
            break;
        case NOXTLS_RETURN_ECDH_PRIVATE_KEY_INVALID:
            name = "ECDH_PRIVATE_KEY_INVALID";
            break;
        case NOXTLS_RETURN_ECDH_OUTPUT_TOO_SMALL:
            name = "ECDH_OUTPUT_TOO_SMALL";
            break;
        case NOXTLS_RETURN_ECDH_PEER_PUBLIC_KEY_INVALID:
            name = "ECDH_PEER_PUBLIC_KEY_INVALID";
            break;
        case NOXTLS_RETURN_ECDH_SCALAR_MULTIPLY_FAILED:
            name = "ECDH_SCALAR_MULTIPLY_FAILED";
            break;
        case NOXTLS_RETURN_ECDH_SHARED_POINT_INFINITY:
            name = "ECDH_SHARED_POINT_INFINITY";
            break;
        case NOXTLS_RETURN_DTLS_RECORD_REPLAYED:
            name = "DTLS_RECORD_REPLAYED";
            break;
        case NOXTLS_RETURN_KEY_EXHAUSTED:
            name = "KEY_EXHAUSTED";
            break;
        case NOXTLS_RETURN_BUFFER_TOO_SMALL:
            name = "BUFFER_TOO_SMALL";
            break;
        case NOXTLS_RETURN_AUTH_FAILED:
            name = "AUTH_FAILED";
            break;
        case NOXTLS_RETURN_BAD_STATE:
            name = "BAD_STATE";
            break;
        case NOXTLS_RETURN_SERVER_NAME_REQUIRED:
            name = "SERVER_NAME_REQUIRED";
            break;
        case NOXTLS_RETURN_TLS_EMPTY_HANDSHAKE_RECORD:
            name = "TLS_EMPTY_HANDSHAKE_RECORD";
            break;
        default:
            name = "UNKNOWN";
            break;
    }
    return name;
}

/**
 * @brief Largest TLSCiphertext length the stream accepts now.
 * @internal
 *
 * @param[in] ctx Context.
 * @return The acknowledged RFC 8449 limit plus expansion, else TLS_MAX_RECV_PROTECTED_RECORD_FRAGMENT.
 */
static uint32_t tls_rx_protected_limit(const tls_context_t *ctx)
{
    uint32_t limit = (uint32_t)TLS_MAX_RECV_PROTECTED_RECORD_FRAGMENT;

    if ((ctx->rx_protected_limit != 0U) && (ctx->rx_protected_limit < limit)) {
        limit = ctx->rx_protected_limit;
    }
    return limit;
}

/**
 * @brief Handle TLS nonblocking Receive record.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_nonblocking_recv_record(tls_context_t *ctx,
                                                    tls_record_t *record)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint16_t length = 0U;
    uint8_t type = 0U;
    uint16_t version = 0U;
    uint8_t *payload = NULL;

    rc = tls_nonblocking_read(ctx, ctx->io_rx_header, &ctx->io_rx_header_len, 5U);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    type = ctx->io_rx_header[0];
    version = (uint16_t)(((uint16_t)ctx->io_rx_header[1U] <<8U) |
                         (uint16_t)ctx->io_rx_header[2U]);
    length = (uint16_t)(((uint16_t)ctx->io_rx_header[3U] <<8U) |
                        (uint16_t)ctx->io_rx_header[4U]);

#if NOXTLS_TLS_MAX_WIRE_RECORD_LENGTH < 65535U
    if (length > TLS_MAX_WIRE_RECORD_LENGTH) {
        ctx->io_rx_header_len = 0U;
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#endif
    if ((uint32_t)length > tls_rx_protected_limit(ctx)) {
        ctx->io_rx_header_len = 0U;
        return NOXTLS_RETURN_RECORD_OVERFLOW;
    }

    if ((ctx->io_rx_payload == NULL) && (length > 0U)) {
        ctx->io_rx_payload = (uint8_t *)NOXTLS_MALLOC(length);
        if (ctx->io_rx_payload == NULL) {
            ctx->io_rx_header_len = 0U;
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        ctx->io_rx_payload_len = length;
    }
    if (length > 0U) {
        rc = tls_nonblocking_read(ctx, ctx->io_rx_payload,
                                  &ctx->io_rx_payload_offset, length);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    payload = ctx->io_rx_payload;
    tls_nonblocking_reset_rx(ctx);

    if ((type == TLS_RECORD_HANDSHAKE) && (length == 0U)) {
        /* RFC 8446 Section 5.1 / RFC 5246 Section 6.2.1: empty handshake records are invalid.
         * The protocol engine sends the alert: it knows the write protection. */
        return NOXTLS_RETURN_TLS_EMPTY_HANDSHAKE_RECORD;
    }
    if (((type == TLS_RECORD_HEARTBEAT) ||
         (type == TLS_RECORD_ALERT)) && (length == 0U)) {
        /* RFC 8446 Section 5.1 / RFC 6520 Section 4: empty alert/heartbeat records are invalid. */
        return NOXTLS_RETURN_BAD_DATA;
    }

    noxtls_secure_zero((record), sizeof(*(record)));
    record->type = type;
    record->version = version;
    if ((type != TLS_RECORD_CHANGE_CIPHER_SPEC) &&
       (type != TLS_RECORD_ALERT) &&
       (type != TLS_RECORD_HANDSHAKE) &&
       (type != TLS_RECORD_APPLICATION_DATA) &&
       (type != TLS_RECORD_HEARTBEAT)) {
        if (payload != NULL) {
            (void)noxtls_free(payload);
        }
        return NOXTLS_RETURN_SUCCESS;
    }
    record->length = length;
    record->data = payload;

    tls_dump_record(s_dump_recv, ctx->io_rx_header, 5U);
    if ((payload != NULL) && (length > 0U)) {
        tls_dump_record(s_dump_recv, payload, length);
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                    NOXTLS_EVT_RECORD_RX, record->type, record->length);
    if ((record->type == TLS_RECORD_ALERT) && (record->length >= 2U) && (record->data != NULL)) {
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_ALERT, NOXSIGHT_SEVERITY_WARN,
                        NOXTLS_EVT_ALERT_RECV, record->data[0], record->data[1]);
    }
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_DTLS
/**
 * @brief Hand a reassembled DTLS handshake message to the caller with a 4-byte TLS header.
 * @internal
 *
 * The DTLS message_seq of the message is kept in dctx->last_rx_message_seq: the TLS 1.2
 * engine needs it to add the message to the transcript with its 12-byte DTLS header.
 *
 * @param[in,out] ctx The TLS context.
 * @param[in,out] dctx The DTLS context (same object as @p ctx).
 * @param[out] record The record to fill.
 * @param[in] msg_type The handshake type.
 * @param[in] complete_msg The message body (consumed: always freed).
 * @param[in] complete_len The body length.
 * @return The return value.
 */
static noxtls_return_t tls_dtls_deliver_handshake(const tls_context_t *ctx, dtls_context_t *dctx,
                                                  tls_record_t *record, uint8_t msg_type,
                                                  uint8_t *complete_msg, uint32_t complete_len)
{
    record->type = TLS_RECORD_HANDSHAKE;
    record->version = ctx->version;
    record->length = complete_len + 4U;
    record->data = (uint8_t*)NOXTLS_MALLOC((size_t)record->length);
    if (record->data == NULL) {
        (void)noxtls_free(complete_msg);
        record->length = 0U;
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    record->data[0] = msg_type;
    record->data[1] = (uint8_t)((((uint32_t)complete_len) >>16U) & 0xFFU);
    record->data[2] = (uint8_t)((((uint32_t)complete_len) >>8U) & 0xFFU);
    record->data[3] = (uint8_t)(complete_len & 0xFFU);
    if (complete_len > 0U) {
        noxtls_copy_u8(&record->data[4], (size_t)complete_len, complete_msg, (size_t)complete_len);
    }
    (void)noxtls_free(complete_msg);

    /* Reassembly advanced expected_message_seq past the delivered message. */
    dctx->last_rx_message_seq = (uint16_t)(dctx->expected_message_seq - 1U);
    if (ctx->version != DTLS_VERSION_1_2) {
        dctx->flight_buffer_len = 0U;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                    NOXTLS_EVT_RECORD_RX, record->type, record->length);
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_DTLS */

/**
 * @brief Blocking mode: read exactly @p len bytes, calling the receive callback until they arrive. Stream transports such as TCP or lwIP sockets return short reads whenever a record spans segments, so a single call is not enough.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in,out] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return The requested length on success. A smaller count when the stream ended or the callback failed after some bytes, and the callback's own result when no byte arrived.
 */
static int32_t tls_blocking_read_exact(tls_context_t *ctx, uint8_t *data, uint32_t len)
{
    uint32_t got = 0U;
    while (got < len) {
        int32_t received = ctx->recv_callback(ctx->user_data, &data[got], len - got);
        if ((received <= 0) || ((uint32_t)received > (len - got))) {
            if (got == 0U) {
                return (received <= 0) ? received : (int32_t)-1;
            }
            break;
        }
        got += (uint32_t)received;
    }
    return (int32_t)got;
}

/**
 * @brief Receive one TLS or DTLS record via the configured receive callback.
 *
 * For TLS, reads a five-byte header then the fragment. For DTLS, delegates to the DTLS
 * record layer and reassembles handshake fragments when needed. The caller must `free`
 * `record->data` when non-NULL.
 *
 * @param[in,out] ctx TLS context with `recv_callback` set.
 * @param[out] record On success, populated record (type, version, length, allocated data).
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` on invalid pointers; `NOXTLS_RETURN_FAILED` on I/O short read or missing callback; `NOXTLS_RETURN_INVALID_PARAM` if wire length exceeds `TLS_MAX_WIRE_RECORD_LENGTH`; `NOXTLS_RETURN_TLS_EMPTY_HANDSHAKE_RECORD` for a TLS or DTLS 1.2 handshake record with no content (the caller sends the alert).
 */
noxtls_return_t noxtls_tls_recv_record(tls_context_t *ctx, tls_record_t *record)
{
    uint8_t header[5];
    tls_record_header_t parsed_header;
    int32_t received = 0;
    uint16_t length = 0U;
    
    if ((ctx == NULL) || (record == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if (ctx->recv_callback == NULL) {
        return NOXTLS_RETURN_FAILED;  /* No receive callback set */
    }
    
    noxtls_secure_zero((record), sizeof(tls_record_t));

#if NOXTLS_FEATURE_DTLS
    if (tls_is_dtls_version(ctx->version) != 0U) {
        dtls_context_t *dctx = (dtls_context_t *)(void *)ctx;
        uint8_t v12 = (ctx->version == DTLS_VERSION_1_2) ? 1U : 0U;
        uint32_t discards = 0U;

        for (;;) {
            dtls_record_t drec;
            noxtls_return_t rc = NOXTLS_RETURN_FAILED;

            /* A later message that arrived out of order may already be complete in the queue. */
            {
                uint8_t queued_type = 0U;
                uint8_t *queued_msg = NULL;
                uint32_t queued_len = 0U;
                rc = noxtls_dtls_take_queued_handshake(dctx, &queued_type, &queued_msg, &queued_len);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    return tls_dtls_deliver_handshake(ctx, dctx, record, queued_type, queued_msg, queued_len);
                }
                if (rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
                    return rc;
                }
            }

            rc = noxtls_dtls_recv_record(dctx, &drec);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] tls_recv_record(dtls): dtls_recv_record rc=%d\n", rc);
                return rc;
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] tls_recv_record(dtls): drec.type=0x%02X len=%u version=0x%04X epoch=%u\n",
                                drec.type, drec.length, drec.version, drec.epoch);

            /*
             * DTLS 1.2: an empty handshake record is reported to the TLS 1.2 engine. After the
             * handshake a protected one still goes to the engine, which cannot open it and
             * discards it (RFC 6347 4.1.2.7).
             */
            if ((drec.type == TLS_RECORD_HANDSHAKE) && (v12 != 0U) && (drec.length == 0U) &&
                ((drec.epoch == (uint16_t)DTLS_EPOCH_UNENCRYPTED) || (ctx->state != TLS_STATE_CONNECTED))) {
                (void)noxtls_free(drec.data);
                return NOXTLS_RETURN_TLS_EMPTY_HANDSHAKE_RECORD;
            }

            /*
             * DTLS 1.2 handshake records of epoch >= 1 (Finished, HelloRequest) are protected:
             * the fragment is ciphertext, not a DTLS handshake header, so it cannot be parsed
             * or reassembled here. Hand it to the TLS 1.2 engine unchanged; the caller decrypts
             * and authenticates it (noxtls_tls12_decrypt_record) and parses the DTLS handshake
             * header itself. The TLS 1.2 engine also decides whether it ends our flight (a new
             * Finished) or is a retransmission that asks for our last flight again.
             */
            if ((drec.type == TLS_RECORD_HANDSHAKE) &&
                (v12 != 0U) &&
                (drec.epoch != (uint16_t)DTLS_EPOCH_UNENCRYPTED)) {
                record->type = drec.type;
                record->version = drec.version;
                record->length = drec.length;
                record->data = drec.data;
                NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                                NOXTLS_EVT_RECORD_RX, record->type, record->length);
                return NOXTLS_RETURN_SUCCESS;
            }

            if (drec.type != TLS_RECORD_HANDSHAKE) {
                record->type = drec.type;
                record->version = drec.version;
                record->length = drec.length;
                record->data = drec.data;
                NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                                NOXTLS_EVT_RECORD_RX, record->type, record->length);
                if ((record->type == TLS_RECORD_ALERT) && (record->length >= 2U) && (record->data != NULL)) {
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_ALERT, NOXSIGHT_SEVERITY_WARN,
                                    NOXTLS_EVT_ALERT_RECV, record->data[0], record->data[1]);
                }
                return NOXTLS_RETURN_SUCCESS;
            }

            /*
             * A record too short for a handshake header (in DTLS 1.3 an empty one too) is
             * invalid: discarded, not fatal (RFC 6347 4.1.2.7, RFC 9147 4.5.2). Bounded, as
             * in the record layer, so a flood cannot hold this call.
             */
            if (drec.length < DTLS_HANDSHAKE_HEADER_SIZE) {
                if (drec.data != NULL) {
                    (void)noxtls_free(drec.data);
                }
                discards += 1U;
                if (discards >= DTLS12_MAX_RECORDS_PER_READ) {
                    return NOXTLS_RETURN_TIMEOUT;
                }
                continue;
            }

            dtls_handshake_fragment_t fragment;
            uint8_t *complete_msg = NULL;
            uint32_t complete_len = 0U;
            uint32_t fragment_len = 0U;
            int valid_fragment = 1;

            fragment.msg_type = drec.data[DTLS_HANDSHAKE_TYPE_OFFSET];
            {
                uint32_t b0 = (uint32_t)drec.data[DTLS_HANDSHAKE_LENGTH_OFFSET];
                uint32_t b1 = (uint32_t)drec.data[DTLS_HANDSHAKE_LENGTH_OFFSET + 1U];
                uint32_t b2 = (uint32_t)drec.data[DTLS_HANDSHAKE_LENGTH_OFFSET + 2U];
                b0 <<= 16U;
                b1 <<= 8U;
                fragment.length = b0 | b1 | b2;
            }
            {
                uint16_t s0 = (uint16_t)drec.data[DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET];
                uint16_t s1 = (uint16_t)drec.data[DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET + 1U];
                s0 = (uint16_t)(s0 << 8U);
                fragment.message_seq = (uint16_t)(s0 | s1);
            }
            {
                uint32_t b0 = (uint32_t)drec.data[DTLS_HANDSHAKE_FRAGMENT_OFFSET];
                uint32_t b1 = (uint32_t)drec.data[DTLS_HANDSHAKE_FRAGMENT_OFFSET + 1U];
                uint32_t b2 = (uint32_t)drec.data[DTLS_HANDSHAKE_FRAGMENT_OFFSET + 2U];
                b0 <<= 16U;
                b1 <<= 8U;
                fragment.fragment_offset = b0 | b1 | b2;
            }
            {
                uint32_t b0 = (uint32_t)drec.data[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET];
                uint32_t b1 = (uint32_t)drec.data[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET + 1U];
                uint32_t b2 = (uint32_t)drec.data[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET + 2U];
                b0 <<= 16U;
                b1 <<= 8U;
                fragment.fragment_length = b0 | b1 | b2;
            }
            fragment_len = fragment.fragment_length;
            if ((fragment.msg_type < TLS_HANDSHAKE_CLIENT_HELLO) ||
               ((fragment.msg_type > TLS_HANDSHAKE_FINISHED) &&
                (fragment.msg_type != TLS_HANDSHAKE_CERTIFICATE_STATUS))) {
                valid_fragment = 0;
            }
            /* Zero-length messages (e.g. ServerHelloDone) arrive as one fragment
             * with offset 0 and length 0 (RFC 6347 section 4.2.3). */
            if ((fragment.fragment_offset > fragment.length) ||
               (fragment.fragment_length > (fragment.length - fragment.fragment_offset))) {
                valid_fragment = 0;
            }
            if ((fragment_len > ((uint32_t)drec.length - DTLS_HANDSHAKE_HEADER_SIZE)) ||
               (((DTLS_HANDSHAKE_HEADER_SIZE + fragment_len) != (uint32_t)drec.length))) {
                valid_fragment = 0;
            }
            if (valid_fragment == 0) {
                /* SECURITY (NX-11): a malformed handshake fragment must not be handed to
                 * the caller as a successfully received record. Drop it and report it.
                 * RFC 6347 4.1.2.7 allows a silent discard; the error is kept on purpose, so
                 * that corruption or forgery is visible to the caller. */
                (void)noxtls_free(drec.data);
                if (v12 == 0U) {
                    dctx->flight_buffer_len = 0U;
                }
                return NOXTLS_RETURN_BAD_DATA;
            }
            fragment.data = &drec.data[DTLS_HANDSHAKE_BODY_OFFSET];

            if (v12 != 0U) {
                if (fragment.message_seq < dctx->expected_message_seq) {
                    /*
                     * RFC 6347 4.2.4: the peer retransmitted its previous flight, so our flight
                     * (its answer) was lost. Resend it once per peer flight - on the fragment that
                     * completes the last message of that flight - and drop the duplicate.
                     * The previous flight ends just before peer_flight_start_seq (the message we
                     * expected when our flight was sent). A repeat of the peer's current, partly
                     * received flight is not a request for ours: answering it would make two
                     * endpoints that keep losing the same datagram resend at each other without
                     * end. noxtls_dtls_retransmit_flight() also bounds the number of resends.
                     */
                    if ((((uint32_t)fragment.message_seq + 1U) == (uint32_t)dctx->peer_flight_start_seq) &&
                        ((fragment.fragment_offset + fragment.fragment_length) == fragment.length)) {
                        (void)noxtls_dtls_retransmit_flight(dctx);
                    }
                    (void)noxtls_free(drec.data);
                    continue;
                }
                /* The peer's next flight has started: our flight is released once theirs is
                 * complete or when we start our next flight (it may still need resending). */
                noxtls_dtls_flight_peer_progress(dctx);
            }

            rc = noxtls_dtls_reassemble_handshake(dctx, &fragment, &complete_msg, &complete_len);
            (void)noxtls_free(drec.data);
            if (rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            if (complete_msg == NULL) {
                continue;
            }
            return tls_dtls_deliver_handshake(ctx, dctx, record, fragment.msg_type, complete_msg, complete_len);
        }
    }
#endif /* NOXTLS_FEATURE_DTLS */

    if (ctx->io_mode == TLS_IO_MODE_NON_BLOCKING) {
        return tls_nonblocking_recv_record(ctx, record);
    }
    
    /* Receive record header (5 bytes) */
    (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Attempting to read 5-byte header...\n");
    received = tls_blocking_read_exact(ctx, header, 5U);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Received %d bytes for header\n", received);
    if (received < 5) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Failed to receive full header (got %d/5 bytes)\n", received);
        return NOXTLS_RETURN_FAILED;
    }
    
    /* Parse record header */
    parsed_header.type = header[0U];
    parsed_header.version[0U] = header[1U];
    parsed_header.version[1U] = header[2U];
    parsed_header.length[0U] = header[3U];
    parsed_header.length[1U] = header[4U];
    record->type = parsed_header.type;
    {
        uint16_t v0 = (uint16_t)parsed_header.version[0U];
        uint16_t v1 = (uint16_t)parsed_header.version[1U];
        v0 = (uint16_t)(v0 << 8U);
        record->version = (uint16_t)(v0 | v1);
    }
    {
        uint16_t l0 = (uint16_t)parsed_header.length[0U];
        uint16_t l1 = (uint16_t)parsed_header.length[1U];
        l0 = (uint16_t)(l0 << 8U);
        length = (uint16_t)(l0 | l1);
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Header parsed - type=%u, version=0x%04x, length=%u\n", 
                          record->type, record->version, length);
    
#if NOXTLS_TLS_MAX_WIRE_RECORD_LENGTH < 65535U
    if (length > TLS_MAX_WIRE_RECORD_LENGTH) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Record length %u exceeds max wire %u\n", length, TLS_MAX_WIRE_RECORD_LENGTH);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#endif
    /* Absolute ciphertext ceiling (RFC 5246 TLSCiphertext / RFC 8446 encrypted). */
    if ((uint32_t)length > tls_rx_protected_limit(ctx)) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Record length %u exceeds protected max %u\n",
                            length, tls_rx_protected_limit(ctx));
        /* Drain so the stream stays aligned; caller sends record_overflow. */
        uint8_t *drain = (uint8_t*)NOXTLS_MALLOC(length);
        if (drain != NULL) {
            (void)tls_blocking_read_exact(ctx, drain, length);
            (void)noxtls_free(drain);
        }
        return NOXTLS_RETURN_RECORD_OVERFLOW;
    }

    if ((record->type != TLS_RECORD_CHANGE_CIPHER_SPEC) &&
       (record->type != TLS_RECORD_ALERT) &&
       (record->type != TLS_RECORD_HANDSHAKE) &&
       (record->type != TLS_RECORD_APPLICATION_DATA) &&
       (record->type != TLS_RECORD_HEARTBEAT)) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Invalid record type %u (draining %u bytes)\n",
                            (uint32_t)record->type, (uint32_t)length);
        /* Read full payload so the byte stream stays aligned; upper layer sends fatal unexpected_message. */
        if (length > 0U) {
            uint8_t *drain = (uint8_t*)NOXTLS_MALLOC(length);
            if (drain == NULL) {
                return NOXTLS_RETURN_FAILED;
            }
            received = tls_blocking_read_exact(ctx, drain, length);
            (void)noxtls_free(drain);
            if ((received < 0) || ((uint32_t)received != length)) {
                return NOXTLS_RETURN_FAILED;
            }
        }
        /* Payload consumed; report unsupported type to handshake layer (fatal unexpected_message). */
        noxtls_secure_zero((record), sizeof(tls_record_t));
        record->type = parsed_header.type;
        record->version = (uint16_t)(((uint16_t)parsed_header.version[0] << 8U) | (uint16_t)parsed_header.version[1]);
        record->length = 0U;
        record->data = NULL;
        return NOXTLS_RETURN_SUCCESS;
    }

    /*
     * A heartbeat message is at least 19 bytes (RFC 6520 4) and a protected record always
     * carries a MAC or tag, so an empty heartbeat record is never valid. It is rejected here,
     * before the protocol engine sees it, so it cannot consume a read sequence number without
     * authentication: an attacker replacing a protected record with these 5 bytes would
     * otherwise delete that record undetected. The next record then fails authentication.
     */
    if ((record->type == TLS_RECORD_HANDSHAKE) && (length == 0U)) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: empty handshake record rejected\n");
        return NOXTLS_RETURN_TLS_EMPTY_HANDSHAKE_RECORD;
    }
    if (((record->type == TLS_RECORD_HEARTBEAT) ||
         (record->type == TLS_RECORD_ALERT)) && (length == 0U)) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: empty record type=%u rejected\n",
                                  (uint32_t)record->type);
        return NOXTLS_RETURN_BAD_DATA;
    }

    /* Allocate and receive record data */
    if (length > 0U) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Allocating %u bytes for record data...\n", length);
        record->data = (uint8_t*)NOXTLS_MALLOC(length);
        if (record->data == NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Memory allocation failed\n");
            return NOXTLS_RETURN_FAILED;
        }
        
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Attempting to read %u bytes of record data...\n", length);
        received = tls_blocking_read_exact(ctx, record->data, length);
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Received %d bytes of record data\n", received);
        if ((received < 0) || ((uint32_t)received != length)) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Failed to receive full record data (got %d/%u bytes)\n", received, length);
            (void)noxtls_free(record->data);
            record->data = NULL;
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Successfully received complete record (%u bytes)\n", length);
#if NOXTLS_DEBUG_PRINTF_ENABLED
        /* Alert decode for the debug trace only (no effect on record processing). */
        if ((record->type == TLS_RECORD_ALERT) && (length >= 2U)) {
            uint8_t alert_level = (uint8_t)(record->data[0U]);
            uint8_t alert_desc = (uint8_t)(record->data[1U]);
            const uint8_t *level_str = NULL;
            if (alert_level == 1U) {
                level_str = s_u8txt_noxtls_tls_common_865;
            } else if (alert_level == 2U) {
                level_str = s_u8txt_noxtls_tls_common_867;
            } else {
                level_str = s_u8txt_noxtls_tls_common_869;
            }
            /* Static storage: the name is printed after the switch that picks it. */
            static const uint8_t s_desc_unknown[] = { (uint8_t)'u', (uint8_t)'n', (uint8_t)'k', (uint8_t)'n', (uint8_t)'o', (uint8_t)'w', (uint8_t)'n', 0 };
            const uint8_t *desc_str = s_desc_unknown;
            switch (alert_desc) {
                case 0: { static const uint8_t s_desc[] = { (uint8_t)'c', (uint8_t)'l', (uint8_t)'o', (uint8_t)'s', (uint8_t)'e', (uint8_t)'_', (uint8_t)'n', (uint8_t)'o', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'y', 0 }; desc_str = s_desc; } break;
                case 10: { static const uint8_t s_desc[] = { (uint8_t)'u', (uint8_t)'n', (uint8_t)'e', (uint8_t)'x', (uint8_t)'p', (uint8_t)'e', (uint8_t)'c', (uint8_t)'t', (uint8_t)'e', (uint8_t)'d', (uint8_t)'_', (uint8_t)'m', (uint8_t)'e', (uint8_t)'s', (uint8_t)'s', (uint8_t)'a', (uint8_t)'g', (uint8_t)'e', 0 }; desc_str = s_desc; } break;
                case 20: { static const uint8_t s_desc[] = { (uint8_t)'b', (uint8_t)'a', (uint8_t)'d', (uint8_t)'_', (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'o', (uint8_t)'r', (uint8_t)'d', (uint8_t)'_', (uint8_t)'m', (uint8_t)'a', (uint8_t)'c', 0 }; desc_str = s_desc; } break;
                case 21: { static const uint8_t s_desc[] = { (uint8_t)'d', (uint8_t)'e', (uint8_t)'c', (uint8_t)'r', (uint8_t)'y', (uint8_t)'p', (uint8_t)'t', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', (uint8_t)'_', (uint8_t)'f', (uint8_t)'a', (uint8_t)'i', (uint8_t)'l', (uint8_t)'e', (uint8_t)'d', 0 }; desc_str = s_desc; } break;
                case 22: { static const uint8_t s_desc[] = { (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'o', (uint8_t)'r', (uint8_t)'d', (uint8_t)'_', (uint8_t)'o', (uint8_t)'v', (uint8_t)'e', (uint8_t)'r', (uint8_t)'f', (uint8_t)'l', (uint8_t)'o', (uint8_t)'w', 0 }; desc_str = s_desc; } break;
                case 40: { static const uint8_t s_desc[] = { (uint8_t)'h', (uint8_t)'a', (uint8_t)'n', (uint8_t)'d', (uint8_t)'s', (uint8_t)'h', (uint8_t)'a', (uint8_t)'k', (uint8_t)'e', (uint8_t)'_', (uint8_t)'f', (uint8_t)'a', (uint8_t)'i', (uint8_t)'l', (uint8_t)'u', (uint8_t)'r', (uint8_t)'e', 0 }; desc_str = s_desc; } break;
                case 42: { static const uint8_t s_desc[] = { (uint8_t)'b', (uint8_t)'a', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', 0 }; desc_str = s_desc; } break;
                case 43: { static const uint8_t s_desc[] = { (uint8_t)'u', (uint8_t)'n', (uint8_t)'s', (uint8_t)'u', (uint8_t)'p', (uint8_t)'p', (uint8_t)'o', (uint8_t)'r', (uint8_t)'t', (uint8_t)'e', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', 0 }; desc_str = s_desc; } break;
                case 44: { static const uint8_t s_desc[] = { (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'r', (uint8_t)'e', (uint8_t)'v', (uint8_t)'o', (uint8_t)'k', (uint8_t)'e', (uint8_t)'d', 0 }; desc_str = s_desc; } break;
                case 45: { static const uint8_t s_desc[] = { (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'e', (uint8_t)'x', (uint8_t)'p', (uint8_t)'i', (uint8_t)'r', (uint8_t)'e', (uint8_t)'d', 0 }; desc_str = s_desc; } break;
                case 46: { static const uint8_t s_desc[] = { (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'u', (uint8_t)'n', (uint8_t)'k', (uint8_t)'n', (uint8_t)'o', (uint8_t)'w', (uint8_t)'n', 0 }; desc_str = s_desc; } break;
                case 47: { static const uint8_t s_desc[] = { (uint8_t)'i', (uint8_t)'l', (uint8_t)'l', (uint8_t)'e', (uint8_t)'g', (uint8_t)'a', (uint8_t)'l', (uint8_t)'_', (uint8_t)'p', (uint8_t)'a', (uint8_t)'r', (uint8_t)'a', (uint8_t)'m', (uint8_t)'e', (uint8_t)'t', (uint8_t)'e', (uint8_t)'r', 0 }; desc_str = s_desc; } break;
                case 48: { static const uint8_t s_desc[] = { (uint8_t)'u', (uint8_t)'n', (uint8_t)'k', (uint8_t)'n', (uint8_t)'o', (uint8_t)'w', (uint8_t)'n', (uint8_t)'_', (uint8_t)'c', (uint8_t)'a', 0 }; desc_str = s_desc; } break;
                case 49: { static const uint8_t s_desc[] = { (uint8_t)'a', (uint8_t)'c', (uint8_t)'c', (uint8_t)'e', (uint8_t)'s', (uint8_t)'s', (uint8_t)'_', (uint8_t)'d', (uint8_t)'e', (uint8_t)'n', (uint8_t)'i', (uint8_t)'e', (uint8_t)'d', 0 }; desc_str = s_desc; } break;
                case 50: { static const uint8_t s_desc[] = { (uint8_t)'d', (uint8_t)'e', (uint8_t)'c', (uint8_t)'o', (uint8_t)'d', (uint8_t)'e', (uint8_t)'_', (uint8_t)'e', (uint8_t)'r', (uint8_t)'r', (uint8_t)'o', (uint8_t)'r', 0 }; desc_str = s_desc; } break;
                case 51: { static const uint8_t s_desc[] = { (uint8_t)'d', (uint8_t)'e', (uint8_t)'c', (uint8_t)'r', (uint8_t)'y', (uint8_t)'p', (uint8_t)'t', (uint8_t)'_', (uint8_t)'e', (uint8_t)'r', (uint8_t)'r', (uint8_t)'o', (uint8_t)'r', 0 }; desc_str = s_desc; } break;
                case 52: { static const uint8_t s_desc[] = { (uint8_t)'t', (uint8_t)'o', (uint8_t)'o', (uint8_t)'_', (uint8_t)'m', (uint8_t)'a', (uint8_t)'n', (uint8_t)'y', (uint8_t)'_', (uint8_t)'c', (uint8_t)'i', (uint8_t)'d', (uint8_t)'s', (uint8_t)'_', (uint8_t)'r', (uint8_t)'e', (uint8_t)'q', (uint8_t)'u', (uint8_t)'e', (uint8_t)'s', (uint8_t)'t', (uint8_t)'e', (uint8_t)'d', 0 }; desc_str = s_desc; } break;
                case 70: { static const uint8_t s_desc[] = { (uint8_t)'p', (uint8_t)'r', (uint8_t)'o', (uint8_t)'t', (uint8_t)'o', (uint8_t)'c', (uint8_t)'o', (uint8_t)'l', (uint8_t)'_', (uint8_t)'v', (uint8_t)'e', (uint8_t)'r', (uint8_t)'s', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', 0 }; desc_str = s_desc; } break;
                case 71: { static const uint8_t s_desc[] = { (uint8_t)'i', (uint8_t)'n', (uint8_t)'s', (uint8_t)'u', (uint8_t)'f', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'s', (uint8_t)'e', (uint8_t)'c', (uint8_t)'u', (uint8_t)'r', (uint8_t)'i', (uint8_t)'t', (uint8_t)'y', 0 }; desc_str = s_desc; } break;
                case 80: { static const uint8_t s_desc[] = { (uint8_t)'i', (uint8_t)'n', (uint8_t)'t', (uint8_t)'e', (uint8_t)'r', (uint8_t)'n', (uint8_t)'a', (uint8_t)'l', (uint8_t)'_', (uint8_t)'e', (uint8_t)'r', (uint8_t)'r', (uint8_t)'o', (uint8_t)'r', 0 }; desc_str = s_desc; } break;
                case 86: { static const uint8_t s_desc[] = { (uint8_t)'i', (uint8_t)'n', (uint8_t)'a', (uint8_t)'p', (uint8_t)'p', (uint8_t)'r', (uint8_t)'o', (uint8_t)'p', (uint8_t)'r', (uint8_t)'i', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'f', (uint8_t)'a', (uint8_t)'l', (uint8_t)'l', (uint8_t)'b', (uint8_t)'a', (uint8_t)'c', (uint8_t)'k', 0 }; desc_str = s_desc; } break;
                case 90: { static const uint8_t s_desc[] = { (uint8_t)'u', (uint8_t)'s', (uint8_t)'e', (uint8_t)'r', (uint8_t)'_', (uint8_t)'c', (uint8_t)'a', (uint8_t)'n', (uint8_t)'c', (uint8_t)'e', (uint8_t)'l', (uint8_t)'e', (uint8_t)'d', 0 }; desc_str = s_desc; } break;
                case 109: { static const uint8_t s_desc[] = { (uint8_t)'m', (uint8_t)'i', (uint8_t)'s', (uint8_t)'s', (uint8_t)'i', (uint8_t)'n', (uint8_t)'g', (uint8_t)'_', (uint8_t)'e', (uint8_t)'x', (uint8_t)'t', (uint8_t)'e', (uint8_t)'n', (uint8_t)'s', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', 0 }; desc_str = s_desc; } break;
                case 110: { static const uint8_t s_desc[] = { (uint8_t)'u', (uint8_t)'n', (uint8_t)'s', (uint8_t)'u', (uint8_t)'p', (uint8_t)'p', (uint8_t)'o', (uint8_t)'r', (uint8_t)'t', (uint8_t)'e', (uint8_t)'d', (uint8_t)'_', (uint8_t)'e', (uint8_t)'x', (uint8_t)'t', (uint8_t)'e', (uint8_t)'n', (uint8_t)'s', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', 0 }; desc_str = s_desc; } break;
                case 112: { static const uint8_t s_desc[] = { (uint8_t)'u', (uint8_t)'n', (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'o', (uint8_t)'g', (uint8_t)'n', (uint8_t)'i', (uint8_t)'z', (uint8_t)'e', (uint8_t)'d', (uint8_t)'_', (uint8_t)'n', (uint8_t)'a', (uint8_t)'m', (uint8_t)'e', 0 }; desc_str = s_desc; } break;
                case 120: { static const uint8_t s_desc[] = { (uint8_t)'n', (uint8_t)'o', (uint8_t)'_', (uint8_t)'a', (uint8_t)'p', (uint8_t)'p', (uint8_t)'l', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', (uint8_t)'_', (uint8_t)'p', (uint8_t)'r', (uint8_t)'o', (uint8_t)'t', (uint8_t)'o', (uint8_t)'c', (uint8_t)'o', (uint8_t)'l', 0 }; desc_str = s_desc; } break;
                default: desc_str = s_desc_unknown; break;
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls_recv_record: Alert level=%u (%s) desc=%u (%s)\n",
                                  alert_level, level_str, alert_desc, desc_str);
        }
#endif /* NOXTLS_DEBUG_PRINTF_ENABLED */
    }

    {
        uint8_t dump_buf[5];
        dump_buf[0] = record->type;
        dump_buf[1] = (uint8_t)((((uint32_t)record->version) >> 8U) & 0xFFU);
        dump_buf[2] = (uint8_t)(record->version & 0xFFU);
dump_buf[3] = (uint8_t)((((uint32_t)(length) >>8U)) & 0xFFU);
        dump_buf[4] = (uint8_t)(length & 0xFFU);
tls_dump_record(s_dump_recv, dump_buf, 5U);
        if ((record->data != NULL) && (length > 0U)) {
            tls_dump_record(s_dump_recv, record->data, length);
        }
    }
    
    record->length = length;
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_RECORD, NOXSIGHT_SEVERITY_TRACE,
                    NOXTLS_EVT_RECORD_RX, record->type, record->length);
    if ((record->type == TLS_RECORD_ALERT) && (record->length >= 2U) && (record->data != NULL)) {
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_ALERT, NOXSIGHT_SEVERITY_WARN,
                        NOXTLS_EVT_ALERT_RECV, record->data[0], record->data[1]);
    }
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Send a TLS alert record (two-byte alert body).
 *
 * @param[in,out] ctx TLS context.
 * @param[in] level `TLS_ALERT_LEVEL_WARNING` or `TLS_ALERT_LEVEL_FATAL`.
 * @param[in] description Alert description code (e.g. `TLS_ALERT_CLOSE_NOTIFY`).
 * @return `NOXTLS_RETURN_SUCCESS` on success; error from `noxtls_tls_send_record` otherwise.
 */
noxtls_return_t noxtls_tls_send_alert(tls_context_t *ctx, uint8_t level, uint8_t description) /* NOLINT(bugprone-easily-swappable-parameters) */
{
    uint8_t alert[2];
    
    if (ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    alert[0] = level;
    alert[1] = description;
    noxtls_tls_note_alert_sent(ctx, level, description);
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_ALERT, NOXSIGHT_SEVERITY_WARN,
                    NOXTLS_EVT_ALERT_SENT, level, description);
    
    return noxtls_tls_send_record(ctx, TLS_RECORD_ALERT, alert, 2);
}

/**
 * @brief Record an alert received from the peer.
 *
 * RFC 8446 Section 6: an Alert carries an AlertLevel and an AlertDescription. The most
 * recent one is kept so the application can report why the peer ended the connection.
 *
 * @param[in,out] ctx TLS context; ignored when NULL.
 * @param[in] level AlertLevel as received.
 * @param[in] description AlertDescription as received.
 */
void noxtls_tls_note_alert_received(tls_context_t *ctx, uint8_t level, uint8_t description) /* NOLINT(bugprone-easily-swappable-parameters) */
{
    if (ctx == NULL) {
        return;
    }

    ctx->last_alert_received.valid = 1U;
    ctx->last_alert_received.level = level;
    ctx->last_alert_received.description = description;
}

/**
 * @brief Record an alert generated by this endpoint.
 *
 * The alert is recorded when it is generated, before the transport is asked to carry it,
 * so a local failure is reported even if the alert itself could not be delivered.
 *
 * @param[in,out] ctx TLS context; ignored when NULL.
 * @param[in] level AlertLevel sent.
 * @param[in] description AlertDescription sent.
 */
void noxtls_tls_note_alert_sent(tls_context_t *ctx, uint8_t level, uint8_t description) /* NOLINT(bugprone-easily-swappable-parameters) */
{
    if (ctx == NULL) {
        return;
    }

    ctx->last_alert_sent.valid = 1U;
    ctx->last_alert_sent.level = level;
    ctx->last_alert_sent.description = description;
}

/**
 * @brief Read the last alert received from the peer (RFC 8446 Section 6).
 *
 * A peer's close_notify reads back as level TLS_ALERT_LEVEL_WARNING, description
 * TLS_ALERT_CLOSE_NOTIFY; a fatal alert as TLS_ALERT_LEVEL_FATAL with its description,
 * for example TLS_ALERT_BAD_RECORD_MAC (20). For TLS 1.3 / DTLS 1.3 pass
 * &ctx->base.base, for TLS 1.2 / DTLS 1.2 pass &ctx->base.base of the tls12 context.
 *
 * @param[in] ctx TLS context.
 * @param[out] alert Receives the alert; alert->valid is 0 when none was received.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL if @p ctx or @p alert is NULL.
 */
noxtls_return_t noxtls_tls_get_last_alert_received(const tls_context_t *ctx, noxtls_tls_alert_info_t *alert)
{
    if ((ctx == NULL) || (alert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    *alert = ctx->last_alert_received;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Read the last alert this endpoint generated (RFC 8446 Section 6).
 *
 * Covers fatal alerts raised by the library (for example unexpected_message (10) or
 * bad_record_mac (20)) and the close_notify sent by the close functions.
 *
 * @param[in] ctx TLS context.
 * @param[out] alert Receives the alert; alert->valid is 0 when none was generated.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL if @p ctx or @p alert is NULL.
 */
noxtls_return_t noxtls_tls_get_last_alert_sent(const tls_context_t *ctx, noxtls_tls_alert_info_t *alert)
{
    if ((ctx == NULL) || (alert == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    *alert = ctx->last_alert_sent;
    return NOXTLS_RETURN_SUCCESS;
}

/*
 * noxtls_tls_recv_record() for version detection, which reads the ClientHello before an engine
 * exists. An empty handshake record is an unexpected message. The peer's alert, in place of the
 * ClientHello or of a part of it, is recorded and returned as NOXTLS_RETURN_FAILED: the caller
 * finds it in the last alert received and does not answer it.
 */
/**
 * @brief Handle TLS detect Receive record.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_detect_recv_record(tls_context_t *ctx, tls_record_t *record)
{
    noxtls_return_t rc = noxtls_tls_recv_record(ctx, record);

    if (rc == NOXTLS_RETURN_TLS_EMPTY_HANDSHAKE_RECORD) {
        rc = NOXTLS_RETURN_TLS_ERROR;
    } else if ((rc == NOXTLS_RETURN_SUCCESS) && (record->type == TLS_RECORD_ALERT) &&
               (record->length == 2U) && (record->data != NULL)) {
        noxtls_tls_note_alert_received(ctx, record->data[0], record->data[1]);
        (void)noxtls_free(record->data);
        record->data = NULL;
        record->length = 0U;
        rc = NOXTLS_RETURN_FAILED;
    } else {
        /* MISRA 15.7: the record or the error as it came */
    }
    return rc;
}

/**
 * @brief Receive ClientHello and detect the highest supported TLS version.
 *
 * Reads the first handshake flight and inspects the supported_versions extension (type 43)
 * and legacy version field to choose among TLS 1.0–1.3 (and related downgrade paths).
 *
 * @param[in,out] base_ctx Base TLS context with I/O callbacks configured.
 * @param[out] detected_version On success, chosen `TLS_VERSION_*` constant.
 * @param[out] client_hello_data On success, allocated ClientHello bytes; caller must `free`.
 * @param[out] client_hello_len On success, length of `*client_hello_data`.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` on invalid pointers; I/O or parse errors otherwise; `NOXTLS_RETURN_BAD_DATA` if version cannot be determined.
 */
noxtls_return_t noxtls_tls_detect_version(tls_context_t *base_ctx, uint16_t *detected_version, 
                                     uint8_t **client_hello_data, uint32_t *client_hello_len)
{
    tls_record_t record;
    tls_record_t next_record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t offset = 0U;
    uint32_t client_hello_total_len = 0U;
    uint32_t assembled_len = 0U;
    uint16_t version = 0U;
    uint8_t session_id_len = 0U;
    uint16_t cipher_suites_len = 0U;
    uint8_t compression_methods_len = 0U;
    uint8_t has_supported_versions_ext = 0U;
    uint8_t has_tls13 = 0U;
    uint8_t has_tls12 = 0U;
    uint8_t resumed_reassembly = 0U;
    
    if ((base_ctx == NULL) || (detected_version == NULL) ||
       (client_hello_data == NULL) || (client_hello_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if (base_ctx->recv_callback == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    
    *client_hello_data = NULL;
    *client_hello_len = 0U;
    *detected_version = TLS_VERSION_1_2;  /* Default to TLS 1.2 */
    
    /* Receive Client Hello record, or resume handshake-message reassembly. */
    noxtls_secure_zero(&record, sizeof(record));
    if ((base_ctx->io_mode == TLS_IO_MODE_NON_BLOCKING) &&
       (base_ctx->pending_client_hello != NULL)) {
        record.type = TLS_RECORD_HANDSHAKE;
        record.data = base_ctx->pending_client_hello;
        record.length = base_ctx->pending_client_hello_len;
        base_ctx->pending_client_hello = NULL;
        base_ctx->pending_client_hello_len = 0U;
        resumed_reassembly = 1U;
    } else {
        /* MISRA 15.7: final else path */
        rc = tls_detect_recv_record(base_ctx, &record);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    if ((record.length > 0U) && (record.data == NULL)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* ClientHello is always TLSPlaintext; reject fragments above 2^14 (RFC 5246). */
    if ((resumed_reassembly == 0U) && (record.length > TLS_MAX_RECORD_SIZE)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_RECORD_OVERFLOW;
    }
    
    if (record.type != TLS_RECORD_HANDSHAKE) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    if (record.length < 1U) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    
    if (record.data[0] != TLS_HANDSHAKE_CLIENT_HELLO) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ERROR;
    }

    assembled_len = record.length;
    /* Handshake length needs 4 bytes; ClientHello may be split with a tiny first record (tlsfuzzer). */
    while (assembled_len < 4U) {
        uint8_t *new_buf = NULL;
        rc = tls_detect_recv_record(base_ctx, &next_record);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            if ((base_ctx->io_mode == TLS_IO_MODE_NON_BLOCKING) &&
               ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE))) {
                base_ctx->pending_client_hello = record.data;
                base_ctx->pending_client_hello_len = assembled_len;
                return rc;
            }
            (void)noxtls_free(record.data);
            return rc;
        }
        if ((next_record.length > 0U) && (next_record.data == NULL)) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if (next_record.length > TLS_MAX_RECORD_SIZE) {
            (void)noxtls_free(next_record.data);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_RECORD_OVERFLOW;
        }
        if (next_record.type != TLS_RECORD_HANDSHAKE) {
            if (next_record.data != NULL) {
                (void)noxtls_free(next_record.data);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ERROR;
        }
        if ((next_record.length == 0U) || (next_record.length > (UINT32_MAX - assembled_len))) {
            if (next_record.data != NULL) {
                (void)noxtls_free(next_record.data);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_BAD_DATA;
        }
        new_buf = (uint8_t*)NOXTLS_REALLOC(record.data, assembled_len + next_record.length);
        if (new_buf == NULL) {
            if (next_record.data != NULL) {
                (void)noxtls_free(next_record.data);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        record.data = new_buf;
        if ((next_record.length > 0U) && (next_record.data != NULL)) {
            noxtls_copy_u8(&record.data[assembled_len], (size_t)next_record.length, next_record.data, (size_t)next_record.length);
        }
        assembled_len += next_record.length;
        if (next_record.data != NULL) {
            (void)noxtls_free(next_record.data);
        }
    }

    client_hello_total_len = 4U + (((uint32_t)record.data[1] <<16U) |
                                   ((uint32_t)record.data[2] <<8U) |
                                   (uint32_t)record.data[3]);
    if ((client_hello_total_len > TLS_MAX_CLIENT_HELLO_BYTES) || (client_hello_total_len < 38U)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    while (assembled_len < client_hello_total_len) {
        uint8_t *new_buf = NULL;
        rc = tls_detect_recv_record(base_ctx, &next_record);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            if ((base_ctx->io_mode == TLS_IO_MODE_NON_BLOCKING) &&
               ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE))) {
                base_ctx->pending_client_hello = record.data;
                base_ctx->pending_client_hello_len = assembled_len;
                return rc;
            }
            (void)noxtls_free(record.data);
            return rc;
        }
        if ((next_record.length > 0U) && (next_record.data == NULL)) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if (next_record.length > TLS_MAX_RECORD_SIZE) {
            if (next_record.data != NULL) {
                (void)noxtls_free(next_record.data);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_RECORD_OVERFLOW;
        }
        if (next_record.type != TLS_RECORD_HANDSHAKE) {
            if (next_record.data != NULL) {
                (void)noxtls_free(next_record.data);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ERROR;
        }
        if ((next_record.length == 0U) || (next_record.length > (UINT32_MAX - assembled_len))) {
            if (next_record.data != NULL) {
                (void)noxtls_free(next_record.data);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_BAD_DATA;
        }
        new_buf = (uint8_t*)NOXTLS_REALLOC(record.data, assembled_len + next_record.length);
        if (new_buf == NULL) {
            if (next_record.data != NULL) {
                (void)noxtls_free(next_record.data);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        record.data = new_buf;
        if ((next_record.length > 0U) && (next_record.data != NULL)) {
            noxtls_copy_u8(&record.data[assembled_len], (size_t)next_record.length, next_record.data, (size_t)next_record.length);
        }
        assembled_len += next_record.length;
        if (next_record.data != NULL) {
            (void)noxtls_free(next_record.data);
        }
    }

    if ((assembled_len != client_hello_total_len) || (assembled_len < 38U)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* A fragmented ClientHello can legitimately exceed a single record payload. */
    record.length = assembled_len;
    
    /* Store Client Hello data for later use */
    *client_hello_data = record.data;
    *client_hello_len = assembled_len;
    
    offset = 4U;  /* Skip handshake header */
    
    /* Legacy version */
    version = ((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U];
    offset += 2U;
    
    /* Client Random (32 bytes) */
    offset += 32U;
    
    /* Session ID length */
    if ((offset + 1U) > record.length) {
        (void)noxtls_free(*client_hello_data);
        *client_hello_data = NULL;
        *client_hello_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    session_id_len = record.data[offset];
    offset += 1U;
    if(((offset + session_id_len) > record.length)) {
        (void)noxtls_free(*client_hello_data);
        *client_hello_data = NULL;
        *client_hello_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    offset += session_id_len;
    
    /* Cipher suites length */
    if ((offset + 2U) > record.length) {
        (void)noxtls_free(*client_hello_data);
        *client_hello_data = NULL;
        *client_hello_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    cipher_suites_len = ((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U];
    offset += 2U;
    if ((cipher_suites_len == 0U) ||
       (((cipher_suites_len & 1U) != 0U)) ||
       ((offset + cipher_suites_len) > record.length)) {
        (void)noxtls_free(*client_hello_data);
        *client_hello_data = NULL;
        *client_hello_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    offset += cipher_suites_len;
    
    /* Compression methods length */
    if ((offset + 1U) > record.length) {
        (void)noxtls_free(*client_hello_data);
        *client_hello_data = NULL;
        *client_hello_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    compression_methods_len = record.data[offset];
    offset += 1U;
    if ((compression_methods_len == 0U) || ((offset + compression_methods_len) > record.length)) {
        (void)noxtls_free(*client_hello_data);
        *client_hello_data = NULL;
        *client_hello_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    {
        uint32_t ci = 0U;
        uint8_t have_null = 0U;
        for (ci = 0U; ci < (uint32_t)compression_methods_len; ci += 1U) {
            if (record.data[offset + ci] == 0U) {
                have_null = 1U;
                break;
            }
        }
        if (have_null == 0U) {
            (void)noxtls_free(*client_hello_data);
            *client_hello_data = NULL;
            *client_hello_len = 0U;
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }
    offset += compression_methods_len;
    
    /*
     * No extension block: honor ClientHello.legacy_version. Do not upgrade
     * TLS 1.0/1.1 hellos to TLS 1.2 — that invents a higher offer than the
     * client made and breaks protocol_version rejection when 1.0/1.1 are off.
     */
    if (offset >= record.length) {
        if (version >= TLS_VERSION_1_2) {
            *detected_version = TLS_VERSION_1_2;
        } else if (version == TLS_VERSION_1_1) {
            *detected_version = TLS_VERSION_1_1;
        } else if (version == TLS_VERSION_1_0) {
            *detected_version = TLS_VERSION_1_0;
        } else if ((version == 0x0300U) || (version == 0x0000U)) {
            /* SSLv3 / bogus (0,0): protocol_version (not decode_error). */
            (void)noxtls_free(*client_hello_data);
            *client_hello_data = NULL;
            *client_hello_len = 0U;
            return NOXTLS_RETURN_NOT_SUPPORTED;
        } else {
            /* MISRA 15.7: final else path */
            (void)noxtls_free(*client_hello_data);
            *client_hello_data = NULL;
            *client_hello_len = 0U;
            return NOXTLS_RETURN_BAD_DATA;
        }
        return NOXTLS_RETURN_SUCCESS;
    }
    
    /* Check if extensions are present */
    {
        uint32_t extensions_end = 0U;
        if ((offset + 2U) > record.length) {
            (void)noxtls_free(*client_hello_data);
            *client_hello_data = NULL;
            *client_hello_len = 0U;
            return NOXTLS_RETURN_BAD_DATA;
        }
        uint16_t extensions_len = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
        offset += 2U;
        uint32_t extensions_start = (uint32_t)(offset);
        if (extensions_len > (record.length - offset)) {
            (void)noxtls_free(*client_hello_data);
            *client_hello_data = NULL;
            *client_hello_len = 0U;
            return NOXTLS_RETURN_BAD_DATA;
        }
        extensions_end = extensions_start + extensions_len;
        
        /* Parse extensions to find Supported Versions (type 43) */
        while ((offset < extensions_end) && ((offset + 4U) <= extensions_end) && ((offset + 4U) <= record.length)) {
            uint16_t ext_type = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
            offset += 2U;
            uint16_t ext_len = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
            offset += 2U;
            if (ext_len > (extensions_end - offset)) {
                (void)noxtls_free(*client_hello_data);
                *client_hello_data = NULL;
                *client_hello_len = 0U;
                return NOXTLS_RETURN_BAD_DATA;
            }
            uint32_t ext_data_end = (uint32_t)(offset + ext_len);
            
            if (ext_type == TLS_EXTENSION_SUPPORTED_VERSIONS) {
                /* RFC 8446: server must select from client's supported_versions list. */
                has_supported_versions_ext = 1U;
                if ((ext_len >= 3U) && (offset < ext_data_end)) {
                    uint8_t versions_len = (uint8_t)(record.data[offset]);
                    uint32_t ver_offset = (uint32_t)(offset + 1U);
                    uint32_t versions_end = (uint32_t)(ver_offset + versions_len);
                    if (((versions_len >= 2U) &&
                       ((versions_len % 2U) == 0U) &&
                       (versions_len <= (ext_len - 1U)) &&
                       (versions_end <= ext_data_end))) {
                        while ((ver_offset + 1U) < versions_end) {
                            uint16_t supported_version = (uint16_t)(((uint16_t)record.data[ver_offset] << 8U) | (uint16_t)record.data[ver_offset + 1U]);
                            if (supported_version == TLS_VERSION_1_3) {
                                has_tls13 = 1U;
                            } else if (supported_version == TLS_VERSION_1_2) {
                                has_tls12 = 1U;
                            } else {
                                 /* MISRA 15.7: no remaining alternative */
                             }
                            ver_offset += 2U;
                        }
                    }
                }
                offset = ext_data_end;
                break;  /* Found the extension, no need to continue */
            }
            /* Skip this extension */
            offset += ext_len;
        }
        if (extensions_end != record.length) {
            (void)noxtls_free(*client_hello_data);
            *client_hello_data = NULL;
            *client_hello_len = 0U;
            return NOXTLS_RETURN_BAD_DATA;
        }
        if ((has_supported_versions_ext == 0U) && (offset != extensions_end)) {
            (void)noxtls_free(*client_hello_data);
            *client_hello_data = NULL;
            *client_hello_len = 0U;
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    
    /* Determine version */
    if (has_supported_versions_ext != 0U) {
        if (has_tls13 != 0U) {
            *detected_version = TLS_VERSION_1_3;
        } else if (has_tls12 != 0U) {
            *detected_version = TLS_VERSION_1_2;
        } else if ((version == TLS_VERSION_1_1) || (version == TLS_VERSION_1_0)) {
            /* Client sent supported_versions but without TLS 1.2/1.3 entries we recognize (e.g. draft-only);
             * fall back to legacy ClientHello.version for TLS 1.0/1.1 interop (tlsfuzzer EMS TLSv1.1). */
            *detected_version = version;
        } else {
            /* supported_versions present but no overlap with server policy. */
            (void)noxtls_free(*client_hello_data);
            *client_hello_data = NULL;
            *client_hello_len = 0U;
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
    } else if (version >= TLS_VERSION_1_2) {
        *detected_version = TLS_VERSION_1_2;
    } else if (version == TLS_VERSION_1_1) {
        *detected_version = TLS_VERSION_1_1;
    } else if (version == TLS_VERSION_1_0) {
        *detected_version = TLS_VERSION_1_0;
    } else if ((version == 0x0300U) || (version == 0x0000U)) {
        /* SSLv3 / bogus (0,0): protocol_version (not decode_error). */
        (void)noxtls_free(*client_hello_data);
        *client_hello_data = NULL;
        *client_hello_len = 0U;
        return NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        /* MISRA 15.7: final else path */
        (void)noxtls_free(*client_hello_data);
        *client_hello_data = NULL;
        *client_hello_len = 0U;
        return NOXTLS_RETURN_BAD_DATA;
    }
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Test whether ClientHello lists a version in the supported_versions extension (RFC 8446).
 *
 * @param[in] client_hello Full handshake message (type + 3-byte length + ClientHello body).
 * @param[in] client_hello_len Length of @p client_hello.
 * @param[in] version Wire version to search for (e.g. `TLS_VERSION_1_3`).
 * @return 1 if @p version appears in extension 43; 0 if absent, malformed, or not listed.
 */
int noxtls_tls_client_hello_supported_versions_has(const uint8_t *client_hello,
                                                 uint32_t client_hello_len,
                                                 uint16_t version)
{
    uint32_t offset = 0U;
    uint8_t session_id_len = 0U;
    uint16_t cipher_suites_len = 0U;
    uint8_t compression_methods_len = 0U;

    if ((client_hello == NULL) || (client_hello_len < 38U)) {
        return 0;
    }
    if (client_hello[0] != TLS_HANDSHAKE_CLIENT_HELLO) {
        return 0;
    }

    offset = 4U;
    offset += 2U; /* legacy version */

    offset += 32U; /* random */

    if ((offset + 1U) > client_hello_len) {
        return 0;
    }
    session_id_len = client_hello[offset];
    offset += 1U;
    if ((offset + (uint32_t)session_id_len) > client_hello_len) {
        return 0;
    }
    offset += (uint32_t)session_id_len;

    if ((offset + 2U) > client_hello_len) {
        return 0;
    }
    cipher_suites_len = (uint16_t)(((uint16_t)client_hello[offset] <<8U) | (uint16_t)client_hello[offset + 1U]);
    offset += 2U;
    if ((offset + (uint32_t)cipher_suites_len) > client_hello_len) {
        return 0;
    }
    offset += (uint32_t)cipher_suites_len;

    if ((offset + 1U) > client_hello_len) {
        return 0;
    }
    compression_methods_len = client_hello[offset];
    offset += 1U;
    if ((offset + (uint32_t)compression_methods_len) > client_hello_len) {
        return 0;
    }
    offset += (uint32_t)compression_methods_len;

    if ((offset + 2U) > client_hello_len) {
        return 0;
    }
    {
        uint16_t extensions_len = (uint16_t)(((uint16_t)client_hello[offset] <<8U) | (uint16_t)client_hello[offset + 1U]);
        uint32_t extensions_end = 0U;
        offset += 2U;
        if ((uint32_t)extensions_len > (client_hello_len - offset)) {
            return 0;
        }
        extensions_end = offset + (uint32_t)extensions_len;

        while (((offset + 4U) <= extensions_end) && ((offset + 4U) <= client_hello_len)) {
            uint16_t ext_type = (uint16_t)(((uint16_t)client_hello[offset] <<8U) | (uint16_t)client_hello[offset + 1U]);
            offset += 2U;
            uint16_t ext_len = (uint16_t)(((uint16_t)client_hello[offset] <<8U) | (uint16_t)client_hello[offset + 1U]);
            offset += 2U;
            if ((uint32_t)ext_len > (extensions_end - offset)) {
                return 0;
            }
            if (ext_type == TLS_EXTENSION_SUPPORTED_VERSIONS) {
                uint32_t ext_data_end = (uint32_t)(offset + (uint32_t)ext_len);
                if ((ext_len >= 3U) && (offset < ext_data_end)) {
                    uint8_t versions_len = (uint8_t)(client_hello[offset]);
                    uint32_t ver_offset = (uint32_t)(offset + 1U);
                    uint32_t versions_end = (uint32_t)(ver_offset + (uint32_t)versions_len);
                    if (((versions_len >= 2U) &&
                       ((versions_len % 2U) == 0U) &&
                       (versions_len <= (ext_len - 1U)) &&
                       (versions_end <= ext_data_end))) {
                        while ((ver_offset + 1U) < versions_end) {
                            uint16_t supported_version = (uint16_t)(((uint16_t)client_hello[ver_offset] <<8U) |
                                                                    (uint16_t)client_hello[ver_offset + 1U]);
                            if (supported_version == version) {
                                return 1;
                            }
                            ver_offset += 2U;
                        }
                    }
                }
                return 0;
            }
            offset += (uint32_t)ext_len;
        }
    }

    return 0;
}

/**
 * @brief Verify a certificate signature using its issuer's public key (TLS wrapper).
 *
 * Thin wrapper around `noxtls_x509_certificate_verify_signature` for handshake code.
 *
 * @param[in] cert Certificate to verify (`x509_certificate_t*`).
 * @param[in] issuer Issuer certificate with the signing public key (`x509_certificate_t*`).
 * @return `NOXTLS_RETURN_SUCCESS` if the signature is valid; `NOXTLS_RETURN_NULL` or X.509 verification error codes otherwise.
 */
noxtls_return_t noxtls_tls_verify_certificate_signature(const void *cert, const void *issuer)
{
    if ((cert == NULL) || (issuer == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    /* Call the X.509 certificate verification function */
    return noxtls_x509_certificate_verify_signature((const x509_certificate_t*)cert,
                                                    (const x509_certificate_t*)issuer);
}

#if NOXTLS_TLS_ALGORITHM_FILTER
/* Algorithms a cipher suite can depend on (bit set in tls_suite_needs_t.needs). */
#define TLS_ALG_RSA       0x0001U
#define TLS_ALG_ECDSA     0x0002U
#define TLS_ALG_ECDH      0x0004U
#define TLS_ALG_DH        0x0008U
#define TLS_ALG_SHA1      0x0010U
#define TLS_ALG_SHA384    0x0020U
#define TLS_ALG_AES_CBC   0x0040U
#define TLS_ALG_AES_GCM   0x0080U
#define TLS_ALG_AES_CCM   0x0100U
#define TLS_ALG_CHACHA    0x0200U
#define TLS_ALG_DES       0x0400U
#define TLS_ALG_ARIA      0x0800U

/* Algorithms compiled into this build. */
static const uint32_t s_tls_alg_compiled =
    ((NOXTLS_FEATURE_RSA != 0) ? TLS_ALG_RSA : 0U) |
    ((NOXTLS_FEATURE_ECDSA != 0) ? TLS_ALG_ECDSA : 0U) |
    ((NOXTLS_FEATURE_ECDH != 0) ? TLS_ALG_ECDH : 0U) |
    ((NOXTLS_FEATURE_DH != 0) ? TLS_ALG_DH : 0U) |
    ((NOXTLS_FEATURE_SHA1 != 0) ? TLS_ALG_SHA1 : 0U) |
    ((NOXTLS_FEATURE_SHA384 != 0) ? TLS_ALG_SHA384 : 0U) |
    ((NOXTLS_FEATURE_AES_CBC != 0) ? TLS_ALG_AES_CBC : 0U) |
    ((NOXTLS_FEATURE_AES_GCM != 0) ? TLS_ALG_AES_GCM : 0U) |
    ((NOXTLS_FEATURE_AES_CCM != 0) ? TLS_ALG_AES_CCM : 0U) |
    ((NOXTLS_FEATURE_CHACHA20_POLY1305 != 0) ? TLS_ALG_CHACHA : 0U) |
    ((NOXTLS_FEATURE_DES != 0) ? TLS_ALG_DES : 0U) |
    ((NOXTLS_FEATURE_ARIA != 0) ? TLS_ALG_ARIA : 0U);

/* Shorthands for the key exchange / authentication part of a suite. */
#define TLS_KX_RSA          (TLS_ALG_RSA)
#define TLS_KX_DHE_RSA      (TLS_ALG_DH | TLS_ALG_RSA)
#define TLS_KX_ECDHE_RSA    (TLS_ALG_ECDH | TLS_ALG_RSA)
#define TLS_KX_ECDHE_ECDSA  (TLS_ALG_ECDH | TLS_ALG_ECDSA)

NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint16_t suite;
    uint32_t needs;
} tls_suite_needs_t;
NOXTLS_MSVC_WARNING_POP

/* Algorithms each cipher suite implemented by the TLS 1.2 / TLS 1.3 layers depends on.
 * *_CBC_SHA suites use HMAC-SHA-1 record MACs; *_SHA384 suites use SHA-384 for the PRF
 * or HKDF (and the CBC record MAC). */
static const tls_suite_needs_t s_tls_suite_needs[] = {
    /* TLS 1.3 (RFC 8446) */
    { TLS_CIPHER_SUITE_AES_128_GCM_SHA256, TLS_ALG_AES_GCM },
    { TLS_CIPHER_SUITE_AES_256_GCM_SHA384, TLS_ALG_AES_GCM | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256, TLS_ALG_CHACHA },
    { TLS_CIPHER_SUITE_AES_128_CCM_SHA256, TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_AES_128_CCM_8_SHA256, TLS_ALG_AES_CCM },
    /* RSA key exchange */
    { TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA, TLS_KX_RSA | TLS_ALG_DES | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA, TLS_KX_RSA | TLS_ALG_AES_CBC | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA, TLS_KX_RSA | TLS_ALG_AES_CBC | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256, TLS_KX_RSA | TLS_ALG_AES_CBC },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256, TLS_KX_RSA | TLS_ALG_AES_CBC },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256, TLS_KX_RSA | TLS_ALG_AES_GCM },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384, TLS_KX_RSA | TLS_ALG_AES_GCM | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM, TLS_KX_RSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM, TLS_KX_RSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8, TLS_KX_RSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8, TLS_KX_RSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256, TLS_KX_RSA | TLS_ALG_ARIA },
    { TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384, TLS_KX_RSA | TLS_ALG_ARIA | TLS_ALG_SHA384 },
    /* DHE_RSA (RFC 7919 FFDHE) */
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA, TLS_KX_DHE_RSA | TLS_ALG_DES | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA, TLS_KX_DHE_RSA | TLS_ALG_AES_CBC | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA, TLS_KX_DHE_RSA | TLS_ALG_AES_CBC | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256, TLS_KX_DHE_RSA | TLS_ALG_AES_CBC },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256, TLS_KX_DHE_RSA | TLS_ALG_AES_CBC },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256, TLS_KX_DHE_RSA | TLS_ALG_AES_GCM },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_KX_DHE_RSA | TLS_ALG_AES_GCM | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS_KX_DHE_RSA | TLS_ALG_CHACHA },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM, TLS_KX_DHE_RSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM, TLS_KX_DHE_RSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8, TLS_KX_DHE_RSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8, TLS_KX_DHE_RSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256, TLS_KX_DHE_RSA | TLS_ALG_ARIA },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384, TLS_KX_DHE_RSA | TLS_ALG_ARIA | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256, TLS_KX_DHE_RSA | TLS_ALG_ARIA },
    { TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384, TLS_KX_DHE_RSA | TLS_ALG_ARIA | TLS_ALG_SHA384 },
    /* ECDHE_RSA */
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_KX_ECDHE_RSA | TLS_ALG_AES_CBC | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_KX_ECDHE_RSA | TLS_ALG_AES_CBC | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256, TLS_KX_ECDHE_RSA | TLS_ALG_AES_CBC },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384, TLS_KX_ECDHE_RSA | TLS_ALG_AES_CBC | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_KX_ECDHE_RSA | TLS_ALG_AES_GCM },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_KX_ECDHE_RSA | TLS_ALG_AES_GCM | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS_KX_ECDHE_RSA | TLS_ALG_CHACHA },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256, TLS_KX_ECDHE_RSA | TLS_ALG_ARIA },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384, TLS_KX_ECDHE_RSA | TLS_ALG_ARIA | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256, TLS_KX_ECDHE_RSA | TLS_ALG_ARIA },
    { TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384, TLS_KX_ECDHE_RSA | TLS_ALG_ARIA | TLS_ALG_SHA384 },
    /* ECDHE_ECDSA */
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_CBC | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_CBC | TLS_ALG_SHA1 },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_CBC },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_CBC | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_GCM },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_GCM | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_KX_ECDHE_ECDSA | TLS_ALG_CHACHA },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM_8, TLS_KX_ECDHE_ECDSA | TLS_ALG_AES_CCM },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256, TLS_KX_ECDHE_ECDSA | TLS_ALG_ARIA },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384, TLS_KX_ECDHE_ECDSA | TLS_ALG_ARIA | TLS_ALG_SHA384 },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256, TLS_KX_ECDHE_ECDSA | TLS_ALG_ARIA },
    { TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384, TLS_KX_ECDHE_ECDSA | TLS_ALG_ARIA | TLS_ALG_SHA384 }
};

/**
 * @brief Return 1 if every algorithm @p cipher_suite needs (key exchange, authentication, bulk cipher, record MAC / PRF hash) is compiled into this build, else 0.
 *
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_cipher_suite_is_available(uint16_t cipher_suite)
{
    int available = 1;
    uint32_t i = 0U;

    for(i = 0U; i < (uint32_t)(sizeof(s_tls_suite_needs) / sizeof(s_tls_suite_needs[0])); i += 1U) {
        if(s_tls_suite_needs[i].suite == cipher_suite) {
            available = ((s_tls_suite_needs[i].needs & ~s_tls_alg_compiled) == 0U) ? 1 : 0;
            break;
        }
    }
    return available;
}

/**
 * @brief Return 1 if the TLS 1.2 SignatureAndHashAlgorithm hash byte @p hash_id names a digest compiled into this build (1 = MD5 ... 6 = SHA-512), else 0.
 * @internal
 *
 * @param[in] hash_id Hash id.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_sig_hash_id_is_available(uint8_t hash_id)
{
    int available = 0;

    switch(hash_id) {
        case 1U:
            available = (NOXTLS_FEATURE_MD5 != 0) ? 1 : 0;
            break;
        case 2U:
            available = (NOXTLS_FEATURE_SHA1 != 0) ? 1 : 0;
            break;
        case 3U:
            available = (NOXTLS_FEATURE_SHA224 != 0) ? 1 : 0;
            break;
        case 4U:
            available = (NOXTLS_FEATURE_SHA256 != 0) ? 1 : 0;
            break;
        case 5U:
            available = (NOXTLS_FEATURE_SHA384 != 0) ? 1 : 0;
            break;
        case 6U:
            available = (NOXTLS_FEATURE_SHA512 != 0) ? 1 : 0;
            break;
        default:
            /* Not a digest the TLS layer signs with: no algorithm requirement known here. */
            available = 1;
            break;
    }
    return available;
}

/**
 * @brief Return 1 if the signature algorithm and hash of SignatureScheme / TLS 1.2 SignatureAndHashAlgorithm @p sig_scheme are compiled into this build, else 0.
 *
 * @param[in] sig_scheme TLS signature scheme identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_signature_scheme_is_available(uint16_t sig_scheme)
{
    int available = 1;
    uint8_t hash_id = (uint8_t)(((uint32_t)sig_scheme >> 8U) & 0xFFU);
    uint8_t sig_id = (uint8_t)((uint32_t)sig_scheme & 0xFFU);

    switch(sig_scheme) {
        case 0x0804U: /* rsa_pss_rsae_sha256 */
        case 0x0809U: /* rsa_pss_pss_sha256 */
            available = ((NOXTLS_FEATURE_RSA != 0) && (NOXTLS_FEATURE_SHA256 != 0)) ? 1 : 0;
            break;
        case 0x0805U: /* rsa_pss_rsae_sha384 */
        case 0x080AU: /* rsa_pss_pss_sha384 */
            available = ((NOXTLS_FEATURE_RSA != 0) && (NOXTLS_FEATURE_SHA384 != 0)) ? 1 : 0;
            break;
        case 0x0806U: /* rsa_pss_rsae_sha512 */
        case 0x080BU: /* rsa_pss_pss_sha512 */
            available = ((NOXTLS_FEATURE_RSA != 0) && (NOXTLS_FEATURE_SHA512 != 0)) ? 1 : 0;
            break;
        case TLS_SIGSCHEME_ED25519:
            available = (NOXTLS_FEATURE_ED25519 != 0) ? 1 : 0;
            break;
        case TLS_SIGSCHEME_ED448:
            available = ((NOXTLS_FEATURE_ED448 != 0) && (NOXTLS_FEATURE_SHA3 != 0)) ? 1 : 0;
            break;
        case TLS_SIGSCHEME_MLDSA44:
        case TLS_SIGSCHEME_MLDSA65:
        case TLS_SIGSCHEME_MLDSA87:
            available = (NOXTLS_FEATURE_ML_DSA != 0) ? 1 : 0;
            break;
        case TLS_SIGSCHEME_ECDSA_BRAINPOOLP256R1_TLS13_SHA256:
            available = ((NOXTLS_FEATURE_ECDSA != 0) && (NOXTLS_FEATURE_SHA256 != 0)) ? 1 : 0;
            break;
        case TLS_SIGSCHEME_ECDSA_BRAINPOOLP384R1_TLS13_SHA384:
            available = ((NOXTLS_FEATURE_ECDSA != 0) && (NOXTLS_FEATURE_SHA384 != 0)) ? 1 : 0;
            break;
        case TLS_SIGSCHEME_ECDSA_BRAINPOOLP512R1_TLS13_SHA512:
            available = ((NOXTLS_FEATURE_ECDSA != 0) && (NOXTLS_FEATURE_SHA512 != 0)) ? 1 : 0;
            break;
        default:
            if((hash_id >= 1U) && (hash_id <= 6U)) {
                /* TLS 1.2 SignatureAndHashAlgorithm / TLS 1.3 legacy-format schemes. */
                if(sig_id == 1U) {
                    available = ((NOXTLS_FEATURE_RSA != 0) && (tls_sig_hash_id_is_available(hash_id) != 0)) ? 1 : 0;
                } else if(sig_id == 2U) {
                    available = ((NOXTLS_FEATURE_DSA != 0) && (tls_sig_hash_id_is_available(hash_id) != 0)) ? 1 : 0;
                } else if(sig_id == 3U) {
                    available = ((NOXTLS_FEATURE_ECDSA != 0) && (tls_sig_hash_id_is_available(hash_id) != 0)) ? 1 : 0;
                } else {
                    /* MISRA 15.7: unknown signature byte, no requirement known here */
                    available = 1;
                }
            }
            break;
    }
    return available;
}

/**
 * @brief Return 1 if the key exchange of TLS named group @p named_group is compiled into this build, else 0.
 *
 * @param[in] named_group IANA TLS named group identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls_named_group_is_available(uint16_t named_group)
{
    int available = 1;

    switch(named_group) {
        case TLS_NAMED_GROUP_BRAINPOOLP256R1:
        case TLS_NAMED_GROUP_BRAINPOOLP256R1_TLS13:
            available = ((NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL != 0) && (NOXTLS_ECC_ENABLE_BP256R1 != 0)) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_BRAINPOOLP384R1:
        case TLS_NAMED_GROUP_BRAINPOOLP384R1_TLS13:
            available = ((NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL != 0) && (NOXTLS_ECC_ENABLE_BP384R1 != 0)) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_BRAINPOOLP512R1:
        case TLS_NAMED_GROUP_BRAINPOOLP512R1_TLS13:
            available = ((NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL != 0) && (NOXTLS_ECC_ENABLE_BP512R1 != 0)) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_SECP256R1:
        case TLS_NAMED_GROUP_SECP384R1:
        case TLS_NAMED_GROUP_SECP521R1:
            available = ((NOXTLS_FEATURE_ECC != 0) && (NOXTLS_FEATURE_ECDH != 0)) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_X25519:
            available = (NOXTLS_FEATURE_X25519 != 0) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_X448:
            available = (NOXTLS_FEATURE_X448 != 0) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_FFDHE2048:
        case TLS_NAMED_GROUP_FFDHE3072:
        case TLS_NAMED_GROUP_FFDHE4096:
        case TLS_NAMED_GROUP_FFDHE6144:
        case TLS_NAMED_GROUP_FFDHE8192:
            available = (NOXTLS_FEATURE_DH != 0) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_MLKEM512:
        case TLS_NAMED_GROUP_MLKEM768:
        case TLS_NAMED_GROUP_MLKEM1024:
            available = (NOXTLS_FEATURE_ML_KEM != 0) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_SECP256R1_MLKEM768:
        case TLS_NAMED_GROUP_SECP384R1_MLKEM1024:
            available = ((NOXTLS_FEATURE_TLS13_ECDHE_MLKEM != 0) && (NOXTLS_FEATURE_ML_KEM != 0)) ? 1 : 0;
            break;
        case TLS_NAMED_GROUP_X25519_MLKEM512:
        case TLS_NAMED_GROUP_X25519_MLKEM768:
        case TLS_NAMED_GROUP_X25519_MLKEM768_LEGACY:
        case TLS_NAMED_GROUP_X25519_MLKEM1024:
            available = ((NOXTLS_FEATURE_ML_KEM != 0) && (NOXTLS_FEATURE_X25519 != 0)) ? 1 : 0;
            break;
        default:
            /* Intentional: groups not classified here keep their existing handling. */
            available = 1;
            break;
    }
    return available;
}
#endif /* NOXTLS_TLS_ALGORITHM_FILTER */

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
* File:    noxtls_tls_peek.c
* Summary: Read-side pending and peek support for TLS and DTLS
*
*****************************************************************************/
/**
 * @file noxtls_tls_peek.c
 * @brief Read-side pending and peek for TLS 1.2, TLS 1.3, DTLS and the unified API.
 */
#include "noxtls_common.h"

#if NOXTLS_FEATURE_TLS_PEEK
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "noxtls_tls_common.h"
#if NOXTLS_FEATURE_TLS12
#include "noxtls_tls12.h"
#endif
#if NOXTLS_FEATURE_TLS13
#include "noxtls_tls13.h"
#include "noxtls_tls_unified.h"
#endif

/* Larger than any plaintext a record can deliver, so one receive never leaves a remainder. */
#define TLS_PEEK_BUFFER_SIZE ((uint32_t)TLS_MAX_RECORD_SIZE + 256U)

typedef noxtls_return_t (*tls_peek_recv_t)(void *ctx, uint8_t *data, uint32_t *len);

/* The connection's buffer of decrypted and not yet delivered application data. */
typedef struct
{
    uint8_t **data;
    uint32_t *off;
    uint32_t *len;
} tls_peek_pending_t;

/**
 * @brief Peek TLS common.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in] recv_fn Receive callback function.
 * @param[in] pending Pending.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_peek_common(void *ctx, tls_peek_recv_t recv_fn, const tls_peek_pending_t *pending,
                                       uint8_t *data, uint32_t *len)
{
    uint32_t take = *len;

    if(take == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((*pending->data == NULL) || (*pending->len == 0U)) {
        /* Allocate before receiving: once a record is consumed it must be kept. */
        uint8_t *buf = (uint8_t *)NOXTLS_MALLOC(TLS_PEEK_BUFFER_SIZE);
        uint32_t got = TLS_PEEK_BUFFER_SIZE;
        noxtls_return_t rc;

        if(buf == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        rc = recv_fn(ctx, buf, &got);
        if((rc != NOXTLS_RETURN_SUCCESS) || (got == 0U) || (got > TLS_PEEK_BUFFER_SIZE)) {
            noxtls_secure_zero(buf, TLS_PEEK_BUFFER_SIZE);
            (void)noxtls_free(buf);
            *len = 0U;
            return rc;
        }
        if(*pending->data != NULL) {
            /* An emptied buffer may still be attached. */
            noxtls_secure_zero(*pending->data, (size_t)*pending->off);
            (void)noxtls_free(*pending->data);
        }
        *pending->data = buf;
        *pending->off = 0U;
        *pending->len = got;
    }
    if(take > *pending->len) {
        take = *pending->len;
    }
    noxtls_copy_u8(data, (size_t)*len, &(*pending->data)[*pending->off], (size_t)take);
    *len = take;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS12
/**
 * @brief Peek TLS 1.2 Receive.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_peek_recv(void *ctx, uint8_t *data, uint32_t *len)
{
    return noxtls_tls12_recv((tls12_context_t *)ctx, data, len);
}

/**
 * @brief Decrypted application bytes buffered in the connection: a receive or peek of up to this many bytes completes without reading the transport. Records that are still in the transport, or only partly received, are not counted (NOXTLS_FEATURE_TLS_PEEK).
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls12_pending(const tls12_context_t *ctx)
{
    return ((ctx == NULL) || (ctx->pending_app_data == NULL)) ? 0U : ctx->pending_app_data_len;
}

/**
 * @brief Like noxtls_tls12_recv() but the data stays buffered for the next receive. When nothing is buffered one record is received first, which needs a temporary record-sized allocation; the same return codes as receive apply. A *len of 0 with success means the peer closed the connection (NOXTLS_FEATURE_TLS_PEEK).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_peek(tls12_context_t *ctx, uint8_t *data, uint32_t *len)
{
    tls_peek_pending_t pending;

    if((ctx == NULL) || (data == NULL) || (len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.state != TLS_STATE_CONNECTED) {
        return NOXTLS_RETURN_FAILED;
    }
    pending.data = &ctx->pending_app_data;
    pending.off = &ctx->pending_app_data_off;
    pending.len = &ctx->pending_app_data_len;
    return tls_peek_common(ctx, tls12_peek_recv, &pending, data, len);
}
#endif

#if NOXTLS_FEATURE_TLS13
/**
 * @brief Peek TLS 1.3 Receive.
 * @internal
 *
 * @param[in,out] ctx Connection or operation context.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls13_peek_recv(void *ctx, uint8_t *data, uint32_t *len)
{
    return noxtls_tls13_recv((tls13_context_t *)ctx, data, len);
}

/**
 * @brief Decrypted application bytes buffered in the connection: a receive or peek of up to this many bytes completes without reading the transport. Records that are still in the transport, or only partly received, are not counted (NOXTLS_FEATURE_TLS_PEEK).
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls13_pending(const tls13_context_t *ctx)
{
    return ((ctx == NULL) || (ctx->pending_app_data == NULL)) ? 0U : ctx->pending_app_data_len;
}

/**
 * @brief Like noxtls_tls13_recv() but the data stays buffered for the next receive. When nothing is buffered one record is received first, which needs a temporary record-sized allocation; the same return codes as receive apply. A *len of 0 with success means the peer closed the connection (NOXTLS_FEATURE_TLS_PEEK).
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls13_peek(tls13_context_t *ctx, uint8_t *data, uint32_t *len)
{
    tls_peek_pending_t pending;

    if((ctx == NULL) || (data == NULL) || (len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.state != TLS_STATE_CONNECTED) {
        return NOXTLS_RETURN_FAILED;
    }
    pending.data = &ctx->pending_app_data;
    pending.off = &ctx->pending_app_data_off;
    pending.len = &ctx->pending_app_data_len;
    return tls_peek_common(ctx, tls13_peek_recv, &pending, data, len);
}

/**
 * @brief Buffered decrypted bytes, as noxtls_tls13_pending() / noxtls_tls12_pending().
 *
 * @param[in] conn Unified TLS connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls_connection_pending(const noxtls_tls_connection_t *conn)
{
    uint32_t pending = 0U;

    if((conn != NULL) && (conn->handshake_complete != 0U)) {
        if(conn->is_tls13 != 0U) {
            pending = noxtls_tls13_pending(&conn->ver.tls13);
        }
#if NOXTLS_FEATURE_TLS12
        else {
            pending = noxtls_tls12_pending(&conn->ver.tls12);
        }
#endif
    }
    return pending;
}

/**
 * @brief Receive without consuming, as noxtls_tls13_peek() / noxtls_tls12_peek().
 *
 * @param[in,out] conn Unified TLS connection context.
 * @param[in,out] buf Output buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls_connection_peek(noxtls_tls_connection_t *conn, uint8_t *buf, uint32_t *len)
{
    if((conn == NULL) || (buf == NULL) || (len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(conn->handshake_complete == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if(conn->is_tls13 != 0U) {
        return noxtls_tls13_peek(&conn->ver.tls13, buf, len);
    }
#if NOXTLS_FEATURE_TLS12
    return noxtls_tls12_peek(&conn->ver.tls12, buf, len);
#else
    return NOXTLS_RETURN_FAILED;
#endif
}
#endif /* NOXTLS_FEATURE_TLS13 */
#else
/* ISO C requires a translation unit to hold at least one declaration. */
typedef int noxtls_tls_peek_unused_t;
#endif /* NOXTLS_FEATURE_TLS_PEEK */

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
* File:    noxtls_tls_auto.c
* Summary: TLS Automatic Version Negotiation
*
*
*****************************************************************************/

#include <stdint.h>
#include <string.h>
#include "common/noxtls_memory.h"
#include "noxtls_tls_common.h"
#if NOXTLS_FEATURE_TLS10
#include "noxtls_tls10.h"
#endif
#if NOXTLS_FEATURE_TLS11
#include "noxtls_tls11.h"
#endif
#include "noxtls_tls12.h"
#include "noxtls_tls13.h"
#include "noxtls_tls.h"
#include "noxtls_ct.h"

#if NOXTLS_FEATURE_TLS12
/**
 * @brief 1 while a resumable TLS 1.0 - 1.2 server handshake of @p ctx waits for the transport.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_auto_tls12_in_progress(const tls12_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->base.base.state == TLS_STATE_HANDSHAKING) &&
            (ctx->server_handshake_step != 0U)) ? 1 : 0;
}

/**
 * @brief Run the TLS 1.0 - 1.2 server handshake: a non-blocking transport uses the caller-polled path, which keeps its place across WANT_READ / WANT_WRITE.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_auto_tls12_accept(tls12_context_t *ctx)
{
    noxtls_return_t rc = (ctx->base.base.io_mode == TLS_IO_MODE_NON_BLOCKING) ?
        noxtls_tls12_accept_poll(ctx) : noxtls_tls12_accept(ctx);

    /* Clean up the stored ClientHello once the handshake no longer waits on I/O. */
    if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
       (ctx->base.base.pending_client_hello != NULL)) {
        (void)noxtls_free(ctx->base.base.pending_client_hello);
        ctx->base.base.pending_client_hello = NULL;
        ctx->base.base.pending_client_hello_len = 0U;
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS12 */

#if NOXTLS_FEATURE_TLS13
/**
 * @brief 1 while the TLS 1.3 server handshake of @p ctx waits for the transport (or a provider).
 * @internal
 *
 * @param[in] ctx TLS 1.3 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls_auto_tls13_in_progress(const tls13_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->base.base.state == TLS_STATE_HANDSHAKING) &&
            (ctx->server_handshake_step != 0U)) ? 1 : 0;
}
#endif /* NOXTLS_FEATURE_TLS13 */

/**
 * @brief Start or continue the TLS 1.3 server handshake (a stub without TLS 1.3).
 * @internal
 *
 * @param[in,out] ctx TLS 1.3 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls_auto_tls13_accept(tls13_context_t *ctx)
{
    noxtls_return_t rc = noxtls_tls13_accept(ctx);

    /* Clean up the stored ClientHello once the handshake no longer waits on I/O. */
    if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
       (ctx->base.base.pending_client_hello != NULL)) {
        (void)noxtls_free(ctx->base.base.pending_client_hello);
        ctx->base.base.pending_client_hello = NULL;
        ctx->base.base.pending_client_hello_len = 0U;
    }
    return rc;
}

/**
 * @brief Unified TLS Accept with Automatic Version Negotiation
 *
 * This function automatically detects the TLS version requested by the client
 * by examining the Client Hello message, then routes to the appropriate
 * version-specific accept function.
 *
 * @param[in,out] base_ctx Connection or operation context.
 * @param[in] tls10_ctx TLS 1.0 context.
 * @param[in] tls11_ctx TLS 1.1 context.
 * @param[in,out] tls12_ctx TLS 1.2 connection context.
 * @param[in,out] tls13_ctx TLS 1.3 connection context.
 * @param[out] negotiated_version Negotiated version.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
/* Version auto-accept: optional TLS 1.0/1.1 slots; falls back to 1.2/1.3. */
noxtls_return_t tls_accept_auto(tls_context_t *base_ctx,
                                   const void *tls10_ctx, /* NOLINT(bugprone-easily-swappable-parameters): optional context slots are ordered by TLS version. */
                                   const void *tls11_ctx,
                                   tls12_context_t *tls12_ctx,
                                   tls13_context_t *tls13_ctx,
                                   uint16_t *negotiated_version)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint16_t detected_version = 0U;
    uint8_t *client_hello_data = NULL;
    uint32_t client_hello_len = 0U;

    (void)tls10_ctx;
    (void)tls11_ctx;

    if ((base_ctx == NULL) || (negotiated_version == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_TLS12
    if (tls12_ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#else
    (void)tls12_ctx;
#endif

    if (base_ctx->role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }

    /* I/O callbacks are required for version detection (recv Client Hello) */
    if (base_ctx->recv_callback == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

#if NOXTLS_FEATURE_TLS12
    /* A call after WANT_READ / WANT_WRITE continues the handshake already routed to a
     * TLS 1.0 - 1.2 context: its ClientHello has been consumed. */
    {
        tls12_context_t *active = NULL;

        if(tls_auto_tls12_in_progress(tls12_ctx) != 0) {
            active = tls12_ctx;
        }
#if NOXTLS_FEATURE_TLS10
        else if(tls_auto_tls12_in_progress((const tls12_context_t *)tls10_ctx) != 0) {
            active = (tls12_context_t *)tls10_ctx;
        }
#endif
#if NOXTLS_FEATURE_TLS11
        else if(tls_auto_tls12_in_progress((const tls12_context_t *)tls11_ctx) != 0) {
            active = (tls12_context_t *)tls11_ctx;
        }
#endif
        else {
            /* MISRA 15.7: no handshake in progress */
        }
        if(active != NULL) {
            rc = tls_auto_tls12_accept(active);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                *negotiated_version = active->base.base.version;
            }
            return rc;
        }
    }
#endif

#if NOXTLS_FEATURE_TLS13
    if(tls_auto_tls13_in_progress(tls13_ctx) != 0) {
        rc = tls_auto_tls13_accept(tls13_ctx);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            *negotiated_version = (uint16_t)TLS_VERSION_1_3;
        }
        return rc;
    }
#endif

    /* Detect TLS version from Client Hello */
    rc = noxtls_tls_detect_version(base_ctx, &detected_version, &client_hello_data, &client_hello_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        /* The peer's own alert ended the ClientHello: it is not answered. */
        if ((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
            (base_ctx->last_alert_received.valid == 0U) &&
            (base_ctx->send_callback != NULL)) {
            uint8_t alert_desc = (uint8_t)TLS_ALERT_HANDSHAKE_FAILURE;
            if (rc == NOXTLS_RETURN_NOT_SUPPORTED) {
                alert_desc = (uint8_t)TLS_ALERT_PROTOCOL_VERSION;
            } else if (rc == NOXTLS_RETURN_TLS_ERROR) {
                alert_desc = (uint8_t)TLS_ALERT_UNEXPECTED_MESSAGE;
            } else if ((rc == NOXTLS_RETURN_BAD_DATA) || (rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR)) {
                alert_desc = (uint8_t)TLS_ALERT_DECODE_ERROR;
            } else if (rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
                alert_desc = (uint8_t)TLS_ALERT_RECORD_OVERFLOW;
            } else if (rc == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) {
                alert_desc = (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
            } else {
                /* keep HANDSHAKE_FAILURE default */
            }
            (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, alert_desc);
        }
        return rc;
    }

#if NOXTLS_FEATURE_TLS13
    if ((tls13_ctx != NULL) &&
        ((tls13_ctx->cnsa2_mode == NOXTLS_TLS13_CNSA2_STRICT)
#if NOXTLS_FEATURE_HQC
         || (tls13_ctx->hqc_group != 0U)
#endif
        ) &&
        (detected_version != TLS_VERSION_1_3)) {
        if (base_ctx->send_callback != NULL) {
            (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
        }
        (void)noxtls_free(client_hello_data);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif

    /* Store Client Hello in the appropriate context for later use. */
    // NOLINTNEXTLINE(bugprone-branch-clone): TLS 1.0 and 1.1 flows intentionally mirror setup/cleanup with version-specific accept calls.
    if (detected_version == TLS_VERSION_1_0) {
#if NOXTLS_FEATURE_TLS10
        /* TLS 1.0 */
        if (tls10_ctx == NULL) {
            if (base_ctx->send_callback != NULL) {
                (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
            }
            if (client_hello_data != NULL) {
                (void)noxtls_free(client_hello_data);
            }
            return NOXTLS_RETURN_NOT_SUPPORTED;  /* TLS 1.0 context not provided */
        }
        {
            tls10_context_t *tls10 = (tls10_context_t *)tls10_ctx;
            tls10->base.base.pending_client_hello = client_hello_data;
            tls10->base.base.pending_client_hello_len = client_hello_len;
            tls10->base.base.send_callback = base_ctx->send_callback;
            tls10->base.base.recv_callback = base_ctx->recv_callback;
            tls10->base.base.user_data = base_ctx->user_data;
            tls10->base.base.io_mode = base_ctx->io_mode;
#if NOXTLS_FEATURE_TLS13
            /* RFC 8446 §4.1.3 (NX-B45): TLS 1.3-capable servers negotiating TLS 1.1 or lower. */
            tls10->rfc8446_tls13_downgrade_sh_random = (tls13_ctx != NULL) ? 1U : 0U;
#endif
            rc = tls_auto_tls12_accept((tls12_context_t *)tls10);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                *negotiated_version = (uint16_t)TLS_VERSION_1_0;
            }
        }
#else
        if (base_ctx->send_callback != NULL) {
            (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
        }
        if (client_hello_data != NULL) {
            (void)noxtls_free(client_hello_data);
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if (detected_version == TLS_VERSION_1_1) {
#if NOXTLS_FEATURE_TLS11
        /* TLS 1.1 */
        if (tls11_ctx == NULL) {
            /*
             * No TLS 1.1 context: refuse, as for TLS 1.0. A temporary context would not carry
             * the caller's full server policy (client authentication, downgrade signalling)
             * and could not hand the connection back to the caller.
             */
            if (base_ctx->send_callback != NULL) {
                (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
            }
            if (client_hello_data != NULL) {
                (void)noxtls_free(client_hello_data);
            }
            return NOXTLS_RETURN_NOT_SUPPORTED;  /* TLS 1.1 context not provided */
        }
        {
            tls11_context_t *tls11 = (tls11_context_t *)tls11_ctx;
            tls11->base.base.pending_client_hello = client_hello_data;
            tls11->base.base.pending_client_hello_len = client_hello_len;
            tls11->base.base.send_callback = base_ctx->send_callback;
            tls11->base.base.recv_callback = base_ctx->recv_callback;
            tls11->base.base.user_data = base_ctx->user_data;
            tls11->base.base.io_mode = base_ctx->io_mode;
#if NOXTLS_FEATURE_TLS13
            /* RFC 8446 §4.1.3 (NX-B45): TLS 1.3-capable servers negotiating TLS 1.1 or lower. */
            tls11->rfc8446_tls13_downgrade_sh_random = (tls13_ctx != NULL) ? 1U : 0U;
#endif
            rc = tls_auto_tls12_accept((tls12_context_t *)tls11);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                *negotiated_version = (uint16_t)TLS_VERSION_1_1;
            }
        }
#else
        if (base_ctx->send_callback != NULL) {
            (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
        }
        if (client_hello_data != NULL) {
            (void)noxtls_free(client_hello_data);
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if ((detected_version == TLS_VERSION_1_3) && (tls13_ctx != NULL)) {
        /* Store in TLS 1.3 context */
        tls13_ctx->base.base.pending_client_hello = client_hello_data;
        tls13_ctx->base.base.pending_client_hello_len = client_hello_len;

        /* Copy I/O callbacks from base context */
        tls13_ctx->base.base.send_callback = base_ctx->send_callback;
        tls13_ctx->base.base.recv_callback = base_ctx->recv_callback;
        tls13_ctx->base.base.user_data = base_ctx->user_data;
        tls13_ctx->base.base.io_mode = base_ctx->io_mode;

        rc = tls_auto_tls13_accept(tls13_ctx);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            *negotiated_version = (uint16_t)TLS_VERSION_1_3;
        }
    } else if ((detected_version == TLS_VERSION_1_2) ||
               ((detected_version == TLS_VERSION_1_3) && (tls13_ctx == NULL)) ){
#if NOXTLS_FEATURE_TLS12
        if ((detected_version == TLS_VERSION_1_3) && (tls13_ctx == NULL)) {
            if (noxtls_tls_client_hello_supported_versions_has(client_hello_data,
                                                              client_hello_len,
                                                              TLS_VERSION_1_2) == 0) {
                if (base_ctx->send_callback != NULL) {
                    (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
                }
                if (client_hello_data != NULL) {
                    (void)noxtls_free(client_hello_data);
                }
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
        /* Store in TLS 1.2 context */
        tls12_ctx->base.base.pending_client_hello = client_hello_data;
        tls12_ctx->base.base.pending_client_hello_len = client_hello_len;

        /* Copy I/O callbacks from base context */
        tls12_ctx->base.base.send_callback = base_ctx->send_callback;
        tls12_ctx->base.base.recv_callback = base_ctx->recv_callback;
        tls12_ctx->base.base.user_data = base_ctx->user_data;
        tls12_ctx->base.base.io_mode = base_ctx->io_mode;

#if NOXTLS_FEATURE_TLS13
        /* RFC 8446 §4.1.3: TLS 1.3-capable servers negotiating TLS 1.2 or lower. */
        tls12_ctx->rfc8446_tls13_downgrade_sh_random = (tls13_ctx != NULL) ? 1U : 0U;
#endif

        /* Call TLS 1.2 accept */
        rc = tls_auto_tls12_accept(tls12_ctx);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            *negotiated_version = (uint16_t)TLS_VERSION_1_2;
        }
#else
        if (base_ctx->send_callback != NULL) {
            (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
        }
        (void)noxtls_free(client_hello_data);
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        if (base_ctx->send_callback != NULL) {
            (void)noxtls_tls_send_alert(base_ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
        }
        if (client_hello_data != NULL) {
            (void)noxtls_free(client_hello_data);
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    return rc;
}

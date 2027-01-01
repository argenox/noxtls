/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    altcp_tls_noxtls.h
* Summary: NoxTLS additions to the lwIP altcp_tls API.
*
*****************************************************************************/

/**
 * @file altcp_tls_noxtls.h
 * @brief NoxTLS additions to the lwIP @c altcp_tls API.
 *
 * altcp_tls_noxtls.c implements the standard functions of lwip/altcp_tls.h.
 * The functions below cover what lwIP leaves to the TLS backend.
 *
 * Certificate chains are always verified. A client also needs the server name:
 * without it the handshake fails, unless the build sets
 * @c NOXTLS_LWIP_ALLOW_NO_HOSTNAME to 1.
 *
 * altcp_tls_configure_alpn_protocols() works for both roles. The session
 * functions save and restore TLS 1.3 tickets of verified client connections;
 * altcp_tls_free_session() wipes them.
 */

#ifndef ALTCP_TLS_NOXTLS_H_
#define ALTCP_TLS_NOXTLS_H_

#include "lwip/opt.h"
#include "lwip/altcp.h"
#include "lwip/altcp_tls.h"

#include "noxtls_port_tls.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Saved client session (lwIP leaves the type to the backend). */
struct altcp_tls_session
{
#if NOXTLS_FEATURE_TLS13
  noxtls_port_tls_session_t port; /**< TLS 1.3 ticket; empty when nothing was saved. */
#else
  u8_t unused;                    /**< Sessions need TLS 1.3. */
#endif
};

/**
 * @brief Set a pre-shared key for every connection of @p config.
 * @param[in,out] config Client or server configuration.
 * @param[in] identity PSK identity, copied.
 * @param[in] identity_len Length of @p identity.
 * @param[in] key Pre-shared key, copied.
 * @param[in] key_len Length of @p key.
 * @return ERR_OK, ERR_ARG, or ERR_VAL when the library has no PSK support.
 */
err_t altcp_tls_noxtls_config_set_psk(struct altcp_tls_config *config, const u8_t *identity, size_t identity_len,
                                      const u8_t *key, size_t key_len);

/**
 * @brief Set the server name expected by every client connection of @p config.
 * @param[in,out] config Client configuration.
 * @param[in] hostname NUL terminated name, copied.
 * @return ERR_OK or ERR_ARG.
 */
err_t altcp_tls_noxtls_config_set_hostname(struct altcp_tls_config *config, const char *hostname);

/**
 * @brief Set the server name of one client connection, before it is connected.
 * @param[in,out] conn TLS pcb from altcp_tls_new() or altcp_tls_alloc().
 * @param[in] hostname NUL terminated name, copied.
 * @return ERR_OK, ERR_ARG, or ERR_ISCONN once the handshake has started.
 */
err_t altcp_tls_noxtls_set_hostname(struct altcp_pcb *conn, const char *hostname);

#ifdef __cplusplus
}
#endif

#endif /* ALTCP_TLS_NOXTLS_H_ */

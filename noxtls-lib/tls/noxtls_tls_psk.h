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
* File:    noxtls_tls_psk.h
* Summary: Pre-shared key callback types and limits (TLS 1.2, DTLS 1.2, TLS 1.3)
*
*****************************************************************************/

/**
 * @file noxtls_tls_psk.h
 * @brief PSK lookup callback types shared by TLS 1.2 / DTLS 1.2 and TLS 1.3 / DTLS 1.3.
 * @ingroup noxtls_tls
 */

#ifndef NOXTLS_TLS_PSK_H_
#define NOXTLS_TLS_PSK_H_

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Server PSK lookup: map a received PSK identity to its key.
 *
 * Called while the server processes the peer's handshake message. The identity is
 * peer-controlled binary data (not NUL terminated) and is not yet authenticated:
 * the handshake proves possession of the key only when it completes.
 *
 * TLS 1.3 may call the function once per offered identity, and again for the second
 * ClientHello after a HelloRetryRequest.
 *
 * @param[in] user_data     Value registered with the callback.
 * @param[in] identity      Identity sent by the client.
 * @param[in] identity_len  Identity length in bytes.
 * @param[out] key          Destination for the key.
 * @param[in] key_cap       Capacity of @p key.
 * @param[out] key_len      Key length written (1..@p key_cap).
 *
 * @return NOXTLS_RETURN_SUCCESS to accept the identity; any other value rejects it.
 *         A zero or oversized @p key_len also rejects it. Do not call back into the
 *         context that is performing the handshake.
 */
typedef noxtls_return_t (*noxtls_tls_psk_server_callback_t)(void *user_data,
                                                            const uint8_t *identity, uint16_t identity_len,
                                                            uint8_t *key, uint16_t key_cap, uint16_t *key_len);

/**
 * @brief Client PSK selection (TLS 1.2 / DTLS 1.2): choose identity and key from the server's hint.
 *
 * @param[in] user_data      Value registered with the callback.
 * @param[in] hint           psk_identity_hint of the server (NULL when none was sent).
 * @param[in] hint_len       Hint length (0 when none was sent).
 * @param[out] identity      Destination for the identity.
 * @param[in] identity_cap   Capacity of @p identity.
 * @param[out] identity_len  Identity length written (1..@p identity_cap).
 * @param[out] key           Destination for the key.
 * @param[in] key_cap        Capacity of @p key.
 * @param[out] key_len       Key length written (1..@p key_cap).
 *
 * @return NOXTLS_RETURN_SUCCESS to continue; any other value aborts the handshake.
 */
typedef noxtls_return_t (*noxtls_tls_psk_client_callback_t)(void *user_data,
                                                            const uint8_t *hint, uint16_t hint_len,
                                                            uint8_t *identity, uint16_t identity_cap,
                                                            uint16_t *identity_len,
                                                            uint8_t *key, uint16_t key_cap, uint16_t *key_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS_PSK_H_ */

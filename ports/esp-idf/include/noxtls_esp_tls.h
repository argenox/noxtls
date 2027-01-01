/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_esp_tls.h
* Summary: NoxTLS as the esp-tls custom TLS stack (ESP-IDF 6.0 and later).
*
*****************************************************************************/

/**
 * @file noxtls_esp_tls.h
 * @brief NoxTLS as the @c esp-tls custom TLS stack.
 *
 * Requires ESP-IDF 6.0 or later with @c CONFIG_ESP_TLS_CUSTOM_STACK. After
 * noxtls_esp_tls_register(), everything built on esp-tls (esp_http_client,
 * esp_https_ota, ESP-MQTT, esp_https_server) uses NoxTLS.
 *
 * Supported configuration: server CA (buffer or global CA store), client
 * certificate and key, @c common_name, @c skip_common_name, @c tls_version,
 * @c alpn_protos; for servers a certificate (with optional intermediates) and
 * key and an optional client CA.
 *
 * @c psk_hint_key (CONFIG_ESP_TLS_PSK_VERIFICATION) is used when no certificate
 * is configured; the hint string is the PSK identity. It needs
 * CONFIG_NOXTLS_FEATURE_TLS12_PSK or CONFIG_NOXTLS_FEATURE_TLS13_PSK_CALLBACK.
 * With ESP_TLS_VER_ANY a client offers the PSK with TLS 1.3 only; set
 * ESP_TLS_VER_TLS_1_2 for a TLS 1.2 peer.
 *
 * With CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS, esp_tls_get_client_session()
 * returns a TLS 1.3 ticket to pass back in @c client_session. It is offered
 * only to the same server name. ESP-IDF 6.0.1 offers that option with its
 * Mbed TLS stack only, so there it cannot be enabled together with this one.
 *
 * A connection fails instead of ignoring: @c crt_bundle_attach, a cipher suite
 * list, secure element, DS peripheral or ECDSA peripheral keys.
 */

#ifndef NOXTLS_ESP_TLS_H_
#define NOXTLS_ESP_TLS_H_

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Register NoxTLS with esp-tls. Call once, before the first connection.
 * @return ESP_OK, ESP_ERR_NOT_SUPPORTED without CONFIG_ESP_TLS_CUSTOM_STACK
 *         (or before ESP-IDF 6.0), or the error of esp_tls_register_stack().
 */
esp_err_t noxtls_esp_tls_register(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ESP_TLS_H_ */
